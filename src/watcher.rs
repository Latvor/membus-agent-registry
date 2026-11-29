//! Event-driven OS kernel process watcher with zero busy-polling and zero leaked handles.
//!
//! Shares one OS kernel handle per distinct `(pid, creation_filetime)` across any number
//! of agent IDs, waits natively via Win32 `WaitForMultipleObjects` + auto-reset wake event
//! (no 20 ms poll loop), closes each handle immediately on exit, and publishes `kernel-down`
//! atomically through [`AgentRegistryV2::publish_kernel_down`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use tokio::sync::mpsc;

use crate::platform::{
    native_handle_count, wait_for_any, OpenProcessError, ProcessHandle, WaitResult, WakeEvent,
    MAX_PROCESSES_PER_SHARD,
};
use crate::registry::AgentRegistryV2;
use crate::types::{validate_id, DownBasis, ProcessIdentity, RegistryError};

/// Default upper bound on concurrently watched distinct OS processes.
pub const DEFAULT_MAX_WATCHED_PROCESSES: usize = 2000;

/// Default upper bound on agent IDs attached to a single OS process identity.
pub const DEFAULT_MAX_AGENTS_PER_PROCESS: usize = 256;

const EXIT_CHANNEL_CAPACITY: usize = 1024;
const MAX_PUBLISH_ATTEMPTS: usize = 5;

/// Configuration bounds for [`ProcessWatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatcherConfig {
    pub max_watched_processes: usize,
    pub max_agents_per_process: usize,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            max_watched_processes: DEFAULT_MAX_WATCHED_PROCESSES,
            max_agents_per_process: DEFAULT_MAX_AGENTS_PER_PROCESS,
        }
    }
}

/// Diagnostic counters exported by [`ProcessWatcher::stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatcherStats {
    pub watched_processes: usize,
    pub watched_agent_ids: usize,
    pub shard_threads: usize,
    pub closed_handles: u64,
    pub published_downs: u64,
    pub wait_errors: u64,
    pub native_handle_count: u32,
}

#[derive(Debug)]
struct ExitNotice {
    identity: ProcessIdentity,
    agent_ids: Vec<String>,
    basis: DownBasis,
}

enum ShardCmd {
    Add {
        handle: ProcessHandle,
    },
    Remove {
        identity: ProcessIdentity,
    },
    Shutdown,
}

struct Shard {
    wake: Arc<WakeEvent>,
    cmds: Arc<Mutex<VecDeque<ShardCmd>>>,
    count: usize,
    join: Option<JoinHandle<()>>,
}

struct SharedRouter {
    /// Active watched process identities -> `(shard_index, attached agent_ids)`.
    by_identity: BTreeMap<ProcessIdentity, (usize, BTreeSet<String>)>,
    /// Reverse lookup `agent_id -> watched identities` for O(k) unwatch.
    by_agent: BTreeMap<String, BTreeSet<ProcessIdentity>>,
    shards: Vec<Shard>,
    shutdown: bool,
}

struct Counters {
    closed_handles: AtomicU64,
    published_downs: AtomicU64,
    wait_errors: AtomicU64,
}

/// Event-driven OS kernel process watcher wired directly to [`AgentRegistryV2`].
pub struct ProcessWatcher {
    config: WatcherConfig,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    exit_tx: mpsc::Sender<ExitNotice>,
    reconcile_tx: mpsc::Sender<ExitNotice>,
    shutdown_flag: Arc<AtomicBool>,
    publisher_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ProcessWatcher {
    /// Spawn a new bounded [`ProcessWatcher`] publishing `kernel-down` events via `registry`.
    ///
    /// Must be called inside a Tokio runtime context.
    pub fn spawn(registry: AgentRegistryV2, config: WatcherConfig) -> Result<Self, RegistryError> {
        if config.max_watched_processes == 0 || config.max_agents_per_process == 0 {
            return Err(RegistryError::InvalidArgument(
                "watcher capacity limits must be non-zero".to_owned(),
            ));
        }

        let (exit_tx, mut exit_rx) = mpsc::channel::<ExitNotice>(EXIT_CHANNEL_CAPACITY);
        let (reconcile_tx, mut reconcile_rx) = mpsc::channel::<ExitNotice>(EXIT_CHANNEL_CAPACITY);
        let counters = Arc::new(Counters {
            closed_handles: AtomicU64::new(0),
            published_downs: AtomicU64::new(0),
            wait_errors: AtomicU64::new(0),
        });
        let pub_counters = Arc::clone(&counters);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let pub_shutdown = Arc::clone(&shutdown_flag);

        let publisher_task = tokio::spawn(async move {
            loop {
                let notice = tokio::select! {
                    Some(notice) = exit_rx.recv() => notice,
                    Some(notice) = reconcile_rx.recv() => notice,
                    else => break,
                };
                for agent_id in notice.agent_ids {
                    let mut attempt = 0usize;
                    let mut backoff_ms = 10u64;
                    loop {
                        attempt += 1;
                        match registry
                            .publish_kernel_down(&agent_id, notice.identity, notice.basis)
                            .await
                        {
                            Ok(Some(_)) => {
                                pub_counters.published_downs.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Ok(None) => break,
                            Err(
                                RegistryError::InvalidArgument(_) | RegistryError::Corrupt(_),
                            ) => {
                                pub_counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Err(_) if attempt < MAX_PUBLISH_ATTEMPTS && !pub_shutdown.load(Ordering::Acquire) => {
                                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms))
                                    .await;
                                backoff_ms = (backoff_ms * 2).min(200);
                            }
                            Err(_) => {
                                pub_counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            config,
            router: Arc::new(Mutex::new(SharedRouter {
                by_identity: BTreeMap::new(),
                by_agent: BTreeMap::new(),
                shards: Vec::new(),
                shutdown: false,
            })),
            counters,
            exit_tx,
            reconcile_tx,
            shutdown_flag,
            publisher_task: Mutex::new(Some(publisher_task)),
        })
    }

    /// Attach `agent_id` to an OS kernel watcher for exact `identity`.
    ///
    /// - If `identity` is already watched, shares its existing kernel handle (zero duplicate handles).
    /// - If the OS proves the process has already exited or the creation timestamp mismatched,
    ///   immediately queues a `kernel-down` publication without retaining a handle.
    ///   If both bounded publication queues are full, returns `RegistryError::Capacity`;
    ///   the caller can retry the same process identity.
    /// - If the process is inaccessible (e.g., access denied), returns
    ///   [`RegistryError::ProcessUnknown`] and never publishes a false down.
    pub fn watch(&self, agent_id: &str, identity: ProcessIdentity) -> Result<(), RegistryError> {
        validate_id(agent_id)?;
        identity.validate()?;

        if self.shutdown_flag.load(Ordering::Acquire) {
            return Err(RegistryError::Conflict(
                "process watcher is shutting down".to_owned(),
            ));
        }

        // Fast path: already watching this exact identity? Share the handle.
        {
            let mut router = self
                .router
                .lock()
                .map_err(|_| RegistryError::Conflict("watcher lock poisoned".to_owned()))?;
            if router.shutdown {
                return Err(RegistryError::Conflict(
                    "process watcher is shutting down".to_owned(),
                ));
            }
            if let Some((_, agents)) = router.by_identity.get_mut(&identity) {
                if !agents.contains(agent_id) && agents.len() >= self.config.max_agents_per_process {
                    return Err(RegistryError::Capacity(format!(
                        "watched agents for pid {} exceed {}",
                        identity.pid, self.config.max_agents_per_process
                    )));
                }
                agents.insert(agent_id.to_owned());
                router
                    .by_agent
                    .entry(agent_id.to_owned())
                    .or_default()
                    .insert(identity);
                return Ok(());
            }
            if router.by_identity.len() >= self.config.max_watched_processes {
                return Err(RegistryError::Capacity(format!(
                    "watched process limit {} reached",
                    self.config.max_watched_processes
                )));
            }
        }

        // Open OS handle outside the router lock to avoid holding mutex across syscalls.
        let handle = match ProcessHandle::open(identity.pid, Some(identity.creation_filetime)) {
            Ok(h) => h,
            Err(OpenProcessError::Absent) => {
                return self.dispatch_exit(identity, agent_id, DownBasis::KernelProcessAbsent);
            }
            Err(OpenProcessError::CreationMismatch { .. }) => {
                return self.dispatch_exit(identity, agent_id, DownBasis::KernelCreationTimeMismatch);
            }
            Err(OpenProcessError::Inaccessible(err)) => {
                return Err(RegistryError::ProcessUnknown(format!(
                    "unable to watch pid {}: {err}",
                    identity.pid
                )));
            }
        };

        // If already exited, close handle immediately and dispatch kernel-down.
        match handle.has_exited() {
            Ok(true) => {
                drop(handle);
                self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                return self.dispatch_exit(identity, agent_id, DownBasis::KernelWaitExactIdentity);
            }
            Ok(false) => {}
            Err(err) => {
                drop(handle);
                self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                return Err(RegistryError::ProcessUnknown(format!(
                    "wait probe failed for pid {}: {err}",
                    identity.pid
                )));
            }
        }

        // Re-acquire router lock and assign the handle to a shard with capacity < 63.
        let mut router = self
            .router
            .lock()
            .map_err(|_| RegistryError::Conflict("watcher lock poisoned".to_owned()))?;
        if router.shutdown {
            drop(handle);
            self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
            return Err(RegistryError::Conflict(
                "process watcher is shutting down".to_owned(),
            ));
        }

        // Re-check race where another thread added the same identity concurrently.
        if let Some((_, agents)) = router.by_identity.get_mut(&identity) {
            drop(handle);
            self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
            if !agents.contains(agent_id) && agents.len() >= self.config.max_agents_per_process {
                return Err(RegistryError::Capacity(format!(
                    "watched agents for pid {} exceed {}",
                    identity.pid, self.config.max_agents_per_process
                )));
            }
            agents.insert(agent_id.to_owned());
            router
                .by_agent
                .entry(agent_id.to_owned())
                .or_default()
                .insert(identity);
            return Ok(());
        }

        if router.by_identity.len() >= self.config.max_watched_processes {
            drop(handle);
            self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
            return Err(RegistryError::Capacity(format!(
                "watched process limit {} reached",
                self.config.max_watched_processes
            )));
        }

        let shard_idx = match router
            .shards
            .iter()
            .position(|s| s.count < MAX_PROCESSES_PER_SHARD)
        {
            Some(idx) => idx,
            None => {
                let idx = router.shards.len();
                let shard = spawn_shard(
                    idx,
                    Arc::clone(&self.router),
                    Arc::clone(&self.counters),
                    Arc::clone(&self.shutdown_flag),
                    self.exit_tx.clone(),
                )?;
                router.shards.push(shard);
                idx
            }
        };

        let shard = &mut router.shards[shard_idx];
        shard.count += 1;
        {
            let mut q = shard
                .cmds
                .lock()
                .map_err(|_| RegistryError::Conflict("shard cmd lock poisoned".to_owned()))?;
            q.push_back(ShardCmd::Add { handle });
        }
        let _ = shard.wake.signal();

        let mut set = BTreeSet::new();
        set.insert(agent_id.to_owned());
        router.by_identity.insert(identity, (shard_idx, set));
        router
            .by_agent
            .entry(agent_id.to_owned())
            .or_default()
            .insert(identity);

        Ok(())
    }

    /// Detach `agent_id` from all watched processes; closes any kernel handle with zero remaining agents.
    pub fn unwatch_agent(&self, agent_id: &str) -> Result<(), RegistryError> {
        let mut router = self
            .router
            .lock()
            .map_err(|_| RegistryError::Conflict("watcher lock poisoned".to_owned()))?;
        let Some(identities) = router.by_agent.remove(agent_id) else {
            return Ok(());
        };
        for identity in identities {
            let remove_shard = if let Some((shard_idx, agents)) = router.by_identity.get_mut(&identity) {
                agents.remove(agent_id);
                if agents.is_empty() {
                    Some(*shard_idx)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(shard_idx) = remove_shard {
                router.by_identity.remove(&identity);
                if let Some(shard) = router.shards.get_mut(shard_idx) {
                    shard.count = shard.count.saturating_sub(1);
                    if let Ok(mut q) = shard.cmds.lock() {
                        q.push_back(ShardCmd::Remove { identity });
                    }
                    let _ = shard.wake.signal();
                }
            }
        }
        Ok(())
    }

    /// Snapshot current watcher diagnostics and native OS handle count.
    pub fn stats(&self) -> WatcherStats {
        let (watched_processes, watched_agent_ids, shard_threads) =
            match self.router.lock() {
                Ok(r) => (r.by_identity.len(), r.by_agent.len(), r.shards.len()),
                Err(_) => (0, 0, 0),
            };
        WatcherStats {
            watched_processes,
            watched_agent_ids,
            shard_threads,
            closed_handles: self.counters.closed_handles.load(Ordering::Relaxed),
            published_downs: self.counters.published_downs.load(Ordering::Relaxed),
            wait_errors: self.counters.wait_errors.load(Ordering::Relaxed),
            native_handle_count: native_handle_count(),
        }
    }

    /// Gracefully stop all kernel wait shard threads, close all OS handles, and drain pending publications.
    pub async fn shutdown(self) {
        self.stop_shards();
        let task = self
            .publisher_task
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        // Drop both senders so the publisher drains both queues and terminates.
        drop(self);
        if let Some(handle) = task {
            let _ = handle.await;
        }
    }

    fn stop_shards(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        let joins: Vec<JoinHandle<()>> = {
            let Ok(mut router) = self.router.lock() else {
                return;
            };
            router.shutdown = true;
            router.by_identity.clear();
            router.by_agent.clear();
            let mut out = Vec::with_capacity(router.shards.len());
            for shard in &mut router.shards {
                if let Ok(mut q) = shard.cmds.lock() {
                    q.push_back(ShardCmd::Shutdown);
                }
                let _ = shard.wake.signal();
                if let Some(j) = shard.join.take() {
                    out.push(j);
                }
            }
            router.shards.clear();
            out
        };
        for j in joins {
            let _ = j.join();
        }
    }

    fn dispatch_exit(
        &self,
        identity: ProcessIdentity,
        agent_id: &str,
        basis: DownBasis,
    ) -> Result<(), RegistryError> {
        use mpsc::error::TrySendError;

        let notice = ExitNotice {
            identity,
            agent_ids: vec![agent_id.to_owned()],
            basis,
        };
        let result = match self.exit_tx.try_send(notice) {
            Err(TrySendError::Full(notice)) => self.reconcile_tx.try_send(notice),
            result => result,
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                self.counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                Err(match error {
                    TrySendError::Full(_) => {
                        RegistryError::Capacity("exit reconciliation queue is full".to_owned())
                    }
                    TrySendError::Closed(_) => {
                        RegistryError::Conflict("exit publisher is closed".to_owned())
                    }
                })
            }
        }
    }
}

impl Drop for ProcessWatcher {
    fn drop(&mut self) {
        self.stop_shards();
        if let Ok(mut g) = self.publisher_task.lock() {
            if let Some(handle) = g.take() {
                handle.abort();
            }
        }
    }
}

fn spawn_shard(
    shard_idx: usize,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    shutdown_flag: Arc<AtomicBool>,
    exit_tx: mpsc::Sender<ExitNotice>,
) -> Result<Shard, RegistryError> {
    let wake = Arc::new(
        WakeEvent::new()
            .map_err(|e| RegistryError::ProcessUnknown(format!("create wake event: {e}")))?,
    );
    let cmds: Arc<Mutex<VecDeque<ShardCmd>>> = Arc::new(Mutex::new(VecDeque::new()));

    let t_wake = Arc::clone(&wake);
    let t_cmds = Arc::clone(&cmds);
    let join = thread::Builder::new()
        .name(format!("agent-watcher-{shard_idx}"))
        .spawn(move || {
            run_shard_loop(
                shard_idx,
                t_wake,
                t_cmds,
                router,
                counters,
                shutdown_flag,
                exit_tx,
            );
        })
        .map_err(|e| RegistryError::ProcessUnknown(format!("spawn watcher thread: {e}")))?;

    Ok(Shard {
        wake,
        cmds,
        count: 0,
        join: Some(join),
    })
}

fn run_shard_loop(
    shard_idx: usize,
    wake: Arc<WakeEvent>,
    cmds: Arc<Mutex<VecDeque<ShardCmd>>>,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    shutdown_flag: Arc<AtomicBool>,
    exit_tx: mpsc::Sender<ExitNotice>,
) {
    // Exclusive ownership of all Win32 ProcessHandles lives on this thread, guaranteeing
    // handles are never closed concurrently with `WaitForMultipleObjects`.
    let mut handles: Vec<ProcessHandle> = Vec::with_capacity(MAX_PROCESSES_PER_SHARD);

    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        // Drain pending commands first.
        let mut should_exit = false;
        if let Ok(mut q) = cmds.lock() {
            while let Some(cmd) = q.pop_front() {
                match cmd {
                    ShardCmd::Add { handle } => {
                        if handles.iter().any(|h| h.identity() == handle.identity())
                            || handles.len() >= MAX_PROCESSES_PER_SHARD
                        {
                            drop(handle);
                            counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                        } else {
                            handles.push(handle);
                        }
                    }
                    ShardCmd::Remove { identity } => {
                        if let Some(pos) = handles.iter().position(|h| h.identity() == identity) {
                            let removed = handles.swap_remove(pos);
                            drop(removed);
                            counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    ShardCmd::Shutdown => {
                        should_exit = true;
                    }
                }
            }
        }
        if should_exit || shutdown_flag.load(Ordering::Acquire) {
            break;
        }

        // Block natively in OS kernel until wake event fires or any watched process terminates.
        match wait_for_any(&wake, &handles) {
            Ok(WaitResult::Woken) => continue,
            Ok(WaitResult::ProcessExited(idx)) => {
                if idx >= handles.len() {
                    continue;
                }
                let exited = handles.swap_remove(idx);
                let identity = exited.identity();
                // Close kernel handle immediately before publishing.
                drop(exited);
                counters.closed_handles.fetch_add(1, Ordering::Relaxed);

                let agent_ids = {
                    let Ok(mut r) = router.lock() else {
                        break;
                    };
                    // Only decrement `shard.count` when `by_identity` actually owned `identity`
                    // (prevents double-decrement if `unwatch_agent` raced ahead of kernel exit).
                    let removed = r.by_identity.remove(&identity);
                    if let Some((_, agents)) = removed {
                        if let Some(s) = r.shards.get_mut(shard_idx) {
                            s.count = s.count.saturating_sub(1);
                        }
                        for id in &agents {
                            if let Some(set) = r.by_agent.get_mut(id) {
                                set.remove(&identity);
                                if set.is_empty() {
                                    r.by_agent.remove(id);
                                }
                            }
                        }
                        agents.into_iter().collect::<Vec<_>>()
                    } else {
                        Vec::new()
                    }
                };

                if !agent_ids.is_empty() {
                    // Shutdown-aware bounded send prevents Drop/shutdown deadlock on a full channel.
                    let mut pending = Some(ExitNotice {
                        identity,
                        agent_ids,
                        basis: DownBasis::KernelWaitExactIdentity,
                    });
                    let mut channel_closed = false;
                    while let Some(notice) = pending.take() {
                        if shutdown_flag.load(Ordering::Acquire) {
                            channel_closed = true;
                            break;
                        }
                        match exit_tx.try_send(notice) {
                            Ok(()) => break,
                            Err(mpsc::error::TrySendError::Full(returned)) => {
                                pending = Some(returned);
                                thread::sleep(std::time::Duration::from_millis(5));
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                channel_closed = true;
                                break;
                            }
                        }
                    }
                    if channel_closed {
                        break;
                    }
                }
            }
            Err(_) => {
                counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }

    let remaining = handles.len() as u64;
    handles.clear();
    if remaining > 0 {
        counters
            .closed_handles
            .fetch_add(remaining, Ordering::Relaxed);
    }
}
