//! Event-driven OS kernel process watcher with zero busy-polling and zero leaked handles.
//!
//! Shares one OS kernel handle per distinct `(pid, creation_filetime)` across any number
//! of agent IDs, waits natively via Win32 `WaitForMultipleObjects` + auto-reset wake event
//! (no 20 ms poll loop), closes each handle immediately on exit, and publishes `kernel-down`
//! atomically through [`AgentRegistryV2::publish_kernel_down`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use membus::{Ack, Client, MembusError};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep_until, timeout, Instant};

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

const IMMEDIATE_EXIT_CAPACITY: usize = 2048;
const INITIAL_RETRY_DELAY: Duration = Duration::from_millis(10);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(1);
const MEMBUS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);

/// Configuration bounds for [`ProcessWatcher`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatcherConfig {
    /// Bound on active watches plus their undelivered exit notices.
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

struct ExitNotice {
    identity: ProcessIdentity,
    agent_ids: VecDeque<String>,
    basis: DownBasis,
    slot: ExitSlot,
}

enum ExitSlot {
    Watched,
    Immediate { _permit: OwnedSemaphorePermit },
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
    pending_exits: usize,
    shutdown: bool,
}

struct Counters {
    closed_handles: AtomicU64,
    published_downs: AtomicU64,
    wait_errors: AtomicU64,
}

impl SharedRouter {
    fn attach_existing(
        &mut self,
        identity: ProcessIdentity,
        agent_id: &str,
        limit: usize,
    ) -> Result<bool, RegistryError> {
        let Some((_, agents)) = self.by_identity.get_mut(&identity) else {
            return Ok(false);
        };
        if !agents.contains(agent_id) && agents.len() >= limit {
            return Err(RegistryError::Capacity(format!(
                "watched agents for pid {} exceed {limit}",
                identity.pid
            )));
        }
        agents.insert(agent_id.to_owned());
        self.by_agent
            .entry(agent_id.to_owned())
            .or_default()
            .insert(identity);
        Ok(true)
    }

    fn attach_or_check_capacity(
        &mut self,
        agent_id: &str,
        identity: ProcessIdentity,
        config: &WatcherConfig,
    ) -> Result<bool, RegistryError> {
        if self.shutdown {
            return Err(RegistryError::Conflict(
                "process watcher is shutting down".to_owned(),
            ));
        }
        if self.attach_existing(identity, agent_id, config.max_agents_per_process)? {
            return Ok(true);
        }
        if self.by_identity.len() + self.pending_exits >= config.max_watched_processes {
            return Err(RegistryError::Capacity(format!(
                "watched process limit {} reached",
                config.max_watched_processes
            )));
        }
        Ok(false)
    }

    fn detach_exited(
        &mut self,
        shard_idx: usize,
        identity: ProcessIdentity,
    ) -> Option<ExitNotice> {
        // Only decrement the shard count if unwatch did not already remove this identity.
        let (_, agents) = self.by_identity.remove(&identity)?;
        if let Some(shard) = self.shards.get_mut(shard_idx) {
            shard.count = shard.count.saturating_sub(1);
        }
        for id in &agents {
            if let Some(identities) = self.by_agent.get_mut(id) {
                identities.remove(&identity);
                if identities.is_empty() {
                    self.by_agent.remove(id);
                }
            }
        }
        // Transfer the watch's capacity slot to its pending notification.
        self.pending_exits += 1;
        Some(ExitNotice {
            identity,
            agent_ids: agents.into_iter().collect(),
            basis: DownBasis::KernelWaitExactIdentity,
            slot: ExitSlot::Watched,
        })
    }
}

/// Event-driven OS kernel process watcher wired directly to [`AgentRegistryV2`].
pub struct ProcessWatcher {
    config: WatcherConfig,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    exit_tx: mpsc::UnboundedSender<ExitNotice>,
    immediate_slots: Arc<Semaphore>,
    shutdown_flag: Arc<AtomicBool>,
    publisher_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ProcessWatcher {
    /// Spawn a new bounded [`ProcessWatcher`] publishing `kernel-down` events via `registry`.
    ///
    /// Must be called inside a Tokio runtime context. Use
    /// [`Self::spawn_with_reconnect`] if a lost Membus transport must be reopened.
    pub fn spawn(registry: AgentRegistryV2, config: WatcherConfig) -> Result<Self, RegistryError> {
        Self::spawn_with_reconnect(registry, config, || async { Err(MembusError::Closed) })
    }

    /// Spawn a watcher that can reopen a closed Membus connection while draining exits.
    ///
    /// The connector must return a client for the same Membus resident with any required
    /// authentication already applied. Pending exits live until resolved within the Tokio
    /// runtime, including during watcher shutdown.
    pub fn spawn_with_reconnect<F, Fut>(
        registry: AgentRegistryV2,
        config: WatcherConfig,
        reconnect: F,
    ) -> Result<Self, RegistryError>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Client, MembusError>> + Send + 'static,
    {
        if config.max_watched_processes == 0 || config.max_agents_per_process == 0 {
            return Err(RegistryError::InvalidArgument(
                "watcher capacity limits must be non-zero".to_owned(),
            ));
        }

        let (exit_tx, exit_rx) = mpsc::unbounded_channel();
        let router = Arc::new(Mutex::new(SharedRouter {
            by_identity: BTreeMap::new(),
            by_agent: BTreeMap::new(),
            shards: Vec::new(),
            pending_exits: 0,
            shutdown: false,
        }));
        let counters = Arc::new(Counters {
            closed_handles: AtomicU64::new(0),
            published_downs: AtomicU64::new(0),
            wait_errors: AtomicU64::new(0),
        });
        let publisher_task = tokio::spawn(publish_exits(
            registry.with_ack(Ack::Flush),
            reconnect,
            exit_rx,
            Arc::clone(&router),
            Arc::clone(&counters),
        ));

        Ok(Self {
            config,
            router,
            counters,
            exit_tx,
            immediate_slots: Arc::new(Semaphore::new(IMMEDIATE_EXIT_CAPACITY)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            publisher_task: Mutex::new(Some(publisher_task)),
        })
    }

    /// Attach `agent_id` to an OS kernel watcher for exact `identity`.
    ///
    /// - If `identity` is already watched, shares its existing kernel handle (zero duplicate handles).
    /// - If the OS proves the process has already exited or the creation timestamp mismatched,
    ///   immediately queues a `kernel-down` publication without retaining a handle.
    ///   If all immediate publication slots are in use, returns `RegistryError::Capacity`;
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

        if self.attach_if_watched(agent_id, identity)? {
            return Ok(());
        }

        // Open OS handle outside the router lock to avoid holding mutex across syscalls.
        let handle = match ProcessHandle::open(identity.pid, Some(identity.creation_filetime)) {
            Ok(h) => h,
            Err(OpenProcessError::Absent) => {
                return self.dispatch_exit(identity, agent_id, DownBasis::KernelProcessAbsent);
            }
            Err(OpenProcessError::CreationMismatch { .. }) => {
                return self.dispatch_exit(
                    identity,
                    agent_id,
                    DownBasis::KernelCreationTimeMismatch,
                );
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

        self.attach_open_handle(agent_id, identity, handle)
    }

    fn attach_if_watched(
        &self,
        agent_id: &str,
        identity: ProcessIdentity,
    ) -> Result<bool, RegistryError> {
        let mut router = self
            .router
            .lock()
            .map_err(|_| RegistryError::Conflict("watcher lock poisoned".to_owned()))?;
        router.attach_or_check_capacity(agent_id, identity, &self.config)
    }

    fn attach_open_handle(
        &self,
        agent_id: &str,
        identity: ProcessIdentity,
        handle: ProcessHandle,
    ) -> Result<(), RegistryError> {
        let mut router = self
            .router
            .lock()
            .map_err(|_| RegistryError::Conflict("watcher lock poisoned".to_owned()))?;

        // A concurrent watch may have added this identity while the handle was opened.
        match router.attach_or_check_capacity(agent_id, identity, &self.config) {
            Ok(false) => self.enqueue_new_watch(&mut router, agent_id, identity, handle),
            result => {
                drop(handle);
                self.counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                result.map(|_| ())
            }
        }
    }

    // The caller holds the router lock through shard creation, enqueue, and both map updates.
    fn enqueue_new_watch(
        &self,
        router: &mut SharedRouter,
        agent_id: &str,
        identity: ProcessIdentity,
        handle: ProcessHandle,
    ) -> Result<(), RegistryError> {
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

    /// Stop all kernel wait shards, close their handles, and await all pending publications.
    ///
    /// If Membus is unavailable, this waits for it to recover.
    pub async fn shutdown(self) {
        self.stop_shards();
        let task = self
            .publisher_task
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        // Closing the sender lets the publisher terminate once all admitted exits are resolved.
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
        if let Ok(mut router) = self.router.lock() {
            router.by_identity.clear();
            router.by_agent.clear();
        }
    }

    fn dispatch_exit(
        &self,
        identity: ProcessIdentity,
        agent_id: &str,
        basis: DownBasis,
    ) -> Result<(), RegistryError> {
        let permit = Arc::clone(&self.immediate_slots)
            .try_acquire_owned()
            .map_err(|_| {
                self.counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                RegistryError::Capacity("exit reconciliation queue is full".to_owned())
            })?;
        self.exit_tx
            .send(ExitNotice {
                identity,
                agent_ids: VecDeque::from([agent_id.to_owned()]),
                basis,
                slot: ExitSlot::Immediate { _permit: permit },
            })
            .map_err(|_| {
                self.counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                RegistryError::Conflict("exit publisher is closed".to_owned())
            })
    }
}

impl Drop for ProcessWatcher {
    fn drop(&mut self) {
        self.stop_shards();
        // Dropping the join handle leaves the publisher running until its queue drains.
    }
}

async fn publish_exits<F, Fut>(
    mut registry: AgentRegistryV2,
    reconnect: F,
    mut exit_rx: mpsc::UnboundedReceiver<ExitNotice>,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
) where
    F: Fn() -> Fut + Send,
    Fut: Future<Output = Result<Client, MembusError>> + Send,
{
    // Each notice owns capacity until Membus acknowledges every matching contribution.
    // Order retries by deadline so one failing notice cannot block fresh publications.
    let mut pending: BTreeMap<(Instant, u64), (ExitNotice, Duration)> = BTreeMap::new();
    let mut sequence = 0u64;
    let mut ingress_open = true;
    loop {
        let deadline = pending.first_key_value().map(|(&(due, _), _)| due);
        tokio::select! {
            biased;
            _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                let ((_, order), (mut notice, delay)) = pending.pop_first().unwrap();
                if registry.client().is_closed() {
                    if let Ok(Ok(client)) = timeout(MEMBUS_ATTEMPT_TIMEOUT, reconnect()).await {
                        registry = AgentRegistryV2::new(client, registry.namespace());
                    }
                }
                publish_notice(&registry, &mut notice, &counters).await;
                if !notice.agent_ids.is_empty() {
                    pending.insert(
                        (Instant::now() + delay, order),
                        (notice, (delay * 2).min(MAX_RETRY_DELAY)),
                    );
                } else if matches!(notice.slot, ExitSlot::Watched) {
                    if let Ok(mut router) = router.lock() {
                        router.pending_exits -= 1;
                    }
                }
            }
            notice = exit_rx.recv(), if ingress_open => {
                if let Some(notice) = notice {
                    pending.insert((Instant::now(), sequence), (notice, INITIAL_RETRY_DELAY));
                    sequence += 1;
                } else {
                    ingress_open = false;
                }
            }
            else => break,
        }
    }
}

async fn publish_notice(registry: &AgentRegistryV2, notice: &mut ExitNotice, counters: &Counters) {
    for _ in 0..notice.agent_ids.len() {
        let agent_id = notice.agent_ids.pop_front().unwrap();
        let result = timeout(
            MEMBUS_ATTEMPT_TIMEOUT,
            registry.publish_kernel_down(&agent_id, notice.identity, notice.basis),
        )
        .await;
        match result {
            Ok(Ok(Some(_))) => {
                counters.published_downs.fetch_add(1, Ordering::Relaxed);
            }
            // The exact identity is no longer live. This also covers a lost commit reply.
            Ok(Ok(None)) => {}
            _ => {
                counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                notice.agent_ids.push_back(agent_id);
            }
        }
    }
}

fn spawn_shard(
    shard_idx: usize,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    shutdown_flag: Arc<AtomicBool>,
    exit_tx: mpsc::UnboundedSender<ExitNotice>,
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
    exit_tx: mpsc::UnboundedSender<ExitNotice>,
) {
    // Exclusive ownership of all Win32 ProcessHandles lives on this thread, guaranteeing
    // handles are never closed concurrently with `WaitForMultipleObjects`.
    let mut handles: Vec<ProcessHandle> = Vec::with_capacity(MAX_PROCESSES_PER_SHARD);

    loop {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        if drain_shard_commands(&cmds, &mut handles, &counters)
            || shutdown_flag.load(Ordering::Acquire)
        {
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

                let Ok(mut router) = router.lock() else {
                    break;
                };
                if let Some(notice) = router.detach_exited(shard_idx, identity) {
                    if exit_tx.send(notice).is_err() {
                        counters.wait_errors.fetch_add(1, Ordering::Relaxed);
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

// Apply queued commands in order before the next kernel wait.
fn drain_shard_commands(
    cmds: &Mutex<VecDeque<ShardCmd>>,
    handles: &mut Vec<ProcessHandle>,
    counters: &Counters,
) -> bool {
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
    should_exit
}
