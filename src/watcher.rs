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
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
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

/// An admitted kernel exit notice returned undrained by [`ProcessWatcher::shutdown_with_timeout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingExitNotice {
    pub agent_id: String,
    pub identity: ProcessIdentity,
    pub basis: DownBasis,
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
    /// Exits dropped after a permanent publish error (e.g. corrupt record or closed client without reconnect).
    pub dead_lettered_downs: u64,
    /// Watch adds un-mapped on drain because the target shard was already at OS handle capacity.
    pub dropped_overflows: u64,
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
    dead_lettered_downs: AtomicU64,
    dropped_overflows: AtomicU64,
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
        // Ignore stale exits from a prior shard if unwatch + re-watch moved this identity elsewhere.
        let &(owner_shard, _) = self.by_identity.get(&identity)?;
        if owner_shard != shard_idx {
            return None;
        }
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

    fn detach_overflowed(&mut self, shard_idx: usize, identity: ProcessIdentity) -> bool {
        let Some(&(owner_shard, _)) = self.by_identity.get(&identity) else {
            return false;
        };
        if owner_shard != shard_idx {
            return false;
        }
        let Some((_, agents)) = self.by_identity.remove(&identity) else {
            return false;
        };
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
        true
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
    stop_drain_flag: Arc<AtomicBool>,
    stop_drain_notify: Arc<Notify>,
    publisher_task: Mutex<Option<tokio::task::JoinHandle<Vec<PendingExitNotice>>>>,
}

impl ProcessWatcher {
    /// Spawn a new bounded [`ProcessWatcher`] publishing `kernel-down` events via `registry`.
    ///
    /// Must be called inside a Tokio runtime context. Use
    /// [`Self::spawn_with_reconnect`] if a lost Membus transport must be reopened; without a
    /// reconnect hook, a permanently closed client dead-letters pending notices under
    /// [`WatcherStats::dead_lettered_downs`] rather than blocking shutdown forever.
    pub fn spawn(registry: AgentRegistryV2, config: WatcherConfig) -> Result<Self, RegistryError> {
        Self::spawn_inner(registry, config, false, || async { Err(MembusError::Closed) })
    }

    /// Spawn a watcher that can reopen a closed Membus connection while draining exits.
    ///
    /// The connector must return a client for the same Membus resident with any required
    /// authentication already applied. Pending exits retry across transient errors and
    /// reconnects until resolved, dead-lettered on permanent error, or returned by
    /// [`Self::shutdown_with_timeout`].
    pub fn spawn_with_reconnect<F, Fut>(
        registry: AgentRegistryV2,
        config: WatcherConfig,
        reconnect: F,
    ) -> Result<Self, RegistryError>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Client, MembusError>> + Send + 'static,
    {
        Self::spawn_inner(registry, config, true, reconnect)
    }

    fn spawn_inner<F, Fut>(
        registry: AgentRegistryV2,
        config: WatcherConfig,
        can_reconnect: bool,
        reconnect: F,
    ) -> Result<Self, RegistryError>
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Client, MembusError>> + Send + 'static,
    {
        // The publisher owns the retry cadence and counts wait errors, so busy refusals reach it.
        let registry = registry.without_busy_retry();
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
            dead_lettered_downs: AtomicU64::new(0),
            dropped_overflows: AtomicU64::new(0),
        });
        let stop_drain_flag = Arc::new(AtomicBool::new(false));
        let stop_drain_notify = Arc::new(Notify::new());
        let ctx = PublisherContext {
            can_reconnect,
            router: Arc::clone(&router),
            counters: Arc::clone(&counters),
            stop_drain_flag: Arc::clone(&stop_drain_flag),
            stop_drain_notify: Arc::clone(&stop_drain_notify),
        };
        let publisher_task = tokio::spawn(publish_exits(
            registry.with_ack(Ack::Flush),
            reconnect,
            exit_rx,
            ctx,
        ));

        Ok(Self {
            config,
            router,
            counters,
            exit_tx,
            immediate_slots: Arc::new(Semaphore::new(IMMEDIATE_EXIT_CAPACITY)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            stop_drain_flag,
            stop_drain_notify,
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
            dead_lettered_downs: self.counters.dead_lettered_downs.load(Ordering::Relaxed),
            dropped_overflows: self.counters.dropped_overflows.load(Ordering::Relaxed),
            native_handle_count: native_handle_count(),
        }
    }

    /// Stop all kernel wait shards, close their handles, and await all pending publications.
    ///
    /// Transient transport/contention failures keep retrying until resolved; permanent errors
    /// (including a closed client under [`Self::spawn`]) are dead-lettered under
    /// [`WatcherStats::dead_lettered_downs`] so shutdown does not hang forever.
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

    /// Stop all kernel wait shards, drain pending publications for up to `max_wait`, and return
    /// any undrained exit notices so embedding consumers can persist or hand them off.
    pub async fn shutdown_with_timeout(self, max_wait: Duration) -> Vec<PendingExitNotice> {
        self.stop_shards();
        let task = self
            .publisher_task
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let stop_drain_flag = Arc::clone(&self.stop_drain_flag);
        let stop_drain_notify = Arc::clone(&self.stop_drain_notify);
        drop(self);
        let Some(mut handle) = task else {
            return Vec::new();
        };
        if max_wait.is_zero() {
            stop_drain_flag.store(true, Ordering::Release);
            stop_drain_notify.notify_one();
            return handle.await.unwrap_or_default();
        }
        tokio::select! {
            res = &mut handle => res.unwrap_or_default(),
            _ = tokio::time::sleep(max_wait) => {
                stop_drain_flag.store(true, Ordering::Release);
                stop_drain_notify.notify_one();
                handle.await.unwrap_or_default()
            }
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

struct PublisherContext {
    can_reconnect: bool,
    router: Arc<Mutex<SharedRouter>>,
    counters: Arc<Counters>,
    stop_drain_flag: Arc<AtomicBool>,
    stop_drain_notify: Arc<Notify>,
}

fn is_permanent_publish_error(err: &RegistryError, can_reconnect: bool) -> bool {
    err.is_permanent()
        || matches!(err, RegistryError::Capacity(_))
        || (!can_reconnect && matches!(err, RegistryError::Membus(MembusError::Closed)))
}

fn collect_undrained_residue(
    pending: BTreeMap<(Instant, u64), (ExitNotice, Duration)>,
    mut exit_rx: mpsc::UnboundedReceiver<ExitNotice>,
    router: &Mutex<SharedRouter>,
) -> Vec<PendingExitNotice> {
    let mut all_notices: Vec<ExitNotice> = pending.into_values().map(|(n, _)| n).collect();
    while let Ok(notice) = exit_rx.try_recv() {
        all_notices.push(notice);
    }
    let mut watched_released = 0usize;
    let mut residue = Vec::new();
    for notice in all_notices {
        if matches!(notice.slot, ExitSlot::Watched) {
            watched_released += 1;
        }
        for agent_id in notice.agent_ids {
            residue.push(PendingExitNotice {
                agent_id,
                identity: notice.identity,
                basis: notice.basis,
            });
        }
    }
    if watched_released > 0 {
        if let Ok(mut guard) = router.lock() {
            guard.pending_exits = guard.pending_exits.saturating_sub(watched_released);
        }
    }
    residue
}

async fn publish_exits<F, Fut>(
    mut registry: AgentRegistryV2,
    reconnect: F,
    mut exit_rx: mpsc::UnboundedReceiver<ExitNotice>,
    ctx: PublisherContext,
) -> Vec<PendingExitNotice>
where
    F: Fn() -> Fut + Send,
    Fut: Future<Output = Result<Client, MembusError>> + Send,
{
    // Each notice owns capacity until Membus acknowledges every matching contribution.
    // Order retries by deadline so one failing notice cannot block fresh publications.
    let mut pending: BTreeMap<(Instant, u64), (ExitNotice, Duration)> = BTreeMap::new();
    let mut sequence = 0u64;
    let mut ingress_open = true;
    loop {
        if !ingress_open && pending.is_empty() {
            break;
        }
        if ctx.stop_drain_flag.load(Ordering::Acquire) {
            return collect_undrained_residue(pending, exit_rx, &ctx.router);
        }
        let deadline = pending.first_key_value().map(|(&(due, _), _)| due);
        tokio::select! {
            biased;
            _ = ctx.stop_drain_notify.notified() => {
                return collect_undrained_residue(pending, exit_rx, &ctx.router);
            }
            _ = sleep_until(deadline.unwrap_or_else(Instant::now)), if deadline.is_some() => {
                let ((_, order), (mut notice, delay)) = pending.pop_first().unwrap();
                if registry.client().is_closed() {
                    if ctx.can_reconnect {
                        let reconnected = tokio::select! {
                            biased;
                            _ = ctx.stop_drain_notify.notified() => {
                                pending.insert((Instant::now(), order), (notice, delay));
                                return collect_undrained_residue(pending, exit_rx, &ctx.router);
                            }
                            res = timeout(MEMBUS_ATTEMPT_TIMEOUT, reconnect()) => res,
                        };
                        if let Ok(Ok(client)) = reconnected {
                            registry = AgentRegistryV2::new(client, registry.namespace()).without_busy_retry();
                        }
                    } else {
                        let count = notice.agent_ids.len() as u64;
                        ctx.counters.wait_errors.fetch_add(count, Ordering::Relaxed);
                        ctx.counters
                            .dead_lettered_downs
                            .fetch_add(count, Ordering::Relaxed);
                        notice.agent_ids.clear();
                    }
                }
                let stopped = if !notice.agent_ids.is_empty() {
                    publish_notice(&registry, &mut notice, &ctx).await
                } else {
                    false
                };
                if stopped {
                    if !notice.agent_ids.is_empty() {
                        pending.insert((Instant::now(), order), (notice, delay));
                    } else if matches!(notice.slot, ExitSlot::Watched) {
                        if let Ok(mut router) = ctx.router.lock() {
                            router.pending_exits = router.pending_exits.saturating_sub(1);
                        }
                    }
                    return collect_undrained_residue(pending, exit_rx, &ctx.router);
                }
                if !notice.agent_ids.is_empty() {
                    pending.insert(
                        (Instant::now() + delay, order),
                        (notice, (delay * 2).min(MAX_RETRY_DELAY)),
                    );
                } else if matches!(notice.slot, ExitSlot::Watched) {
                    if let Ok(mut router) = ctx.router.lock() {
                        router.pending_exits = router.pending_exits.saturating_sub(1);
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
    Vec::new()
}

async fn publish_notice(
    registry: &AgentRegistryV2,
    notice: &mut ExitNotice,
    ctx: &PublisherContext,
) -> bool {
    for _ in 0..notice.agent_ids.len() {
        if ctx.stop_drain_flag.load(Ordering::Acquire) {
            return true;
        }
        let agent_id = notice.agent_ids.pop_front().unwrap();
        let attempt = timeout(
            MEMBUS_ATTEMPT_TIMEOUT,
            registry.publish_kernel_down(&agent_id, notice.identity, notice.basis),
        );
        let result = tokio::select! {
            biased;
            _ = ctx.stop_drain_notify.notified() => {
                notice.agent_ids.push_front(agent_id);
                return true;
            }
            res = attempt => res,
        };
        match result {
            Ok(Ok(Some(_))) => {
                ctx.counters.published_downs.fetch_add(1, Ordering::Relaxed);
            }
            // The exact identity is no longer live. This also covers a lost commit reply.
            Ok(Ok(None)) => {}
            Ok(Err(ref err)) if is_permanent_publish_error(err, ctx.can_reconnect) => {
                ctx.counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                ctx.counters
                    .dead_lettered_downs
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                ctx.counters.wait_errors.fetch_add(1, Ordering::Relaxed);
                notice.agent_ids.push_back(agent_id);
            }
        }
    }
    false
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
        let (should_exit, overflowed) = drain_shard_commands(&cmds, &mut handles, &counters);
        if !overflowed.is_empty() {
            if let Ok(mut router) = router.lock() {
                for identity in overflowed {
                    if router.detach_overflowed(shard_idx, identity) {
                        counters.dropped_overflows.fetch_add(1, Ordering::Relaxed);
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
// Returns `(should_exit, overflowed_identities)` so the caller can un-map overflowed adds
// under the router lock without violating the `router -> cmds` lock hierarchy.
fn drain_shard_commands(
    cmds: &Mutex<VecDeque<ShardCmd>>,
    handles: &mut Vec<ProcessHandle>,
    counters: &Counters,
) -> (bool, Vec<ProcessIdentity>) {
    let mut should_exit = false;
    let mut overflowed = Vec::new();
    if let Ok(mut q) = cmds.lock() {
        while let Some(cmd) = q.pop_front() {
            match cmd {
                ShardCmd::Add { handle } => {
                    let identity = handle.identity();
                    if handles.iter().any(|h| h.identity() == identity) {
                        drop(handle);
                        counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                    } else if handles.len() >= MAX_PROCESSES_PER_SHARD {
                        drop(handle);
                        counters.closed_handles.fetch_add(1, Ordering::Relaxed);
                        overflowed.push(identity);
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
    (should_exit, overflowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_shard(count: usize) -> Shard {
        Shard {
            wake: Arc::new(WakeEvent::new().expect("wake event")),
            cmds: Arc::new(Mutex::new(VecDeque::new())),
            count,
            join: None,
        }
    }

    #[test]
    fn stale_exit_on_prior_shard_does_not_detach_rewatched_identity_or_drift_counts() {
        let mut router = SharedRouter {
            by_identity: BTreeMap::new(),
            by_agent: BTreeMap::new(),
            shards: vec![dummy_shard(MAX_PROCESSES_PER_SHARD), dummy_shard(1)],
            pending_exits: 0,
            shutdown: false,
        };

        // Fill shard 0 to capacity (63 processes) and put X on shard 1.
        for pid in 1..=(MAX_PROCESSES_PER_SHARD as u32) {
            let id = ProcessIdentity::new(pid, u64::from(pid));
            let agent = format!("a-{pid}");
            router
                .by_identity
                .insert(id, (0, BTreeSet::from([agent.clone()])));
            router.by_agent.insert(agent, BTreeSet::from([id]));
        }
        let target = ProcessIdentity::new(999, 999);
        router
            .by_identity
            .insert(target, (1, BTreeSet::from(["target".to_owned()])));
        router
            .by_agent
            .insert("target".to_owned(), BTreeSet::from([target]));

        // Free one slot on shard 0.
        let freed = ProcessIdentity::new(1, 1);
        router.by_identity.remove(&freed);
        router.by_agent.remove("a-1");
        router.shards[0].count -= 1;
        assert_eq!(router.shards[0].count, MAX_PROCESSES_PER_SHARD - 1);

        // Unwatch target on shard 1 (count drops to 0, Remove still queued on shard 1)
        // and re-watch target so it lands on shard 0 (first non-full shard).
        router.by_identity.remove(&target);
        router.by_agent.remove("target");
        router.shards[1].count -= 1;
        assert_eq!(router.shards[1].count, 0);

        router.shards[0].count += 1;
        router
            .by_identity
            .insert(target, (0, BTreeSet::from(["target".to_owned()])));
        router
            .by_agent
            .insert("target".to_owned(), BTreeSet::from([target]));
        assert_eq!(router.shards[0].count, MAX_PROCESSES_PER_SHARD);
        assert_eq!(router.shards[1].count, 0);

        // Stale exit reported by shard 1 before draining its queued Remove MUST be ignored.
        assert!(router.detach_exited(1, target).is_none());
        assert_eq!(router.shards[0].count, MAX_PROCESSES_PER_SHARD);
        assert_eq!(router.shards[1].count, 0);
        assert_eq!(router.by_identity.get(&target).map(|(s, _)| *s), Some(0));
        assert!(router.by_agent.contains_key("target"));
        assert_eq!(router.pending_exits, 0);

        // Real exit reported by shard 0 detaches target cleanly and decrements shard 0.
        let notice = router
            .detach_exited(0, target)
            .expect("owning shard exit detaches");
        assert_eq!(notice.identity, target);
        assert_eq!(notice.agent_ids, VecDeque::from(["target".to_owned()]));
        assert_eq!(router.shards[0].count, MAX_PROCESSES_PER_SHARD - 1);
        assert_eq!(router.shards[1].count, 0);
        assert!(!router.by_identity.contains_key(&target));
        assert!(!router.by_agent.contains_key("target"));
        assert_eq!(router.pending_exits, 1);
    }

    #[test]
    fn overflow_detach_unmaps_owning_shard_and_ignores_other_shards() {
        let mut router = SharedRouter {
            by_identity: BTreeMap::new(),
            by_agent: BTreeMap::new(),
            shards: vec![dummy_shard(1), dummy_shard(0)],
            pending_exits: 0,
            shutdown: false,
        };
        let target = ProcessIdentity::new(42, 42);
        router
            .by_identity
            .insert(target, (0, BTreeSet::from(["agent-overflow".to_owned()])));
        router
            .by_agent
            .insert("agent-overflow".to_owned(), BTreeSet::from([target]));

        assert!(!router.detach_overflowed(1, target));
        assert_eq!(router.shards[0].count, 1);
        assert!(router.by_identity.contains_key(&target));

        assert!(router.detach_overflowed(0, target));
        assert_eq!(router.shards[0].count, 0);
        assert!(!router.by_identity.contains_key(&target));
        assert!(!router.by_agent.contains_key("agent-overflow"));
    }

    #[test]
    fn permanent_error_classification_respects_reconnect_capability() {
        assert!(is_permanent_publish_error(
            &RegistryError::Corrupt("bad json".to_owned()),
            true
        ));
        assert!(is_permanent_publish_error(
            &RegistryError::Membus(MembusError::Unauthorized("denied".to_owned())),
            true
        ));
        assert!(is_permanent_publish_error(
            &RegistryError::Membus(MembusError::Closed),
            false
        ));
        assert!(!is_permanent_publish_error(
            &RegistryError::Membus(MembusError::Closed),
            true
        ));
        assert!(!is_permanent_publish_error(
            &RegistryError::Membus(MembusError::Busy {
                retry_after_ms: 10,
                reason: "outage".to_owned(),
            }),
            false
        ));
        assert!(!is_permanent_publish_error(
            &RegistryError::Conflict("cas".to_owned()),
            false
        ));
    }
}
