//! Unified registry error type and its mapping from Membus errors.

use membus::MembusError;
use thiserror::Error;

/// Unified error type returned by `membus-agent-registry` operations.
#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("agent or registration not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("process unknown or inaccessible: {0}")]
    ProcessUnknown(String),

    #[error("capacity exceeded: {0}")]
    Capacity(String),

    /// The cursor can be below the log horizon, ahead of the head, or in a different epoch.
    /// The earliest available sequence and current epoch alone do not tell which.
    ///
    /// If subscribing failed, call [`AgentRegistryV2::resync_and_subscribe`](crate::AgentRegistryV2::resync_and_subscribe).
    /// On an existing subscription, call [`AgentSubscription::resync_from_snapshot`](crate::AgentSubscription::resync_from_snapshot).
    /// Apply the returned snapshot before processing live events. Starting at the head
    /// skips missed changes and cannot rebuild that state.
    #[error(
        "subscription gap: earliest available seq {earliest_available_seq}, epoch {current_epoch}"
    )]
    Gap {
        earliest_available_seq: u64,
        current_epoch: u64,
    },

    #[error(
        "lease '{resource}' held by '{holder}' (generation {generation}, expires {expires_at_ms})"
    )]
    LeaseHeld {
        resource: String,
        holder: String,
        generation: u64,
        expires_at_ms: u64,
    },

    #[error("lease fence publication failed ({fence}); grant release failed ({release})")]
    LeaseFenceCleanup {
        fence: Box<RegistryError>,
        release: Box<RegistryError>,
    },

    #[error("corrupt stored record: {0}")]
    Corrupt(String),

    /// A claimed cross-neighborhood bridge edge or membership is absent from the witness graph.
    #[error("unwitnessed bridge hop: {0}")]
    Unwitnessed(String),

    #[error("membus error: {0}")]
    Membus(#[from] MembusError),
}

impl RegistryError {
    /// Map a [`MembusError`] into the most specific [`RegistryError`] variant.
    pub fn from_membus(err: MembusError) -> Self {
        match err {
            MembusError::Conflict { .. } | MembusError::TxConflict(_) => {
                Self::Conflict(err.to_string())
            }
            MembusError::Gap {
                earliest_available_seq,
                current_epoch,
            } => Self::Gap {
                earliest_available_seq,
                current_epoch,
            },
            MembusError::LeaseHeld {
                resource,
                holder,
                generation,
                expires_at_ms,
            } => Self::LeaseHeld {
                resource,
                holder,
                generation,
                expires_at_ms,
            },
            MembusError::NotFound(msg) => Self::NotFound(msg),
            MembusError::InvalidArgument(msg) => Self::InvalidArgument(msg),
            MembusError::Corruption(msg) => Self::Corrupt(msg),
            other => Self::Membus(other),
        }
    }

    /// Returns `true` if the caller must correct the request or underlying data.
    ///
    /// [`Self::Gap`] returns `false` because a snapshot can restore continuity.
    /// Log growth can make a future cursor valid, but retrying it skips changes
    /// through that position.
    pub fn is_permanent(&self) -> bool {
        match self {
            Self::InvalidArgument(_)
            | Self::NotFound(_)
            | Self::ProcessUnknown(_)
            | Self::Corrupt(_)
            | Self::Unwitnessed(_) => true,
            Self::Conflict(_)
            | Self::Capacity(_)
            | Self::Gap { .. }
            | Self::LeaseHeld { .. }
            | Self::LeaseFenceCleanup { .. } => false,
            Self::Membus(err) => matches!(
                err,
                MembusError::InvalidArgument(_)
                    | MembusError::Unauthorized(_)
                    | MembusError::Corruption(_)
                    | MembusError::Protocol(_)
                    | MembusError::FrameTooLarge { .. }
                    | MembusError::SizeBudgetTooSmall { .. }
            ),
        }
    }

    /// Returns `true` when the operation may succeed after recovery.
    ///
    /// [`Self::Gap`] is retryable after snapshot recovery. Successful admission
    /// of the same cursor later does not restore missed changes.
    pub fn is_retryable(&self) -> bool {
        !self.is_permanent()
    }
}
