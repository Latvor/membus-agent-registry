//! Public crate facade for `membus-agent-registry`.
//!
//! Internal layout separates core registry domain logic (`domain`), wire protocol
//! codecs and constants (`protocol`), and external/OS handoff boundaries (`boundaries`).
//! Binary-only daemon CLI and listeners live under `src/daemon/` (loaded only by `main.rs`).

mod boundaries;
mod domain;
mod protocol;

pub use boundaries::{client, native, pipe_io};
#[cfg(feature = "m3-test-hooks")]
pub use domain::M3TestHook;
pub use domain::{Registry, SubscriptionReply};
pub use protocol::{frame, json, reply, sha256_hex, MAX_FRAME, MAX_TAGS};

/// Internal test-only seams used by offline integration tests under `tests/`.
#[doc(hidden)]
pub mod testing {
    pub use crate::boundaries::backend::kv_code;
    pub use crate::domain::default_registration_id;
    pub use crate::domain::test_seams::{
        pending_down_len, poll_once, retry_after_is_future, seed_cached_record, seed_cached_view,
        seed_pending_down,
    };
    pub use crate::domain::views::{
        build_summary_response, build_view_from_rows, filter_by_tag, paginate_and_frame,
        parse_cursor, parse_limit, parse_query_key, subscription_token_epoch, M3Op, QueryFilter,
        QueryKind, SubscriptionOwner, SubscriptionTable, View, ViewCache, ViewOp, MAX_PAGE_LIMIT,
        RECORDS, SUBSCRIPTION_LIMIT, VIEW_LIMIT,
    };
    pub use crate::protocol::{
        ERR_CAPACITY, ERR_INCOMPLETE, ERR_MALFORMED, ERR_NOT_REGISTERED, ERR_TOO_LARGE,
        OP_BY_PROCESS, OP_COUNTS, OP_GET, OP_HEALTH, OP_HELLO, OP_LIST, OP_REGISTER,
        OP_REGISTER_LAUNCHER, OP_SUBSCRIBE, OP_UNREGISTER, OP_UNSUBSCRIBE,
    };
}
