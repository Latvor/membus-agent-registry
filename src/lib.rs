//! Public crate facade for `membus-agent-registry`.
//!
//! Internal layout separates core registry domain logic (`registry`), wire protocol
//! codecs and constants (`protocol`), outbound `membus` KV persistence (`store`),
//! the published Registry/1 client SDK (`client`), Windows named-pipe IPC
//! (`transport`), and Windows OS process/kernel FFI (`platform`).
//! Binary-only daemon CLI and listeners live under `src/daemon/` (loaded only by `main.rs`).

pub mod client;
mod platform;
mod protocol;
mod registry;
mod store;
mod transport;

pub use platform::native;
pub use protocol::{frame, json, reply, sha256_hex, MAX_FRAME, MAX_TAGS};
#[cfg(feature = "m3-test-hooks")]
pub use registry::M3TestHook;
pub use registry::{Registry, SubscriptionReply};
pub use transport::pipe_io;

/// Internal test-only seams used by offline integration tests under `tests/`.
#[doc(hidden)]
pub mod testing {
    pub use crate::protocol::{
        ERR_CAPACITY, ERR_INCOMPLETE, ERR_MALFORMED, ERR_NOT_REGISTERED, ERR_TOO_LARGE,
        OP_BY_PROCESS, OP_COUNTS, OP_GET, OP_HEALTH, OP_HELLO, OP_LIST, OP_REGISTER,
        OP_REGISTER_LAUNCHER, OP_SUBSCRIBE, OP_UNREGISTER, OP_UNSUBSCRIBE,
    };
    pub use crate::registry::default_registration_id;
    pub use crate::registry::test_seams::{
        pending_down_len, poll_once, retry_after_is_future, seed_cached_record, seed_cached_view,
        seed_pending_down,
    };
    pub use crate::registry::views::{
        build_summary_response, build_view_from_rows, filter_by_tag, paginate_and_frame,
        parse_cursor, parse_limit, parse_query_key, subscription_token_epoch, M3Op, QueryFilter,
        QueryKind, SubscriptionOwner, SubscriptionTable, View, ViewCache, ViewOp, MAX_PAGE_LIMIT,
        RECORDS, SUBSCRIPTION_LIMIT, VIEW_LIMIT,
    };
    pub use crate::store::kv_code;
}
