pub mod clock;
pub mod enforcer;
pub mod engine;
pub mod immutability;
pub mod model;
pub mod remote_lists;
pub mod store;
pub mod usage;

pub use clock::{ClockGuard, ClockReading, ClockState};
pub use enforcer::{
    BackendHealth, DiscoverableApp, EnforcementReport, EnforcerBackend, EnforcerError,
    KernelDriverHook, MockEnforcer,
};
pub use engine::{
    evaluate, evaluate_with_remote, prune_expired_instant_locks, tick_instant_locks,
};
pub use immutability::{apply_mutation, MutationError, StateCommand};
pub use model::*;
pub use remote_lists::{
    compute_list_sha256, compute_pending_diff, is_protected_remote_domain,
    is_protected_remote_keyword, merge_monotonic_union, normalize_github_raw_url,
    parse_community_list, parse_community_list_safe, CachedRemoteList, ParsedCommunityList,
    PendingRemoteUpdate, RemoteListCache, RemoteListSubscription,
};
pub use store::{StateStore, StoreError};
pub use usage::UsageTracker;
