//! Infrastructure Modules with no domain dependency.
//!
//! Everything in `foundation` may be used by any layer, and nothing here may
//! depend on a domain Module. See `CONTEXT.md` "Module layers".

pub mod expiring_set;
#[cfg(any(
    feature = "proxy-smoltcp-stack",
    test,
    all(feature = "management-rpc", target_os = "wasi")
))]
pub(crate) mod operation_broker;
pub mod stats;
pub(crate) mod task;
pub(crate) mod time;
pub(crate) mod token_bucket;

// Each network and peer owns several mostly empty maps. Use DashMap's
// minimum shard count on small hosts and keep more shards for parallel
// access on larger hosts.
pub(crate) fn small_map_shard_amount() -> usize {
    static SHARDS: std::sync::LazyLock<usize> =
        std::sync::LazyLock::new(
            || match std::thread::available_parallelism().map(usize::from) {
                Ok(1 | 2) => 2,
                Ok(_) => 8,
                Err(_) => 4,
            },
        );
    *SHARDS
}
