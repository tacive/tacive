//! On-demand per-query + node-global bounded spillable memory pool for DataFusion.
//!
//! Each query builds a fresh [`BoundedSpillMemoryPool`] backed by a per-query
//! [`FairSpillPool`] and a shared [`NodeMemoryLedger`]. When no queries are executing,
//! zero bytes are reserved (`NodeMemoryLedger::reserved_bytes() == 0`).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use datafusion::common::{DataFusionError, Result, resources_err};
use datafusion::execution::memory_pool::{
    FairSpillPool, MemoryConsumer, MemoryLimit, MemoryPool, MemoryReservation,
};

/// Default per-query spillable memory budget (32 MiB).
pub const DEFAULT_PER_QUERY_MEMORY_BYTES: usize = 32 * 1024 * 1024;
/// Default node-global DataFusion memory ceiling across concurrent queries (256 MiB).
pub const DEFAULT_NODE_MEMORY_CEILING_BYTES: usize = 256 * 1024 * 1024;

/// Shared node-global memory reservation ledger across all concurrent DataFusion queries.
///
/// Allocates zero heap memory for query buffers; it tracks live reserved bytes atomically
/// so concurrent queries spill to disk cleanly instead of OOM-killing the process.
#[derive(Debug)]
pub struct NodeMemoryLedger {
    ceiling_bytes: usize,
    reserved_bytes: AtomicUsize,
    peak_reserved_bytes: AtomicUsize,
}

impl NodeMemoryLedger {
    pub fn new(ceiling_bytes: usize) -> Self {
        Self {
            ceiling_bytes,
            reserved_bytes: AtomicUsize::new(0),
            peak_reserved_bytes: AtomicUsize::new(0),
        }
    }

    pub fn ceiling_bytes(&self) -> usize {
        self.ceiling_bytes
    }

    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes.load(Ordering::Acquire)
    }

    pub fn peak_reserved_bytes(&self) -> usize {
        self.peak_reserved_bytes.load(Ordering::Acquire)
    }

    fn record_peak(&self, current: usize) {
        let mut peak = self.peak_reserved_bytes.load(Ordering::Relaxed);
        while current > peak {
            match self.peak_reserved_bytes.compare_exchange_weak(
                peak,
                current,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }

    fn force_reserve(&self, additional: usize) {
        if additional == 0 {
            return;
        }
        let next = self
            .reserved_bytes
            .fetch_add(additional, Ordering::AcqRel)
            .saturating_add(additional);
        self.record_peak(next);
    }

    fn try_reserve(&self, additional: usize) -> Result<()> {
        if additional == 0 {
            return Ok(());
        }
        let mut current = self.reserved_bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(additional) else {
                return resources_err!(
                    "node dataset memory ceiling exceeded ({} bytes limit)",
                    self.ceiling_bytes
                );
            };
            if next > self.ceiling_bytes {
                return resources_err!(
                    "node dataset memory ceiling exceeded: requested {additional} bytes, reserved {current}/{} bytes",
                    self.ceiling_bytes
                );
            }
            match self.reserved_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.record_peak(next);
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, shrink: usize) {
        if shrink == 0 {
            return;
        }
        let mut current = self.reserved_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(shrink);
            match self.reserved_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
}

/// Ephemeral per-query [`MemoryPool`] enforcing BOTH a per-query [`FairSpillPool`]
/// budget and the shared [`NodeMemoryLedger`] ceiling.
pub struct BoundedSpillMemoryPool {
    per_query_bytes: usize,
    inner: FairSpillPool,
    node_ledger: Arc<NodeMemoryLedger>,
}

impl BoundedSpillMemoryPool {
    pub fn new(per_query_bytes: usize, node_ledger: Arc<NodeMemoryLedger>) -> Self {
        let effective = per_query_bytes.min(node_ledger.ceiling_bytes()).max(1);
        Self {
            per_query_bytes: effective,
            inner: FairSpillPool::new(effective),
            node_ledger,
        }
    }
}

impl fmt::Debug for BoundedSpillMemoryPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSpillMemoryPool")
            .field("per_query_bytes", &self.per_query_bytes)
            .field("query_reserved", &self.inner.reserved())
            .field("node_reserved", &self.node_ledger.reserved_bytes())
            .field("node_ceiling", &self.node_ledger.ceiling_bytes())
            .finish()
    }
}

impl fmt::Display for BoundedSpillMemoryPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BoundedSpillMemoryPool(query={}/{}, node={}/{})",
            self.inner.reserved(),
            self.per_query_bytes,
            self.node_ledger.reserved_bytes(),
            self.node_ledger.ceiling_bytes()
        )
    }
}

impl MemoryPool for BoundedSpillMemoryPool {
    fn name(&self) -> &str {
        "BoundedSpillMemoryPool"
    }

    fn register(&self, consumer: &MemoryConsumer) {
        self.inner.register(consumer);
    }

    fn unregister(&self, consumer: &MemoryConsumer) {
        self.inner.unregister(consumer);
    }

    fn grow(&self, reservation: &MemoryReservation, additional: usize) {
        self.node_ledger.force_reserve(additional);
        self.inner.grow(reservation, additional);
    }

    fn shrink(&self, reservation: &MemoryReservation, shrink: usize) {
        self.inner.shrink(reservation, shrink);
        self.node_ledger.release(shrink);
    }

    fn try_grow(&self, reservation: &MemoryReservation, additional: usize) -> Result<()> {
        self.node_ledger.try_reserve(additional)?;
        if let Err(err) = self.inner.try_grow(reservation, additional) {
            self.node_ledger.release(additional);
            return Err(err);
        }
        Ok(())
    }

    fn reserved(&self) -> usize {
        self.inner.reserved()
    }

    fn memory_limit(&self) -> MemoryLimit {
        let node_free = self
            .node_ledger
            .ceiling_bytes()
            .saturating_sub(self.node_ledger.reserved_bytes());
        let effective = self
            .per_query_bytes
            .min(self.inner.reserved().saturating_add(node_free));
        MemoryLimit::Finite(effective)
    }
}

impl Drop for BoundedSpillMemoryPool {
    fn drop(&mut self) {
        // Guard against any leaked reservation if a consumer panicked mid-flight.
        let remaining = self.inner.reserved();
        if remaining > 0 {
            self.node_ledger.release(remaining);
        }
    }
}

/// Helper distinguishing memory-limit errors from syntax/user errors.
pub fn is_memory_limit_error(err: &DataFusionError) -> bool {
    matches!(err, DataFusionError::ResourcesExhausted(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ledger_starts_at_zero_and_enforces_both_per_query_and_node_ceilings() {
        let ledger = Arc::new(NodeMemoryLedger::new(1_000));
        assert_eq!(ledger.reserved_bytes(), 0);

        let pool_a: Arc<dyn MemoryPool> =
            Arc::new(BoundedSpillMemoryPool::new(700, ledger.clone()));
        let pool_b: Arc<dyn MemoryPool> =
            Arc::new(BoundedSpillMemoryPool::new(700, ledger.clone()));

        let res_a = MemoryConsumer::new("query-a")
            .with_can_spill(true)
            .register(&pool_a);
        let res_b = MemoryConsumer::new("query-b")
            .with_can_spill(true)
            .register(&pool_b);

        res_a.try_grow(600).unwrap();
        assert_eq!(ledger.reserved_bytes(), 600);
        // Per-query cap (700) rejects +200 on query A.
        assert!(res_a.try_grow(200).is_err());
        assert_eq!(ledger.reserved_bytes(), 600);

        // Node cap (1_000) allows +400 on query B, then rejects +1.
        res_b.try_grow(400).unwrap();
        assert_eq!(ledger.reserved_bytes(), 1_000);
        assert!(res_b.try_grow(1).is_err());
        assert_eq!(ledger.reserved_bytes(), 1_000);

        drop(res_a);
        drop(res_b);
        assert_eq!(ledger.reserved_bytes(), 0);
        assert_eq!(ledger.peak_reserved_bytes(), 1_000);
    }
}
