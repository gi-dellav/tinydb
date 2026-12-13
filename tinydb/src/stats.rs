use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

/// Lock-free server-wide counters for the P0 observability story.
///
/// Shared by `ReadPool`, `WriteRegistry`, and the `stats` op. All updates
/// are `Relaxed` atomics — cheap enough to leave on in production, no mutex.
#[derive(Debug, Default)]
pub struct Stats {
    // reads
    pub reads_total: AtomicU64,
    pub reads_ok: AtomicU64,
    pub reads_err: AtomicU64,
    pub reads_slow: AtomicU64,
    pub read_ms_total: AtomicU64,
    // single writes
    pub writes_total: AtomicU64,
    pub writes_ok: AtomicU64,
    pub writes_err: AtomicU64,
    pub writes_slow: AtomicU64,
    pub write_ms_total: AtomicU64,
    // batches
    pub batches_total: AtomicU64,
    pub batches_ok: AtomicU64,
    pub batches_err: AtomicU64,
    pub batches_slow: AtomicU64,
    pub batch_ms_total: AtomicU64,
    pub batch_stmts_total: AtomicU64,
    // read-pool behaviour
    pub pool_hits: AtomicU64,
    pub pool_misses: AtomicU64,
}

impl Stats {
    pub fn record_read(&self, ok: bool, elapsed_ms: u64, slow: bool) {
        self.reads_total.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.reads_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reads_err.fetch_add(1, Ordering::Relaxed);
        }
        self.read_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        if slow {
            self.reads_slow.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_write(&self, ok: bool, elapsed_ms: u64, slow: bool) {
        self.writes_total.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.writes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.writes_err.fetch_add(1, Ordering::Relaxed);
        }
        self.write_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        if slow {
            self.writes_slow.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_batch(&self, ok: bool, elapsed_ms: u64, slow: bool, stmts: u64) {
        self.batches_total.fetch_add(1, Ordering::Relaxed);
        if ok {
            self.batches_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.batches_err.fetch_add(1, Ordering::Relaxed);
        }
        self.batch_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
        self.batch_stmts_total.fetch_add(stmts, Ordering::Relaxed);
        if slow {
            self.batches_slow.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn avg(total_ms: u64, n: u64) -> Option<f64> {
        if n == 0 {
            None
        } else {
            Some(total_ms as f64 / n as f64)
        }
    }

    /// Snapshot for the `stats` op. Averages are `null` until first sample.
    pub fn snapshot(&self) -> Value {
        let load = |v: &AtomicU64| v.load(Ordering::Relaxed);
        let (rt, wt, bt) = (load(&self.reads_total), load(&self.writes_total), load(&self.batches_total));
        json!({
            "reads": {
                "total": rt,
                "ok": load(&self.reads_ok),
                "errors": load(&self.reads_err),
                "slow": load(&self.reads_slow),
                "avg_ms": Self::avg(load(&self.read_ms_total), rt),
            },
            "writes": {
                "total": wt,
                "ok": load(&self.writes_ok),
                "errors": load(&self.writes_err),
                "slow": load(&self.writes_slow),
                "avg_ms": Self::avg(load(&self.write_ms_total), wt),
            },
            "batches": {
                "total": bt,
                "ok": load(&self.batches_ok),
                "errors": load(&self.batches_err),
                "slow": load(&self.batches_slow),
                "statements": load(&self.batch_stmts_total),
                "avg_ms": Self::avg(load(&self.batch_ms_total), bt),
            },
            "read_pool": {
                "hits": load(&self.pool_hits),
                "misses": load(&self.pool_misses),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_math() {
        let s = Stats::default();
        s.record_read(true, 100, false);
        s.record_read(false, 300, true);
        s.record_batch(true, 50, false, 10);
        let v = s.snapshot();
        assert_eq!(v["reads"]["total"], 2);
        assert_eq!(v["reads"]["ok"], 1);
        assert_eq!(v["reads"]["slow"], 1);
        assert_eq!(v["reads"]["avg_ms"], 200.0);
        assert_eq!(v["batches"]["statements"], 10);
        assert!(v["writes"]["avg_ms"].is_null());
    }

    #[test]
    fn slow_batches_and_writes_are_counted() {
        let s = Stats::default();
        s.record_batch(false, 10, true, 2);
        s.record_write(true, 5, true);
        s.record_write(false, 0, false);
        s.record_read(true, 0, false);
        let v = s.snapshot();
        assert_eq!(v["batches"]["slow"], 1);
        assert_eq!(v["batches"]["errors"], 1);
        assert_eq!(v["writes"]["slow"], 1);
        assert_eq!(v["writes"]["total"], 2);
        assert_eq!(v["writes"]["errors"], 1);
        assert_eq!(v["writes"]["avg_ms"], 2.5);
        assert_eq!(v["reads"]["avg_ms"], 0.0);
    }
}
