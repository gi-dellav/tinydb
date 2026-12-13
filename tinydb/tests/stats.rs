//! Tests moved out of `tinydb::stats`.

use tinydb::stats::Stats;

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
