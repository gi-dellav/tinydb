//! Failed-login throttling, keyed by username.
//!
//! Argon2 already costs ~50-200ms per verify, which slows guessing but never
//! stops it: the hash runs whatever the outcome. This gate is checked *before*
//! the hash, so a throttled name costs the server nothing.
//!
//! Policy: the first `FREE_ATTEMPTS` failures per name are free (typos happen),
//! then the wait grows `base * 2^(fails - free)`, capped at `max_delay`. A
//! successful login clears the name. Entries idle for `max_delay` are dropped,
//! and the table is capped, so a flood of distinct usernames cannot grow it
//! without bound.
//!
//! Not tracked: the peer address. Behind a proxy every client looks the same,
//! and a per-IP table is the proxy's job — this only buys time against an
//! online guessing run aimed at one account.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failures allowed before a wait starts.
pub const FREE_ATTEMPTS: u32 = 3;
/// Wait after the first throttled failure; doubles from there.
pub const BASE_DELAY: Duration = Duration::from_secs(1);
/// Longest wait any single account can be held back.
pub const MAX_DELAY: Duration = Duration::from_secs(900);
/// Names tracked at once; beyond this the soonest-to-expire entry is evicted.
pub const MAX_TRACKED: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct Entry {
    fails: u32,
    /// No login is accepted for this name before this instant.
    until: Instant,
    /// Last failure, so stale entries can be dropped.
    last: Instant,
}

#[derive(Debug)]
pub struct LoginThrottle {
    inner: Mutex<HashMap<String, Entry>>,
    free: u32,
    base: Duration,
    max_delay: Duration,
    max_tracked: usize,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::with_limits(FREE_ATTEMPTS, BASE_DELAY, MAX_DELAY)
    }
}

impl LoginThrottle {
    pub fn with_limits(free: u32, base: Duration, max_delay: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            free,
            base,
            max_delay,
            max_tracked: MAX_TRACKED,
        }
    }

    /// How long `username` must wait, or `None` when the attempt may proceed.
    pub fn check(&self, username: &str) -> Option<Duration> {
        self.check_at(username, Instant::now())
    }

    /// `check` against an explicit clock (tests fast-forward with it).
    pub fn check_at(&self, username: &str, now: Instant) -> Option<Duration> {
        let map = self.lock();
        let entry = map.get(username)?;
        (entry.until > now).then(|| entry.until - now)
    }

    /// Record a failed attempt and start (or extend) the wait.
    pub fn failure(&self, username: &str) {
        self.failure_at(username, Instant::now())
    }

    pub fn failure_at(&self, username: &str, now: Instant) {
        let mut map = self.lock();
        self.prune(&mut map, now, username);
        let entry = map.entry(username.to_string()).or_insert(Entry {
            fails: 0,
            until: now,
            last: now,
        });
        entry.fails = entry.fails.saturating_add(1);
        entry.last = now;
        if entry.fails > self.free {
            // First throttled failure waits `base`, then doubles.
            let step = (entry.fails - self.free - 1).min(31);
            let delay = self
                .base
                .checked_mul(1u32 << step)
                .unwrap_or(self.max_delay)
                .min(self.max_delay);
            entry.until = now + delay;
        }
    }

    /// Forget a name: the account authenticated, so the wait is over.
    pub fn success(&self, username: &str) {
        self.lock().remove(username);
    }

    /// Number of names currently tracked (tests and `stats` diagnostics).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop entries that have been idle longer than the longest wait, then make
    /// room for `keep` if the table is still full.
    fn prune(&self, map: &mut HashMap<String, Entry>, now: Instant, keep: &str) {
        let idle = self.max_delay;
        map.retain(|name, e| name == keep || now.saturating_duration_since(e.last) < idle);
        if map.len() < self.max_tracked {
            return;
        }
        // Still full: evict the wait that would end first. Worst case a flood of
        // usernames costs one tracked account its counter, never unbounded RAM.
        if let Some(victim) = map
            .iter()
            .filter(|(name, _)| name.as_str() != keep)
            .min_by_key(|(_, e)| e.until)
            .map(|(name, _)| name.clone())
        {
            map.remove(&victim);
        }
    }

    /// A poisoned lock must not take the login path down: the counter is a
    /// guardrail, not state worth aborting over.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}
