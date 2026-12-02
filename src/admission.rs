use std::{
    collections::HashMap,
    hash::Hash,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(crate) struct Quota<K>(Mutex<HashMap<K, usize>>);

impl<K> Default for Quota<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: Copy + Eq + Hash> Quota<K> {
    pub(crate) fn acquire(self: &Arc<Self>, key: K, limit: usize) -> Option<Permit<K>> {
        let mut counts = self.0.lock().unwrap();
        let count = counts.entry(key).or_default();
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Permit {
            quota: self.clone(),
            key,
        })
    }
}

pub(crate) struct Permit<K: Eq + Hash> {
    quota: Arc<Quota<K>>,
    key: K,
}

impl<K: Eq + Hash> Drop for Permit<K> {
    fn drop(&mut self) {
        let mut counts = self.quota.0.lock().unwrap();
        let count = counts.get_mut(&self.key).expect("live permit has an entry");
        *count -= 1;
        if *count == 0 {
            counts.remove(&self.key);
        }
    }
}

#[derive(Default)]
pub(crate) struct AuditBudget(Mutex<Option<AuditWindow>>);

struct AuditWindow {
    started: Instant,
    written: u16,
    suppressed: u64,
}

impl AuditBudget {
    pub(crate) fn record(&self, now: Instant) -> Option<u64> {
        let mut budget = self.0.lock().unwrap();
        let window = budget.get_or_insert(AuditWindow {
            started: now,
            written: 0,
            suppressed: 0,
        });
        if now.duration_since(window.started) >= Duration::from_secs(1) {
            window.started = now;
            window.written = 0;
        }
        if window.written >= 128 {
            window.suppressed = window.suppressed.saturating_add(1);
            return None;
        }
        window.written += 1;
        Some(std::mem::take(&mut window.suppressed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_budget_reports_suppressed_events_at_the_next_window() {
        let clock = Instant::now();
        let audit = AuditBudget::default();
        for _ in 0..128 {
            assert_eq!(audit.record(clock), Some(0));
        }
        assert_eq!(audit.record(clock), None);
        assert_eq!(audit.record(clock), None);
        assert_eq!(audit.record(clock + Duration::from_secs(1)), Some(2));
    }
}
