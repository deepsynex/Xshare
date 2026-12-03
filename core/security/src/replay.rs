use crate::SecurityError;
use std::collections::{HashMap, VecDeque};

const MAX_CLOCK_SKEW_MS: u64 = 300_000;
const MAX_TRACKED_IDS: usize = 65_536;

#[derive(Debug)]
pub struct ReplayGuard {
    seen: HashMap<[u8; 16], u64>,
    order: VecDeque<[u8; 16]>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self {
            seen: HashMap::with_capacity(1024),
            order: VecDeque::with_capacity(1024),
        }
    }

    pub fn validate_and_record(
        &mut self,
        message_id: [u8; 16],
        timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<(), SecurityError> {
        let diff = timestamp_ms.abs_diff(now_ms);
        if diff > MAX_CLOCK_SKEW_MS {
            return Err(SecurityError::ClockSkewExceeded);
        }
        if self.seen.contains_key(&message_id) {
            return Err(SecurityError::ReplayDetected);
        }
        if self.order.len() >= MAX_TRACKED_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(message_id, timestamp_ms);
        self.order.push_back(message_id);
        Ok(())
    }
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}
