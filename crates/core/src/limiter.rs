use std::{collections::HashMap, sync::Mutex};

pub const WINDOW_SECS: i64 = 900;
pub const MAX_USER_FAILS: u32 = 8;
pub const MAX_IP_FAILS: u32 = 40;
/// Failed secret checks per (client, source IP) in one window.
pub const MAX_CLIENT_FAILS: u32 = 10;

/// Fixed-window failure counter. Checked *before* password hashing so a flood cannot burn CPU.
/// Trade-off, by design: an attacker can lock a known username for the window; the per-IP limit
/// bounds how many usernames one source can lock or spray.
#[derive(Default)]
pub struct Limiter {
    inner: Mutex<HashMap<String, (u32, i64)>>,
}

impl Limiter {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, (u32, i64)>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Seconds until the key is usable again, if it is currently blocked.
    pub fn blocked(&self, key: &str, max: u32, now: i64) -> Option<i64> {
        match self.map().get(key) {
            Some(&(n, start)) if n >= max && now - start < WINDOW_SECS => Some(WINDOW_SECS - (now - start)),
            _ => None,
        }
    }

    pub fn fail(&self, key: &str, now: i64) {
        let mut m = self.map();
        if m.len() > 10_000 {
            m.retain(|_, (_, start)| now - *start < WINDOW_SECS);
        }
        let e = m.entry(key.to_string()).or_insert((0, now));
        if now - e.1 >= WINDOW_SECS {
            *e = (0, now);
        }
        e.0 += 1;
    }

    pub fn clear(&self, key: &str) {
        self.map().remove(key);
    }
}
