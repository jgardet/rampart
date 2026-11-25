//! Audit trail: who did what, when. Never fails the request it describes.
use crate::model::AuditEvent;
use crate::{crypto, Store};

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Records an event. Inputs are sanitised (no control characters, bounded length) so callers can pass
/// user-controlled strings such as usernames without enabling log injection.
pub fn log(store: &dyn Store, realm: Option<&str>, actor: &str, action: &str, detail: &str) {
    let ev = AuditEvent {
        ts: crypto::now(),
        realm: realm.map(|r| clean(r, 64)),
        actor: clean(actor, 64),
        action: clean(action, 48),
        detail: clean(detail, 200),
    };
    if let Err(e) = store.add_audit(&ev) {
        eprintln!("audit log write failed: {e}");
    }
}
