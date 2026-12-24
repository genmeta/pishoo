//! Sources share an identity queue, but the last source dropping also drops
//! its queue. A replacement, even A -> B -> A, cannot resurrect a prompt.
use super::*;
use serde::Serialize;
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{LazyLock, Weak},
};

#[derive(Serialize)]
struct Prompt {
    #[serde(skip)]
    package: String,
    #[serde(skip)]
    archive: String,
    #[serde(skip)]
    retired: CancellationToken,
    domain: String,
    first_seen: i64,
    last_seen: i64,
    count: u64,
}

#[derive(Default)]
pub(super) struct Prompts(Mutex<VecDeque<Prompt>>);

impl Prompts {
    pub(super) fn shared(profile: &IdentityProfile) -> Arc<Self> {
        static QUEUES: LazyLock<Mutex<HashMap<PathBuf, Weak<Prompts>>>> =
            LazyLock::new(Mutex::default);
        let mut queues = QUEUES.lock().unwrap();
        queues.retain(|_, q| q.strong_count() > 0);
        let entry = queues.entry(profile.path().to_owned()).or_default();
        entry.upgrade().unwrap_or_else(|| {
            let queue = Arc::new(Self::default());
            *entry = Arc::downgrade(&queue);
            queue
        })
    }

    fn live(&self, now: i64) -> std::sync::MutexGuard<'_, VecDeque<Prompt>> {
        let mut queue = self.0.lock().unwrap();
        queue.retain(|p| !p.retired.is_cancelled() && now.saturating_sub(p.first_seen) < 900);
        queue
    }

    fn push(&self, source: &Source, domain: &str, now: i64) {
        let mut queue = self.live(now);
        if let Some(p) = queue
            .iter_mut()
            .find(|p| p.belongs(source) && p.domain == domain)
        {
            p.count = p.count.saturating_add(1);
            p.last_seen = now;
            return;
        }
        if queue.iter().filter(|p| p.package == source.package).count() >= 16 {
            let index = queue
                .iter()
                .position(|p| p.package == source.package)
                .unwrap();
            queue.remove(index);
        }
        if queue.len() >= 128 {
            queue.pop_front();
        }
        queue.push_back(Prompt {
            package: source.package.clone(),
            archive: source.archive.clone(),
            retired: source.retired.clone(),
            domain: domain.to_owned(),
            first_seen: now,
            last_seen: now,
            count: 1,
        });
    }
}
impl Prompt {
    fn belongs(&self, source: &Source) -> bool {
        self.package == source.package && self.archive == source.archive
    }
}
impl Source {
    // Only the direct Owner + Missing branch calls this. Recheck under the
    // shared catalog lock so a concurrent approval cannot leave stale hints.
    pub(in crate::sandbox) fn record_missing(&self, domain: &str) {
        let Ok(_lock) = identity_lock(&self.profile, FlockOperation::LockShared) else {
            return;
        };
        let Ok(mut db) = open_config(&self.profile, OpenFlags::SQLITE_OPEN_READ_ONLY) else {
            return;
        };
        let Ok(tx) = db.transaction() else { return };
        let Ok(scope) = self.verify(&tx, &Host::Domain(domain.to_owned())) else {
            return;
        };
        if matches!(self.decision(&tx, domain, scope), Ok(None)) {
            self.prompts
                .push(self, domain, chrono::Utc::now().timestamp());
        }
    }
    pub(super) fn clear_prompt(&self, host: &Host) {
        if let Host::Domain(domain) = host {
            self.prompts
                .0
                .lock()
                .unwrap()
                .retain(|p| !p.belongs(self) || p.domain != *domain);
        }
    }
    pub(super) fn recent(&self) -> serde_json::Value {
        let queue = self.prompts.live(chrono::Utc::now().timestamp());
        serde_json::json!(
            queue
                .iter()
                .rev()
                .filter(|p| p.belongs(self))
                .collect::<Vec<_>>()
        )
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/package/permissions/prompts.rs"]
mod tests;
