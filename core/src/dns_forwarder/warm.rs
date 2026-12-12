//! Learn where the proxy rules' whole names point before checking old
//! connections (DESIGN §93.3; user, 2026-12-13: "开代理时预先解析规则里
//! 的确切域名").
//!
//! Reroute recognises a connection by the names this forwarder answered
//! for its address. A connection opened while the proxy was off went by
//! the system's own DNS, so a fresh forwarder cannot tell which site it
//! belongs to. When the proxy starts or its rules change, each whole name
//! in the proxy rules is resolved once the ordinary way (proxy skipped,
//! as for the proxy's own server), which records its current addresses,
//! and reroute checks the connections again. Keywords, expressions and
//! subdomains of suffix rules cannot be listed; exit-protected names keep
//! their own DNS and are never asked locally.

use super::{Forwarder, Inner, WORKER_STACK};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Whole names resolved per forwarder (one proxy session); the rest are
/// left to the apps' own reconnects.
pub(crate) const WARM_LIMIT: usize = 64;
const WARM_PARALLEL: usize = 8;

#[derive(Default)]
pub(crate) struct Warm {
    seen: HashSet<String>,
    queue: Vec<String>,
    running: bool,
}

impl Forwarder {
    /// Resolves the proxy rules' whole names not asked yet, in the
    /// background; asks reroute to look again when one got an address.
    pub(crate) fn warm_proxy_names(&self) {
        let Some(routing) = self.inner.proxy.read().unwrap().clone() else { return };
        let names = routing.table().exact_names();
        let mut warm = self.inner.warm.lock().unwrap();
        for name in names {
            if warm.seen.len() >= WARM_LIMIT { break; }
            if warm.seen.insert(name.clone()) { warm.queue.push(name); }
        }
        if warm.running || warm.queue.is_empty() { return; }
        warm.running = true;
        drop(warm);
        let inner = Arc::clone(&self.inner);
        let started = std::thread::Builder::new().name("ac-dns-warm".into()).stack_size(WORKER_STACK)
            .spawn(move || inner.warm_queued());
        if started.is_err() {
            let mut warm = self.inner.warm.lock().unwrap();
            warm.running = false;
            warm.queue.clear();
        }
    }

    #[cfg(test)]
    pub(crate) fn warm_idle(&self) -> bool {
        !self.inner.warm.lock().unwrap().running
    }
}

impl Inner {
    fn warm_queued(&self) {
        loop {
            let batch = {
                let mut warm = self.warm.lock().unwrap();
                if warm.queue.is_empty() {
                    warm.running = false;
                    return;
                }
                std::mem::take(&mut warm.queue)
            };
            let learned = AtomicBool::new(false);
            let size = batch.len().div_ceil(WARM_PARALLEL).max(1);
            std::thread::scope(|scope| {
                for chunk in batch.chunks(size) {
                    let learned = &learned;
                    let started = std::thread::Builder::new().stack_size(WORKER_STACK).spawn_scoped(scope, move || {
                        for name in chunk {
                            if self.warm_one(name) { learned.store(true, Ordering::Release); }
                        }
                    });
                    if started.is_err() { break; }
                }
            });
            if learned.load(Ordering::Acquire) {
                crate::reroute::request(crate::reroute::RULES);
            }
        }
    }

    fn warm_one(&self, name: &str) -> bool {
        let protected = {
            let settings = self.settings.read().unwrap();
            if !settings.enabled { return false; }
            settings.rules.protects_name(name)
        };
        !protected && !self.resolve_plain(name).is_empty()
    }
}
