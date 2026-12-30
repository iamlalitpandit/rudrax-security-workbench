//! Shared application state handed to every route.

use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::crypto::Sealer;
use crate::db::Pool;
use crate::events::EventBus;

pub struct Inner {
    pub cfg: Config,
    pub pool: Pool,
    pub sealer: Sealer,
    pub bus: EventBus,
    /// Enforces "only one resource-intensive automated testing job at a time".
    pub run_slots: Arc<Semaphore>,
    pub started_at: std::time::Instant,
    pub http: reqwest::Client,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AppState {
    pub fn new(cfg: Config, pool: Pool, sealer: Sealer) -> Self {
        let slots = Arc::new(Semaphore::new(cfg.max_concurrent_runs.max(1)));
        // Managed fetches: no redirect following (validated server-side instead),
        // short timeouts, no proxy inherited from the environment.
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .connect_timeout(std::time::Duration::from_secs(10))
            .no_proxy()
            .user_agent("RudraX-Workbench/1.0")
            .build()
            .expect("http client builds");
        AppState(Arc::new(Inner {
            cfg,
            pool,
            sealer,
            bus: EventBus::new(),
            run_slots: slots,
            started_at: std::time::Instant::now(),
            http,
        }))
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}
