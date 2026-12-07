use std::ops::Deref;
use std::sync::Arc;

use jsonwebtoken::{DecodingKey, EncodingKey};
use metrics_exporter_prometheus::PrometheusHandle;

use std::sync::atomic::AtomicBool;

use crate::agent::AgentHub;
use crate::config::Config;
use crate::crypto::Cipher;
use crate::pki::Pki;
use flamejob_api::{CloudPoolStatusView, DeviceView, Event};
use tokio::sync::{broadcast, watch, RwLock};

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub cfg: Config,
    pub db: flamejob_db::Db,
    pub encode_key: EncodingKey,
    pub decode_key: DecodingKey,
    pub metrics: PrometheusHandle,
    pub cipher: Cipher,
    pub devices: RwLock<Vec<DeviceView>>,
    pub agents: Arc<AgentHub>,
    pub pki: Arc<Pki>,
    pub events: broadcast::Sender<Event>,
    /// Bumped whenever sitewide TLS settings change, to tell the HTTPS-on-443
    /// listener manager to re-read the `site_settings` row and (re)bind or drop.
    pub tls_reload: watch::Sender<u64>,
    /// True while the :443 HTTPS listener is actually serving (for status display).
    pub tls_listening: Arc<AtomicBool>,
    /// Latest per-pool snapshot written by the cloud burst autoscaler each tick,
    /// read by `GET /cloud/status`. Empty when the autoscaler is disabled.
    pub cloud_status: RwLock<Vec<CloudPoolStatusView>>,
    /// Per-cloud-pool job-scoped burst demand (v2.7.0 Phase 3), in instance
    /// units, keyed by the cloud pool's agent-pool id. Published by the scheduler
    /// (which owns each job's keyspace `K` and reservoir) and folded into the
    /// pure planner by the cloud scaler. Empty ⇒ no active job burst. This is the
    /// one-way hand-off of the frozen `reservoir::remaining_chunks` demand signal
    /// from where `K` lives to where instances are launched.
    pub burst_demand: RwLock<std::collections::HashMap<uuid::Uuid, i64>>,
}

impl AppState {
    pub fn new(cfg: Config, db: flamejob_db::Db) -> anyhow::Result<Self> {
        let encode_key = EncodingKey::from_secret(cfg.auth.jwt_secret.as_bytes());
        let decode_key = DecodingKey::from_secret(cfg.auth.jwt_secret.as_bytes());
        let metrics = crate::metrics::recorder()?;
        let cipher = Cipher::from_bytes(crate::crypto::key_from_config(&cfg));
        let pki = Pki::load_or_create(std::path::Path::new(&cfg.hashcat.data_dir))?;
        let (events, _) = broadcast::channel(256);
        let (tls_reload, _) = watch::channel(0u64);
        Ok(Self(Arc::new(Inner {
            cfg,
            db,
            encode_key,
            decode_key,
            metrics,
            cipher,
            devices: RwLock::new(Vec::new()),
            agents: AgentHub::new(),
            pki: Arc::new(pki),
            events,
            tls_reload,
            tls_listening: Arc::new(AtomicBool::new(false)),
            cloud_status: RwLock::new(Vec::new()),
            burst_demand: RwLock::new(std::collections::HashMap::new()),
        })))
    }
}

impl AppState {
    pub fn publish(&self, ev: Event) {
        let _ = self.events.send(ev);
    }
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}
