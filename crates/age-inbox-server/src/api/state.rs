use age::x25519::Identity;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

pub const STRIPE_COUNT: usize = 64;
pub const KDF_CONCURRENCY: usize = 2;
pub const STREAM_CONCURRENCY: usize = 16;
pub const DEFAULT_UNLOCK_DURATION: Duration = Duration::from_secs(3600);

/// In-memory identity for a vault unlocked by any client of this process.
pub struct UnlockedVault {
    pub identity: Identity,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFailure {
    Locked,
    Expired,
}

/// Shared server state. Vault unlock is process-wide and keyed by vault name.
#[derive(Clone)]
pub struct AppState {
    pub unlocked_vaults: Arc<RwLock<HashMap<String, UnlockedVault>>>,
    pub vaults_dir: PathBuf,
    stripe_locks: Arc<Vec<Mutex<()>>>,
    kdf_slots: Arc<Semaphore>,
    stream_slots: Arc<Semaphore>,
    unlock_duration: Duration,
}

impl AppState {
    pub fn new(vaults_dir: PathBuf) -> Self {
        Self {
            unlocked_vaults: Arc::new(RwLock::new(HashMap::new())),
            vaults_dir,
            stripe_locks: Arc::new((0..STRIPE_COUNT).map(|_| Mutex::new(())).collect()),
            kdf_slots: Arc::new(Semaphore::new(KDF_CONCURRENCY)),
            stream_slots: Arc::new(Semaphore::new(STREAM_CONCURRENCY)),
            unlock_duration: DEFAULT_UNLOCK_DURATION,
        }
    }

    /// Overrides the unlock window (used by tests of expiry behaviour).
    pub fn with_unlock_duration(mut self, duration: Duration) -> Self {
        self.unlock_duration = duration;
        self
    }

    pub fn unlock_duration(&self) -> Duration {
        self.unlock_duration
    }

    pub fn stripe(&self, name: &str) -> &Mutex<()> {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        &self.stripe_locks[(hasher.finish() as usize) % STRIPE_COUNT]
    }

    pub async fn acquire_kdf_slot(&self) -> OwnedSemaphorePermit {
        self.kdf_slots
            .clone()
            .acquire_owned()
            .await
            .expect("KDF semaphore is never closed")
    }

    pub async fn acquire_stream_slot(&self) -> OwnedSemaphorePermit {
        self.stream_slots
            .clone()
            .acquire_owned()
            .await
            .expect("stream semaphore is never closed")
    }

    /// Returns a clone of the unlocked identity, evicting expired entries.
    pub async fn unlocked_identity(&self, name: &str) -> Result<Identity, SessionFailure> {
        let mut vaults = self.unlocked_vaults.write().await;
        let Some(vault) = vaults.get(name) else {
            return Err(SessionFailure::Locked);
        };
        if Instant::now() >= vault.expires_at {
            vaults.remove(name);
            return Err(SessionFailure::Expired);
        }
        Ok(vault.identity.clone())
    }

    /// Removes all expired entries even if no request touches those vaults.
    pub async fn evict_expired(&self) -> usize {
        let now = Instant::now();
        let mut vaults = self.unlocked_vaults.write().await;
        let before = vaults.len();
        vaults.retain(|_, vault| now < vault.expires_at);
        before - vaults.len()
    }
}

/// Removes expired unlocks periodically; keep the returned handle to abort it
/// during an orderly shutdown or in tests.
pub fn spawn_expiry_reaper(state: AppState, interval: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            state.evict_expired().await;
        }
    })
}
