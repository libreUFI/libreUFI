use crate::render::{render_device_artifacts, RenderedArtifacts};
use libreufi_schema::DeviceConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum CommitError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no pending commit with tx_id '{0}'")]
    UnknownTransaction(String),
    #[error("no active configuration stored in state dir")]
    NoActiveConfig,
    #[error("no previous configuration available for rollback")]
    NoPreviousConfig,
    #[error("apply hook failed: {0}")]
    ApplyFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCommit {
    pub tx_id: String,
    pub deadline_unix_ms: u64,
    pub previous_config: DeviceConfig,
    pub candidate_config: DeviceConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitStatus {
    pub active: Option<DeviceConfig>,
    pub has_previous: bool,
    pub pending: Option<PendingCommitSummary>,
    pub rollback_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingCommitSummary {
    pub tx_id: String,
    pub deadline_unix_ms: u64,
    pub remaining_ms: u64,
}

pub trait ApplyHook: Send + Sync {
    fn apply(&self, cfg: &DeviceConfig, artifacts: &RenderedArtifacts) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct NoopApplyHook;

impl ApplyHook for NoopApplyHook {
    fn apply(&self, _cfg: &DeviceConfig, _artifacts: &RenderedArtifacts) -> Result<(), String> {
        Ok(())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_tx_id() -> String {
    let mut b = [0u8; 8];
    let _ = getrandom::getrandom(&mut b);
    hex::encode(b)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

struct Inner {
    state_dir: PathBuf,
    rollback_count: u64,
}

#[derive(Clone)]
pub struct CommitManager {
    inner: Arc<Mutex<Inner>>,
    hook: Arc<dyn ApplyHook>,
}

impl CommitManager {
    pub fn new(state_dir: impl Into<PathBuf>, hook: Arc<dyn ApplyHook>) -> Result<Self, CommitError> {
        let dir = state_dir.into();
        fs::create_dir_all(&dir)?;
        let mgr = Self {
            inner: Arc::new(Mutex::new(Inner {
                state_dir: dir,
                rollback_count: 0,
            })),
            hook,
        };
        Ok(mgr)
    }

    pub fn active_path(dir: &Path) -> PathBuf {
        dir.join("active.json")
    }

    pub fn previous_path(dir: &Path) -> PathBuf {
        dir.join("previous.json")
    }

    pub fn pending_path(dir: &Path) -> PathBuf {
        dir.join("pending.json")
    }

    pub fn load_active_sync(dir: &Path) -> Result<Option<DeviceConfig>, CommitError> {
        let p = Self::active_path(dir);
        if !p.exists() {
            return Ok(None);
        }
        let data = fs::read_to_string(p)?;
        Ok(Some(serde_json::from_str(&data)?))
    }

    pub fn load_pending_sync(dir: &Path) -> Result<Option<PendingCommit>, CommitError> {
        let p = Self::pending_path(dir);
        if !p.exists() {
            return Ok(None);
        }
        let data = fs::read_to_string(p)?;
        Ok(Some(serde_json::from_str(&data)?))
    }

    pub async fn status(&self) -> Result<CommitStatus, CommitError> {
        let g = self.inner.lock().await;
        let active = Self::load_active_sync(&g.state_dir)?;
        let has_previous = Self::previous_path(&g.state_dir).exists();
        let now = now_ms();
        let pending = Self::load_pending_sync(&g.state_dir)?.map(|p| PendingCommitSummary {
            tx_id: p.tx_id,
            deadline_unix_ms: p.deadline_unix_ms,
            remaining_ms: p.deadline_unix_ms.saturating_sub(now),
        });
        Ok(CommitStatus {
            active,
            has_previous,
            pending,
            rollback_count: g.rollback_count,
        })
    }

    pub async fn active_config(&self) -> Result<Option<DeviceConfig>, CommitError> {
        let g = self.inner.lock().await;
        Self::load_active_sync(&g.state_dir)
    }

    /// Seed an initial active config without running a rollback timer.
    pub async fn seed_if_empty(&self, cfg: DeviceConfig) -> Result<(), CommitError> {
        let g = self.inner.lock().await;
        if !Self::active_path(&g.state_dir).exists() {
            atomic_write(&Self::active_path(&g.state_dir), &serde_json::to_vec_pretty(&cfg)?)?;
        }
        Ok(())
    }

    /// Apply a candidate config. When `confirm_timeout > 0`, schedules automatic rollback unless `confirm(tx_id)` arrives.
    pub async fn apply_staged(
        &self,
        candidate: DeviceConfig,
        confirm_timeout: Duration,
    ) -> Result<PendingCommitSummary, CommitError> {
        let (summary, _spawn_deadline) = {
            let g = self.inner.lock().await;
            let previous = Self::load_active_sync(&g.state_dir)?.unwrap_or_else(|| candidate.clone());
            let artifacts = render_device_artifacts(&candidate);
            self.hook
                .apply(&candidate, &artifacts)
                .map_err(CommitError::ApplyFailed)?;

            atomic_write(
                &Self::previous_path(&g.state_dir),
                &serde_json::to_vec_pretty(&previous)?,
            )?;
            atomic_write(
                &Self::active_path(&g.state_dir),
                &serde_json::to_vec_pretty(&candidate)?,
            )?;

            if confirm_timeout.is_zero() {
                let pending = Self::pending_path(&g.state_dir);
                if pending.exists() {
                    let _ = fs::remove_file(pending);
                }
                return Ok(PendingCommitSummary {
                    tx_id: "committed".to_string(),
                    deadline_unix_ms: 0,
                    remaining_ms: 0,
                });
            }

            let tx_id = random_tx_id();
            let deadline_unix_ms = now_ms() + confirm_timeout.as_millis() as u64;
            let pending = PendingCommit {
                tx_id: tx_id.clone(),
                deadline_unix_ms,
                previous_config: previous,
                candidate_config: candidate,
            };
            atomic_write(
                &Self::pending_path(&g.state_dir),
                &serde_json::to_vec_pretty(&pending)?,
            )?;
            (
                PendingCommitSummary {
                    tx_id,
                    deadline_unix_ms,
                    remaining_ms: confirm_timeout.as_millis() as u64,
                },
                deadline_unix_ms,
            )
        };

        let mgr = self.clone();
        let tx = summary.tx_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(confirm_timeout + Duration::from_millis(50)).await;
            if let Err(e) = mgr.check_deadline(&tx).await {
                warn!(tx_id = %tx, error = %e, "deadline rollback check failed");
            }
        });

        Ok(summary)
    }

    pub async fn confirm(&self, tx_id: &str) -> Result<(), CommitError> {
        let g = self.inner.lock().await;
        let Some(pending) = Self::load_pending_sync(&g.state_dir)? else {
            return Err(CommitError::UnknownTransaction(tx_id.to_string()));
        };
        if pending.tx_id != tx_id && tx_id != "*" {
            return Err(CommitError::UnknownTransaction(tx_id.to_string()));
        }
        let _ = fs::remove_file(Self::pending_path(&g.state_dir));
        info!(tx_id = %pending.tx_id, "commit confirmed");
        Ok(())
    }

    pub async fn rollback(&self) -> Result<DeviceConfig, CommitError> {
        let mut g = self.inner.lock().await;
        let restore_cfg = if let Some(pending) = Self::load_pending_sync(&g.state_dir)? {
            let _ = fs::remove_file(Self::pending_path(&g.state_dir));
            pending.previous_config
        } else if Self::previous_path(&g.state_dir).exists() {
            let raw = fs::read_to_string(Self::previous_path(&g.state_dir))?;
            serde_json::from_str(&raw)?
        } else {
            return Err(CommitError::NoPreviousConfig);
        };
        let artifacts = render_device_artifacts(&restore_cfg);
        self.hook
            .apply(&restore_cfg, &artifacts)
            .map_err(CommitError::ApplyFailed)?;
        atomic_write(
            &Self::active_path(&g.state_dir),
            &serde_json::to_vec_pretty(&restore_cfg)?,
        )?;
        g.rollback_count += 1;
        warn!(device = %restore_cfg.device_name, rollback_count = g.rollback_count, "rolled back configuration");
        Ok(restore_cfg)
    }

    pub async fn check_deadline(&self, expected_tx: &str) -> Result<bool, CommitError> {
        let mut g = self.inner.lock().await;
        let Some(pending) = Self::load_pending_sync(&g.state_dir)? else {
            return Ok(false);
        };
        if !expected_tx.is_empty() && pending.tx_id != expected_tx {
            return Ok(false);
        }
        if now_ms() < pending.deadline_unix_ms {
            return Ok(false);
        }
        let restore = pending.previous_config;
        let artifacts = render_device_artifacts(&restore);
        self.hook
            .apply(&restore, &artifacts)
            .map_err(CommitError::ApplyFailed)?;
        atomic_write(
            &Self::active_path(&g.state_dir),
            &serde_json::to_vec_pretty(&restore)?,
        )?;
        let _ = fs::remove_file(Self::pending_path(&g.state_dir));
        g.rollback_count += 1;
        warn!(tx_id = %pending.tx_id, device = %restore.device_name, "unconfirmed commit expired; automatically rolled back");
        Ok(true)
    }
}
