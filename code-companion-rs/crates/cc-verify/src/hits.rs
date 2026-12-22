//! Persistent local hit counters stored at `<workspace>/.code-companion/check_hits.json`.
//!
//! Tracks how often each verification check fires so zero-hit checks can be pruned over time.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::{ensure_state_dir, Result};

/// Per-check telemetry stored locally.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckHitStats {
    pub runs: u64,
    pub hits: u64,
    pub zero_hit_runs: u64,
    pub last_hit_at: Option<String>,
    pub last_run_at: Option<String>,
}

/// Persistent store for check hit counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckHitStore {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub checks: BTreeMap<String, CheckHitStats>,
}

fn default_version() -> u32 {
    1
}

impl CheckHitStore {
    /// Path to `<workspace>/.code-companion/check_hits.json`.
    pub fn store_path(workspace_root: &Path) -> PathBuf {
        workspace_root.join(".code-companion").join("check_hits.json")
    }

    /// Load counters from disk (returns an empty store if the file does not exist yet).
    pub fn load(workspace_root: &Path) -> Result<Self> {
        let path = Self::store_path(workspace_root);
        if !path.exists() {
            return Ok(Self {
                version: 1,
                checks: BTreeMap::new(),
            });
        }
        let raw = fs::read_to_string(&path)?;
        let store: Self = serde_json::from_str(&raw)?;
        Ok(store)
    }

    /// Persist counters to `<workspace>/.code-companion/check_hits.json`.
    pub fn save(&self, workspace_root: &Path) -> Result<PathBuf> {
        ensure_state_dir(workspace_root)?;
        let path = Self::store_path(workspace_root);
        let serialized = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serialized)?;
        fs::rename(&tmp, &path)?;
        Ok(path)
    }

    /// Record one check execution. When `caught_issue` is true, increments `hits` and resets `zero_hit_runs`.
    pub fn record(&mut self, check_id: &str, caught_issue: bool) {
        let now = Utc::now().to_rfc3339();
        let entry = self.checks.entry(check_id.to_string()).or_default();
        entry.runs += 1;
        entry.last_run_at = Some(now.clone());
        if caught_issue {
            entry.hits += 1;
            entry.zero_hit_runs = 0;
            entry.last_hit_at = Some(now);
        } else {
            entry.zero_hit_runs += 1;
        }
    }

    /// Return check IDs that have never caught an issue (or gone `min_zero_hit_runs` consecutive runs without firing).
    pub fn retirable_checks(&self, min_zero_hit_runs: u64) -> Vec<String> {
        self.checks
            .iter()
            .filter(|(_, stats)| stats.runs >= min_zero_hit_runs && stats.zero_hit_runs >= min_zero_hit_runs)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_store_persists_and_identifies_retirable_checks() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = CheckHitStore::load(dir.path()).unwrap();
        store.record("fake_green", true);
        store.record("phantom_imports", false);
        store.record("phantom_imports", false);
        store.save(dir.path()).unwrap();

        let reloaded = CheckHitStore::load(dir.path()).unwrap();
        assert_eq!(reloaded.checks["fake_green"].hits, 1);
        assert_eq!(reloaded.checks["fake_green"].zero_hit_runs, 0);
        assert_eq!(reloaded.checks["phantom_imports"].runs, 2);
        assert_eq!(reloaded.checks["phantom_imports"].hits, 0);
        assert_eq!(reloaded.retirable_checks(2), vec!["phantom_imports"]);
    }
}
