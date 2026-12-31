//! A local reference to a common starting state. No note or capability crosses it.
use super::*;
use crate::trial::linux::{lock_matching_trial, selection_key};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Link {
    pub trial: String,
    pub revision: u64,
    pub trial_revision: u64,
}

impl Local {
    fn check_link(&self, trace: &Trace, link: &Link) -> Result<File> {
        ensure!(trace.revision() == link.revision, "Task revision changed");
        let key = trace
            .selection
            .as_ref()
            .context("Start a new task on an eligible trial output")?;
        let trials = private_config()?.join("trials");
        ensure!(
            self.policy
                .all_roots()
                .iter()
                .all(|r| !trials.starts_with(r) && !r.starts_with(&trials)),
            "Trial storage overlaps an allowed workspace"
        );
        let trial_lock = lock_matching_trial(
            &link.trial,
            link.trial_revision,
            key,
            &self.roots[0],
            &trace.file,
            &trace.baseline,
        )
        .context("Trial is busy, stale or incomplete")?;
        ensure!(
            &selection_key(&self.policy.workspace_root, &trace.file, &trace.baseline)
                .context("Original selection unavailable or changed")?
                == key,
            "Original selection changed"
        );
        Ok(trial_lock)
    }

    pub(super) fn link(&self, link: Link) -> Result<Value> {
        let initial = self.load()?;
        ensure!(
            !self.gap_recorded() && self.observed_calls(&initial).1,
            "Ambiguous task history. Start a fresh observation."
        );
        // Do slow Git/ledger checks outside the ordinary observer lock. Refuse
        // publication if another observer advanced the task during this check.
        let _trial = self.check_link(&initial, &link)?;
        self.update(|trace| {
            ensure!(
                trace.clock == initial.clock + 1
                    && trace.revision() == link.revision
                    && trace.selection == initial.selection
                    && !self.gap_recorded(),
                "Task changed while linking"
            );
            ensure!(
                trace
                    .links
                    .last()
                    .is_none_or(|last| last.revision != link.revision),
                "This revision already has a trial. Inspect it or revise the task."
            );
            ensure!(
                trace.links.len() < MAX_CALLS,
                "Trial reference limit reached"
            );
            self.recheck_file(trace)?;
            let receipt = json!({"task":trace.id,"link":link,"state":"matched_start",
                "authority_granted":false,"verified_behavior":false});
            trace.links.push(link);
            Ok(receipt)
        })
    }

    fn recheck_file(&self, trace: &Trace) -> Result<()> {
        trace
            .selection
            .as_ref()
            .context("Missing selection")?
            .recheck_file(&self.policy.workspace_root, &trace.file)
    }

    pub(super) fn link_status(&self, trace: &Trace, consistent: bool) -> Option<Value> {
        let link = trace.links.last()?;
        // Keep details of the private trial out of the ordinary task report.
        let reason = if !consistent {
            Some("Task history or current file is incomplete or changed")
        } else if trace.revision() != link.revision {
            Some("Task revision changed")
        } else {
            match self.check_link(trace, link) {
                Err(_) => Some("Recheck the original file, Git state and closed trial revision"),
                Ok(_trial)
                    if self.gap_recorded()
                        || !self.load().is_ok_and(|now| now.clock == trace.clock)
                        || self.recheck_file(trace).is_err() =>
                {
                    Some("Task or selection changed during inspection")
                }
                Ok(_trial) => None,
            }
        };
        Some(
            json!({"trial":link.trial,"revision":link.revision,"trial_revision":link.trial_revision,
            "state":if reason.is_none() {"matched_start"}else{"unresolved"},"reason":reason}),
        )
    }
}
