//! Bounded observation history for a single disposable output. A missing finish
//! is an unknown outcome even when the bytes happen to match the baseline.
use crate::{sha256_hex, EntryStatus, StorageError};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub workspace: String,
    pub git: String,
    pub staged: Option<bool>,
    pub unstaged: Option<bool>,
    pub index_object: Option<String>,
    pub head_object: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    // Older observations did not sample the token or the finishing revision.
    // Omit missing fields to preserve their exact checksum representation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_observed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_revision: Option<u64>,
    pub status: EntryStatus,
    pub after: Option<String>,
    pub ledger_hash: Option<String>,
    pub finished: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    /// Only the first reservation carries this server-issued key. Later attempts
    /// reference its operation ID without claiming that the same user sent them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub id: String,
    pub session: String,
    pub client: String,
    pub revision: u64,
    pub tool: String,
    pub arguments_sha256: String,
    pub started: String,
    pub before: Option<String>,
    pub expected: Option<String>,
    pub outcome: Option<Outcome>,
}

impl Operation {
    /// For task links require positive evidence on both sides. An old
    /// observation without cancellation data cannot supply it.
    pub fn finished_in_revision_without_cancellation(&self) -> bool {
        self.outcome.as_ref().is_some_and(|end| {
            end.finish_revision == Some(self.revision) && end.cancellation_observed == Some(false)
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub version: u8,
    pub id: String,
    pub parent: Option<String>,
    pub revision: u64,
    pub output: String,
    pub baseline: String,
    pub source: Source,
    // Explicitly supplied local text only. Never serialize Task directly to a client.
    pub local_note: Option<String>,
    pub note_state: Option<String>,
    pub operations: Vec<Operation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    task: Task,
    checksum: String,
}

impl Task {
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let checksum = sha256_hex(&serde_json::to_vec(self)?);
        Ok(serde_json::to_vec(
            &serde_json::json!({"task":self,"checksum":checksum}),
        )?)
    }

    pub fn decode(
        bytes: &[u8],
        id: &str,
        output: &str,
        baseline: &str,
    ) -> Result<Self, StorageError> {
        let Record { task, checksum } = serde_json::from_slice(bytes)?;
        if task.version != 1
            || task.id != id
            || task.output != output
            || task.baseline != baseline
            || task.revision == 0
            || sha256_hex(&serde_json::to_vec(&task)?) != checksum
        {
            return Err(StorageError::InvalidInput("task evidence mismatch".into()));
        }
        Ok(task)
    }

    /// Include intervening changes, incomplete observations and uncertain attribution.
    /// A digest pair alone cannot identify a writer or prove delivery.
    pub fn report(&self, current: Option<&str>) -> serde_json::Value {
        let mut last = Some(self.baseline.as_str());
        let mut gaps = 0;
        let mut interrupted = 0;
        let mut operations = Vec::new();
        for op in &self.operations {
            let before = op.before.as_deref();
            let between = before.is_none() || before != last;
            let outcome = op.outcome.as_ref();
            if outcome.is_none() {
                interrupted += 1;
            }
            let after = outcome.and_then(|o| o.after.as_deref());
            let ledger = outcome.and_then(|o| o.ledger_hash.as_deref());
            let effect = match (before, after) {
                (Some(a), Some(b)) if a == b => "same_bytes",
                (Some(_), Some(_)) => "different_bytes",
                _ => "unknown",
            };
            let expected = if outcome.is_some_and(|o| o.status == EntryStatus::Allowed) {
                op.expected.as_deref()
            } else {
                before
            };
            let consistent = after.is_some() && after == expected;
            if between
                || !consistent
                || ledger.is_none()
                || outcome.is_some_and(|o| o.cancellation_observed == Some(true))
            {
                gaps += 1;
            }
            let mut item = serde_json::to_value(op).expect("operation serializes");
            item["prior_gap"] = between.into();
            item["observed_effect"] = effect.into();
            item["consistent_with_result"] = consistent.into();
            operations.push(item);
            last = after;
        }
        let gap = current.is_none() || current != last;
        serde_json::json!({
            "schema": self.version, "task": self.id, "revision": self.revision, "parent":self.parent,
            "output":self.output, "baseline":self.baseline, "source_at_capture":self.source,
            "goal":if self.local_note.is_some() {"provisional"} else {"unresolved"},
            "goal_copy_at_input":self.note_state,
            "authority_granted":false, "verified_behavior":false, "delivery":"unknown",
            "coverage":"selected file only", "other_files":"excluded",
            "current":current, "current_gap":gap, "interrupted":interrupted,
            "history":if gaps>0 || gap {"incomplete"} else if operations.is_empty() {"no_calls_recorded"} else {"observed"},
            "authorship":"unknown", "operations":operations
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Task {
        Task {
            version: 1,
            id: "trial".into(),
            parent: None,
            revision: 1,
            output: "dist/test.txt".into(),
            baseline: "a".into(),
            source: Source {
                workspace: "local".into(),
                git: "no_root_git".into(),
                staged: None,
                unstaged: None,
                index_object: None,
                head_object: None,
            },
            local_note: Some("private provisional text".into()),
            note_state: Some("a".into()),
            operations: vec![Operation {
                operation_key: None,
                reference: None,
                id: "one".into(),
                session: "s".into(),
                client: "c".into(),
                revision: 1,
                tool: "write_file".into(),
                arguments_sha256: "hash".into(),
                started: "start".into(),
                before: Some("a".into()),
                expected: Some("b".into()),
                outcome: Some(Outcome {
                    cancellation_observed: None,
                    finish_revision: None,
                    status: EntryStatus::Allowed,
                    after: Some("b".into()),
                    ledger_hash: Some("ledger".into()),
                    finished: "end".into(),
                }),
            }],
        }
    }

    #[test]
    fn observation_is_bound_to_the_capture_and_checksum() {
        let bytes = fixture().encode().unwrap();
        let decode = |data: &[u8], id: &str, output: &str, baseline: &str| {
            Task::decode(data, id, output, baseline)
        };
        let output = "dist/test.txt";
        assert!(decode(&bytes, "trial", output, "a").is_ok());
        assert!(decode(&bytes, "another", output, "a").is_err());
        assert!(decode(&bytes, "trial", "build/test.txt", "a").is_err());
        assert!(decode(&bytes, "trial", output, "b").is_err());
        let mut edited: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        edited["task"]["revision"] = 2.into();
        assert!(decode(&serde_json::to_vec(&edited).unwrap(), "trial", output, "a").is_err());
    }

    #[test]
    fn local_note_cannot_become_a_claim_or_leak_in_status() {
        let task = fixture();
        let report = task.report(Some("b"));
        assert_eq!(report["history"], "observed");
        assert_eq!(report["goal"], "provisional");
        assert!(!report.to_string().contains("private provisional text"));
        assert_eq!(report["authority_granted"], false);
        assert_eq!(report["verified_behavior"], false);
        assert_eq!(report["delivery"], "unknown");
        assert_eq!(report["authorship"], "unknown");
    }

    #[test]
    fn missing_or_conflicting_evidence_blocks_complete_history() {
        let mut task = fixture();
        assert_eq!(task.report(None)["history"], "incomplete");
        assert_eq!(task.report(Some("c"))["history"], "incomplete");
        task.operations[0].before = Some("external".into());
        assert_eq!(task.report(Some("b"))["history"], "incomplete");
        task.operations[0].before = Some("a".into());
        task.operations[0].outcome.as_mut().unwrap().status = EntryStatus::Error;
        let report = task.report(Some("b"));
        assert_eq!(report["history"], "incomplete");
        assert_eq!(
            report["operations"][0]["observed_effect"],
            "different_bytes"
        );
        task.operations[0].outcome.as_mut().unwrap().status = EntryStatus::Allowed;
        task.operations[0].outcome.as_mut().unwrap().ledger_hash = None;
        assert_eq!(task.report(Some("b"))["history"], "incomplete");
        task.operations[0].outcome = None;
        let report = task.report(Some("a"));
        assert_eq!(report["interrupted"], 1);
        assert_eq!(report["history"], "incomplete");
        assert_eq!(report["operations"][0]["observed_effect"], "unknown");
    }
}
