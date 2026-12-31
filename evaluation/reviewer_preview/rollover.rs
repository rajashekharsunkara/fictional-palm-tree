//! Stress the unmodified parallel capture candidate. No workspace contents are printed.
use cc_storage::{OperationJournal, OperationState};

fn run(later: usize) -> Result<bool, Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let journal = OperationJournal::new(tmp.path())?;
    let live = journal.acquire_session_lock("slow")?;
    journal.begin_operation(
        "pending",
        "slow",
        "demo",
        "write_file",
        vec!["target.txt".into()],
    )?;
    let peer = journal.acquire_session_lock("other")?;
    for i in 0..later {
        let id = format!("done-{i}");
        journal.begin_operation(&id, "other", "demo", "write_file", vec!["other.txt".into()])?;
        assert!(journal.finish_operation(&id, OperationState::Completed, None, None, &[], None)?);
    }
    let pending = journal
        .read_records()?
        .iter()
        .any(|r| r.operation_id == "pending");
    drop((live, peer, journal));
    let reopened = OperationJournal::new(tmp.path())?;
    let recovered = reopened
        .reconcile_on_restart(None)?
        .iter()
        .any(|r| r.operation_id == "pending");
    let affected = reopened.has_incomplete_affecting_path("target.txt")?;
    println!("later={later} pending={pending} recovered={recovered} incomplete_target={affected}");
    Ok(pending && recovered && affected)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let before = run(499)?;
    let after = run(500)?;
    assert!(
        before && after,
        "Unfinished work must survive history rotation"
    );
    Ok(())
}
