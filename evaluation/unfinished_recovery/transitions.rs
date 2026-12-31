//! Apply identical state-transition checks to both journals.
use cc_storage::{OperationJournal, OperationState};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let journal = OperationJournal::new(tmp.path())?;
    let session = journal.acquire_session_lock("owner")?;
    let begin =
        |id| journal.begin_operation(id, "owner", "client", "write_file", vec!["file".into()]);
    let finish =
        |id| journal.finish_operation(id, OperationState::Completed, None, None, &[], None);
    begin("settled")?;
    assert!(finish("settled")?);
    let second_finish = finish("settled").is_err();
    begin("pending")?;
    let duplicate = begin("pending").is_err();
    drop(session);
    journal.reconcile_on_restart(None)?;
    let stale = finish("pending").is_err();
    let rows = journal.read_records()?;
    let intact = rows.len() == 2
        && rows[1].state == OperationState::Incomplete
        && rows[1].interrupted_on_restart;
    println!("second_finish_refused={second_finish} duplicate_refused={duplicate} stale_finish_refused={stale} history_intact={intact}");
    assert!(second_finish && duplicate && stale && intact);
    Ok(())
}
