use std::env;
use std::path::PathBuf;

use super::{SCRATCH, shelf_under};

#[test]
#[ignore = "runs alone in a fresh process, started by another_process_sweeping_the_shelf_keeps_a_download_in_flight"]
fn sweeps_the_shelf() {
    let root = env::var_os(SCRATCH).expect("the scratch folder of the parent test");
    shelf_under(&PathBuf::from(root)).sweep();
}
