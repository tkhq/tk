use assert_cmd::Command;
use serde_json::Value;

use super::{ATTEMPTS, Run, activity_failed, backoff, id_of};

fn pending_init(record: &Value) -> bool {
    match record["data"]["activity"]["type"].as_str() {
        Some("ACTIVITY_TYPE_INIT_IMPORT_WALLET" | "ACTIVITY_TYPE_INIT_IMPORT_PRIVATE_KEY") => true,
        Some("ACTIVITY_TYPE_IMPORT_WALLET" | "ACTIVITY_TYPE_IMPORT_PRIVATE_KEY") => false,
        other => panic!("unexpected pending import activity {other:?}: {record}"),
    }
}

impl Run {
    pub(crate) fn export(&self, cmd: &mut Command, command: &str) -> Value {
        self.rerun(cmd, command, |_| true)
    }

    pub(crate) fn import(&self, cmd: &mut Command, command: &str) -> Value {
        self.rerun(cmd, command, pending_init)
    }

    fn rerun(&self, cmd: &mut Command, command: &str, rerun_after: fn(&Value) -> bool) -> Value {
        for attempt in 1..=ATTEMPTS {
            let (exit, record, stdout) = self.attempt(cmd);
            if exit != Some(0) {
                if activity_failed(&record) && attempt < ATTEMPTS {
                    eprintln!(
                        "{command} failed server-side, attempt {attempt}/{ATTEMPTS}: {record}"
                    );
                    backoff(attempt);
                    continue;
                }
                panic!("{command} failed\nstdout: {stdout}");
            }
            assert_eq!(record["command"], command, "{record}");
            match record["status"].as_str() {
                Some("completed") => return record,
                Some("pending") => {
                    let waited = self.wait(&id_of(&record));
                    if !rerun_after(&record) {
                        return waited;
                    }
                }
                other => panic!("unexpected {command} status {other:?}: {record}"),
            }
        }
        panic!("{command} did not deliver within {ATTEMPTS} attempts")
    }
}
