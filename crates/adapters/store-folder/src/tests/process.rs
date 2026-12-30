use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use kr_proto::diagnostics::ErrorCode;

use super::{DEVICE, Temp, context, keys, make_old, open};

const JOB: &str = "KRYPTON_STORE_TEST_JOB";
const CHANNEL: &str = "KRYPTON_STORE_TEST_CHANNEL";
const DEADLINE: Duration = Duration::from_secs(15);
const PAYLOAD: usize = 128 * 1024;

#[test]
fn child() {
    let Ok(job) = env::var(JOB) else {
        return;
    };
    let channel = PathBuf::from(env::var_os(CHANNEL).unwrap());
    let store = open(&channel.join("mount"));
    if job == "crash" {
        store
            .replace_pointer(&keys().device_head(DEVICE), b"unpublished", context())
            .unwrap();
        panic!("the writer should stop before publishing");
    }
    let fill: u8 = job.parse().unwrap();
    fs::write(channel.join(format!("ready-{fill}")), []).unwrap();
    until(|| channel.join("go").exists());
    let result = store.put_if_absent(&keys().chunk([6; 32]), &vec![fill; PAYLOAD], context());
    let outcome = match result {
        Ok(_) => "won",
        Err(error) if error.code == ErrorCode::StorePrecondition => "lost",
        Err(error) => panic!("unexpected store error: {error:?}"),
    };
    fs::write(channel.join(format!("result-{fill}")), outcome).unwrap();
}

pub(crate) fn before_publish() {
    let Ok(job) = env::var(JOB) else {
        return;
    };
    let channel = PathBuf::from(env::var_os(CHANNEL).unwrap());
    if job == "crash" {
        fs::write(channel.join("staged"), []).unwrap();
        loop {
            thread::park();
        }
    }
    fs::write(channel.join(format!("staged-{job}")), []).unwrap();
    until(|| channel.join("publish").exists());
}

#[test]
fn two_processes_publish_once() {
    let temp = Temp::new();
    let mount = temp.mount();
    let store = open(&mount);
    let mut first = Writer::spawn(temp.path(), "11");
    let mut second = Writer::spawn(temp.path(), "22");
    until(|| temp.path().join("ready-11").exists() && temp.path().join("ready-22").exists());
    fs::write(temp.path().join("go"), []).unwrap();
    until(|| temp.path().join("staged-11").exists() && temp.path().join("staged-22").exists());
    fs::write(temp.path().join("publish"), []).unwrap();
    assert!(first.finish().success());
    assert!(second.finish().success());
    let one = fs::read_to_string(temp.path().join("result-11")).unwrap();
    let two = fs::read_to_string(temp.path().join("result-22")).unwrap();
    let fill = match (one.as_str(), two.as_str()) {
        ("won", "lost") => 11,
        ("lost", "won") => 22,
        _ => panic!("expected exactly one winner; outcomes were {one:?} and {two:?}"),
    };
    let got = store
        .get(&keys().chunk([6; 32]), PAYLOAD, context())
        .unwrap();
    assert_eq!(got.value.unwrap(), vec![fill; PAYLOAD]);
}

#[test]
fn killed_writer_leaves_pointer_and_young_stage() {
    let temp = Temp::new();
    let mount = temp.mount();
    let pointer = keys().device_head(DEVICE);
    open(&mount)
        .replace_pointer(&pointer, b"old", context())
        .unwrap();
    let mut writer = Writer::spawn(temp.path(), "crash");
    until(|| temp.path().join("staged").exists());
    writer.0.kill().unwrap();
    assert!(!writer.finish().success());
    let stage_dir = mount.join(".stage");
    let staged: Vec<_> = fs::read_dir(&stage_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(staged.len(), 1);
    assert_eq!(fs::read(&staged[0]).unwrap(), b"unpublished");
    assert_eq!(
        open(&mount)
            .get(&pointer, 3, context())
            .unwrap()
            .value
            .unwrap(),
        b"old"
    );
    assert!(staged[0].exists());
    let young = stage_dir.join(".stage-1-0");
    fs::write(&young, b"other writer").unwrap();
    make_old(&staged[0]);
    assert_eq!(
        open(&mount)
            .get(&pointer, 3, context())
            .unwrap()
            .value
            .unwrap(),
        b"old"
    );
    assert!(!staged[0].exists());
    assert_eq!(fs::read(young).unwrap(), b"other writer");
}

struct Writer(Child);

impl Writer {
    fn spawn(channel: &Path, job: &str) -> Self {
        Self(
            Command::new(env::current_exe().unwrap())
                .args(["--exact", "tests::process::child", "--nocapture"])
                .env(CHANNEL, channel)
                .env(JOB, job)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    fn finish(&mut self) -> ExitStatus {
        let mut status = None;
        until(|| {
            status = self.0.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn until(mut ready: impl FnMut() -> bool) {
    let until = Instant::now() + DEADLINE;
    while !ready() {
        assert!(Instant::now() < until, "timed out waiting for the writer");
        thread::sleep(Duration::from_millis(5));
    }
}
