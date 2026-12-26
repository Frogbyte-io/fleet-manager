//! The per-user supervisor behind `fleetd-background` (ADR 0022).
//!
//! Windows starts it at logon. It holds a lock so one instance runs per
//! state directory, starts `fleetd run`, restarts it with a bounded backoff,
//! and keeps a size-bounded log. It learns the controller from the state
//! directory, so the autostart entry is only a path.
//!
//! Stopping is cooperative: whoever wants it stopped creates the stop file
//! and waits for the lock ([`stop`]). No process id is stored or killed, so
//! a reused id can never hit the wrong process. The journal tolerates a
//! `fleetd` that ends between any two writes.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Windows' flag for a console program without a console window.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// The file that holds the controller base URL.
pub const CONTROLLER_FILE: &str = "controller";
/// The supervisor's lock file.
pub const LOCK_FILE: &str = "supervisor.lock";
/// The file that asks the supervisor to stop.
pub const STOP_FILE: &str = "supervisor.stop";
/// The log file; one older generation is kept beside it.
pub const LOG_FILE: &str = "fleetd.log";
/// The size at which the log is rotated.
pub const MAX_LOG_BYTES: u64 = 1024 * 1024;

const POLL: Duration = Duration::from_millis(250);
const FIRST_RESTART: Duration = Duration::from_secs(1);
const MAX_RESTART: Duration = Duration::from_mins(5);
/// A run this long was healthy: the next restart starts from the first wait.
const HEALTHY_RUN: Duration = Duration::from_mins(2);

/// The default state directory of a per-user Windows node.
#[must_use]
pub fn default_state_dir(local_app_data: &Path) -> PathBuf {
    local_app_data.join("fleet").join("node")
}

/// Takes the lock, or answers `None` when another supervisor holds it.
///
/// # Errors
///
/// Fails when the lock file cannot be opened or locked.
pub fn try_lock(state_dir: &Path) -> Result<Option<File>, String> {
    let path = state_dir.join(LOCK_FILE);
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(format!("cannot lock {}: {error}", path.display()))
        }
    }
}

/// Whether a supervisor runs on this state directory.
///
/// # Errors
///
/// Fails when the lock file cannot be opened.
pub fn is_running(state_dir: &Path) -> Result<bool, String> {
    if !state_dir.join(LOCK_FILE).exists() {
        return Ok(false);
    }
    Ok(try_lock(state_dir)?.is_none())
}

/// Asks a running supervisor to stop and waits until it has. Answers
/// whether one was running.
///
/// # Errors
///
/// Fails when it does not stop within `timeout`.
pub fn stop(state_dir: &Path, timeout: Duration) -> Result<bool, String> {
    if !is_running(state_dir)? {
        return Ok(false);
    }
    let request = state_dir.join(STOP_FILE);
    std::fs::write(&request, b"")
        .map_err(|error| format!("cannot write {}: {error}", request.display()))?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_running(state_dir)? {
            let _ = std::fs::remove_file(&request);
            return Ok(true);
        }
        std::thread::sleep(POLL);
    }
    let _ = std::fs::remove_file(&request);
    Err(format!(
        "the background program did not stop within {}s",
        timeout.as_secs()
    ))
}

/// The bounded log.
struct Log {
    path: PathBuf,
}

impl Log {
    fn write(&self, bytes: &[u8]) {
        let size = std::fs::metadata(&self.path).map_or(0, |metadata| metadata.len());
        if size.saturating_add(bytes.len() as u64) > MAX_LOG_BYTES {
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.old"));
        }
        // A log that cannot be written must not stop the node.
        if let Ok(mut file) = File::options().create(true).append(true).open(&self.path) {
            let _ = file.write_all(bytes);
        }
    }

    fn line(&self, text: &str) {
        self.write(format!("fleetd-background: {text}\n").as_bytes());
    }
}

/// The wait before the next restart, and the wait after that one.
fn next_restart(wait: Duration, ran_for: Duration) -> (Duration, Duration) {
    let wait = if ran_for >= HEALTHY_RUN {
        FIRST_RESTART
    } else {
        wait
    };
    (wait, (wait * 2).min(MAX_RESTART))
}

/// Ends the child with the supervisor, however the supervisor ends.
#[cfg(windows)]
fn bind_to_supervisor(child: &Child) -> Option<win32job::Job> {
    use std::os::windows::io::AsRawHandle as _;
    let mut info = win32job::ExtendedLimitInfo::new();
    info.limit_kill_on_job_close();
    win32job::Job::create_with_limit_info(&info)
        .ok()
        .filter(|job| job.assign_process(child.as_raw_handle() as isize).is_ok())
}

fn spawn(program: &Path, args: &[String]) -> std::io::Result<Child> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn()
}

/// Supervises `program` on `state_dir` until the stop file appears. Returns
/// at once when another supervisor already runs there.
///
/// # Errors
///
/// Fails when the lock cannot be taken or no controller is recorded.
pub fn run(program: &Path, state_dir: &Path) -> Result<(), String> {
    let Some(_lock) = try_lock(state_dir)? else {
        return Ok(());
    };
    let log = Log {
        path: state_dir.join(LOG_FILE),
    };
    let stop_file = state_dir.join(STOP_FILE);
    // A request left by an earlier run is not for this one.
    let _ = std::fs::remove_file(&stop_file);
    let controller = std::fs::read_to_string(state_dir.join(CONTROLLER_FILE))
        .map_err(|error| format!("no controller is recorded in the state directory: {error}"))?;
    let args = [
        "run".to_owned(),
        "--controller".to_owned(),
        controller.trim().to_owned(),
        "--state-dir".to_owned(),
        state_dir.to_string_lossy().into_owned(),
    ];

    let mut wait = FIRST_RESTART;
    loop {
        let started = Instant::now();
        match spawn(program, &args) {
            Ok(mut child) => {
                #[cfg(windows)]
                let _job = bind_to_supervisor(&child);
                let reader = child.stderr.take().map(|mut stderr| {
                    let log = Log {
                        path: log.path.clone(),
                    };
                    std::thread::spawn(move || {
                        let mut buffer = [0_u8; 4096];
                        while let Ok(read @ 1..) = stderr.read(&mut buffer) {
                            log.write(&buffer[..read]);
                        }
                    })
                });
                let stopped = loop {
                    if stop_file.exists() {
                        let _ = child.kill();
                        let _ = child.wait();
                        break true;
                    }
                    match child.try_wait() {
                        Ok(None) => std::thread::sleep(POLL),
                        Ok(Some(status)) => {
                            log.line(&format!("fleetd ended ({status})"));
                            break false;
                        }
                        Err(error) => {
                            log.line(&format!("cannot wait for fleetd: {error}"));
                            let _ = child.kill();
                            let _ = child.wait();
                            break false;
                        }
                    }
                };
                if let Some(reader) = reader {
                    let _ = reader.join();
                }
                if stopped {
                    log.line("stopped on request");
                    return Ok(());
                }
            }
            Err(error) => log.line(&format!("cannot start {}: {error}", program.display())),
        }
        let (now, next) = next_restart(wait, started.elapsed());
        wait = next;
        let until = Instant::now() + now;
        while Instant::now() < until {
            if stop_file.exists() {
                log.line("stopped on request");
                return Ok(());
            }
            std::thread::sleep(POLL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_back_off_to_a_bound_and_reset_after_a_healthy_run() {
        let mut wait = FIRST_RESTART;
        for _ in 0..20 {
            let (now, next) = next_restart(wait, Duration::ZERO);
            assert!(now <= MAX_RESTART);
            wait = next;
        }
        assert_eq!(wait, MAX_RESTART);
        assert_eq!(next_restart(wait, HEALTHY_RUN).0, FIRST_RESTART);
    }

    #[test]
    fn the_log_keeps_one_older_generation_and_stays_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let log = Log {
            path: dir.path().join(LOG_FILE),
        };
        let chunk = vec![b'x'; 300 * 1024];
        for _ in 0..10 {
            log.write(&chunk);
        }
        assert!(std::fs::metadata(&log.path).unwrap().len() <= MAX_LOG_BYTES);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn one_supervisor_runs_restarts_its_program_and_stops_on_request() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().to_path_buf();
        std::fs::write(state_dir.join(CONTROLLER_FILE), "http://127.0.0.1:1\n").unwrap();
        assert!(!is_running(&state_dir).unwrap());
        assert!(!stop(&state_dir, Duration::from_secs(1)).unwrap());

        // This test binary refuses the arguments and exits at once, which
        // is a program that keeps failing.
        let program = std::env::current_exe().unwrap();
        let supervisor = std::thread::spawn({
            let (program, state_dir) = (program.clone(), state_dir.clone());
            move || run(&program, &state_dir)
        });
        let log = state_dir.join(LOG_FILE);
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::fs::read_to_string(&log).map_or(0, |text| text.matches("fleetd ended").count())
            < 2
        {
            assert!(Instant::now() < deadline, "the program was not restarted");
            std::thread::sleep(POLL);
        }
        assert!(is_running(&state_dir).unwrap());
        // A second one leaves the first alone.
        run(&program, &state_dir).unwrap();

        assert!(stop(&state_dir, Duration::from_secs(10)).unwrap());
        supervisor.join().unwrap().unwrap();
        assert!(!is_running(&state_dir).unwrap());
        assert!(!state_dir.join(STOP_FILE).exists());
    }
}
