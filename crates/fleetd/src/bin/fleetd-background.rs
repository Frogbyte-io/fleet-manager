//! `fleetd-background`: starts `fleetd` beside it and keeps it running for
//! the logged-in user, without a console window (ADR 0022). It takes one
//! optional argument, the state directory.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

fn supervise() -> Result<(), String> {
    let state_dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("LOCALAPPDATA")
                .map(|base| fleetd::supervisor::default_state_dir(&PathBuf::from(base)))
        })
        .ok_or("no state directory was given")?;
    let program = std::env::current_exe()
        .map_err(|error| format!("cannot find this program: {error}"))?
        .with_file_name(format!("fleetd{}", std::env::consts::EXE_SUFFIX));
    fleetd::supervisor::run(&program, &state_dir)
}

fn main() -> ExitCode {
    match supervise() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("fleetd-background: {error}");
            ExitCode::FAILURE
        }
    }
}
