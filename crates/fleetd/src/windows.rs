//! What `fleetd` needs from Windows itself (ADR 0022): the protected ACL on
//! the state directory and the registry values the inventory reports.
//!
//! Everything goes through in-box programs named by their full path in the
//! system directory the OS reports, never through `PATH` or `%SystemRoot%`,
//! which the caller controls. Parsing is platform-neutral so it is tested
//! everywhere.

/// The Administrators group SID. SIDs, not names: names are localized.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
/// The `LocalSystem` account SID.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// The SID in `whoami /user /fo csv /nh` output (`"host\user","S-1-5-..."`).
#[must_use]
pub fn parse_whoami_sid(stdout: &str) -> Option<String> {
    let sid = stdout
        .trim()
        .rsplit(',')
        .next()?
        .trim()
        .trim_matches('"')
        .to_owned();
    let well_formed = sid.starts_with("S-1-")
        && sid
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == 'S');
    well_formed.then_some(sid)
}

/// The `icacls` arguments after the path that leave exactly three grants:
/// the user, SYSTEM and Administrators, with nothing inherited. A directory
/// hands the same grants to what is created in it.
#[must_use]
pub fn acl_args(user_sid: &str, directory: bool) -> Vec<String> {
    let scope = if directory { "(OI)(CI)" } else { "" };
    let mut args = vec!["/inheritance:r".to_owned()];
    for sid in [user_sid, SYSTEM_SID, ADMINISTRATORS_SID] {
        args.push("/grant:r".to_owned());
        args.push(format!("*{sid}:{scope}F"));
    }
    args
}

/// The data of value `name` in `reg query <key> /v <name>` output. The
/// value line is `    <name>    REG_SZ    <data>`; only the type token is
/// relied on, because the rest of the output is localized.
#[must_use]
pub fn parse_reg_value(stdout: &str, name: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(name)?;
        let rest = rest.strip_prefix([' ', '\t'])?.trim_start();
        let (kind, data) = rest.split_once([' ', '\t'])?;
        let data = data.trim();
        (kind.starts_with("REG_") && !data.is_empty()).then(|| data.to_owned())
    })
}

/// A `REG_DWORD` as `reg query` prints it (`0x1a2b`).
#[must_use]
pub fn parse_reg_dword(data: &str) -> Option<u32> {
    u32::from_str_radix(data.strip_prefix("0x")?, 16).ok()
}

/// The Windows release a workstation build number names. Windows 11 kept
/// major version 10, so only the build tells them apart.
#[must_use]
pub fn release_of_build(build: u32) -> Option<&'static str> {
    match build {
        22_000.. => Some("11"),
        10_240.. => Some("10"),
        _ => None,
    }
}

/// The hypervisor the SMBIOS maker and model name, by the agentless
/// probe's rules. A maker that names none proves nothing, so it is no fact.
#[must_use]
pub fn virtualization_of(maker: &str, model: &str) -> Option<&'static str> {
    let has = |text: &str, part: &str| text.to_ascii_lowercase().contains(part);
    if has(maker, "qemu") {
        Some("qemu")
    } else if has(maker, "vmware") {
        Some("vmware")
    } else if has(maker, "microsoft") && has(model, "virtual") {
        Some("microsoft")
    } else {
        None
    }
}

#[cfg(windows)]
mod os {
    use std::path::{Path, PathBuf};

    /// A program in the system directory, as the OS reports the directory.
    fn system_program(name: &str) -> Result<PathBuf, String> {
        known_folders::get_known_folder_path(known_folders::KnownFolder::System)
            .map(|directory| directory.join(name))
            .ok_or_else(|| "Windows did not report its system directory".to_owned())
    }

    fn output(program: &str, args: &[&std::ffi::OsStr]) -> Result<std::process::Output, String> {
        use std::os::windows::process::CommandExt as _;
        std::process::Command::new(system_program(program)?)
            .args(args)
            .stdin(std::process::Stdio::null())
            .creation_flags(crate::supervisor::CREATE_NO_WINDOW)
            .output()
            .map_err(|error| format!("cannot run {program}: {error}"))
    }

    /// Gives `path` the protected ACL.
    ///
    /// # Errors
    ///
    /// Fails when the account or the change is refused by Windows.
    pub fn protect(path: &Path) -> Result<(), String> {
        let whoami = output(
            "whoami.exe",
            &["/user", "/fo", "csv", "/nh"].map(AsRef::as_ref),
        )?;
        let sid = super::parse_whoami_sid(&String::from_utf8_lossy(&whoami.stdout))
            .ok_or("whoami did not report this account's SID")?;
        let grants = super::acl_args(&sid, path.is_dir());
        let mut args: Vec<&std::ffi::OsStr> = vec![path.as_os_str()];
        args.extend(grants.iter().map(AsRef::<std::ffi::OsStr>::as_ref));
        let answer = output("icacls.exe", &args)?;
        if !answer.status.success() {
            return Err(format!(
                "cannot restrict {}: icacls answered {}",
                path.display(),
                String::from_utf8_lossy(&answer.stderr).trim()
            ));
        }
        Ok(())
    }

    /// One registry value as text.
    pub fn registry(key: &str, name: &str) -> Option<String> {
        let answer = output("reg.exe", &["query", key, "/v", name].map(AsRef::as_ref)).ok()?;
        super::parse_reg_value(&String::from_utf8_lossy(&answer.stdout), name)
    }
}

#[cfg(windows)]
pub use os::{protect, registry};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sid_is_read_past_names_with_commas_and_junk_is_refused() {
        assert_eq!(
            parse_whoami_sid("\"pc\\a, b\",\"S-1-5-21-1-2-3-1001\"\r\n").as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert_eq!(parse_whoami_sid("\"pc\\x\",\"S-1-5:F /grant\""), None);
        assert_eq!(parse_whoami_sid(""), None);
    }

    #[test]
    fn the_acl_grants_three_sids_and_drops_inheritance() {
        assert_eq!(
            acl_args("S-1-5-21-9", true),
            [
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-21-9:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
            ]
        );
        assert_eq!(acl_args("S-1-5-21-9", false)[2], "*S-1-5-21-9:F");
    }

    #[test]
    fn registry_output_parses_values_with_spaces() {
        let out = "\r\nHKEY_LOCAL_MACHINE\\X\r\n    ProcessorNameString    REG_SZ    AMD Ryzen 7 7840U\r\n\r\n";
        assert_eq!(
            parse_reg_value(out, "ProcessorNameString").as_deref(),
            Some("AMD Ryzen 7 7840U")
        );
        assert_eq!(parse_reg_value(out, "Processor"), None);
        assert_eq!(parse_reg_dword("0x1a2b"), Some(0x1a2b));
        assert_eq!(parse_reg_dword("12"), None);
    }

    #[test]
    fn a_surface_is_not_a_virtual_machine() {
        assert_eq!(virtualization_of("QEMU", "Standard PC"), Some("qemu"));
        assert_eq!(
            virtualization_of("Microsoft Corporation", "Virtual Machine"),
            Some("microsoft")
        );
        assert_eq!(virtualization_of("Microsoft Corporation", "Surface"), None);
    }

    #[test]
    fn the_release_follows_the_build() {
        assert_eq!(release_of_build(26_200), Some("11"));
        assert_eq!(release_of_build(19_045), Some("10"));
        assert_eq!(release_of_build(9_600), None);
    }
}
