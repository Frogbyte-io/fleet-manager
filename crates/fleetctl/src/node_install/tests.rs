use super::*;
use std::cell::{Cell, RefCell};

struct FakeHost {
    dir: tempfile::TempDir,
    running: Cell<bool>,
    autostart: RefCell<Option<String>>,
    enroll_fails: Cell<bool>,
    on_path: Cell<bool>,
    path_fails: Cell<bool>,
    tokens: RefCell<Vec<String>>,
}

impl FakeHost {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("download");
        std::fs::create_dir(&source).unwrap();
        for name in BINARIES {
            std::fs::write(source.join(name), "one").unwrap();
        }
        Self {
            dir,
            running: Cell::new(false),
            autostart: RefCell::new(None),
            enroll_fails: Cell::new(false),
            on_path: Cell::new(false),
            path_fails: Cell::new(false),
            tokens: RefCell::new(Vec::new()),
        }
    }

    fn state(&self) -> PathBuf {
        self.fleet_dir().unwrap().join("node")
    }
}

impl NodeHost for FakeHost {
    fn fleet_dir(&self) -> Result<PathBuf, String> {
        Ok(self.dir.path().join("fleet"))
    }
    fn source_dir(&self) -> Result<PathBuf, String> {
        Ok(self.dir.path().join("download"))
    }
    fn hostname(&self) -> Option<String> {
        Some("laptop".to_owned())
    }
    fn config_file(&self) -> Option<PathBuf> {
        Some(self.dir.path().join("roaming").join("config.toml"))
    }
    fn enroll(&self, fleetd: &Path, _: &str, state: &Path, token: &str) -> Result<(), String> {
        assert!(fleetd.is_file(), "the binaries are placed before enrolling");
        self.tokens.borrow_mut().push(token.to_owned());
        if self.enroll_fails.get() {
            return Err("the enrollment failed".to_owned());
        }
        std::fs::write(state.join("machine-id"), "m-1\n").unwrap();
        std::fs::write(state.join("credential"), "c\n").unwrap();
        Ok(())
    }
    fn autostart(&self) -> Option<String> {
        self.autostart.borrow().clone()
    }
    fn set_autostart(&self, program: Option<&Path>) -> Result<(), String> {
        *self.autostart.borrow_mut() = program.map(|path| path.display().to_string());
        Ok(())
    }
    fn set_on_path(&self, bin: &Path, present: bool) -> Result<bool, String> {
        assert_eq!(bin, self.fleet_dir().unwrap().join("bin"));
        if self.path_fails.get() {
            return Err("access denied".to_owned());
        }
        Ok(self.on_path.replace(present) != present)
    }
    fn start(&self, program: &Path) -> Result<(), String> {
        assert!(program.is_file());
        assert!(self.state().join("controller").is_file());
        self.running.set(true);
        Ok(())
    }
    fn is_running(&self, _: &Path) -> Result<bool, String> {
        Ok(self.running.get())
    }
    fn stop(&self, _: &Path) -> Result<bool, String> {
        Ok(self.running.replace(false))
    }
}

/// A controller with at most one machine, `m-1`.
#[derive(Default)]
struct FakeApi {
    identity: RefCell<Option<&'static str>>,
    exists: Cell<bool>,
    offline: Cell<bool>,
    inventory_fails: Cell<bool>,
    posts: RefCell<Vec<String>>,
}

impl NodeApi for FakeApi {
    fn get(&self, path: &str) -> Result<Option<Value>, CliError> {
        if self.offline.get() {
            return Err(error("the controller did not answer"));
        }
        if path == "/api/v1/operations/op-1" {
            let failed = self.inventory_fails.get();
            let result = json!({ "facts": 16, "skillsManager": { "status": "queued" } });
            return Ok(Some(json!({
                "state": if failed { "failed" } else { "succeeded" },
                "resultJson": result.to_string(),
            })));
        }
        if !self.exists.get() {
            return Ok(None);
        }
        Ok(Some(if path.ends_with("/node") {
            json!({ "identity": self.identity.borrow().map(|status| json!({ "status": status })) })
        } else {
            json!({ "id": "m-1", "machineStatus": "connected" })
        }))
    }
    fn post(&self, path: &str, body: &Value) -> Result<Value, CliError> {
        self.posts.borrow_mut().push(path.to_owned());
        if self.offline.get() {
            return Err(error("the controller did not answer"));
        }
        if path == "/api/v1/machines/node" {
            self.exists.set(true);
            return Ok(json!({ "id": "m-1" }));
        }
        if path == "/api/v1/operations" {
            assert_eq!(body["kind"], "node.inventory");
            assert_eq!(body["payloadJson"], r#"{"machineId":"m-1"}"#);
            return Ok(json!({ "id": "op-1" }));
        }
        if path.ends_with("/revoke") {
            *self.identity.borrow_mut() = Some("revoked");
        }
        Ok(json!({ "token": "secret-token" }))
    }
}

fn run_install(host: &FakeHost, api: &FakeApi) -> Result<Value, CliError> {
    let result = install(host, api, "http://bergen:18080/", None, &[], Duration::ZERO);
    if result.is_ok() {
        *api.identity.borrow_mut() = Some("active");
    }
    result
}

#[test]
fn an_install_registers_enrolls_starts_and_reports_connected() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    let summary = run_install(&host, &api).unwrap();
    assert_eq!(summary["connected"], true, "{summary}");
    assert_eq!(summary["machineId"], "m-1");
    assert_eq!(
        *api.posts.borrow(),
        [
            "/api/v1/machines/node",
            "/api/v1/machines/m-1/node/enrollments",
            "/api/v1/operations"
        ]
    );
    assert_eq!(summary["inventory"], true, "{summary}");
    assert_eq!(summary["skillsManager"]["followUp"]["status"], "queued");
    assert!(host.running.get());
    assert!(host.autostart().unwrap().ends_with("fleetd-background.exe"));
    assert_eq!(
        std::fs::read_to_string(host.state().join("controller")).unwrap(),
        "http://bergen:18080\n"
    );
    assert!(!host.state().join(PENDING_FILE).exists());
    assert_eq!(
        std::fs::read_to_string(host.config_file().unwrap()).unwrap(),
        "url = \"http://bergen:18080\"\n"
    );
    // The token is a secret: it is in no output.
    assert!(!summary.to_string().contains("secret-token"));
    assert!(!render(&summary).contains("secret-token"));
}

#[test]
fn a_second_install_updates_the_binaries_and_keeps_the_identity() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    run_install(&host, &api).unwrap();
    std::fs::write(host.source_dir().unwrap().join("fleetd.exe"), "two").unwrap();
    let summary = run_install(&host, &api).unwrap();
    assert_eq!(summary["resumed"], true);
    assert_eq!(host.tokens.borrow().len(), 1);
    // Registered and enrolled once; the inventory is collected each time.
    assert_eq!(api.posts.borrow().len(), 4);
    let bin = host.fleet_dir().unwrap().join("bin");
    assert_eq!(
        std::fs::read_to_string(bin.join("fleetd.exe")).unwrap(),
        "two"
    );
    assert_eq!(std::fs::read_dir(bin).unwrap().count(), BINARIES.len());
}

#[test]
fn fleetctl_goes_on_the_path_once_and_a_refusal_does_not_undo_the_install() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    host.path_fails.set(true);
    let summary = run_install(&host, &api).unwrap();
    assert_eq!(summary["connected"], true);
    assert!(render(&summary).contains("your PATH was not changed: access denied"));
    host.path_fails.set(false);
    assert_eq!(run_install(&host, &api).unwrap()["path"]["changed"], true);
    let again = run_install(&host, &api).unwrap();
    assert_eq!(again["path"]["changed"], false);
    assert!(!render(&again).contains("PATH"));
    assert_eq!(uninstall(&host, &api).unwrap()["path"]["changed"], true);
    assert!(!host.on_path.get());
}

#[test]
fn a_failed_inventory_is_reported_and_does_not_undo_the_install() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    api.inventory_fails.set(true);
    let summary = run_install(&host, &api).unwrap();
    assert_eq!(summary["connected"], true);
    assert_eq!(summary["inventory"], false);
    assert!(host.running.get());
    assert!(render(&summary).contains("no inventory yet: operation op-1 is failed"));
}

#[test]
fn an_interrupted_install_continues_with_the_same_machine() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    host.enroll_fails.set(true);
    assert!(run_install(&host, &api).is_err());
    assert!(!host.running.get());
    assert!(host.autostart().is_none());
    host.enroll_fails.set(false);
    run_install(&host, &api).unwrap();
    let registered = api
        .posts
        .borrow()
        .iter()
        .filter(|path| *path == "/api/v1/machines/node")
        .count();
    assert_eq!(registered, 1);
}

#[test]
fn a_revoked_node_is_not_quietly_enrolled_again() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    run_install(&host, &api).unwrap();
    *api.identity.borrow_mut() = Some("revoked");
    let refusal = install(&host, &api, "http://b:1", None, &[], Duration::ZERO).unwrap_err();
    assert!(refusal.message.contains("revoked"), "{refusal}");
    assert!(host.running.get(), "a refusal changes nothing");
}

#[test]
fn a_missing_binary_or_an_unusable_controller_refuses_before_registering() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    for url in ["https://fleet.example.com", "http://bergen", "http://:80"] {
        assert!(install(&host, &api, url, None, &[], Duration::ZERO).is_err());
    }
    std::fs::remove_file(host.source_dir().unwrap().join("fleetd.exe")).unwrap();
    let refusal = run_install(&host, &api).unwrap_err();
    assert!(refusal.message.contains("fleetd.exe"), "{refusal}");
    assert!(api.posts.borrow().is_empty());
}

#[test]
fn uninstall_revokes_and_removes_and_works_without_the_controller() {
    for offline in [false, true] {
        let (host, api) = (FakeHost::new(), FakeApi::default());
        run_install(&host, &api).unwrap();
        api.offline.set(offline);
        let summary = uninstall(&host, &api).unwrap();
        assert_eq!(summary["revoked"], !offline, "{summary}");
        assert_eq!(summary["problem"].is_string(), offline);
        assert!(!host.running.get());
        assert!(host.autostart().is_none());
        assert!(!host.state().exists());
    }
}

#[test]
fn status_reports_a_machine_without_a_node_and_an_unreachable_controller() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    let summary = status(&host, &api).unwrap();
    assert!(summary["machineId"].is_null());
    assert_eq!(summary["running"], false);
    run_install(&host, &api).unwrap();
    assert_eq!(status(&host, &api).unwrap()["connected"], true);
    api.offline.set(true);
    let summary = status(&host, &api).unwrap();
    assert_eq!(summary["running"], true);
    assert_eq!(summary["connected"], false);
    assert!(summary["problem"].is_string());
}

#[test]
fn the_commands_parse_and_refuse_what_they_do_not_know() {
    let mut output = Output::Text;
    let parsed = parse(
        &[
            "install", "--name", "pc", "--tag", "windows", "--output", "json",
        ],
        &mut output,
    )
    .unwrap();
    assert_eq!(
        parsed,
        Command::Node(NodeAction::Install {
            name: Some("pc".to_owned()),
            tags: vec!["windows".to_owned()],
            timeout: DEFAULT_WAIT_SECONDS,
        })
    );
    assert_eq!(output, Output::Json);
    for bad in [
        &[][..],
        &["start"],
        &["install", "--name"],
        &["status", "--name", "pc"],
        &["install", "--timeout", "0"],
    ] {
        assert!(parse(bad, &mut output).is_err(), "{bad:?}");
    }
}

#[test]
fn the_summary_says_what_happened_to_the_fleet_skill() {
    let (host, api) = (FakeHost::new(), FakeApi::default());
    let mut summary = run_install(&host, &api).unwrap();
    assert!(!render(&summary).contains("fleet skill"));
    summary["skills"] = json!({ "status": "deployed", "agents": ["codex", "claude_code"] });
    assert!(render(&summary).contains("fleet skill deployed to codex, claude_code"));
    summary["skills"] = json!({ "status": "failed", "reason": "blocked" });
    let text = render(&summary);
    assert!(text.contains("fleet skill failed: blocked"), "{text}");
    assert!(text.starts_with("connected:"), "{text}");
}
