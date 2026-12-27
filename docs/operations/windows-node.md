# Windows workstations with a per-user node

Joins a Windows 11 x64 machine with one command, without elevation. A
background program connects **out** to the controller, so no SSH server,
firewall rule or key is set up. Boundaries: [ADR 0022](../adr/0022-windows-node.md).

The machine shows as connected, reports its inventory, and takes skills:
probe, deploy, undeploy and catalog rollouts run on the node. Library and preset
operations, exec, put and collect still need the
[OpenSSH route](windows-workstations.md) (library and presets: Linux only). A
machine can have both; skills then keep using whichever endpoint you name.

## Join

The machine must be on the controller's tailnet. In a normal PowerShell, as
the account the coding agents use:

```powershell
npx @frogbyte/fleet@latest join http://<controller>:<port>
```

Without Node.js, download
`fleetctl-windows-x86_64.exe`, `fleetd-windows-x86_64.exe` and
`fleetd-background-windows-x86_64.exe` from one release, check them against its
`SHA256SUMS`, save them in one folder as `fleetctl.exe`, `fleetd.exe` and
`fleetd-background.exe`, and run there:

```powershell
.\fleetctl.exe --url http://<controller>:<port> node install
```

`--name` sets the machine name (the hostname by default) and `--tag` adds a
tag. Running the command again updates the programs and keeps the machine's
identity. An install that was interrupted continues with the same machine.
Each run also collects the machine's inventory. When the machine reconnects
after being off or asleep, the controller collects the inventory and the skills
state again about half a minute later, unless they are less than ten minutes old.

The first inventory makes the controller install the pinned, checksum-verified
Skills Manager for that user (unless `FLEET_SKILLS_MANAGER_AUTO_INSTALL` is off).
The command waits for it, then rolls the `fleet` skill out to every coding agent
Skills Manager finds. If that part fails, the machine stays connected and the
command says why; run it again to retry.

## What it leaves on the machine

| What | Where |
|---|---|
| Programs | `%LOCALAPPDATA%\fleet\bin` |
| Node key, credential, journal, log (`fleetd.log`) | `%LOCALAPPDATA%\fleet\node`, readable by the user, SYSTEM and Administrators only |
| Logon entry | `Fleet` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Entry for the programs | the user's `PATH` (`HKCU\Environment`); programs already open see it after a restart |
| Controller address for `fleetctl`, unless one is set | `%APPDATA%\fleet\config.toml` |

The machine is reachable only while that user is logged in; otherwise Fleet
shows it `offline`.

## Check and remove

`fleetctl node status` shows what runs here and what the controller sees;
`fleetctl status` answers the same on Windows.
`fleetctl node uninstall` stops the program, removes the logon entry, the `PATH`
entry and the state, and revokes the node. The machine record stays until
`fleetctl machines remove`. Both are in `%LOCALAPPDATA%\fleet\bin`.

## When it fails

- **Windows did not start a program.** The programs are not signed; Smart App
  Control or an antivirus may have blocked one. Fleet adds no exclusions.
- **Installed, but not connected.** The program keeps trying. Read the log, and
  check that `http://<controller>:<port>/readyz` answers from this machine.
- **`skills-manager-cli` could not be installed.** That program is not signed
  either; the reason names what refused it. The node keeps working without it.
- **The node refused a command, or installs another Skills Manager release.** The
  programs here are older or newer than the controller. Run the join again.
- **The node was revoked.** Someone revoked it on the controller. Uninstall
  here first; joining again is a new machine.
