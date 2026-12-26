# Windows workstations with a per-user node

Joins a Windows 11 x64 machine with one command, without elevation. A
background program connects **out** to the controller, so no SSH server,
firewall rule or key is set up. Boundaries: [ADR 0022](../adr/0022-windows-node.md).

This first slice shows the machine as connected and reports its inventory.
Skills, exec, put and collect still need the
[OpenSSH route](windows-workstations.md); a machine can have both.

## Join

The machine must be on the controller's tailnet. In a normal PowerShell, as
the account the coding agents use:

```powershell
npx @frogbyte-io/fleet join http://<controller>:<port>
```

The package is not on npm yet. Until it is, download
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
Each run also collects the machine's inventory; nothing refreshes it in between
yet.

## What it leaves on the machine

| What | Where |
|---|---|
| Programs | `%LOCALAPPDATA%\fleet\bin` |
| Node key, credential, journal, log (`fleetd.log`) | `%LOCALAPPDATA%\fleet\node`, readable by the user, SYSTEM and Administrators only |
| Logon entry | `Fleet` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| Controller address for `fleetctl`, unless one is set | `%APPDATA%\fleet\config.toml` |

The machine is reachable only while that user is logged in; otherwise Fleet
shows it `offline`.

## Check and remove

`fleetctl node status` shows what runs here and what the controller sees.
`fleetctl node uninstall` stops the program, removes the logon entry and the
state, and revokes the node. The machine record stays until
`fleetctl machines remove`. Both are in `%LOCALAPPDATA%\fleet\bin`.

## When it fails

- **Windows did not start a program.** The programs are not signed; Smart App
  Control or an antivirus may have blocked one. Fleet adds no exclusions.
- **Installed, but not connected.** The program keeps trying. Read the log, and
  check that `http://<controller>:<port>/readyz` answers from this machine.
- **The node was revoked.** Someone revoked it on the controller. Uninstall
  here first; joining again is a new machine.
