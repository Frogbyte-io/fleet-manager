# ADR 0022: Windows workstations can join with a per-user `fleetd`

Status: Accepted

Proposed: 2026-12-25 (requested by the maintainer; [ADR 0021](0021-windows-workstations.md) decision 1 requires a new ADR before a Windows `fleetd`)

Accepted: 2026-12-26 by maintainer review, as proposed. The maintainer also approved publishing the npm package from the release workflow, and named the npm organization, `frogbyte`.

This ADR **supersedes ADR 0021 decision 1** ("a Windows `fleetd` is deferred"). The agentless route of ADR 0021 stays supported and unchanged. It applies [ADR 0003](0003-node-identity-and-local-broker.md) (node identity) and [ADR 0002](0002-api-and-protocol-split.md) (outbound node protocol) to Windows and changes neither.

## Context

Joining a Windows workstation over SSH needs an elevated setup (OpenSSH Server, firewall scope, `DefaultShell`, password login off) before `fleetctl machines join` can run, and an administrator account needs a second elevated step. The maintainer wants one command, without elevation, that leaves a background program keeping the machine in sync.

ADR 0021 deferred `fleetd` for one main reason: a Windows service runs as LocalSystem or a service account, while Skills Manager, its library and the agent directories are per user. A process that runs as the user does not have that problem.

`fleetd` on Linux already has enrollment with a single-use token, a node-held Ed25519 key, the outbound WebSocket, heartbeats, inventory and the command journal. It executes `node.noop`, `node.diagnostic` and `node.inventory` only. Skills, exec, put and collect run over SSH.

## Decision

1. **`fleetd` runs as the logged-in user, not as a Windows service.** It starts at logon from the user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key, which needs no elevation. The machine is manageable only while that user is logged in; when it is not, it reads `offline`. A small windowless supervisor (`fleetd-background.exe`) starts `fleetd`, restarts it with a bounded backoff, writes a size-bounded log, and holds a lock so only one instance runs per state directory.
2. **Everything is per user.** Binaries go in `%LOCALAPPDATA%\fleet\bin`, state in `%LOCALAPPDATA%\fleet\node`. The state directory gets a protected ACL (the user, SYSTEM, Administrators) before the node key is created in it. No elevated step, inbound port, firewall rule or SSH key is added.
3. **A machine can be registered with a node route only.** `POST /api/v1/machines/node` creates a machine with one `fleetd` endpoint and no SSH endpoint. It uses `machine.create`, audited like onboarding. The enrollment token still comes from `POST /machines/{id}/node/enrollments` (`node.enroll`), so neither permission widens. SSH-only operations refuse such a machine as they already refuse a `fleetd` endpoint.
4. **`fleetctl node install` owns the installation; npm is a thin front.** `fleetctl node install|status|uninstall` registers the machine, passes the single-use token to `fleetd enroll` on standard input, installs the autostart entry, puts `%LOCALAPPDATA%\fleet\bin` on the user's `PATH` (the `fleet` skill calls `fleetctl` by name; uninstall takes it off) and waits until the controller reports the machine connected. The npm package `@frogbyte/fleet` downloads the release binaries, verifies them against SHA-256 digests **shipped inside the package**, and runs that command. It has no dependencies and no install scripts, and the release workflow publishes it through npm trusted publishing, so no npm token is stored. Machines without Node can run the same `fleetctl node install` from downloaded release files; a PowerShell one-liner for that is a follow-up.
5. **The node keeps a local policy for remote control.** Later command kinds are typed. Skills sync is on by default. Arbitrary exec, put and collect over the node route are off unless the user allows them on the machine at install time; `fleetd` enforces it, so the controller cannot turn it on. This matters because the controller runs in trusted-LAN mode until M8's authenticated mode is deployed ([#631](https://github.com/Frogbyte-io/fleet-manager/issues/631)).
6. **Updates are manual until a signed update design lands:** running the same command again replaces the binaries and keeps the identity. Automatic update with rollback is a later slice.

## Order of work

| Slice | Scope |
|---|---|
| 1 | This ADR; node-only registration; Windows `fleetd`; `fleetctl node install`; release binaries; the npm package. The machine shows connected and reports inventory. |
| 2 | Typed skills commands over the node route, with catch-up on reconnect |
| 3 | Exec, put and collect behind the local policy; automatic updates with rollback |

## Consequences

- One command enrolls a workstation, and a laptop that was off reconnects by itself.
- Skills probe, deploy, undeploy and catalog rollouts run over the node route (slice 2); library and preset operations have no Windows form on either route.
- There are two Windows routes to maintain. A machine may have both endpoints.
- The local status surface (the Unix socket) is not offered on Windows in slice 1; a named pipe with peer checks is separate work.

## Risks

- **Unsigned binaries.** Smart App Control may block them and Defender may quarantine them, as ADR 0021 records for Skills Manager. Fleet reports it and never adds an exclusion. Code signing is a separate decision with a cost.
- **Autostart entries look like persistence** to endpoint security tools. The entry has a plain name (`Fleet`), points at one file, and `fleetctl node uninstall` removes it.
- **npm supply chain.** The package embeds the digests, and downloads only from this repository's releases.

## Rejected

- *A Windows service:* needs elevation to install and cannot reach the user's profile cleanly.
- *A scheduled task at logon:* creating a logon trigger is refused for standard users on common configurations.
- *Shipping the binaries inside the npm package:* larger, and adds a second distribution of the same bytes.
