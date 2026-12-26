# Architecture decision records

The initial set of records (0001–0008) was proposed with the master plan and accepted on 2026-08-25 under [FM-000](../planning/fm-000-acceptance.md); later records carry their own status and acceptance date in the table below. An accepted decision is changed by a new superseding ADR, not an incidental implementation issue.

Accepting these ADRs did not close every open question inside them. The named spikes in [../planning/spikes.md](../planning/spikes.md) resolve implementation choices *within* the accepted boundaries; a spike may add a follow-up ADR, but it does not reopen the decision it serves.

The [2026-08-27 master-plan scope revision](../PLAN.md#confirmed-2026-08-27-product-scope-revision) changes release sequencing, initial deployment scope, and provider work while its design review continues. It does not retroactively rewrite this acceptance table. Any final revision that reverses an ADR decision requires a superseding ADR before implementation.

| ADR | Decision | Status | Accepted | Open spikes |
|---|---|---|---|---|
| [0001](0001-controller-first-modular-monolith.md) | Controller-first modular monolith | Accepted | 2026-08-25 | — |
| [0002](0002-api-and-protocol-split.md) | OpenAPI HTTP/SSE public API and separate outbound WSS node protocol | Accepted | 2026-08-25 | FM-S01 |
| [0003](0003-node-identity-and-local-broker.md) | Fleet-owned node identity and constrained local daemon broker | Accepted | 2026-08-25 | FM-S04 |
| [0004](0004-state-and-secret-ownership.md) | Git desired state, SQLite runtime state, encrypted referenced secrets | Accepted | 2026-08-25 | — |
| [0005](0005-provider-and-external-cli-boundaries.md) | Narrow provider ports and public CLI integrations | Accepted | 2026-08-25 | FM-S05, FM-S06, FM-S07, FM-S08 |
| [0006](0006-rust-vue-monorepo-migration.md) | Rust/Vue monorepo with staged legacy migration | Accepted | 2026-08-25 | — |
| [0007](0007-sqlite-single-controller.md) | SQLite and one active controller initially | Accepted | 2026-08-25 | — |
| [0008](0008-durable-operations-and-lab-leases.md) | Durable operations and explicit Lab lease/reservation state machines | Accepted | 2026-08-25 | FM-S03 |
| [0010](0010-tailscale-serve-identity.md) | Optional Tailscale Serve request principal | Accepted | 2026-09-25 | — |
| [0011](0011-delegated-lab-credentials.md) | Delegated, scoped credentials for the Lab lease loop | Proposed | — | — |
| [0012](0012-builtin-skills.md) | Built-in skills ship with the controller and are assigned by default | Proposed | — | — |
| [0013](0013-server-side-planning.md) | The controller computes plans; apply executes by plan identity | Proposed | — | — |
| [0014](0014-machine-bindings.md) | Machines bind to profiles and projects by name in desired state | Proposed | — | — |
| [0015](0015-windows-lab-guest-transport.md) | Windows Lab guests use OpenSSH Server in the image; the guest agent stays observation-only | Proposed | — | — |
| [0016](0016-descriptive-registry-and-action-broker.md) | A descriptive Registry in Fleet Git and brokered provider actions | Accepted | 2026-10-19 | — |
| [0017](0017-agent-ssh-access.md) | Agents reach machines through a brokered SSH session with Fleet-held keys | Proposed | — | — |
| [0018](0018-persistent-machines.md) | Persistent machines are Fleet-managed VMs that Lab never selects | Proposed | — | — |
| [0019](0019-usb-device-allocation.md) | USB devices are allocated exclusively through Proxmox resource mappings | Proposed | — | FM-S11 |
| [0020](0020-authenticated-deployment.md) | Authenticated deployment: accounts, sessions and scoped tokens replace anonymous LAN administration | Accepted | 2026-11-07 | — |
| [0021](0021-windows-workstations.md) | Windows workstations are managed agentless over OpenSSH Server | Accepted | 2026-11-07 | — |
| [0022](0022-windows-node.md) | Windows workstations can join with a per-user `fleetd` (supersedes 0021 decision 1) | Accepted | 2026-12-26 | — |

FM-S02 (authenticated authorization engine) is only partly scoped: [ADR 0011](0011-delegated-lab-credentials.md) proposes the delegated Lab credential slice. The trusted-LAN release needs the authorization port and explicit `anonymous-lan-admin` policy, but an embedded policy engine is deferred until authenticated deployment. The rest of FM-S02 (sessions, bootstrap, roles) is decided by [ADR 0020](0020-authenticated-deployment.md), accepted 2026-11-07.
