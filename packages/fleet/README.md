# @frogbyte-io/fleet

Joins a Windows x64 machine to a Fleet controller. Run it in a normal (not
administrator) terminal, as the account your coding agents use:

```
npx @frogbyte-io/fleet join http://<controller>:<port>
```

It downloads the Fleet programs of one release, checks them against the
SHA-256 digests inside this package, and runs `fleetctl node install`: the
machine is registered, and a background program connects out to the controller
now and at every logon. No SSH server, firewall rule or elevation is needed.

- Run the same command again to update; the machine keeps its identity.
- `npx @frogbyte-io/fleet status` shows the connection.
- `npx @frogbyte-io/fleet uninstall` removes it.

The programs are not code signed yet. Smart App Control can block them.
