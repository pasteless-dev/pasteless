# Pasteless

Pasteless lets AI agents run commands in environments that they cannot
access directly. A person approves each command, or a rule that the
person set approves it. Every decision is recorded.

## Run as a service

Pasteless has a relay and runners. The relay connects the programs of one machine.
A runner runs the commands that you approve. The package has one systemd user unit
for each of them. It enables none.

```
systemctl --user enable --now pasteless-relay
systemctl --user enable --now pasteless-runner@ID
```

- **Start `pasteless` once first.** It makes your keyring. The relay unit needs
  it.
- **The relay unit** keeps your keyring and your personal organization. It refuses
  the keyrings of other users and organizations. For them, run `pasteless relay`
  with `--allow-pin PIN` for each keyring, or with no list to keep all.
- **`ID` is the full key ID of the runner.** `pasteless` shows it in the list of
  the runners (key `w`).
- **On a server,** run `loginctl enable-linger USER`, so that the units run with
  no login.
- **To change the directory or the environment of a runner,** run
  `systemctl --user edit pasteless-runner@ID`.

## Trademark

Pasteless is a trademark of Nifty Commands SAS (French application
5330356, pending). The name is not part of the license of the code.
