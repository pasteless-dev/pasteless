# Pasteless

Pasteless lets AI agents run commands in environments that they cannot
access directly. A person approves each command, or a rule that the
person set approves it. Every decision is recorded.

See [docs/design.md](docs/design.md) for the design and the protocol.

## Run as a service

The package has two user units. It enables none of them.

```
systemctl --user enable --now pasteless-relay
systemctl --user enable --now pasteless-runner@ID   # the key ID of the runner
```

`pasteless-relay` needs the first start of `pasteless`, which makes the keyring of
the user. On a server, run `loginctl enable-linger USER` so that the units run
with no login. Change the directory and the environment of a runner with
`systemctl --user edit pasteless-runner@ID`. Design 2.1 and 2.4 say more.

## Trademark

Pasteless is a trademark of Nifty Commands SAS (French application
5330356, pending). The name is not part of the license of the code.
