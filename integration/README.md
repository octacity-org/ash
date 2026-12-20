# OpenSSH integration tests

Run from the repository root:

```sh
ASH_INTEGRATION=1 go test -race -v ./integration
```

The suite starts the locally installed `sshd` on an ephemeral loopback port, generates temporary client and host keys, and uses an isolated configuration, authorized-keys file, known-hosts file, and working directory. It runs as the current user and requires an OpenSSH daemon that can run under that user. It does not connect to configured ASH hosts or modify your SSH configuration. On macOS it falls back to `/usr/sbin/sshd` if `sshd` is absent from PATH.

Coverage includes commands, cwd and environment quoting, nonzero exit status, separate output streams, output limits, SFTP create/truncate/read/stat and read limits, sorted listing, single-level mkdir, rename, non-recursive removal, atomic replacement, recursive tree read/write with symlink skipping, timeout, cancellation, stalled SSH handshake, unknown host keys, incorrect identity, SSH agent authentication, and fallback from an unrecognized agent key to an explicit identity. It also builds ASH and uses the official MCP client over stdio to execute a command and write/read/stat a file through the same server.

Ordinary `go test ./...` skips the local daemon fixture unless `ASH_INTEGRATION=1` is set. Docker is not required; the development environment's Docker daemon was unavailable, so the fixture uses real local OpenSSH instead. Stalled SFTP subsystem negotiation is not separately simulated.

## Opt-in SFTP replacement test against a configured host

`TestFedoraSFTPReplacement` verifies `ash write --atomic` semantics on a real
OpenSSH server: creation of a unique remote test directory, an initial atomic
write, replacement of the existing file (which requires the
`posix-rename@openssh.com` extension), verification of the replaced content,
and the absence of leftover `.ash-tmp-` files. Remote paths are written as
`~/.cache/ash-integration-<random>/atomic.txt` and resolved by the remote
side, so the local operating system never influences them. The test directory
is created before the first write and everything is removed through SFTP
afterwards, even on failure.

```sh
ASH_SFTP_HOST=fedora ASH_CONFIG="$HOME/.config/ash/config.toml" \
  go test -v ./integration -run TestFedoraSFTPReplacement
```

The host must have `write = true` in the referenced config.

An explicitly configured identity must currently be a readable, unencrypted private key even when an agent is present. For encrypted keys, load the key into your SSH agent and omit `identity` from ASH configuration.

## Persistent shells

Persistent-shell integration uses a configured remote host with `exec = true`. `TestZellij` needs Zellij 0.44 or newer; `TestPersistentShellMCPReconnect` uses the host's configured backend (tmux unless `shell_backend = "zellij"`):

```sh
ASH_ZELLIJ_HOST=fedora ASH_ZELLIJ_CONFIG="$HOME/.config/ash/config.toml" \
  go test -race -v ./integration ./cmd/ash -run 'TestZellij|TestPersistentShellMCPReconnect'
```

The backend test verifies an isolated ASH shell, literal input/output, an adversarial cwd, reconnection, external termination, and cleanup. The MCP test disconnects one ASH subprocess and reconnects through another, verifies a retained shell variable, then checks output and idempotent closure. Each test uses its own random shell ID and cleans up its session. Neither test operates on personal tmux or Zellij sessions.
