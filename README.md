# Kaman — کمان

**An open-source stealth tunnel protocol, designed in Iran.**
Named after the bow of Arash, whose arrow crossed the border.

> ⚠️ **Experimental alpha (v0.2.0).** The protocol has not been
> independently audited and its stealth properties are not yet
> field-proven. Do not rely on it for safety-critical use yet.

## What is Kaman?

Kaman is a new VPN/tunnel protocol with its own design goals:

- **Fast**: UDP transport, ChaCha20-Poly1305, small overhead, MTU-aware.
- **Stealth**: no magic bytes, no fixed packet sizes, silent server
  (unauthenticated probes get no answer), randomised handshake and
  padding sizes, port 443 by default.
- **Own design**: handshake, framing, session and roaming behaviour are
  specified from scratch in [docs/PROTOCOL-fa.md](docs/PROTOCOL-fa.md).
  Cryptography uses only proven primitives (X25519, HKDF-SHA256,
  ChaCha20-Poly1305) — inventing ciphers is how protocols die.
- **Self-hosted**: one-command server install, management on the server
  itself with `kamanctl` (no web panel required), updater and
  uninstaller included.

Planned next (see spec): TLS cover transport with a real website
front, session survival across transport switches (UDP → TCP/CDN
without disconnecting), per-session polymorphic wire grammar,
Android app, optional web panel on the same server.

## Install on a Linux server

One line (downloads the prebuilt binary, or builds from source):

```bash
curl -fsSL https://raw.githubusercontent.com/NekoAnimeT/Kaman-Protcol/main/install.sh | sudo bash
```

Or from a release tarball:

```bash
tar -xzf kaman-v0.2.0.tar.gz
cd kaman-v0.2.0
sudo ./install.sh                 # suggests a free port + detects public IP
# options: --port 443 --host YOUR_IP --user NAME
```

Update later with the same one-liner, or `kamanctl update <tarball>`;
config, keys and users are preserved.

The installer prints a `kaman://` link for the first user. Keep it
secret — it contains the client private key.

Requirements: Linux with systemd, root, UDP port open (443 default),
`iptables` for NAT. Works on a small VPS (1 vCPU / 512 MB is plenty).

## Manage on the server (no web panel)

Type **`kaman`** on the server to open the panel menu (x-ui style):

```
╔══════════════════════════════════════════════╗
║  KAMAN v0.2.0  stealth tunnel protocol       ║
║  ● Service : active                          ║
║    Listen  : UDP 443                         ║
║    Users   : 1                               ║
╚══════════════════════════════════════════════╝
  1. Status details        7. Restart service
  2. Add user              8. Change port (with suggestions)
  3. List users            9. Backup config
  4. Show user link + QR  10. Update from release tarball
  5. Remove user          11. Uninstall
  6. Live logs             0. Exit
```

The installer checks TUN support, installs missing dependencies,
syncs the clock, suggests the best free UDP port (443 first, for
stealth) and detects the public IP — press Enter to accept.

Direct commands also work:

```bash
kamanctl status
kamanctl user add sara            # create user, print kaman:// link
kamanctl user list
kamanctl user link sara           # show the link again
kamanctl user remove sara
kamanctl logs                     # live logs
kamanctl restart
kamanctl update kaman-vX.Y.Z.tar.gz   # update, config/users/keys kept
kamanctl uninstall                # remove, config kept
kamanctl uninstall --purge        # remove everything including keys
```

## Test client (Linux)

```bash
sudo ./bin/kaman-linux-amd64 client --link 'kaman://...' --full-tunnel
# then in another terminal:
curl https://ifconfig.me
```

Android app is on the roadmap; the protocol core is written in Go so
it can be embedded (gomobile) or ported.

## Build from source

```bash
make build        # bin/kaman-linux-amd64 + bin/kaman-linux-arm64
make test
make dist         # dist/kaman-v0.2.0.tar.gz
```

## Layout

```
cmd/kaman/        protocol core, server, client, ctl (Go)
install.sh        installer + updater (--update)
uninstall.sh      uninstaller (--purge deletes keys/config)
scripts/          kamanctl wrapper, NAT rules
docs/             protocol specification (Persian)
```

## License

MIT — see [LICENSE](LICENSE).
