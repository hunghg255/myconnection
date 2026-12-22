# Checks against real servers

`zig build test` needs nothing. `zig build e2e` needs servers: OpenSSH (one
per restricted algorithm) and vsftpd, in a throwaway container bound to
localhost. Its user and password exist only in there.

```sh
docker build -t myconnection-testserver tools/testserver
docker run -d --name myconn-test \
  -p 127.0.0.1:2222:22 -p 127.0.0.1:2121:21 -p 127.0.0.1:21100-21110:21100-21110 \
  -p 127.0.0.1:2301-2306:2301-2306 -p 127.0.0.1:2311-2313:2311-2313 \
  -p 127.0.0.1:2321-2324:2321-2324 -p 127.0.0.1:2331:2331 myconnection-testserver

zig build e2e -Doptimize=ReleaseSafe -- 127.0.0.1 "test pass!123"
```

What it checks: every cipher, MAC, key exchange and host key type against
OpenSSH; a wrong password and a refused host key; public key login with each kind of
key (Ed25519, ECDSA, RSA, with and without a passphrase), a key the server
lacks, and the password after it; with `SSH_AUTH_SOCK` set, login with each key
of that agent (load `src/ssh/testkeys` k_ed, k_ec, k_rsa and k_ec384 with
`ssh-add`; the last one the server lacks); a shell with a PTY and a resize;
several shells on one connection, closing one, and the server's session limit;
checksums of large transfers both ways, with rekeys the server and the client
start; a remote forward that a direct-tcpip channel reaches, and that stops; a jump
host (2222 to 2311, `jump` after the password runs only that), and its closing; a server that goes silent; and whole directory trees over SFTP, SCP and
FTP, with Unicode names, cancels and refusals. Adding `denied` after the password
runs only the check of a folder this user can read just part of.

A SeaweedFS filer, from a `weed` binary of
[SeaweedFS's releases](https://github.com/seaweedfs/seaweedfs/releases), with its
data in a throwaway folder:

```sh
weed server -ip=127.0.0.1 -ip.bind=127.0.0.1 -dir=/tmp/sw -filer
zig build e2e -Doptimize=ReleaseSafe -- 127.0.0.1 - seaweed 8888
```

It runs the same tree checks as SFTP and FTP, then more than a page of the
filer's listing with `& ? # %` in names, and that the master's port (9333) isn't
taken for a filer. With a `security.toml` beside `weed` that sets
`[jwt.filer_signing] key = "…"`, pass that key after the port: requests without
a token, or with a wrong one, must be refused.

A server that goes silent mid-session takes a second terminal:

```sh
zig build e2e -Doptimize=ReleaseSafe -- 127.0.0.1 "test pass!123" stall
docker pause myconn-test     # once it says "connected"
docker unpause myconn-test   # afterwards
```

The app itself is driven offscreen, with no window shown; see
`--myzig-script` in myzig's [testing docs](../../myzig/docs/ui/testing.md):

```sh
zig-out/bin/myconnection --myzig-snapshot=shot.png --myzig-script="click:New Host;..."
```

These runs use a temporary data directory, and keep their passwords in the
credential store under `myconnection-test`, apart from your real hosts'. Delete
what a run saved with `cmdkey /delete:myconnection-test/host-1`.

The Bash tool on Windows mangles paths in `docker exec`; set
`MSYS_NO_PATHCONV=1`.
