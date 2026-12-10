# Cowrie image facts

Facts about the pinned `cowrie/cowrie` image that the deployment and the analysis depend on. The image runs unchanged with bind-mounted config files: there is no Dockerfile and no derived image. Each fact was read from the image or from the Cowrie source at the same tag, not guessed.

## Tag and digest

- Image: `cowrie/cowrie:3.1.8`
- Digest (multi-platform index): `sha256:115ed9b682dce64a112d6185dcd64c94969599e5b63f13c3e85927a9b2f0292f`
- Platform images in that index:
  - `linux/amd64`: `sha256:dc9cb7de0d1e5a0678805008a97d7bc84d0cb85ddb6ed70eba34820ddebcaab4`
  - `linux/arm64`: `sha256:087cfd8a389d7ef0f199831646f9cfa6d630f3fdee6b1ddd68375b9b640f94e9`
- Source: GitHub tag `v3.1.8` of `cowrie/cowrie`, commit `183a3b1`. Docker Hub's `sha-183a3b1` tag has the same digest.
- Pushed to Docker Hub 2026-11-23. Checked and pulled 2026-11-23.
- Run it by digest (`cowrie/cowrie:3.1.8@sha256:115ed9b6…`); Docker selects the platform image for the host from the index.

These facts come from `docker create` + `docker export | tar -t` (file list), `docker image inspect` (config), and these files copied out of the stopped container: `cowrie-env/pyvenv.cfg`, `src/cowrie/data/etc/cowrie.cfg.dist`, `src/cowrie/data/etc/userdb.example`, `src/cowrie/core/config.py`, `src/cowrie/core/auth.py`. The container was never started.

Base image: `gcr.io/distroless/python3-debian13` (image label `org.opencontainers.image.base.name`). The working directory is `/cowrie/cowrie-git`, and every relative path below is relative to it.

## Python version and site-packages path

- Python `3.13.5` (`pyvenv.cfg`), the system interpreter `/usr/bin/python3.13`.
- Cowrie runs from a venv, `/cowrie/cowrie-env`, with `include-system-site-packages = false`.
- Site-packages: `/cowrie/cowrie-env/lib/python3.13/site-packages/`.
- Entrypoint: `/cowrie/cowrie-env/bin/python3`, command `twistd -n --umask=0022 --pidfile= --logger cowrie.python.logfile.stdoutLogger cowrie`.
- Env sets `PYTHONPATH=/cowrie/cowrie-git/src`.

## Cowrie package path

- `/cowrie/cowrie-git/src/cowrie/` (on `PYTHONPATH`, not installed into site-packages).
- Output modules: `/cowrie/cowrie-git/src/cowrie/output/`. Only `jsonlog.py` is enabled.

## Config path

Cowrie reads, in order, and a later file wins per key (`src/cowrie/core/config.py`):

1. The bundled defaults `src/cowrie/data/etc/cowrie.cfg.dist` (always).
2. `/etc/cowrie/cowrie.cfg`
3. `etc/cowrie.cfg` → `/cowrie/cowrie-git/etc/cowrie.cfg`
4. `cowrie.cfg` → `/cowrie/cowrie-git/cowrie.cfg`

None of 2–4 exist in the image (`etc/` holds only a `.gitignore`), so the image runs on defaults.

The image declares `VOLUME /cowrie/cowrie-git/etc` and `VOLUME /cowrie/cowrie-git/var`. A file bind-mounted on a path inside those volumes is mounted on top of the volume, so `etc/cowrie.cfg` and `etc/userdb.txt` mounts work. `tests/smoke/test_local.py` proves it.

## State directory and config keys the deployment sets

From `src/cowrie/data/etc/cowrie.cfg.dist` and `src/cowrie/core/uuid.py`.

- `[honeypot] state_path = var/lib/cowrie` → `/cowrie/cowrie-git/var/lib/cowrie/`, inside the image's `VOLUME var`. It holds the SSH host keys (`[ssh] rsa_private_key = ${honeypot:state_path}/ssh_host_rsa_key`, and the matching `ecdsa_*` and `ed25519_*` keys, each with a `.pub`) and Cowrie's `uuid` file. Without a mount these live in an anonymous volume that `docker run --rm` deletes, so every restart would get new host keys; the deployment bind-mounts a host dir here.
- `[honeypot] download_path = ${honeypot:state_path}/downloads`: files fetched by `wget`/`curl` and uploaded over SFTP/SCP land here.
- `[honeypot] download_limit_size` exists (commented out in the dist, default `0` = no limit): files over this many bytes are not stored.
- `[honeypot] ttylog_min_free` exists (commented out in the dist, default `0`): TTY logging stops when the TTY log filesystem has less free space than this many bytes.
- `[ssh] forward_redirect = false` and `[ssh] forward_tunnel = false` are the defaults; `[ssh] forwarding = true`.

## Userdb path and default contents

- Path: `${honeypot:etc_path}/userdb.txt`, and `etc_path` defaults to `etc`, so `/cowrie/cowrie-git/etc/userdb.txt` (`src/cowrie/core/auth.py`). It is absent in the image.
- If it is absent, Cowrie loads the bundled `src/cowrie/data/etc/userdb.example` and logs "Could not read etc/userdb.txt, default database activated".
- Default contents (comments removed). Format `user:x:password`, `*` matches anything, a `!` prefix denies, `/…/i` is a regex:

```
root:x:!root
root:x:!123456
root:x:!/honeypot/i
root:x:*
tomcat:x:*
oracle:x:*
*:x:somepassword
*:x:*
```

The last line means any username with any password logs in.

## TTY log directory

`ttylog_path = ${honeypot:state_path}/tty`, `state_path = var/lib/cowrie` → `/cowrie/cowrie-git/var/lib/cowrie/tty/` (exists in the image, owned 999:999).

## JSON log path

`[output_jsonlog] logfile = ${honeypot:log_path}/cowrie.json`, `log_path = var/log/cowrie` → `/cowrie/cowrie-git/var/log/cowrie/cowrie.json` (directory exists, owned 999:999).

Rotation (`src/cowrie/output/jsonlog.py`, `src/cowrie/python/logfile.py` at `v3.1.8`):

- `[honeypot] logtype` defaults to `rotating` (`cowrie.cfg.dist`), so the JSON log is a Twisted daily log file: at the first write after midnight, `cowrie.json` is renamed to `cowrie.json.YYYY-MM-DD` and a new `cowrie.json` starts. `logtype = plain` appends to one file forever.
- Each event is serialised first and written in one `write()` call followed by `flush()`, so a rotation never splits an event across two files.
- A copy taken mid-write can still end in a partial line. A reader of `cowrie.json*` must skip an incomplete last line.

## Runtime user (uid:gid)

`999:999` (image `User`), named `cowrie:cowrie` (`COWRIE_USER`, `COWRIE_GROUP`). Everything under `/cowrie` is owned 999:999. Host directories mounted for logs must be writable by uid 999.

## Shell present (yes/no)

No. No `sh`, `bash`, `dash` or `busybox` anywhere in the file list (distroless base).

- No `pip` is installed (no `bin/pip`, no `site-packages/pip/`), only the stdlib `ensurepip` module.
- `docker exec … sh` is not possible. Debug with `docker logs` instead.

## boto3 present (yes/no)

No. No `boto3` or `botocore` file anywhere in the image. Nothing needs it: the host, not the container, copies logs to S3.

## Listening port

- SSH: `2222/tcp` (`[ssh] enabled = true`, `listen_endpoints = tcp:2222:interface=0.0.0.0` inside the container).
- Telnet: `2223/tcp` is exposed by the image, but `[telnet] enabled = false` by default. Leave it off (Telnet is a non-goal).
- `6415` on `127.0.0.1` inside the container is a further `listen_endpoints` default (`cowrie.cfg.dist` line 262), not published.

## TTY log record format

From `src/cowrie/core/ttylog.py` and its caller `src/cowrie/insults/insults.py` at tag `v3.1.8`.

- Header struct: `TTYSTRUCT = "<iLiiLL"`, 24 bytes (`struct.calcsize`), fields in order: `op, tty, length, direction, sec, usec`. The time is `sec + usec / 1_000_000`, Unix epoch.
- Op constants: `OP_OPEN, OP_CLOSE, OP_WRITE, OP_EXEC = 1, 2, 3, 4`.
- Direction constants: `TYPE_INPUT, TYPE_OUTPUT, TYPE_INTERACT = 1, 2, 3`.
- Only `OP_WRITE` records are followed by data: exactly `length` bytes after the header. `OP_OPEN` and `OP_CLOSE` have `length = 0` and no data. `tty` is always 0.
- Cowrie writes `TYPE_INPUT` for attacker keystrokes, `TYPE_OUTPUT` for the fake shell's output, and `TYPE_INTERACT` once at the start of an exec session (`ssh host cmd`) holding the command. The docstring of `ttylog_write` says "direction: 0 or 1", but the callers pass the constants above.
- File naming: during the session the file is `<ttylog_path>/<YYYYmmdd-HHMMSS>-<transportId>-<channelId><type>.log` (`type` is `i` interactive or `e` exec). On close, Cowrie renames it to `<ttylog_path>/<sha256>`, the SHA-256 of all non-output data.
- **Duplicates are deleted.** If a file with that hash already exists, the new log is removed, and the `cowrie.log.closed` event carries `duplicate: true` with the same `shasum`. Sessions with identical input therefore share one TTY file, and the file holds the timing of the first session only.
- A TTY log sync that runs mid-session can upload the temporary `…log` name before the rename. Analysis should use only files named by a `cowrie.log.closed` event's `shasum`.

## Event fields

Read from `cowrie.json` of a local run on 2026-12-03 (image above, default config, port published to `127.0.0.1` only), except where marked "from source".

Every event carries: `eventid`, `timestamp` (ISO 8601 UTC, microseconds, `Z`), `session` (12 hex chars), `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` (`ssh`), `sensor` (the container hostname), `uuid`, `message`. Only the fields each event adds are listed below.

| `eventid` | Added fields |
|---|---|
| `cowrie.session.connect` | none |
| `cowrie.client.version` | `version` (the client's SSH banner) |
| `cowrie.client.kex` | `hassh`, `hasshAlgorithms`, `kexAlgs`, `keyAlgs`, `encCS`, `macCS`, `compCS`, `langCS` |
| `cowrie.login.success` | `username`, `password` |
| `cowrie.login.failed` | `username`, `password` |
| `cowrie.client.size` | `width`, `height` |
| `cowrie.session.params` | `arch` |
| `cowrie.command.input` | `input` (one command line) |
| `cowrie.session.file_download` | `url`, `outfile`, `shasum`, `duplicate` (from source: `src/cowrie/core/download.py`) |
| `cowrie.session.file_download.failed` | `url` (from source, same file) |
| `cowrie.log.closed` | `ttylog` (relative path, `var/lib/cowrie/tty/<sha256>`), `shasum`, `size`, `duplicate`, `duration_ms` |
| `cowrie.session.closed` | `duration_ms` |

Facts the analysis depends on:

- **Duplicate TTY logs confirmed.** Two sessions that pasted the same command block got the same `shasum`. The second `cowrie.log.closed` had `duplicate: true`, and only one file exists in the TTY directory.
- **`src_ip` on a local run is the Docker bridge, `172.17.0.1`,** because a connection to a port published on `127.0.0.1` goes through Docker's userland proxy. Traffic from outside the host is DNAT-ed and keeps its real source address. On AWS, `src_ip` is the client's public IP (checked at the first deploy).
- **Cowrie's `wget` and `curl` really fetch the URL** (`src/cowrie/commands/wget.py`, `core/download.py`). With the AWS egress rules, every attempt ends in `cowrie.session.file_download.failed`. A local container has no egress block, so local test sessions must never run `wget` or `curl`: the request would leave from the home IP.
- `cowrie.client.kex` comes before login, so login-only sessions still have a `hassh`.
