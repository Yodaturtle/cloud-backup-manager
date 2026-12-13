# Cloud Backup Manager

Self-hosted, file-based backup software for Linux servers – in the cloud,
in your own rack or at home. It backs up files and directories of any Linux
server over SSH and stores them in an encrypted, deduplicated repository
on the backup host. On top of that it has first-class support for Docker:
compose stacks, volumes and databases in containers are backed up
consistently, and stacks are followed when they change.

No agent listens on your servers, no port has to be opened besides SSH,
and no data passes through third-party services.

> **Developed with AI.** The code, the tests and this README were written by
> an AI assistant (Anthropic's Claude) from a written specification and
> reviewed and operated by the author. The project went through an
> AI-assisted security review before publication; it has not been audited
> by an independent security firm. Read the *Security model* section and
> decide whether that fits your environment.

**Handbook:** <https://yodaturtle.github.io/cloud-backup-manager-docs/> (also as PDF at each release)

## Features

- **Servers over SSH only** – password or key (OpenSSH or PuTTY `.ppk`),
  strict host-key verification, health checks (OS, architecture, Docker,
  sudo, clock drift). A changed host key blocks the server until it is
  confirmed again.
- **Minimal rights on the server** – a small, checksum-verified helper is
  installed from the UI (amd64 and arm64). The SSH user may only start the
  runner through one narrow sudo rule; everything else needs a
  time-limited privileged session whose password is held in memory only.
- **Backup jobs** – remote file browser, wizard with sources, exclusions,
  schedule or cron, retention, compression, change detection, bandwidth and
  CPU/IO priority, preview before saving.
- **File-based backups of any Linux server** – files and directories with
  exclusions, owners, permissions, ACLs, extended attributes and hard links;
  no Docker required on the server.
- **Consistent Docker backups** – discovers compose projects, containers
  and volumes; per stack: live, command before/after, stop containers or
  stop the whole project with guaranteed restart. A followed stack picks up
  new volumes, bind mounts and compose files automatically.
- **Databases** – dump templates for MariaDB/MySQL and PostgreSQL (in a
  container or on the host), SQLite and Docker image export; passwords are
  read on the target at run time and never stored centrally.
- **Repository** – incremental transfer with two-phase commit, encrypted
  transport, content-addressed storage with one complete manifest per
  restore point, optional encryption at rest per job, retention with
  pinning, verification on demand and periodically.
- **Restore** – whole job, sources, single files or whole compose stacks,
  to the original or another server, original paths or an alternate root,
  preview on the target, conflict policies, test restore with automatic
  cleanup; any selection also as a download (zip, tar.gz, tar.zst) with the
  original structure.
- **Operations** – e-mail notifications through SMTP, Microsoft 365 or a
  connected Microsoft account (simulation mode, mail log, persistent queue),
  backup reports per run with their own retention (HTML export, e-mail after
  runs and as daily or weekly summary), update of
  all remote helpers at once, audit log, job health with SLA, recovery bundle and recovery guide per
  job, master key rotation, privacy report of all stored data with
  configurable retention periods.
- **Accounts** – setup wizard, passkeys, passwords with recovery codes,
  roles administrator / operator / viewer, re-authentication for sensitive
  actions, sign-in throttling, optional sign-in log for fail2ban.
- **Single sign-on** – OpenID Connect (code flow with PKCE) with profiles
  for Keycloak, Microsoft Entra ID and generic providers; activation only
  after a connection check and test sign-in; permissions from groups or
  roles; directory synchronization with pre-created and orphaned accounts;
  back-, front-channel and RP-initiated logout; local emergency
  administrator and local sign-in always available at `/login?local=1`.
- German and English UI, light and dark theme.

## Requirements

- **Backup host:** Docker Engine with Compose v2 (amd64 or arm64) and enough
  disk space for the repository. HTTPS through a reverse proxy is required
  for passkeys and recommended in general.
- **Servers to back up:** Linux (amd64 or arm64) with OpenSSH and `sudo`;
  root access once for the helper installation. Docker is optional.

## Installation

The image is published for amd64 and arm64:
`ghcr.io/yodaturtle/cloud-backup-manager`.

```bash
mkdir cloud-backup-manager && cd cloud-backup-manager
curl -fsSLO https://raw.githubusercontent.com/yodaturtle/cloud-backup-manager/main/compose.example.yml
mv compose.example.yml compose.yml

# Master key: 32 random bytes. It encrypts every stored credential.
# Keep a copy outside the backup host.
mkdir -p secrets
head -c 32 /dev/urandom > secrets/app_master_key
chmod 0400 secrets/app_master_key
sudo chown 10001:10001 secrets/app_master_key   # user of the container

docker compose up -d
```

The application listens on `127.0.0.1:8080`. Put a reverse proxy with HTTPS
in front of it, or adjust the port binding in `compose.yml`. Do not make it
reachable from the internet before the setup wizard is completed.

To build the image from source instead, clone the repository and run
`docker compose up -d --build` with the `build:` section of
`compose.example.yml` enabled.

## First steps

1. Open the application. The setup wizard creates the first administrator,
   asks for the public address and time zone, checks storage and encryption
   and shows ten recovery codes once.
2. **Servers:** add a server, confirm its host key, test the connection.
3. Start a privileged session (sudo, su or root password) and install the
   helper.
4. **Backup:** create a job; the wizard leads through sources, schedule and
   retention.
5. **Settings → E-mail:** configure delivery, check the connection, then
   switch to *Live*. **Settings → Notifications** selects recipients and
   events.

## Configuration

Infrastructure values come from the environment; everything else is set in
the UI. Values from the environment lock the matching UI fields.

| Variable | Default | Meaning |
|---|---|---|
| `APP_LISTEN_ADDR` | `:8080` | Listen address |
| `APP_DATA_DIR` | `/data` | Database, repository, logs, cache |
| `APP_MASTER_KEY_FILE` | `/run/secrets/app_master_key` | Master key (32 raw bytes, hex or base64) |
| `APP_EXTERNAL_URL` | – | Public address, e.g. `https://backup.example.org` |
| `APP_TRUSTED_PROXIES` | – | CIDRs whose `X-Forwarded-For` is trusted |
| `APP_OUTBOUND_ALLOW` | – | Private addresses/CIDRs the identity provider and mail server may use (blocked by default) |
| `APP_TIMEZONE` | `UTC` | Default time zone |
| `APP_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` |
| `APP_AUTH_LOG_FILE` | – | Absolute path of an optional sign-in log for fail2ban |
| `APP_SSO_CLIENT_SECRET` | – | Client secret of the single sign-on binding (also as `…_FILE`); takes precedence over the stored one |
| `APP_MAIL_SMTP_PASSWORD` | – | SMTP password (also as `…_FILE`) |
| `APP_MAIL_APP_SECRET` | – | Client secret for Microsoft 365 (also as `…_FILE`) |
| `APP_MAIL_ACCOUNT_SECRET` | – | Client secret for a connected Microsoft account (also as `…_FILE`) |

`GET /health` and `GET /ready` are unauthenticated endpoints for health
checks and reverse proxies.

### Sign-in log for fail2ban

With `APP_AUTH_LOG_FILE=/data/logs/auth.log` every sign-in event is written
as one line (`auth_success`, `auth_failed`, `auth_throttled`,
`token_invalid`):

```text
2026-01-01T12:00:00+01:00 auth_failed ip=203.0.113.5 user="alice" method=password reason=invalid_credentials
```

Filter: `failregex = ^\S+ (auth_failed|auth_throttled|token_invalid) ip=<HOST> `

## Updating

```bash
docker compose pull && docker compose up -d
```

Database migrations run on start; a copy of the database is written first.
If the servers page reports outdated helpers, update them there (needs a
privileged session).

## Backup of the backup host

Keep three things in separate places: the master key, the recovery bundle
(*Settings → System*) and a copy of the repository volume. With these, a
new host can restore every job; the recovery guide of each job lists the
steps.

To rotate the master key:

```bash
docker compose stop cloud-backup-manager
head -c 32 /dev/urandom > app_master_key_new
chmod 0400 app_master_key_new && sudo chown 10001:10001 app_master_key_new
docker compose run --rm -v "$PWD/app_master_key_new:/run/secrets/app_master_key_new:ro" \
  cloud-backup-manager rotate-master-key --new-key-file /run/secrets/app_master_key_new
sudo mv secrets/app_master_key app_master_key_old       # destroy after a successful start
sudo mv app_master_key_new secrets/app_master_key
docker compose up -d
```

## Security model

- All remote access is SSH with strict host-key checking. Credentials are
  encrypted at rest with keys derived from the master key; privileged
  passwords are never stored.
- The SSH user needs no rights beyond the generated sudo rule for the
  runner. The runner accepts only fixed sub-commands and IDs; paths and
  commands live in root-owned job definitions that are installed in a
  privileged session and checked by hash on every run.
- Backup packages are encrypted on the server to the transport key of the
  installation, which is pinned in every job definition. A compromised SSH
  account cannot redirect backup data.
- Web sessions use `__Host-` cookies (HttpOnly, Secure, SameSite=Strict), a
  CSRF token per session, a strict Content Security Policy and role checks
  for every endpoint. Sensitive actions require re-authentication.
- Outgoing connections to the identity provider and mail server are
  refused for private and local addresses unless explicitly allowed.
- The container runs as an unprivileged user; the image contains the
  static binary, CA certificates and time zone data only.

Not covered: a compromised backup host (it holds the master key in
memory), a compromised administrator account, or a target server that
reads the data it backs up itself.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Development

```bash
cd web && npm ci && npm run build && cd ..
cp -r web/dist/. internal/webui/dist/
sh scripts/build-helpers.sh
go test ./...
head -c 32 /dev/urandom > /tmp/cbm.key
APP_DATA_DIR=/tmp/cbm-data APP_MASTER_KEY_FILE=/tmp/cbm.key \
  APP_DEV_INSECURE_COOKIES=true APP_LISTEN_ADDR=127.0.0.1:8080 go run ./cmd/cbm-server
```

Integration tests need a disposable container or VM with OpenSSH
(`tests/integration/setup-local-sshd.sh`), then
`CBM_IT_DIR=/tmp/cbm-it go test -tags integration ./tests/integration/`.
`tests/e2e/` drives the UI with Playwright; with a disposable Keycloak
(`CBM_KEYCLOAK_URL`) single sign-on is tested as well.

## License

Copyright (C) 2026 Nassi

GNU General Public License v3.0 or later – see [LICENSE](LICENSE).
Third-party components and their licenses: [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
