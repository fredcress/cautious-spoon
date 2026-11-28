# filigrane

A small self-hosted web app that keeps identity/KYC documents **encrypted at the application level** and hands
out **watermarked, flattened, optionally redacted** copies for a named recipient, with an encrypted log of
what went where.

- Upload passports, licences, payslips, statements and proofs of address (PDF, JPEG, PNG, HEIC).
- Generate one PDF for a recipient and purpose: every page is rasterised, redaction masks are burned in, a
  diagonal tiled watermark (`For Acme Lettings – Rental application – 28/11/2026 – #K7Q2`) covers the whole
  page, metadata is stripped and the file is streamed to the browser. Nothing in plaintext touches the disk.
- Each issuance gets a short ID printed in the watermark and an encrypted log entry with the SHA-256 of the
  file. You can upload a file later to check whether it is an unmodified copy you issued.
- One-off mode watermarks a file without storing it.
- **Quick watermark** (`/quick`, linked from the login page) does the same **without logging in**, for
  household members who won't remember a passphrase. It uses the built-in templates. The log entry is
  sealed so that only the chosen user can read it, and it appears in their log at their next unlock.

See [docs/DESIGN.md](docs/DESIGN.md) for the security model and the v2 roadmap.

---

## Deploy on TrueNAS SCALE with Dockge

The paths, IP and hostname below are the Thiboulabs ones; adjust them if they change.

### 1. Dataset for the data

Create the dataset `ssd/apps/filigrane` (mounted at `/mnt/ssd/apps/filigrane`), then in a TrueNAS shell:

```sh
chown 568:568 /mnt/ssd/apps/filigrane     # the "apps" user the container runs as
chmod 700 /mnt/ssd/apps/filigrane
```

Include it in the Kopia snapshot policy. It only ever holds ciphertext plus `users.json` (usernames, salts,
KDF parameters and wrapped keys), so the backups are safe to keep off-site. **To restore you need the
passphrase or recovery code.** Without them a backup is useless.

### 2. Stack

GitHub Actions publishes the image to `ghcr.io/fredcress/cautious-spoon` on every push to `main`, but only
once the tests pass. Tags are `:latest` and `:sha-<commit>`; pin a sha tag if you want to hold a version.

**One-time GHCR access.** New GHCR packages are private. Either make it public (GitHub → your profile →
Packages → cautious-spoon → Package settings → Change visibility), or log the NAS in once with a token
that has `read:packages`:

```sh
echo <token> | docker login ghcr.io -u fredcress --password-stdin
```

In Dockge click **+ Compose** and name the stack `filigrane`. Paste [`compose.yaml`](compose.yaml) and paste
[`.env.example`](.env.example) into the stack's **.env** editor, adjusting it as needed. Then click
**Deploy**.

| Setting | Value | Why |
|---|---|---|
| `ports` | `${BIND_IP}:${PORT}:8430` | Tailscale IP only. A bare `${PORT}:8430` would listen on every interface. |
| `user` | `${PUID}:${PGID}` (568) | non-root; must own the dataset |
| `read_only`, `cap_drop: [ALL]`, `no-new-privileges` | | hardened runtime |
| `tmpfs: /tmp` | 64 MB, noexec | the only writable place besides `/data` |
| `ulimits.core: 0` | | no core dumps holding decrypted pages |

> **Boot-order gotcha:** Docker cannot bind to `100.102.206.88` until Tailscale is up. If the container
> fails to start after a reboot with `cannot assign requested address`, restart the stack once Tailscale is
> running, or bind to `127.0.0.1:8430` instead if Caddy runs on the same host network.

### 3. Create users

User management is CLI-only, so nobody who reaches the web UI can create accounts:

```sh
docker exec -it filigrane python -m filigrane adduser fred
```

You'll be asked for a passphrase (12+ characters; 4–5 random words is ideal). A **recovery code** is printed
**once**: write it down and keep it offline. It is the only way back in if the passphrase is lost.

```sh
docker exec -it filigrane python -m filigrane users                     # list
docker exec -it filigrane python -m filigrane reset-passphrase fred     # uses the recovery code
```

Each user has their own vault. Users can't see each other's documents.

### 4. Caddy

```caddyfile
filigrane.thiboulabs.uk {
	# Not publicly reachable → get the certificate via DNS-01 (e.g. the Cloudflare module).
	tls {
		dns cloudflare {env.CF_API_TOKEN}
	}

	# Tailnet clients only, belt and braces.
	@outside not remote_ip 100.64.0.0/10 fd7a:115c:a1e0::/48
	respond @outside 403

	request_body {
		max_size 60MB
	}

	reverse_proxy 100.102.206.88:8430

	header {
		Strict-Transport-Security "max-age=31536000"
		-Server
	}
}
```

Point `filigrane.thiboulabs.uk` at `100.102.206.88` in DNS (or Tailscale split DNS). Session cookies are
`Secure`, so use the HTTPS name. Plain `http://100.102.206.88:8430` will not keep you logged in unless you
set `FILIGRANE_COOKIE_SECURE=false`.

To make the login rate limiter see real client IPs, set `FILIGRANE_FORWARDED_ALLOW_IPS` to the address
Caddy connects from (it shows up in `docker logs filigrane`). The per-username and global limits work
regardless.

### 5. Updating

In Dockge, open the **filigrane** stack and use **Update** (pull + redeploy). Restarting locks every vault, because keys live in
memory only.

---

## Configuration

| Variable | Default | |
|---|---|---|
| `FILIGRANE_DATA_DIR` | `/data` | |
| `FILIGRANE_IDLE_TIMEOUT` | `600` | seconds idle before the key is wiped |
| `FILIGRANE_MAX_SESSION_AGE` | `43200` | hard session cap (12 h) |
| `FILIGRANE_ARGON2_OPS` / `_MEM_MB` | `3` / `256` | Argon2id cost for **new** wraps |
| `FILIGRANE_MAX_UPLOAD_MB` | `50` | keep Caddy's `max_size` a bit higher |
| `FILIGRANE_MAX_PAGES` | `40` | per generation and per stored PDF |
| `FILIGRANE_FORWARDED_ALLOW_IPS` | `127.0.0.1` | trusted proxy addresses |
| `FILIGRANE_COOKIE_SECURE` | `true` | |
| `FILIGRANE_FONT` | DejaVu Sans Bold | TTF used for the watermark |
| `FILIGRANE_QUICK` | `true` | logged-out quick watermark page |

## Development

Dependencies are locked in `deps/requirements.txt` (pip-compiled with hashes from `deps/requirements.in`,
Python 3.13). The Docker image, CI and local tests all install from that one file with `--require-hashes`,
so production runs the exact versions the tests ran against. To upgrade, edit `requirements.in`, re-run
the `pip-compile` command at the top of the lock file, re-vendor the wheels and run the tests.

```sh
./deps/install-offline.sh && . deps/.venv/bin/activate   # from vendored wheels in deps/wheels
# or online, same lock:  pip install --require-hashes --only-binary=:all: --no-deps -r deps/requirements.txt
pytest
FILIGRANE_DATA_DIR=./data FILIGRANE_COOKIE_SECURE=false python -m filigrane adduser dev
FILIGRANE_DATA_DIR=./data FILIGRANE_COOKIE_SECURE=false python -m filigrane serve
```

The tests check that the watermark covers every region of every page; that outputs contain no text objects,
fonts, annotations or original image streams (exactly one JPEG per page); that PDF/XMP/EXIF metadata is gone;
that masks destroy the pixels underneath; that size targets are met; and that after a full upload → mask →
generate → one-off → log cycle, every file in the data dir is ciphertext with none of the content,
recipient, purpose or filenames recoverable.

PyMuPDF is AGPL-licensed. That's fine for private self-hosting, but keep it in mind if you ever distribute this.
