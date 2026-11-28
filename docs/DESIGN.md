# Design notes

## Security model

**Goal:** someone who obtains the data directory or a Kopia backup learns nothing about the documents. Outputs
handed to third parties are traceable and hard to repurpose.

### Keys

```
passphrase ──Argon2id(salt₁, 3 passes, 256 MiB)──► KEK₁ ─┐
                                                          ├─ wrap ─► vault key (random 256-bit) ─► every file
recovery code ─Argon2id(salt₂, …)───────────────────► KEK₂ ─┘
```

- **Envelope encryption.** A random vault key encrypts everything. The passphrase only *wraps* it, so changing
  the passphrase rewrites one small record instead of re-encrypting the vault, and a recovery code can wrap
  the same key.
- **XChaCha20-Poly1305** (libsodium AEAD, via PyNaCl) with random 192-bit nonces. Each ciphertext's associated
  data names its role (`index`, `log`, `settings`, `blob:<id>`, `wrap:<uid>`). Swapping or replaying files
  on disk fails authentication instead of silently confusing records.
- **What is not encrypted:** `users.json` (usernames, salts, KDF parameters, wrapped keys), file *sizes*, the
  *number* of stored documents, and modification times. Document IDs are random. Types, owners, dates,
  filenames and masks all live inside the encrypted index.

### In memory only

- After unlock, the vault key is held in a server-side session (random 256-bit token, `HttpOnly`, `Secure`,
  `SameSite=Strict` cookie). It is zeroed on lock, after 10 minutes idle (checked on each request and by a
  sweeper every 15 s), after 12 hours regardless, and on shutdown. The browser mirrors the idle timer and
  leaves the page, so documents don't stay on screen.
- Uploads are kept in RAM: Starlette's spool threshold is raised above the upload limit. Rendering uses
  PyMuPDF and Pillow on byte buffers, and outputs go straight into the response. `/tmp` is a size-capped
  tmpfs, and core dumps are disabled.
- **Limits, stated honestly:** Python can't guarantee that every transient copy of a key or page is wiped,
  because the garbage collector and `bytes` objects are out of reach. Zeroing covers the long-lived copy. If
  the TrueNAS host swaps, RAM pages could reach swap; SCALE ships without swap by default, so keep it that way
  or use encrypted swap. Anyone with root on the host while a vault is unlocked can read it, and no
  application design prevents that.

### Login

- One passphrase per user both authenticates and unlocks. There is no separate password hash to steal:
  successfully unwrapping the vault key *is* the check.
- Rate limits use exponential lockout per username (5 free attempts), per client IP (10) and globally (30),
  each over a 15-minute window, capped at 15 minutes. Unknown usernames pay the full Argon2 cost, so response
  timing doesn't reveal which usernames exist. At most 2 Argon2 derivations run at once, which bounds memory
  use under a login flood.
- CSRF is blocked by `SameSite=Strict`, a per-session token on every POST, and an `Origin` check. The CSP
  allows only `'self'`, with no inline scripts or styles.

### Quick watermark (no login)

`/quick` is one-off mode for people who don't want to unlock: it needs no vault key because nothing is
read from or written to a vault. It uses the built-in templates and defaults (saved settings are
encrypted), holds the upload in memory only, and returns the PDF.

The issuance is still logged. Each user has an X25519 key pair: the public key is in `users.json`, and
the secret key is encrypted under the vault key. A quick watermark seals its log entry to the chosen
user's public key (`crypto_box_seal`) in `vaults/<uid>/inbox/`. Neither the server nor a backup can read it
back. At the user's next unlock, or log view, the entries are opened and moved into `log.enc`. Quick IDs
are 5 characters (vault ones are 4) because the quick page can't see the log to avoid duplicates.

Trade-off: anyone who can reach the page (tailnet only) can add entries to a user's log. They show up with
a "quick" badge. Set `FILIGRANE_QUICK=false` to turn the page off.

### Outputs

- Every page is rendered to a bitmap. Masks become black pixels, then the watermark is alpha-composited into
  the same pixels, and the page is re-encoded as a single JPEG inside a fresh PDF. There are no text objects,
  fonts, vector paths, annotations, layers or original image streams to lift out.
- The watermark is tiled in staggered diagonal rows across the entire page, so it crosses any photo,
  signature or MRZ wherever it sits. Font size is in points, so it looks the same at any DPI.
- The PDF Info dictionary and XMP are removed, and JPEGs carry no EXIF, ICC profile or comments. Image inputs
  are EXIF-rotated before rendering.
- **What watermarking does not do:** a determined recipient can crop, paint over or re-photograph an image.
  The point is to make reuse visible and traceable (the #ID and log), and to give a recipient only what they
  need (masks, greyscale, low DPI).

## Data model

`index.enc` → `documents[]`:
`{id, type, label, owner, issue_date, expiry_date, filename, kind, size, pages, masks: {"<page>": [[x0,y0,x1,y1], …]}, created, updated}`,
with mask coordinates normalised to 0–1 so they don't depend on DPI.

`log.enc` → `entries[]`:
`{id, ts, recipient, recipient_key, purpose, issued, valid_until, text, documents[{id,label,type,owner,issue_date,expiry_date,masked} | {one_off, quick?, filename, sha256_in}], settings{…}, pages, bytes, jpeg_quality, effective_dpi, target_met, sha256, via?}`.

`settings.enc` → watermark and output defaults, templates `[{name, lang, text}]`, default template and purpose suggestions.

## v2: designed for, not built

- **Who holds my data**: group log entries by `recipient_key` (case-folded recipient). Each entry already
  records the documents, their types, dates, purpose and the date sent.
- **"Relationship ended" → UK GDPR Art. 17 letter**: render a letter (EN) from the grouped entries, listing
  each issuance ID, date, purpose and document type, and requesting erasure under Art. 17(1)(a)/(b) with a
  one-month response deadline (Art. 12(3)). Record a `closed` marker per `recipient_key` in a new encrypted
  `recipients.enc`.
- **Freshness warnings**: the library computes these from `type`, `issue_date` and `expiry_date`. IDs nearing
  expiry (e.g. 90 days); `bank_statement`, `payslip` and `proof_of_address` older than 3 months. Expired
  documents are already badged.
- **Phone-photo ingestion**: a pre-processing step before `Vault.add_document`: OpenCV contour detection,
  then a four-point perspective warp, then optional contrast clean-up, then preview and confirm. It stays in
  memory like everything else. It adds `opencv-python-headless` (around 50 MB).
- **Paperless-ngx import**: a server-side fetch with an API token, stored encrypted in `settings.enc`. Pick a
  document, download it into memory, then go through the same `count_pages` → `add_document` path.
- **ntfy on issuance**: one hook after `append_log` in `app.issue()`. Send only the ID and recipient (not the
  documents) to a self-hosted ntfy topic over the tailnet.
