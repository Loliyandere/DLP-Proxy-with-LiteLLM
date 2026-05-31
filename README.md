# AI DLP Proxy

A man-in-the-middle proxy that enforces **Data Loss Prevention (DLP)** on traffic to **ChatGPT** and **Claude**. It inspects prompts and file uploads in real time, then **redacts**, **blocks**, or **logs** sensitive data according to configurable rules — with optional Telegram alerts.

Built on [mitmproxy](https://mitmproxy.org/) + [Microsoft Presidio](https://microsoft.github.io/presidio/), with custom Vietnamese PII recognizers and FlashText keyword matching for internal terms.

---

## What it does

- **Text prompts** — detects PII and internal keywords, then redacts / blocks / logs per rule.
- **File uploads** — extracts text from PDF / DOCX / XLSX / source files and scans the content. Blocks the upload if it contains internal terms or sensitive PII.
- **Confidential documents** — blocks uploads that match an enrolled confidential file by **exact SHA256 hash** or by **content fingerprint** (containment similarity), even when the file has been lightly edited or embedded into a larger document.
- **Audit trail** — every event is written to privacy-preserving JSON Lines logs (PII values are never stored).
- **Alerting** — sends a Telegram message when a configured entity is detected.
- **Admin dashboard** — a localhost FastAPI app to watch logs/stats and enroll confidential documents.

Supported providers: **ChatGPT** (`chatgpt.com`, `openai.com`) and **Claude** (`claude.ai`, `anthropic.com`). Other AI platforms are intentionally out of scope.

---

## How it works

Traffic is routed through the proxy via a PAC file. Each request is classified into one of three flows:

| Flow | Trigger | Action |
|------|---------|--------|
| **LUỒNG 0** | ChatGPT 2-step upload — pre-signed Azure CDN `PUT` (`*.oaiusercontent.com`) | The response hook registers the upload URL; the request hook scans the raw file bytes before they leave. |
| **LUỒNG 1** | Direct file-upload endpoint (Claude multipart, ChatGPT direct) | Extract text → scan (FlashText + Presidio) → block if sensitive. |
| **LUỒNG 2** | Text / JSON prompt (both providers) | Recursively scan prompt fields → redact / block / log per rule. |

### Detection layers

1. **FlashText** — exact, case-insensitive match against internal keywords in `config/terms.txt`. Any hit → `STATIC_TERM`.
2. **Presidio (ML)** — entity recognition for emails, phones, credit cards, IPs, URLs.
3. **Vietnamese recognizers** — custom patterns for CCCD/CMND, phone, tax code, passport, bank account, license plate, BHYT.

> File-content scanning uses a **restricted** entity set (no `PERSON` / `LOCATION` / `ORGANIZATION` / `DATE_TIME`) to avoid false positives on document text and Azure SAS-token timestamps.

On **file uploads** (LUỒNG 0 and LUỒNG 1), two confidential-document layers run **before** the layers above, on each file's raw bytes, in this order:

0a. **Confidential file hash** (`CONFIDENTIAL_FILE_HASH`) — SHA256 of the raw bytes is compared against `config/confidential_hashes.json`. This runs first because it works **even when no text can be extracted** (e.g. image-only / scanned PDFs).

0b. **Document fingerprint** (`CONFIDENTIAL_DOCUMENT_FINGERPRINT`) — the extracted text is fingerprinted and compared against `config/document_fingerprints.json` using containment similarity.

A match in either layer blocks the upload immediately (audit + alert); otherwise the file falls through to the FlashText / Presidio / VN content scan unchanged.

---

## Quick start

### 1. Configure environment

Copy the example below into `.env` and fill in your Telegram credentials (see [Telegram setup](#telegram-alerts)):

```ini
# DLP core
DLP_MODE=redact                 # log | redact | block (fallback when no rule matches)
DLP_LOG_DIR=logs
DLP_LOG_ROTATE=daily
DLP_LOG_MAX_DAYS=30
DLP_SERVICE_NAME=ai-dlp-proxy

# Presidio (ML)
DLP_PRESIDIO_ENABLED=true
DLP_PRESIDIO_THRESHOLD=0.60
DLP_PRESIDIO_LANGUAGE=en
DLP_SPACY_MODEL=en_core_web_sm
DLP_PRESIDIO_ENTITIES=EMAIL_ADDRESS,PHONE_NUMBER,CREDIT_CARD,IP_ADDRESS,URL,VN_CCCD,VN_PHONE,VN_TAX_CODE,VN_PASSPORT,VN_BANK_ACCOUNT,VN_LICENSE_PLATE,VN_BHYT

# Telegram alerts
DLP_TELEGRAM_TOKEN=your-bot-token
DLP_TELEGRAM_CHAT_ID=your-chat-id
DLP_ALERT_THRESHOLD=1
DLP_ALERT_DEBOUNCE_SEC=60
DLP_ALERT_MODE=all              # all | block_only
```

> `.env` is gitignored — never commit real tokens.

### 2. Start the services

```bash
docker compose up -d --build
```

This launches two containers:

| Service | Port | Purpose |
|---------|------|---------|
| `ai-dlp-proxy` | `8080` | The mitmproxy DLP proxy |
| `ai-dlp-pac`   | `8000` | Serves the PAC file |

### 3. Point the client through the proxy

Edit `pac/proxy.pac` so the `PROXY` line matches your host's LAN IP:

```javascript
var proxy = "PROXY 192.168.x.x:8080";
```

On the client machine, set the **automatic proxy configuration URL** to:

```
http://<proxy-host-ip>:8000/proxy.pac
```

Only ChatGPT / Claude / their CDN hosts are routed through the proxy; everything else goes `DIRECT`.

### 4. Install the mitmproxy CA certificate

On the client, visit **http://mitm.it** (while the proxy is active) and install the certificate for your OS/browser so HTTPS interception is trusted.

---

## Configuration

### Internal keywords — `config/terms.txt`

One term per line. Any match blocks the request as `STATIC_TERM`. Hot-reloaded on change.

```
Project Phoenix
super_secret_token
internal_api_gateway
database_password
```

### Per-entity rules — `config/rules.yaml`

Each entity maps to an `action` (`log` / `redact` / `block`) and whether it triggers a Telegram `alert`. Hot-reloaded on change.

```yaml
rules:
  - entity: CREDIT_CARD
    enabled: true
    action: block
    alert: true
  - entity: EMAIL_ADDRESS
    enabled: true
    action: redact
    alert: false
  # ...
```

When multiple entities are detected, the **strongest** action wins: `block` > `redact` > `log`.

### Telegram alerts

1. Message [@BotFather](https://t.me/BotFather) → `/newbot` → copy the bot token.
2. Send your bot a message, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` and copy `chat.id`.
3. Set `DLP_TELEGRAM_TOKEN` and `DLP_TELEGRAM_CHAT_ID` in `.env`.

Alerts are debounced per `(host, action)` for `DLP_ALERT_DEBOUNCE_SEC` seconds to prevent spam.

---

## Document fingerprinting & confidential files

This feature blocks uploads of known confidential documents — both exact copies and lightly modified or partially copied versions.

### How it works

For each enrolled confidential document, a **fingerprint** is built once and stored:

```
text  ──►  normalize  ──►  word-shingle (n=5)  ──►  SHA256 each shingle  ──►  set of hashes
```

1. **Normalize** — Unicode NFC, lowercase, strip punctuation, collapse whitespace. **Vietnamese diacritics are preserved** (no accent stripping).
2. **Shingle** — split into overlapping windows of *n* consecutive words (default `n=5`). Documents shorter than *n* words become a single shingle.
3. **Hash** — SHA256 each shingle. The fingerprint is the **set** of those hashes. Only hashes are stored — never the original text.

At upload time the candidate file is fingerprinted the same way, and similarity is measured by **containment** (not Jaccard):

```
score = |A ∩ B| / |A|        A = stored confidential shingles
                             B = uploaded candidate shingles
```

Containment answers *"how much of the confidential document appears in this upload?"*. Because the denominator is the **stored** document, pasting the confidential text into a much larger file still scores high. If `score ≥ threshold` (default `0.35`, per-document), the upload is blocked as `CONFIDENTIAL_DOCUMENT_FINGERPRINT`.

A separate **exact SHA256 hash** of the whole file (`CONFIDENTIAL_FILE_HASH`) is checked first, so identical files are caught even when no text can be extracted.

Both entities are configured in `config/rules.yaml` (enabled, `action: block`, `alert: true`) and stored in:

- `config/confidential_hashes.json` — `{ "files": [ {id, sha256, filename, label, severity, action, created_at} ] }`
- `config/document_fingerprints.json` — `{ "documents": [ {id, label, source_file, severity, action, threshold, shingle_size, fingerprints: {original: [...]}, created_at} ] }`

Both files are written **atomically** (temp file + `fsync` + `os.replace`), so a crash mid-write never corrupts them.

### Enrolling a confidential file (via the dashboard)

1. Open the dashboard (below) → **Enroll tài liệu mật**.
2. Choose a file and click **Xem trước** (Preview). The server returns the SHA256 prefix, extracted character count, and shingle count — **nothing is saved at this step**.
3. Adjust metadata (label, severity, action, containment threshold, shingle size) and click **Xác nhận enroll**.
4. The server recomputes the hash + fingerprint from the bytes and appends them to the two config files. A **hash** entry is always added (covers image-only files); a **fingerprint** entry is added when text can be extracted. The uploaded sample is **never persisted**.

Changes take effect immediately — the proxy reads the config files on each upload.

### Running the dashboard

The dashboard is a FastAPI app bound to **localhost only**.

```bash
# from the project root
pip install fastapi "uvicorn[standard]" python-multipart
python -m dashboard.app                 # serves http://127.0.0.1:9000
```

Environment variables:

| Var | Default | Purpose |
|-----|---------|---------|
| `DLP_DASHBOARD_HOST` | `127.0.0.1` | Bind address (keep on localhost) |
| `DLP_DASHBOARD_PORT` | `9000` | Port |
| `DLP_DASHBOARD_PASSWORD` | *(unset)* | If set, requires HTTP Basic auth (any username, this password) |
| `DLP_DASHBOARD_MAX_UPLOAD_BYTES` | `26214400` | Max preview/enroll upload size (25 MiB) |

Pages: **Overview** (stat cards), **Realtime logs** (polls every 2 s), **Enroll** (upload → preview → confirm), **Hash & Fingerprint** (list + delete). The API never returns raw document content — only metadata and hashes.

---

## Audit logs

Events are written to `logs/dlp_audit_YYYY-MM-DD.jsonl` (one JSON object per line), rotated daily and purged after `DLP_LOG_MAX_DAYS`. Original PII values are **never** logged — only entity type, position, method, and score.

```bash
# Tail today's events
tail -f logs/dlp_audit_$(date +%F).jsonl

# Show blocked uploads
grep '"action":"block"' logs/dlp_audit_*.jsonl
```

---

## Project structure

```
addons/dlp_addon.py        # mitmproxy addon — request/response/websocket hooks (the 3 flows)
dlp/
  dlp_engine.py            # FlashText + Presidio scanning, redaction, span merging
  fingerprint_engine.py    # confidential hash + document fingerprint (normalize/shingle/containment)
  rule_engine.py           # rules.yaml loader, per-entity action/alert, hot-reload
  file_extractor.py        # PDF / DOCX / XLSX / text extraction (magic-byte detection)
  audit_logger.py          # privacy-preserving JSONL audit logger
  alerter.py               # Telegram alerting with debounce
  recognizers/             # Vietnamese PII recognizers (CCCD, phone, tax, passport, …)
dashboard/
  app.py                   # FastAPI admin backend (localhost) — logs/stats/enroll
  static/                  # plain HTML + JS frontend (no framework)
config/
  terms.txt                # internal keywords (FlashText)
  rules.yaml               # per-entity DLP rules
  confidential_hashes.json # enrolled confidential file SHA256 hashes
  document_fingerprints.json # enrolled document fingerprints
pac/proxy.pac              # proxy auto-config (routes ChatGPT/Claude only)
docker-compose.yml         # proxy + PAC server
Dockerfile
```

---

## Known limitations

- **No OCR** — sensitive data inside images / screenshots is not detected. As a consequence, **image-only PDFs cannot be fingerprinted** (no extractable text); they are covered by the **exact hash** layer only. This will improve once OCR is added.
- **No-diacritics evasion is not covered** — fingerprints preserve Vietnamese accents and use a single variant, so stripping/altering diacritics throughout a document will reduce containment and can evade the fingerprint layer (the exact-hash layer still catches verbatim copies).
- **Containment threshold needs tuning per corpus** — the default `0.35` is a starting point. Too low → false positives on shared boilerplate; too high → misses partial copies. Tune `threshold` per document based on your real document set.
- **Base64-encoded file content** inside JSON prompts is not decoded before scanning.
- File text is **truncated at 50,000 characters** for scanning (this also bounds the fingerprint).
- Uploads larger than `DLP_MAX_UPLOAD_BYTES` (default 25 MiB) are skipped (allowed through) to protect proxy memory/latency.
- Detection language model is English (`en_core_web_sm`); `PERSON`/`LOCATION`/`ORG` are disabled to avoid false positives on Vietnamese text.

---

## Development

```bash
# Run the engine against a sample string
python test_engine.py

# Exercise the Vietnamese recognizers
python test_vn_recognizers.py

# Addon regression tests (file-upload paths)
python test_dlp_addon.py

# Fingerprinting + confidential-file feature (pytest)
pytest test_fingerprint_feature.py -v
```

Code and configuration (`terms.txt`, `rules.yaml`) hot-reload without a restart. Changes to the addon or Python modules require a rebuild:

```bash
docker compose up -d --build dlp-proxy
```
