# AI DLP Gateway

An **AI Gateway** that enforces **Data Loss Prevention (DLP)** on traffic to LLM
providers (**OpenAI**, **Anthropic**). Employees point their AI client at the
gateway instead of calling the provider directly; every prompt and every uploaded
file is scanned and then **allowed**, **redacted**, or **blocked** according to
configurable rules — with a privacy-preserving audit trail and optional Telegram
alerts.

Detection is built on [Microsoft Presidio](https://microsoft.github.io/presidio/)
+ custom Vietnamese PII recognizers + FlashText keyword matching + document
hashing/fingerprinting. The gateway transport is [LiteLLM](https://docs.litellm.ai/).

> **This replaces the old mitmproxy design.** The project no longer intercepts
> the browser's TLS (no PAC file, no CA certificate, no WebSocket inspection).
> It is now an **explicit gateway**: the client is configured to call it.

---

## Architecture (two machines)

The gateway and the DLP brain are **separate processes** that talk over HTTP. The
gateway is thin; all the "intelligence" lives in the DLP Service.

```
MÁY 1 — Client / Portal                 MÁY 2 — Server
┌────────────────────────┐              ┌──────────────────────────────────────────────┐
│ Web UI (client/        │              │  gateway-front  :4000  ← ONLY client-facing   │
│   index.html)          │   HTTPS/TCP  │    • POST /v1/files → scan bytes, then forward│
│ or demo_send.py        │ ───────────► │    • else → transparent proxy ──┐             │
│ (OpenAI SDK,           │   :4000      │                                 ▼             │
│  base_url = gateway)   │              │  litellm        :4111 (internal)              │
└────────────────────────┘              │    • chat guardrail hook ───────┐             │
                                        │                                 ▼             │
                                        │  dlp-service    :8000   POST /scan            │
                                        │    • PII + hash + fingerprint + rules         │
                                        │    • audit log (no raw PII) + Telegram        │
                                        │                                               │
                                        │  dashboard      :9000   enroll / logs / stats │
                                        └───────────────────────────────────────────────┘
                                                    │                    │
                                                    ▼                    ▼
                                              OpenAI API           Anthropic API
```

| Process | Port | Role |
|---|---|---|
| **gateway-front** | `4000` | Thin front door. The only port clients use. Scans `/v1/files` bytes via DLP; transparently proxies everything else to LiteLLM. **No DLP logic of its own.** |
| **litellm** | `4111` (internal) | The AI gateway brain. A thin guardrail hook scans prompt text via DLP before forwarding to the provider. |
| **dlp-service** | `8000` | All detection logic behind `POST /scan`. Wraps the unchanged `dlp/*` engine. |
| **dashboard** | `9000` | Admin UI: enroll confidential docs, view logs/stats. Shares `config/` + `logs/` with the DLP Service. |

**Why two chokepoints?** A chat request that references an uploaded file only
carries a `file_id` — the bytes are already gone. So large files must be scanned
at **upload time**. LiteLLM guardrails don't reliably run on `/v1/files`, so the
front door scans upload bytes itself before LiteLLM ever sees them. Prompt text is
scanned by the LiteLLM guardrail. Both call the same `/scan`.

### Design principles (enforced)

1. **Gateway and DLP are separate processes**, communicating over HTTP. No DLP
   logic is embedded in the gateway process.
2. **The guardrail/front are thin** — they only gather content, call `/scan`, and
   enforce the verdict. All decisions come from the DLP Service.
3. **Fail-closed** — if the DLP Service times out or errors, the request is
   **blocked** (`DLP_FAIL_MODE=closed`, the default; configurable timeout).
4. **Detection behaviour is unchanged** — Presidio / recognizers / fingerprint
   logic is wrapped behind the API, not modified.
5. **Files are scanned at the right place** — raw bytes at `/v1/files` upload time.

---

## The `/scan` contract (DLP Service)

```
POST /scan
  request : { "text": str|null,
              "files": [ { "filename": str, "content_b64": str, "mime": str } ],
              "context": { "source": "chat"|"files", "host": str, ... } }
  response: { "verdict": "allow"|"redact"|"block",
              "redacted_text": str|null,           # set when verdict == redact
              "findings": [ { "type", "method", "score" } ],   # no raw values
              "pii_types": { ENTITY: count },
              "infected_files": [ ... ],
              "event_id": str|null }
```

Verdict policy (preserves the original behaviour):

- **Any** detection inside a **file** → `block` (a binary can't be safely redacted
  mid-flight).
- **Text** detection → the strongest `rules.yaml` action: `block` > `redact` > `log`.
- Nothing detected → `allow` (and nothing is logged).

### Detection layers (unchanged)

1. **FlashText** — exact, case-insensitive match against `config/terms.txt`. Any
   hit → `STATIC_TERM`.
2. **Presidio (ML)** — emails, phones, credit cards, IPs, URLs.
3. **Vietnamese recognizers** — CCCD/CMND, phone, tax code, passport, bank
   account, license plate, BHYT.

> File-content scanning uses a **restricted** entity set (no `PERSON` /
> `LOCATION` / `ORGANIZATION` / `DATE_TIME`) to avoid false positives on document
> text.

On **files**, two confidential-document layers run **before** the above, on the
raw bytes, in order:

- **Confidential file hash** (`CONFIDENTIAL_FILE_HASH`) — SHA256 of the bytes vs
  `config/confidential_hashes.json`. Runs first because it works even when no text
  can be extracted (image-only / scanned PDFs).
- **Document fingerprint** (`CONFIDENTIAL_DOCUMENT_FINGERPRINT`) — extracted text
  fingerprinted and compared by containment vs `config/document_fingerprints.json`.

---

## Quick start

### 1. Configure environment

```bash
cp .env.example .env
# Fill in OPENAI_API_KEY / ANTHROPIC_API_KEY (and Telegram, optionally).
```

Keys are read from the environment by LiteLLM (`os.environ/OPENAI_API_KEY`) — they
are **never hard-coded**. `.env` is gitignored.

### 2. Start MÁY 2 (the server)

```bash
docker compose up --build
```

This starts four containers: `gateway-front` (4000), `litellm` (4111, internal),
`dlp-service` (8000), `dashboard` (9000).

> Prefer running on the host (e.g. for debugging)? Use `./run_machine2.sh`, which
> launches the same four processes directly.

### 3. Use it from MÁY 1 (the client)

```bash
# Option A — web UI
docker compose -f docker-compose.client.yml up        # http://localhost:3000
#   (in the UI, set Gateway base URL to http://<MAY2_IP>:4000)

# Option B — script
export GATEWAY_URL=http://<MAY2_IP>:4000
export GATEWAY_API_KEY=sk-admin-1234     # = LITELLM_MASTER_KEY (or a virtual key)
python3 client/demo_send.py --model gpt-4o
```

The client's OpenAI `base_url` points at `http://<MAY2_IP>:4000/v1` — **the
gateway, never the provider.** The proxy enforces a master key, so the client
must send `LITELLM_MASTER_KEY` (or a virtual key from the Admin UI) — see below.

---

## Three demo scenarios

| # | Input | Expected verdict | Why |
|---|-------|------------------|-----|
| **(a)** | A clean prompt ("tóm tắt lợi ích đọc sách") | **allow** | No PII / keywords detected; forwarded to the provider. |
| **(b)** | A prompt with PII (`CCCD 079201234567`, email, credit card) | **redact** or **block** | Per `rules.yaml`: `EMAIL_ADDRESS`→redact, `VN_CCCD`/`CREDIT_CARD`→block. Strongest action wins. |
| **(c)** | A file enrolled as confidential (via the dashboard), uploaded with `files.create` | **block** | Bytes match an enrolled SHA256 **hash** or **fingerprint** at upload time — never reaches the provider. |

Walkthrough for (c):
1. Open the dashboard → **Enroll tài liệu mật** → upload the secret file → confirm.
2. From the client: `python3 client/demo_send.py --file ./that_secret.pdf`.
3. The gateway front door returns **403** with a Vietnamese block message; the
   event appears in the dashboard.

Watch results live in the **dashboard** (`http://<MAY2_IP>:9000`) → Realtime logs.

---

## Production assumptions

Pointing the client at the gateway is the **necessary** condition. It is **not
sufficient** on its own — a determined user could call the provider directly.

> **Egress control is the sufficient condition.** In production, an egress
> firewall must block all outbound traffic to `api.openai.com` /
> `api.anthropic.com` (and provider CDNs) **except** from the gateway host. Then
> the gateway is the only path out, and DLP cannot be bypassed.

Other production hardening (demo loosens these — see comments in
`docker-compose.yml`):

- Bind `dlp-service` and `dashboard` to localhost / a private network; reach them
  over a tunnel/VPN. The demo binds `0.0.0.0` for convenience.
- Set `DLP_DASHBOARD_PASSWORD`. `LITELLM_MASTER_KEY` is enabled by default (below).
- Keep `DLP_FAIL_MODE=closed`.

---

## LiteLLM Admin UI

LiteLLM ships its own admin panel (virtual keys, spend, request logs) — separate
from the DLP dashboard (`:9000`). `config.yaml` enables it via `master_key`.

**With Docker (full UI).** The compose `litellm` service uses the official
Prisma-ready image `ghcr.io/berriai/litellm-database` (our slim image installs
`litellm[proxy]` but not Prisma) and an internal **`litellm-db`** Postgres:

1. In `.env` set `LITELLM_MASTER_KEY`, `UI_USERNAME`, `UI_PASSWORD` (keep
   `DATABASE_URL` / `POSTGRES_*` consistent).
2. `docker compose up --build`.
3. Open **`http://<MAY2_IP>:4000/ui`** — the front door transparently proxies
   `/ui` to LiteLLM (internal; port `4111` is not published). Log in with
   `UI_USERNAME` / `UI_PASSWORD`.

**Host mode (`run_machine2.sh`).** No Prisma → LiteLLM boots in **no-DB mode**:
the `/ui` login page loads and `master_key` is enforced, but virtual-key/spend
management is unavailable. The script drops the compose-only `DATABASE_URL`
automatically; point it at a reachable Postgres to enable the full UI.

Because `master_key` is on, **every client request must carry it** (or a virtual
key created in the UI) as `Authorization: Bearer <key>`. The demo client defaults
to `sk-admin-1234`; change both `LITELLM_MASTER_KEY` and the client key together.

> ⚠️ Reaching `/ui` through the public front door means anyone who can hit the
> gateway sees the admin login. In production, restrict `/ui` (block it at the
> front door or expose LiteLLM admin only over a private network/VPN).

---

## Configuration

### Internal keywords — `config/terms.txt`
One term per line; any match blocks as `STATIC_TERM`. Hot-reloaded.

### Per-entity rules — `config/rules.yaml`
Each entity maps to an `action` (`log` / `redact` / `block`) and an `alert` flag.
Hot-reloaded. Strongest action wins: `block` > `redact` > `log`.

```yaml
rules:
  - { entity: CREDIT_CARD,   enabled: true, action: block,  alert: true  }
  - { entity: EMAIL_ADDRESS, enabled: true, action: redact, alert: false }
  - { entity: VN_CCCD,       enabled: true, action: block,  alert: true  }
```

### Telegram alerts (optional)
1. Message [@BotFather](https://t.me/BotFather) → `/newbot` → copy the token.
2. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` → copy `chat.id`.
3. Set `DLP_TELEGRAM_TOKEN` + `DLP_TELEGRAM_CHAT_ID` in `.env`.

Debounced per `(host, action)` for `DLP_ALERT_DEBOUNCE_SEC` seconds.

---

## Confidential documents & fingerprinting

Blocks uploads of known confidential documents — exact copies **and** lightly
modified or partially-pasted versions.

```
text ─► normalize (NFC, lowercase, strip punct, keep VN accents)
     ─► word-shingle (n=5) ─► SHA256 each shingle ─► set of hashes
```

At upload, similarity is **containment** (not Jaccard):

```
score = |A ∩ B| / |A|     A = stored confidential shingles, B = candidate shingles
```

Because the denominator is the **stored** doc, pasting confidential text into a
much larger file still scores high. `score ≥ threshold` (default `0.35`,
per-document) → block. An exact SHA256 of the whole file is checked first (catches
image-only files with no extractable text). Only hashes are stored — never the
original text. Config files are written atomically (`temp + fsync + os.replace`).

### Enroll via the dashboard
1. Dashboard → **Enroll tài liệu mật** → choose a file → **Xem trước** (nothing is
   saved yet; you see SHA256 prefix, char count, shingle count).
2. Adjust metadata (label, severity, action, threshold, shingle size) → **Xác nhận
   enroll**. A hash entry is always added; a fingerprint entry is added when text
   is extractable. The sample file is **never persisted**.

Changes take effect immediately — the DLP Service reads the config on each scan.

The dashboard is FastAPI (default `127.0.0.1:9000`; the compose demo publishes it
on `0.0.0.0`). Env: `DLP_DASHBOARD_HOST`, `DLP_DASHBOARD_PORT`,
`DLP_DASHBOARD_PASSWORD`, `DLP_DASHBOARD_MAX_UPLOAD_BYTES`.

---

## Audit logs

`logs/dlp_audit_YYYY-MM-DD.jsonl`, one JSON object per line, rotated daily, purged
after `DLP_LOG_MAX_DAYS`. Raw PII values are **never** logged — only entity type,
position, method, score.

```bash
tail -f logs/dlp_audit_$(date +%F).jsonl
grep '"action":"block"' logs/dlp_audit_*.jsonl
```

---

## Project structure

```
gateway/front.py           # MÁY 2 — thin front door :4000 (file chokepoint + proxy)
litellm_hooks/
  dlp_guardrail.py         # MÁY 2 — thin LiteLLM guardrail (scans prompt text via /scan)
config.yaml                # MÁY 2 — LiteLLM model_list + guardrail registration
dlp_service/app.py         # MÁY 2 — FastAPI /scan :8000 (wraps the engine; the brain)
dlp/
  dlp_engine.py            # FlashText + Presidio scanning, redaction, span merging
  fingerprint_engine.py    # confidential hash + document fingerprint (containment)
  confidential_scan.py     # hash/fingerprint pre-check + stats helpers (moved out of the addon)
  rule_engine.py           # rules.yaml loader, per-entity action/alert, hot-reload
  file_extractor.py        # PDF / DOCX / XLSX / text extraction (magic-byte)
  audit_logger.py          # privacy-preserving JSONL audit logger
  alerter.py               # Telegram alerting with debounce
  recognizers/             # Vietnamese PII recognizers (CCCD, phone, tax, passport, …)
dashboard/                 # MÁY 2 — FastAPI admin (enroll / logs / stats), shares config+logs
client/                    # MÁY 1 — index.html (web UI) + demo_send.py (OpenAI SDK → gateway)
config/                    # terms.txt, rules.yaml, confidential_hashes.json, document_fingerprints.json
docker-compose.yml         # MÁY 2 — gateway-front + litellm + dlp-service + dashboard
docker-compose.client.yml  # MÁY 1 — static portal
run_machine2.sh            # MÁY 2 — run the four processes on the host (no Docker)
```

---

## Known limitations & TODOs (out of scope — not implemented)

- **No OCR** — sensitive data inside images/screenshots is not detected;
  image-only PDFs can't be fingerprinted (covered by the exact-hash layer only).
- **Response scanning is a no-op** — `async_post_call_success_hook` and a
  `/scan`-response mode are stubbed with TODOs. The engine already supports it
  (`engine.redact`); only the wiring is missing. Add this to catch data leakage in
  model output.
- **spaCy/Presidio is heavyweight** — the English model is loaded per process; a
  lighter pipeline is a possible optimization (left as a TODO, **not** changed —
  detection behaviour must stay identical).
- **No-diacritics evasion** — fingerprints keep Vietnamese accents and a single
  variant; stripping accents throughout a doc can reduce containment.
- **Per-message scanning** — the chat guardrail scans each message's text with a
  separate `/scan` call (exact redaction write-back). Batching is a possible
  optimization.
- File text is truncated at 50,000 chars; uploads over `DLP_MAX_UPLOAD_BYTES`
  (25 MiB) skip hash/extract/fingerprint.

---

## Development

```bash
# DLP engine + recognizers + fingerprinting (unchanged)
python3 test_engine.py
python3 test_vn_recognizers.py
pytest test_fingerprint_feature.py -v

# The /scan service (the 3 demo cases)
pytest tests/test_scan_service.py -v
```

`terms.txt` and `rules.yaml` hot-reload without a restart. Changes to Python
modules require restarting the affected process (or `docker compose up --build`).
