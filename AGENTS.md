# AGENTS.md: end-to-end setup guide for AI assistants

This file tells an AI coding or ops assistant how to install and verify `sage-gl` for a user who has never seen it. Follow the steps in order and run each **Verify** check before moving on. Read the Disclaimer in [README.md](README.md) and pass it on: the reports are not accounting advice and must be tied to Sage 50's own printed reports.

## Ground rules for the assistant

- **Never print, echo, log, paste or commit** the Google client secret, a password hash, TOTP secrets (`config/totp.json`), TLS private keys or anything inside the accounting data. When checking whether something leaked, count matches; never display them.
- **Never open the live Sage 50 company folder.** Only a copy, mounted read-only. Ask the user to close Sage 50 and copy the folder (or use a backup restore) first.
- Do not read customer, vendor, employee, payroll, bank or tax files. The app refuses them by design; do not bypass `sagegl.guard`.
- **Do not expose the app to the internet** (no port forwards, public tunnels or public DNS). LAN or VPN only.
- Accounting data is sensitive. Do not paste report contents into chat; report only counts and pass/fail.
- If a check fails twice for the same reason, stop and report it with redacted log lines instead of improvising.

## 1. Prerequisites

| Tool | Version | Check |
| --- | --- | --- |
| Docker with Compose v2 (or Python 3.9+ to run directly) | any recent | `docker compose version` / `python3 --version` |
| A copy of a Sage 50 (Peachtree) company folder | has `CHART.DAT`, `JRNLROW.DAT`, `JRNLHDR.DAT`, `GLRECOVER.DAT`, `COMPANY.DAT` and the `.DDF` files | `ls <folder>` |
| A Google Workspace OAuth client | redirect URI `https://<host>:30401/auth/callback` | Google Cloud console |
| A TLS certificate and key for the host | PEM files | `openssl x509 -in fullchain.pem -noout -subject -enddate` |

**Verify:** each check prints a version or file list.

## 2. Get the code and run the tests

```bash
git clone https://github.com/joshidell/sage-gl.git
cd sage-gl/app && python3 -m unittest discover -s tests -v && cd ..
```

**Verify:** `OK` (the real-copy tests show as skipped until `SAGE_TEST_DIR` is set).

## 3. Check the data copy (counts only)

```bash
cd app
SAGE_TEST_DIR=/path/to/COPY-of-company-folder python3 -m unittest discover -s tests -v 2>&1 | grep -E 'counts|entries|TB debits|OK|FAIL|ERROR'
```

**Verify:** `OK`, every journal entry balances, the trial balance ties (debits equal credits). If `test_files` fails, a required file is missing from the copy. If field decoding fails, your Sage version may name fields differently: add `config/mapping.json` (see `FIELDS` in `app/sagegl.py`) rather than editing code.

## 4. Configure

```bash
cp .env.example .env && chmod 600 .env
cp compose.example.yaml compose.yaml
mkdir -p data config/tls/main
cp -r /path/to/COPY-of-company-folder data/<short-folder-name>
cp fullchain.pem privkey.pem config/tls/main/ && chmod 600 config/tls/main/privkey.pem
```

Edit `.env` yourself or ask the user to paste values into the file (not into chat): `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `ALLOWED_HD`, `ALLOWED_EMAILS`, `PUBLIC_URLS`. Optional `config/companies.json` for friendly names (see README).

In a Compose file, a literal `$` in a value must be written `$$`.

**Verify:** `grep -c 'replace-me' .env` prints `0`; `ls -l .env config/tls/main/privkey.pem` shows mode `-rw-------`.

## 5. Start

```bash
docker compose up -d --build
docker compose ps
curl -ksS https://127.0.0.1:30401/health      # prints: ok
curl -sSI http://127.0.0.1:30400/ | head -1   # 308 redirect to HTTPS
docker compose logs --tail 20 sage-gl
```

**Verify:** `ok`, a 308 redirect, and a `SERVER_START` line in `config/auth.log`.

Without Docker: `cd app && DATA_DIR=../data CONFIG_DIR=../config PORT=30400 python3 server.py`.

## 6. First sign-in

Open `https://<host>:30401`, choose **Sign in with Google**, and use an allow-listed account. Pick a company, then open Trial Balance, Profit & Loss and Balance Sheet.

**Verify:** the Trial Balance total debits equal total credits, and the figures for one date match a trial balance printed from Sage 50 (ask the user for the printed total and compare; or run the `SAGE_EXPECT_TB` test).

## 7. Optional two-factor

Set `REQUIRE_TOTP=true` and restart. Each user is walked through a QR code at first sign-in. To reset one user, remove their entry from `config/totp.json` (or delete the file to reset everyone).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| "Google sign-in is not configured for this address" | The Host header is not in `PUBLIC_URLS`, or the Google redirect URI does not match exactly |
| "not allowed to use this app" | Email missing from `ALLOWED_EMAILS` or wrong `ALLOWED_HD`; check the `GOOGLE_DENIED` line in `config/auth.log` |
| No companies on the picker | A sub-folder of `data/` must contain `CHART.DAT` or `JRNLROW.DAT` |
| Page loads slowly the first time | Large books take about 20 seconds to decode; the result is cached until a file changes |
| Counts mismatch in the self-check | The copy was taken while Sage 50 was writing; take a fresh copy with Sage 50 closed |
| Container exits at start | `docker compose logs sage-gl`; usually a missing TLS file or a bad `$` in `.env` |

## Updating

Pull, re-run the tests (step 2), then `docker compose up -d --build`. Re-run step 6's tie-out after any update.
