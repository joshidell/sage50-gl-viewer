# sage50-gl-viewer

A small, **read-only** web viewer for the General Ledger of a **Sage 50 (Peachtree)** company, written in Python with the standard library only. It reads the Btrieve data files directly from a *copy* of the company folder and shows a Trial Balance, Profit & Loss, Balance Sheet, journal Detail and Chart of Accounts, with Excel (.xlsx) export, light/dark mode and a phone-friendly layout. It is meant for looking up old books after a company has moved to other software, with no Sage license seat and no ODBC driver.

## Why I built this

We switched accounting software and had about fifteen years of accounting data sitting in Sage 50 Quantum that we couldn't open anymore. I still needed to look things up in the old books, so I built this.

## Disclaimer

- This is not accounting, tax or legal advice. The reports are produced by reverse-engineered readers and may be wrong or incomplete. Always tie them to a report printed from Sage 50 before relying on them (the tests include a trial-balance tie-out for exactly this reason).
- It is provided "as is" under the MIT License, without warranty or liability of any kind.
- Not affiliated with, endorsed by or supported by Sage. "Sage 50" and "Peachtree" are trademarks of their owners.
- It only ever reads files from a folder you point it at. Point it at a **copy**, never at the live company folder that Sage 50 has open.

**Setting this up with an AI assistant?** Point it at [AGENTS.md](AGENTS.md): a step-by-step guide with prerequisites, exact commands, verification checks and troubleshooting.

## Features

- Trial Balance, Profit & Loss, Balance Sheet, account Detail drill-down and Chart of Accounts for any date range.
- Several companies from one folder: each sub-folder holding `CHART.DAT` / `JRNLROW.DAT` is a company; optional display names and notes through `config/companies.json`.
- `.xlsx` export without third-party libraries.
- Self-check: record counts decoded from the data files are compared with the counts stored in each file's header; every journal entry must balance.
- Privacy by allow-list: only `GLRECOVER.DAT`, `CHART.DAT`, `JRNLHDR.DAT`, `JRNLROW.DAT`, `COMPANY.DAT` and the `.DDF` dictionary files can be opened. Customer, vendor, employee, payroll, bank, tax and address files are refused by name (`sagegl.guard`).
- Sign-in with **Google (OIDC: code flow, state, nonce, PKCE)** limited to one Workspace domain and an email allow-list. Optional per-user TOTP two-factor (RFC 6238). Optional local password (off by default).
- HTTPS built in (SNI-selected certificates from `config/tls/<name>/`, re-read hourly), HSTS, `HttpOnly` + `Secure` cookies, CSRF tokens on every POST, lockouts and an audit log.
- A container hardened with `read_only`, `cap_drop: ALL` and `no-new-privileges`.

## Quick start

```bash
git clone https://github.com/joshidell/sage-gl.git
cd sage-gl
cp .env.example .env            # fill in Google client id/secret, allowed emails, URL
cp compose.example.yaml compose.yaml
mkdir -p data config/tls/main
cp -r /path/to/COPY-of-company-folder data/mycompany     # a copy, read-only for the app
# put fullchain.pem and privkey.pem in config/tls/main/
docker compose up -d --build
```

Open `https://<your-host>:30401`. Never expose it to the internet: keep it on a LAN or VPN.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `/data` | Folder whose sub-folders are Sage 50 company folders (copies) |
| `CONFIG_DIR` | `/config` | TLS certificates, `totp.json`, `auth.log`, `mapping.json`, `companies.json` |
| `PORT` / `TLS_PORT` | `30400` / `0` | HTTP and HTTPS listen ports (`TLS_PORT=0` disables HTTPS, development only) |
| `HTTP_MODE` | `redirect` (with TLS) | `redirect` sends HTTP to HTTPS, `off` closes it, `app` serves plain HTTP |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | empty | Google OAuth client. Sign-in is unavailable without them |
| `ALLOWED_HD` | `example.com` | Required Workspace domain (`hd` claim) |
| `ALLOWED_EMAILS` | empty | Comma-separated allow-list; nobody can sign in if empty |
| `PUBLIC_URLS` | empty | Comma-separated public base URLs; the OAuth redirect URI is chosen by Host header |
| `USER_NAMES` | `{}` | JSON map of email to a short display name |
| `REQUIRE_TOTP` | `false` | Require an authenticator code after sign-in |
| `LOCAL_PASSWORD_LOGIN`, `PASSWORD_HASH` | `false`, empty | Optional local login (`pbkdf2_sha256$iters$salt_hex$hash_hex`) |

`config/companies.json` (optional):

```json
{"display": {"acmeco": "Acme Co"}, "notes": {"acmeco": "Data ends 2023-12-31; later years are in other software."}}
```

`config/mapping.json` (optional) overrides which DDF field name is used for a logical field if your Sage version names them differently. See `FIELDS` in `app/sagegl.py`.

## Tests

```bash
cd app && python3 -m unittest discover -s tests -v
```

Synthetic tests (guard list, type decoding, xlsx) always run. To verify against real books, point `SAGE_TEST_DIR` at a **copy** of a company folder. Those checks print only counts and totals, never record contents. Optionally set `SAGE_EXPECT_TB=YYYY-MM-DD:total` to compare with a trial balance printed from Sage 50.

## Layout

| Path | What it is |
|---|---|
| `app/btrieve.py` | Btrieve page/record reader |
| `app/ddf.py` | DDF dictionary parser and field decoder |
| `app/sagegl.py` | GL model: chart, journal lines, trial balance, P&L, balance sheet, allow-list guard |
| `app/server.py` | HTTP/HTTPS server, pages, sessions, CSRF |
| `app/oidc.py`, `app/auth.py` | Google OIDC, TOTP, lockouts, audit log |
| `app/xlsx.py` | Minimal xlsx writer |
| `app/qrcodegen.py` | QR code generator for the 2FA setup page, by Project Nayuki (MIT) |

## Credits and licenses

This project is MIT licensed (see [LICENSE](LICENSE)). `app/qrcodegen.py` is the QR Code generator library by [Project Nayuki](https://www.nayuki.io/page/qr-code-generator-library), MIT licensed; its copyright and permission notice are kept in the file.
