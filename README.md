# TrapTrace

**Self-hosted Canary Tokens with explainable visit classification and independently verifiable evidence reports.**

[![CI](https://github.com/Epqarinu/TrapTrace/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Epqarinu/TrapTrace/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)

TrapTrace is a defensive cyber-deception application built with Python, Flask, and SQLite. It creates URL and DOCX canaries, classifies incoming requests, records events in per-token hash chains, and exports evidence reports that can be checked offline.

TrapTrace is **tamper-evident, not tamper-proof**. Its cryptographic checks help identify changes to recorded evidence when the relevant keys and external checkpoints remain trusted. They do not prove a visitor's identity or establish that an event was caused by a human.

## What it includes

- **Token management:** create, disable, and re-enable unique canary URLs.
- **DOCX decoys:** generate a benign Word document with an external 1x1 image relationship. A beacon records a remote image fetch. It does not prove that a person read the document.
- **NoiseLens:** classify requests as `Preview Bot`, `Claimed Preview Bot (Unverified)`, `Scanner`, `Browser`, or `Unknown`. Each result includes a reason, indicators, and a rule-based confidence score.
- **TraceProof:** record events in per-token SHA-256 hash chains stored in SQLite.
- **Evidence Report v2:** sign new reports and checkpoints with Ed25519. Investigators can verify them with a trusted public PEM key.
- **Legacy support:** verify existing Evidence Report v1 files signed with HMAC-SHA256.
- **Offline verification:** use `verify.py` to check report signatures, event chains, and supplied checkpoints without starting Flask or connecting to the database.
- **OpenTimestamps:** submit signed checkpoint commitments to public calendar servers and store the returned proof.
- **Telegram alerts:** deliver best-effort notifications through an SQLite outbox.
- **Evidence bundles:** export a ZIP containing the report, checkpoint, verifier, relevant verification code, and optional OpenTimestamps proof.

## Requirements

- Python 3.11 or newer
- Windows or Linux. macOS may work, but is not currently included in the CI matrix.
- A local filesystem for the SQLite database and signing keys
- Network access only for optional Telegram delivery and OpenTimestamps calendar operations

TrapTrace does not require Docker, PostgreSQL, Redis, Node.js, a paid API, or a hosted database.

## Quick start

The commands below create a new local instance. Do not copy a production `.env`, `instance/` directory, database, or private key into a public repository.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate an application secret and an administrator password hash:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass('Admin password: ')))"
```

Open `.env` and set the generated values:

```powershell
notepad .env
```

Set at least:

```dotenv
TRAPTRACE_SECRET_KEY=<random 64-character hex value>
TRAPTRACE_ADMIN_PASSWORD_HASH=<Werkzeug password hash>
TRAPTRACE_BIND=127.0.0.1
TRAPTRACE_COOKIE_SECURE=0
```

The `TRAPTRACE_SECRET_KEY` must contain at least 32 bytes and must not be a placeholder. Keep the password hash private as well.

Generate the Ed25519 signing pair:

```powershell
python keygen.py --key-id traptrace-ed25519-v2
```

The default key paths are:

- `instance/keys/traptrace-ed25519-private.pem`
- `instance/keys/traptrace-ed25519-public.pem`

Save the printed public-key fingerprint somewhere outside the server. The fingerprint in a report is metadata until it is compared with a fingerprint obtained through a trusted channel.

Start the application:

```powershell
python app.py
```

Open `http://127.0.0.1:5000` and sign in with the password used to create the hash.

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
python -c "from getpass import getpass; from werkzeug.security import generate_password_hash; print(generate_password_hash(getpass('Admin password: ')))"
```

Paste the generated values into `.env`, generate the key pair, and start the app:

```bash
python keygen.py --key-id traptrace-ed25519-v2
python app.py
```

## Configuration

`.env.example` lists all supported settings. Important settings include:

| Variable | Purpose |
|---|---|
| `TRAPTRACE_SECRET_KEY` | Flask session signing secret. Required. |
| `TRAPTRACE_ADMIN_PASSWORD_HASH` | Werkzeug password hash for the admin login. Required. |
| `TRAPTRACE_BIND` | Bind address. The default is `127.0.0.1`. |
| `TRAPTRACE_COOKIE_SECURE` | Set to `1` when the browser connects over HTTPS. |
| `TRAPTRACE_ALLOWED_HOSTS` | Comma-separated host names accepted by Flask. Use host names only. |
| `TRAPTRACE_PUBLIC_BASE_URL` | Public HTTPS origin used in DOCX beacon URLs. |
| `TRAPTRACE_ED25519_PRIVATE_KEY_PATH` | Server-side private signing key path. |
| `TRAPTRACE_ED25519_PUBLIC_KEY_PATH` | Public verification key path. |
| `TRAPTRACE_ED25519_KEY_ID` | Identifier stored in v2 signatures. |
| `TRAPTRACE_REPORT_HMAC_KEY` | Optional legacy v1 signing key. Leave empty for normal Ed25519 v2 use. |
| `TRAPTRACE_TELEGRAM_BOT_TOKEN` | Optional Telegram bot token. |
| `TRAPTRACE_TELEGRAM_CHAT_ID` | Optional Telegram destination. |
| `TRAPTRACE_OTS_COMMAND` | OpenTimestamps CLI executable. Defaults to `ots`. |

To create legacy HMAC v1 reports during a migration, generate a separate 32-byte random key and store its 64-character hexadecimal value in `TRAPTRACE_REPORT_HMAC_KEY`. Preserve the original key for as long as old v1 reports must remain verifiable. Do not use the Flask `SECRET_KEY` for HMAC reports.

## Using the main features

### NoiseLens

NoiseLens examines request headers and the socket peer address. It does not treat a User-Agent string as proof of provider identity.

- `Preview Bot` requires a known provider signature and a matching provider-specific CIDR configured by the operator.
- `Claimed Preview Bot (Unverified)` means the request claims to be a preview crawler but its source was not corroborated.
- `Scanner`, `Browser`, and `Unknown` are heuristic classifications.

The confidence score is a rule-strength score, not a statistical probability. See [docs/NOISELENS_TRUST.md](docs/NOISELENS_TRUST.md) before configuring provider CIDR ranges.

### Verify an Ed25519 report

Copy the report and the trusted public key to the verification workstation:

```powershell
python verify.py evidence-report.json --public-key traptrace-ed25519-public.pem
```

To compare the report with an independently preserved checkpoint:

```powershell
python verify.py evidence-report.json --public-key traptrace-ed25519-public.pem --checkpoint checkpoint.json
```

For key rotation, pass each trusted historical public key:

```powershell
python verify.py evidence-report.json --public-key old-public.pem --public-key current-public.pem
```

A public key included in an Evidence Bundle is supplied for convenience. It is not, by itself, a trust anchor. Compare its fingerprint with a fingerprint obtained independently.

### Verify a legacy HMAC report

```powershell
python verify.py legacy-report.json --key-file legacy-hmac.key
```

The HMAC key is a shared secret. Anyone who has it can create a valid HMAC as well as verify one. Do not place it in the report or bundle.

### OpenTimestamps

Open the Integrity page, select a token with a signed checkpoint, and submit the checkpoint to OpenTimestamps. The first result is normally `PENDING`. Use the upgrade action later to request a more complete proof.

The `.ots` file is tied to the exact checkpoint snapshot that was submitted. A Bitcoin attestation in the proof is not the same as independent verification of the Bitcoin block headers. For independent header verification, use the OpenTimestamps client with a trusted Bitcoin Core node and follow its documentation.

OpenTimestamps operations are optional. Public calendar availability and confirmation time depend on third-party services and the Bitcoin network. Calendar requests can reveal request timing and connection metadata even though the client commits to a hash rather than sending the raw checkpoint contents.

### Telegram

Set `TRAPTRACE_TELEGRAM_BOT_TOKEN` and `TRAPTRACE_TELEGRAM_CHAT_ID` in `.env`. Enable alerts in Settings. Telegram delivery is best effort. The application stores events independently of notification delivery.

### DOCX canaries

DOCX canaries contain an external image relationship. The document application may block, delay, cache, or prefetch the image. A request to the beacon proves that the image URL was fetched; it does not prove that a person opened or read the document.

For a hosted instance, set the public HTTPS origin and allow its host:

```dotenv
TRAPTRACE_PUBLIC_BASE_URL=https://traptrace.example.com
TRAPTRACE_ALLOWED_HOSTS=127.0.0.1,localhost,traptrace.example.com
TRAPTRACE_COOKIE_SECURE=1
```

`TRAPTRACE_ALLOWED_HOSTS` accepts host names, not full URLs. Do not include a scheme, path, query, or fragment.

## Reverse proxy and client IP handling

This release uses `request.remote_addr` as the peer address for process-local tracking limits and NoiseLens CIDR checks. It does not enable `ProxyFix` and does not trust `X-Forwarded-For` by default.

When the application is behind a reverse proxy, `request.remote_addr` is normally the proxy address. Visitors may therefore share the same rate-limit bucket, and provider CIDR checks may compare the proxy address instead of the original source. Do not solve this by trusting arbitrary forwarding headers. A future trusted-proxy configuration must use a fixed proxy chain, overwrite client-supplied forwarding headers, and set the exact trusted hop count.

For HTTPS deployments, set `TRAPTRACE_COOKIE_SECURE=1`. Keep the application bound to a loopback interface and expose it through a correctly configured reverse proxy and firewall. The in-process rate limiter is not distributed DDoS protection.

## Tests

Run the suite from the repository root:

```powershell
python -m pytest -q
```

The GitHub Actions workflow runs the same command on Windows and Ubuntu across the Python versions in its matrix. Use the Actions result for the exact commit being prepared for release. Do not publish a passing test count unless the workflow completed successfully.

## Security and limitations

- Hash chains are tamper-evident. A privileged attacker who controls the database, signing key, and all external checkpoints may rewrite local history.
- Ed25519 proves that a report was signed by the holder of the private key corresponding to the trusted public key. It does not prove event truth or visitor identity.
- HMAC v1 uses a shared secret and is retained for backward compatibility.
- OpenTimestamps can provide an external time bound for a committed checkpoint after an attestation is available. It does not prove the event time or content truth.
- NoiseLens results can be wrong. User-Agent and HTTP headers are attacker-controlled. Provider CIDR lists must be maintained by the operator.
- DOCX beacon requests can come from preview services and automated scanners.
- Rate limits are in-process and reset when the process restarts. They do not replace network-level controls.
- IP addresses and request metadata may be personal data. Set an appropriate lawful basis, notice, retention period, and access policy before collecting real visitor data.

Read [THREAT_MODEL.md](THREAT_MODEL.md) and [SECURITY.md](SECURITY.md) before deploying TrapTrace on a public network.

## Project files

- `app.py`: Flask application and routes
- `traceproof.py`: hash chains, report creation, and signature verification
- `verify.py`: offline report verifier
- `keygen.py`: Ed25519 key pair generator
- `noiselens.py`: visit classification
- `ots_integration.py`: OpenTimestamps client integration
- `telegram_alerts.py`: Telegram notification delivery
- `decoy_docx.py`: DOCX canary builder
- `tests/`: automated tests

## Contributing

Bug reports and focused pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Do not include real visitor data, secret keys, Telegram credentials, or production reports in issues or pull requests.

## License

TrapTrace is released under the MIT License. See [LICENSE](LICENSE). Third-party dependencies keep their own licenses. In particular, `opentimestamps-client` is distributed separately under LGPL-3.0-or-later.
