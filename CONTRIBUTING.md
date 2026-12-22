# Contributing

Contributions are welcome. Keep changes focused, explain the reason for the change, and include tests for behavior that can be tested locally.

## Before opening an issue

- Search existing issues and discussions for the same problem.
- Include the operating system, Python version, and the commit or release being used.
- Use synthetic tokens and test data in reproduction steps.
- Remove IP addresses, token URLs, session cookies, bot tokens, signing keys, and database contents from logs.
- Report security vulnerabilities privately. Follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Development setup

Python 3.11 or newer is required. The application uses Flask and SQLite. OpenTimestamps and Telegram tests should use mocks and must not require public network access.

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

Set a random `TRAPTRACE_SECRET_KEY`, create an administrator password hash, and generate a local Ed25519 pair with:

```bash
python keygen.py --key-id local-development
```

Keep the local `.env` and `instance/` directory out of commits.

## Run tests

From the repository root:

```bash
python -m pytest -q
```

The test suite should not send real Telegram messages or submit real OpenTimestamps requests. Use mocks for network-dependent behavior. If a change needs a manual external-service test, document the steps and keep that test separate from the automated suite.

## Code changes

- Preserve compatibility with existing v1 HMAC reports and v2 Ed25519 reports unless a change explicitly documents a migration.
- Do not change the canonical event or checkpoint serialization without updating compatibility tests and documentation.
- Keep private keys, HMAC secrets, tokens, real databases, and real evidence reports out of the repository.
- Use parameterized SQL queries.
- Keep user-controlled text subject to normal template autoescaping.
- Do not trust User-Agent or forwarded headers as authenticated identity.
- Keep external service failures separate from event recording.
- Add or update tests for Windows and Linux behavior when changing subprocess or path handling.
- Update README or the relevant documentation when configuration, evidence format, or security behavior changes.

## Pull requests

A pull request should include:

1. A concise description of the problem and the change.
2. The tests added or updated.
3. The exact test command and result from the contributor's environment.
4. Any security, privacy, database migration, or compatibility impact.
5. Documentation changes where needed.

The GitHub Actions workflow must pass before a change is considered ready to merge. Maintainers may request a smaller patch or additional test coverage.
