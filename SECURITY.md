# Security Policy

## Supported code

Security fixes are intended for the latest code on the default branch and the latest published release. Older releases may not receive fixes. Update to the latest release before reporting an issue that may already be fixed.

## Reporting a vulnerability

Do not publish an unpatched vulnerability in a public issue, discussion, pull request, or social post.

Use GitHub's private vulnerability reporting feature for this repository if it is enabled. If private reporting is unavailable, contact the repository maintainer privately through GitHub and ask for a secure reporting channel. Do not attach secrets, real visitor records, production databases, or private signing keys to a report.

Include the following where possible:

- A short description of the affected component and impact.
- The commit or release being tested.
- The operating system and Python version.
- Minimal reproduction steps using a local test instance or synthetic data.
- Relevant logs with tokens, IP addresses, session cookies, and credentials removed.
- A suggested fix, if you have one.

The maintainer will review reports on a best-effort basis. There is no guaranteed response or remediation SLA. Please allow time for investigation and a coordinated fix before public disclosure.

## Security scope

Examples of in-scope areas include:

- Admin authentication, session handling, and CSRF protection.
- Token generation, lookup, and public tracking endpoints.
- SQL queries, database transactions, and event-chain integrity.
- Ed25519 signing, HMAC v1 compatibility, and `verify.py`.
- Evidence Bundle construction and OpenTimestamps proof handling.
- File path validation, DOCX generation, and security-relevant response handling.
- Secret leakage in application code or repository workflows.

## Out of scope or dependent on external systems

- Compromise of a host, operating system, reverse proxy, or administrator account outside TrapTrace.
- Availability or security of Telegram, OpenTimestamps calendar operators, DNS providers, hosting providers, or Bitcoin infrastructure.
- A User-Agent or IP classification error where the input is spoofed or the provider's published address ranges have changed.
- A DOCX remote image fetch being blocked, cached, prefetched, or triggered by an automated service.
- DDoS resistance beyond the documented process-local rate limits.
- Reports that rely on a private key or trust anchor already compromised before the report was signed.

## Safe testing

Test only systems you own or are explicitly authorized to assess. Use synthetic tokens and test data. Do not use TrapTrace to collect data from people without appropriate authorization and privacy controls.
