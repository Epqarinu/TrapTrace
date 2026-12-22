# Threat Model

## Purpose

This document describes the security boundaries of TrapTrace. It is intended to help operators decide where the application can be used and which controls must be supplied by the deployment environment.

TrapTrace is a self-hosted Canary Token application. It is not a complete incident-response platform, a network firewall, or a forensic acquisition tool.

## Assets

| Asset | Why it matters |
|---|---|
| Ed25519 private signing key | Signs Evidence Report v2 and checkpoints. |
| Legacy HMAC key | Can create and verify legacy v1 reports. |
| Flask session secret and admin password hash | Protect admin access and sessions. |
| Token secrets and token hashes | Public beacon URLs trigger event recording. |
| SQLite database | Stores tokens, events, chain heads, settings, and notification state. |
| Evidence reports and checkpoints | Records exported for later verification. |
| Public-key fingerprints | Identify which public key an investigator should trust. |
| OpenTimestamps proofs | Provide an external timestamp commitment for a specific checkpoint. |
| Telegram credentials | Allow notification delivery to a configured destination. |
| Visitor metadata | May include IP-derived data, User-Agent, and Referer values. |

## Trust boundaries

1. **Public tracking endpoints:** `/t/<token>` and the DOCX pixel endpoint accept unauthenticated requests from the network.
2. **Admin interface:** login and administrative routes require an authenticated Flask session and CSRF protection for state-changing forms.
3. **Application host:** Python process, environment variables, SQLite files, and PEM keys rely on operating-system access controls.
4. **Reverse proxy:** a proxy may terminate TLS, but this release uses the socket peer address and does not trust forwarded headers by default.
5. **External notification service:** Telegram receives alert contents and connection metadata when alerts are enabled.
6. **OpenTimestamps calendars:** calendar operators receive timestamp commitments and request timing metadata. The client does not submit raw event rows as part of the commitment.
7. **Evidence reviewer:** an investigator must obtain the expected public-key fingerprint through a trusted channel before relying on the public key included with a bundle.

## Security controls

- Token values are generated with cryptographic randomness. The database stores token hashes rather than recoverable token values.
- Admin forms use CSRF tokens. Session cookies are configured with HttpOnly and SameSite settings. Secure cookies must be enabled when the browser uses HTTPS.
- SQL values are passed through parameterized queries.
- SQLite uses WAL mode and transactions for event and chain-head updates.
- Each sealed event includes sequence and hash-chain fields.
- Evidence Report v2 uses Ed25519. The verifier uses the public key and checks its fingerprint against the report metadata.
- Evidence Report v1 remains supported with HMAC-SHA256 for compatibility. HMAC is a shared-secret scheme.
- OpenTimestamps anchors are tied to the exact signed checkpoint snapshot and local proof files are checked against stored SHA-256 digests.
- NoiseLens treats headers and User-Agent strings as untrusted input. Provider-specific CIDR matching is optional and operator-maintained.
- Tracking endpoints have process-local per-client and per-token limits.

## Threats and residual risks

### Forged preview identity

An attacker can send a User-Agent string claiming to be a preview crawler. NoiseLens does not treat that claim as authenticated. A `Preview Bot` classification requires a configured provider CIDR match. A CIDR match is corroborating network data, not cryptographic authentication. Stale ranges may classify a legitimate crawler as unverified.

### Tracking floods

The in-process rate limiter reduces repeated requests from a peer address and token. It resets on process restart, is not shared across multiple application workers, and does not provide DDoS protection. When the app is behind a reverse proxy, `request.remote_addr` normally identifies the proxy. Visitors can share one limit bucket and provider CIDR matching may not work as expected. The current release does not enable `ProxyFix` or trust `X-Forwarded-For`.

### Database modification

The hash chain detects changes when a trusted chain head or an external checkpoint is retained. SQLite triggers are not a security boundary against an attacker with filesystem or database-owner access. A privileged attacker can replace the database and recompute local hashes if all trust anchors remain under that attacker's control.

### Signing-key compromise

A person who obtains the Ed25519 private key can sign new reports that verify under the corresponding public key. Protect the key with host permissions, encrypted backups, and restricted administrator access. Rotate a compromised key and distribute the new public-key fingerprint through a separate trusted channel. Preserve old public keys for historical reports.

### Public-key substitution

A public key embedded in a report or bundle is not self-authenticating. An attacker who can replace both the report and the included public key may create a self-consistent package. Investigators must compare the key fingerprint with an independently trusted value.

### HMAC v1 limitations

Anyone with the HMAC key can both verify and create valid HMAC reports. HMAC v1 is retained for backward compatibility. Use Ed25519 v2 for new reports where independent public-key verification is required.

### DOCX image fetching

The remote image may be fetched by an office application, preview service, security scanner, or automated crawler. Some applications block external relationships. A fetch event does not identify a human or prove that the document was read.

### OpenTimestamps and external services

A pending `.ots` proof means a calendar submission was made, not that a Bitcoin timestamp is complete. A Bitcoin attestation in a proof must be checked against trusted Bitcoin block headers for independent header verification. Calendar operators can observe request timing and network metadata. Their availability is outside TrapTrace's control.

### Host and deployment compromise

TrapTrace cannot protect secrets after an administrator, host, reverse proxy, file system, or operating system has been compromised. TLS, firewall policy, backups, disk encryption, patching, and service isolation are deployment responsibilities.

### Privacy and data handling

IP addresses and request metadata may be personal data. The default privacy mode masks IP information, but operators must review their legal obligations, provide appropriate notice, choose a retention policy, and restrict access to collected data.

## Deployment assumptions

- The application is initially bound to `127.0.0.1`.
- Public deployments terminate HTTPS at a reverse proxy and keep the application port inaccessible from untrusted networks.
- `TRAPTRACE_COOKIE_SECURE=1` is set for HTTPS access.
- The proxy trust chain is explicit. Arbitrary forwarding headers are not trusted.
- `.env`, `instance/`, SQLite databases, private PEM keys, HMAC secrets, and real evidence reports are not committed to Git.
- The operator maintains external backups of public-key fingerprints and important checkpoints.

## Non-goals

TrapTrace does not guarantee attribution, detect every scanner, stop malware, prevent unauthorized access to the host, preserve evidence after complete host compromise, provide distributed rate limiting, or guarantee the availability of external services.
