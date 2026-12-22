# Changelog

This file records user-facing changes. It does not promise that every item has passed the full test suite on every supported platform. The GitHub Actions result for the exact commit is the source of truth for CI status.

## Unreleased

### Added

- Self-hosted Flask application with SQLite storage and a protected admin interface.
- URL canary tokens and authorized DOCX decoys with an external image beacon.
- NoiseLens request classification with reasons, indicators, and source-verification states.
- TraceProof per-token SHA-256 event chains.
- Ed25519-signed Evidence Report v2 and checkpoint formats.
- Legacy HMAC-SHA256 Evidence Report v1 verification.
- Offline verification through `verify.py`.
- Evidence Bundle export with public verification material and chain-of-custody information.
- Optional OpenTimestamps checkpoint anchoring and proof upgrades.
- Optional Telegram alerts with an SQLite outbox.
- GitHub Actions workflow for Windows and Ubuntu test runs.

### Changed

- Preview User-Agent claims are not treated as authenticated provider identity.
- Tracking rate limits are process-local and use the socket peer address.
- The README and security documentation describe the limits of signatures, hash chains, DOCX beacons, reverse-proxy deployments, and timestamp proofs.

### Compatibility

- Existing v1 HMAC reports remain supported by `verify.py`.
- New evidence exports use Ed25519 v2 when the Ed25519 private-key configuration is valid.

### Known limitations

- The current rate limiter is not distributed and does not provide DDoS protection.
- The application does not trust `X-Forwarded-For` by default. Behind a proxy, `request.remote_addr` identifies the proxy unless a trusted-proxy implementation is configured and tested.
- NoiseLens scores are heuristic and are not calibrated probabilities.
- A DOCX beacon indicates a remote image fetch, not proof that a human read the document.
- OpenTimestamps submissions can remain pending. The application does not independently validate Bitcoin block headers against a local Bitcoin Core node.
- A privileged attacker who controls the database, signing key, and all external checkpoints may rewrite local history.
