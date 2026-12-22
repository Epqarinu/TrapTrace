# Why TrapTrace

## The problem it focuses on

Canary tokens are useful because they create a signal when a resource that should remain untouched is accessed. The event can indicate that a document, URL, credential-like value, or other decoy has been exposed or handled.

An alert alone is not the whole investigation. An operator may also need to understand what kind of request occurred, preserve the event history, and give another person a way to check an exported record without logging into the original server.

TrapTrace focuses on that workflow.

## What TrapTrace does

| Area | Implementation | Practical value |
|---|---|---|
| Canary generation | Unique URL tokens and DOCX decoys | Create controlled tripwires for authorized environments. |
| Visit classification | NoiseLens | Explain which request signals produced a classification. |
| Event integrity | TraceProof SHA-256 chains | Link events in sequence and expose changes when a trusted chain head or checkpoint is available. |
| Report signing | Ed25519 Evidence Report v2 | Allow verification with a public key without sharing the private signing key. |
| Legacy reports | HMAC Evidence Report v1 | Preserve compatibility with earlier exports. |
| External timestamp | OpenTimestamps checkpoint proof | Commit to a signed checkpoint and later obtain a time bound from Bitcoin attestation. |
| Offline review | `verify.py` and Evidence Bundle | Check a report away from the running application and its database. |

## Why this is not a claim that other tools are inferior

Projects such as [Thinkst Canarytokens](https://github.com/thinkst/canarytokens) already provide canary-token functionality and are worth evaluating. TrapTrace does not claim to be the first Canary Token platform, a drop-in replacement, or a better choice for every environment.

The design emphasis here is the combination of explainable request classification, per-token event chains, public-key-signed reports, offline verification, and optional external timestamping of checkpoints.

Compare current versions and deployment requirements before choosing a tool. If a different project better fits your required canary types, integrations, scale, or operating model, use that project.

## What the evidence does and does not establish

- An Ed25519 signature shows that the report was signed by the holder of the private key corresponding to the trusted public key.
- A public-key fingerprint must be obtained through a separate trusted channel. A public key included inside a bundle is not its own trust anchor.
- A hash chain can reveal changes relative to a retained chain head or checkpoint. It is not tamper-proof if an attacker controls the database and all trust anchors.
- HMAC v1 uses a shared secret. Anyone who has the secret can create valid HMAC values.
- An OpenTimestamps proof can establish that the committed checkpoint data existed no later than the time represented by a completed Bitcoin attestation. It does not prove the event time or the truth of the event.
- A DOCX beacon records an external image fetch. It does not prove that a person read the document.
- NoiseLens is heuristic. Its confidence value is not a probability and its classification is not proof of identity or intent.

## Intended use

TrapTrace is intended for internal defensive monitoring, security exercises, and research on systems the operator owns or is authorized to test. It is designed for operators who want to inspect and export evidence from a self-hosted instance.

It is not a substitute for a SIEM, endpoint detection platform, evidence acquisition suite, or a professionally managed incident-response process.
