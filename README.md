Zero-Trust Actuation Guard

Data Loss Prevention (DLP) Layer

A Python-based security enforcement layer designed to inspect outbound HTTPS requests, detect sensitive information, apply security policies, and require human approval for selected high-risk actions.

Requirements: Python 3.10+ · Python standard library only

Quick Start

python3 -m unittest
python3 demo.py

- "python3 -m unittest" — Run automated tests.
- "python3 demo.py" — Try the interactive approval flow.

How It Works

submit()
   ↓
allowlist
   ↓
inspect
   ↓
classify
   ↓
policy
   ↓
ALLOW / BLOCK / REDACT / HOLD
   ↓
HOLD → Human decision
   ↓
execute()
   ↓
Re-inspection → Exact action validation → Single execution

Default Security Policy

Unlisted destinations are always blocked.

Classification| Examples| External| Internal
PUBLIC| No findings| Allow| Allow
INTERNAL| Private URLs, source code| Approval| Allow
CONFIDENTIAL| Email, phone, marked documents| Approval| Approval
RESTRICTED| Card, Aadhaar, PAN, bank account| Approval| Approval
CRITICAL| Keys, passwords, tokens, cookies| Block| Block

Credential Handling

CRITICAL data can be blocked or redacted, but never approved for transmission.

This is deliberate: agents should not directly hold API credentials. The guard injects credentials through "Destination.credential" when required.

Custom Detection Rules

Extend the inspector with custom detectors:

Inspector(extra=[
    RegexDetector(...),
    DocumentFingerprintDetector()
])

Required Deployment Architecture

Without these deployment controls, this package is NOT a security boundary.

- Run the guard in a separate process or container, under a different user from the agent.
- Expose only "submit()" and "execute()" to the agent.
- Never expose the console, credentials, policy configuration, or audit file to the agent.
- Deny the agent all direct network egress through firewall or network policies.
- Keep real credentials exclusively in the guard's environment.

The package does not currently include process isolation, an RPC layer, or an authenticated approval interface.

The approver's name is recorded but not authenticated.

Protected Integrations

Currently protected:

- HTTPS requests routed through Guard.
- File parts sent through "HttpsTransport".

Not protected without additional adapters or network controls:

- Direct sockets and SDKs
- Email and SMTP
- Browser automation
- Database drivers
- WebSockets and gRPC
- DNS and shell commands
- Clipboard operations
- Local file writes

Known Limitations

- Pattern-based detection can miss sensitive information. Undetected data is classified as PUBLIC and may be sent to allowlisted destinations.
- Names, addresses, and unmarked business information are not detected.
- Only single-layer Base64, URL, JSON, and Unicode transformations are decoded. Split secrets, custom encoding, and encryption can bypass detection.
- Binary files, PDFs, Office documents, images, and archives are blocked rather than parsed.
- False positives are possible. For example, 12-digit numbers may be classified as Aadhaar numbers.
- The audit log supports a single writer process. Edits are detected; truncation is detected only while the process runs. Ship the latest MAC off-host to detect truncation across restarts. Log rotation is not included.
- Review previews are held in memory and are lost after restart. Submit the action again if needed.
- "ApprovalStore.purge()" must be scheduled to remove old approval records.

Security Disclaimer

Passing automated tests does not prove that data cannot leak.

This project requires independent security review, deployment hardening, and integration-specific testing before production use.

It is not represented as a complete or production-certified security solution.

If a Secret May Have Been Exposed

1. Revoke and rotate the exposed credential at the provider first.
2. Review the guard's audit log.
3. Check the provider's usage and access logs.

License

Apache License 2.0.

See "LICENSE" for details.