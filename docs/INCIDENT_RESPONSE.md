# Incident response runbook

For suspected unauthorized scan activity, enable the organization kill switch immediately; use the platform global switch if multiple tenants may be affected. Cancel relevant jobs and verify actual engine state. If cancellation cannot be confirmed, stop/isolate the engine through the operator console. Preserve job IDs, scope/grants, engine references and timestamps.

For account compromise, disable/revoke membership and sessions/tokens, reset credentials with verified identity, review MFA/recovery changes and audit activity. Do not send new secrets through a compromised channel. For suspected integration-key leakage, disable the integration, rotate the vendor credential and gateway signing material as appropriate, then approve/retest scope. Encryption-key rotation requires an explicit decrypt/re-encrypt migration; changing the environment key alone loses access to ciphertext.

Create an Incident, set severity/owner, and record evidence and timeline updates. Follow the permitted stages through containment, eradication/recovery and closure; closure requires rationale/evidence. Link findings/remediation tasks and require fresh verification before declaring fixed. Do not let AI output substitute for evidence or approval.

For malware/phishing, preserve private evidence hashes, prevent execution and investigate with approved tools. Disable campaign sending if the tenant domain, recipient list or SMTP account is compromised. A ClamAV outage means unknown analysis coverage, not a clean message. Keep quarantined content off public links.

For data exposure, restrict access, preserve minimal necessary evidence, identify affected tenants/data/time bounds and engage the organization's incident/legal contacts. Do not export sensitive raw data into public issue trackers or AI tools. Reporting duties depend on applicable agreements and law; this software does not determine them.

After containment, review root cause, update controls, replay relevant regression tests and complete a documented recovery/restore drill. Application audit records are not protected from a database administrator; preserve independent logs where incident evidentiary integrity requires it.
