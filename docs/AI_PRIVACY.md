# AI privacy modes

| Mode | Behavior |
| --- | --- |
| DISABLED | Default; no provider request |
| LOCAL_MODEL | Redacted allowlisted summary to configured local Ollama |
| REDACTED_EXTERNAL | Redacted summary sent only when platform also permits external AI |
| CUSTOMER_APPROVED_EXTERNAL | Explicit tenant approval plus platform permission; redaction still applies |

The application passes a bounded finding summary and question, not whole customer databases, email bodies or attachments. Recursive secret-key/email/IP patterns are redacted. Free-text titles, recommendations and questions may still contain identifiers that pattern matching misses; redaction is best-effort and is not a proof of anonymization. Inspect real tenant samples and contractual handling requirements before external use.

OpenAI requests set `store:false`; that parameter is not a claim about every provider-side retention or legal policy. Local models also require access controls and logging review. Keep model endpoints operator-controlled and avoid placing secrets in user questions. Metadata-only interaction logging does not preserve the generated answer as authoritative remediation evidence.

Both platform and organization gates can disable AI. A tenant setting cannot override a stricter platform gate. Disable external AI during a suspected data exposure and rotate credentials through the secret-management process.
