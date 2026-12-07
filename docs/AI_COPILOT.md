# AI copilot

The copilot explains an existing tenant finding and a bounded question. It cannot scan, execute commands, change finding state or perform remediation. Deterministic code, not AI, computes risk. The response is advisory and references the supplied finding ID/CVE; additional invented CVE identifiers cause the response to be withheld.

Providers: OpenAI Responses API (`OPENAI_API_KEY`, explicit `OPENAI_MODEL`, `store:false`) or a separately deployed local Ollama `/api/chat` endpoint (`OLLAMA_BASE_URL`, explicit `OLLAMA_MODEL`). No model name is silently selected and no model binaries are included. Set the platform `AI_DATA_MODE`, then enable a compatible organization mode in Settings. Both gates must allow the request; missing keys/models produce an actionable configuration error.

The payload contains an allowlisted finding summary, risk factors and recommendation, with recursive redaction. It excludes raw email, attachments and raw log bodies. Prompt/evidence strings are treated as untrusted data and no tools are supplied. Metadata records provider, model, reference and status; raw prompts and answers are not stored as audit evidence. See AI_PRIVACY.md for limits.

API contract code is supplied, but neither a paid OpenAI request nor a local model run was executed for acceptance. Provider output quality, regional handling, retention terms, model choice, cost and operational rate limits need customer review before enabling it.
