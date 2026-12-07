# REST API

Base: `/api/v1/`. Responses are JSON; normal collection pages contain 30 items. Session authentication requires a completed MFA session and CSRF on unsafe methods. API tokens are opaque bearer values (not JWT), tenant-bound, valid for one hour and only returned once.

Request a token with `POST /api/v1/auth/token/` JSON fields `email`, `password`, fresh TOTP/recovery `code`, and organization UUID `organization`. An already-consumed TOTP step is rejected. Send `Authorization: Bearer <your-token>` to subsequent requests; never put it in a URL. `GET /organizations/` lists the caller's active memberships. The active session organization is selected with the UI switcher; a token fixes its own organization.

| Resource/action | Purpose |
| --- | --- |
| assets/; assets/{id}/verify/, authorize/, revoke/ | Scoped inventory and permission lifecycle |
| scans/; scans/{id}/cancel/; scan-profiles/ | Queue/cancel approved assessments; view central policies |
| findings/; findings/{id}/transition/, accept_risk/ | Evidence lifecycle and time-bound risk acceptance |
| incidents/; incidents/{id}/transition/ | Incident creation and response stages |
| agents/; events/ | Normalized endpoint/event references |
| phishing/upload/; phishing/{id}/verdict/ | Multipart .eml input and analyst decision |
| awareness-campaigns/; {id}/approve/, launch/ | Scoped, approved awareness simulations |
| reports/; reports/{id}/download/?format=pdf | Snapshot evidence; pdf, csv or xlsx export |
| integrations/; {id}/health/, approve/ | Encrypted setup, live check, platform-only approval |
| compliance/; audit/; vulnerabilities/ | Evidence/reference reads |
| notifications/; notifications/{id}/read/ | Caller-scoped notices |
| users/; security-score/; schema/ | Tenant team, measured posture and OpenAPI |

Example scan JSON: `{"asset":"<asset UUID>","profile":"<profile UUID>","confirmed":false}`. Active work requires `confirmed:true`; this cannot bypass other gates. Asset authorization JSON uses `profiles` (list of permitted profile slugs, such as `passive`), `evidence`, `days`, and optional `enhanced`. Findings transition accepts a permitted status and the evidence fields defined in the serializer/service. Direct mass assignment of `organization`, authorization state or security score is rejected.

Use the generated `openapi.yaml` for response models and route enumeration. Custom action payload details are also defined in `backend/apps/api/views.py` and `backend/apps/api/serializers.py`; not every action has a bespoke request schema. Validation failures are 400, permission failures 403, out-of-scope objects 404, throttles 429. Do not retry scan creation blindly; first inspect existing jobs. Tokens/passwords must never be pasted into issue trackers.

Inbound webhook routes are `/hooks/{webhook UUID}/`, with timestamped HMAC headers and a nonce. Only supported normalized event types are accepted. Outbound webhooks and ticket creation are not implemented. Shared cache throttles are best-effort abuse controls; configure network limits as well for production.
