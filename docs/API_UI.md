# Next.js browser API

Browser screens request `GET /api/ui/<original-page-path>/`. The response contains `screen`, `title`, `data`, `shell`, `user`, `csrfToken`, and messages. Next.js renders typed React elements and never evaluates backend-supplied HTML. Explicit model field schemas in `backend/apps/dashboard/presentation.py` prevent secret serialization.

Mutations send multipart form data with `X-CSRFToken` and the session cookie. Authentication and authorization remain entirely on the backend. Browser API redirects are `{ "redirect": "/local/path/" }` JSON responses with session cookies preserved. Downloads retain their binary response and attachment headers. `/api/v1/` remains available for existing integrations.

List data has `items`, `total`, `page`, `pages` and `pageParam`. Large choice fields use permission-checked `/api/ui/options/?kind=...&q=...&page=...` lookups with 30 results per page. Existing endpoint routes and underlying service operations retain their permission checks and validation.

Deployment must keep all UI/API routes on the same origin. Cookies are HttpOnly/SameSite; production adds Secure. Never put integration credentials, MFA secrets, password hashes or bearer tokens in client-side storage.
