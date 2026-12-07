# Windows setup

1. Install Python 3.12–3.14 and Node.js 22 or 24 LTS. Reopen the terminal afterward.
2. Extract the ZIP to a local folder, for example `D:\Projects\ShieldAI_NextJS`.
3. Double-click `setup_local.cmd`. Wait for `Setup complete`; do not ignore installation failures.
4. Double-click `start_local.cmd`. Open `http://localhost:3000`.
5. Use `admin@shield.test` and the generated `DEMO_PASSWORD` in the root `.env`. Complete MFA enrollment and save recovery codes.

Stop services with Ctrl+C in the start window. Start again with `start_local.cmd`; setup is only required initially or when dependencies change. Do not delete your database or `.env` to troubleshoot an existing installation.

The scripts use `npm.cmd`, so PowerShell's `npm.ps1` execution restriction is avoided. If the network intercepts HTTPS, use a trusted network or your organization's correct certificate configuration. Never disable certificate verification. Backend errors appear in the start window. The UI uses port 3000, backend 8000, gateway 8090, all bound to loopback for native testing.
