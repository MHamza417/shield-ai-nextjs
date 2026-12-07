# Linux/macOS local preview

Install Python 3.12–3.14, Node.js 22 or 24 LTS, and a C compiler if a native Python wheel is unavailable. From the extracted project:

```sh
python3 scripts/local.py setup
python3 scripts/local.py start
```

Open `http://localhost:3000`. Use `admin@shield.test` and `DEMO_PASSWORD` from `.env`; enroll MFA on first login. Ctrl+C stops the local processes. Production uses containers and MySQL, not Django runserver or the local SQLite database.
