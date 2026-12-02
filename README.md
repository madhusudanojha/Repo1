# Login page with SQLite

A small Node.js example with a username/password registration page, login, logout, and a SQLite `users` table. Passwords are stored as bcrypt hashes, not plaintext.

## Run locally

Requires Node.js 20 or newer (for the built-in `node:sqlite` module).

```sh
npm install
SESSION_SECRET="$(node -e 'console.log(require("node:crypto").randomBytes(32).toString("hex"))')" npm start
```

Open <http://localhost:3000>. Choose **Create account** to register; the account is inserted into `data/app.db`. Then log in with the same credentials.

The `users` table is initialized automatically with these columns: `id`, `username`, `password_hash`, and `created_at`.

## Before production use

This is a minimal example. `express-session`'s default in-memory session store is intended only for local development; replace it with a persistent session store for deployment. Serve over HTTPS, set `NODE_ENV=production`, and review the app's rate limits, CSRF protections, monitoring, and account-recovery requirements for your environment. Keep `SESSION_SECRET` private and do not commit it.
