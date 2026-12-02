const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { rateLimit } = require('express-rate-limit');

const app = express();
const port = Number(process.env.PORT) || 3000;
const sessionSecret = process.env.SESSION_SECRET;

if (!sessionSecret || sessionSecret.length < 32) {
  throw new Error('Set SESSION_SECRET to a random value of at least 32 characters.');
}

// Store user records in SQLite. Passwords are never stored in plaintext.
const dataDir = path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = require('node:sqlite');
const database = new db.DatabaseSync(path.join(dataDir, 'app.db'));
database.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )
`);

app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'repo1.sid',
  secret: sessionSecret,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 1000 * 60 * 60 * 8
  }
}));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again later.' }
});

function validateCredentials(body) {
  const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const password = typeof body.password === 'string' ? body.password : '';

  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
    return { error: 'Username must be 3–32 characters: letters, numbers, dot, underscore, or hyphen.' };
  }
  if (password.length < 8 || Buffer.byteLength(password, 'utf8') > 72) {
    return { error: 'Password must be at least 8 characters and no more than 72 bytes.' };
  }
  return { username, password };
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => error ? reject(error) : resolve());
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((error) => error ? reject(error) : resolve());
  });
}

app.post('/api/register', authLimiter, async (req, res, next) => {
  try {
    const credentials = validateCredentials(req.body ?? {});
    if (credentials.error) return res.status(400).json({ error: credentials.error });

    const passwordHash = await bcrypt.hash(credentials.password, 12);
    try {
      const result = database.prepare(
        'INSERT INTO users (username, password_hash) VALUES (?, ?)'
      ).run(credentials.username, passwordHash);
      res.status(201).json({ message: 'Account created. You can now log in.', userId: Number(result.lastInsertRowid) });
    } catch (error) {
      if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
        return res.status(409).json({ error: 'That username is already taken.' });
      }
      throw error;
    }
  } catch (error) {
    next(error);
  }
});

app.post('/api/login', authLimiter, async (req, res, next) => {
  try {
    const credentials = validateCredentials(req.body ?? {});
    if (credentials.error) return res.status(400).json({ error: credentials.error });

    const user = database.prepare(
      'SELECT id, username, password_hash FROM users WHERE username = ?'
    ).get(credentials.username);
    const passwordMatches = user
      ? await bcrypt.compare(credentials.password, user.password_hash)
      : false;

    if (!passwordMatches) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    // Regenerate the session on authentication to help prevent session fixation.
    await regenerateSession(req);
    req.session.userId = user.id;
    req.session.username = user.username;
    await saveSession(req);
    res.json({ message: 'Logged in successfully.', username: user.username });
  } catch (error) {
    next(error);
  }
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Not logged in.' });
  res.json({ username: req.session.username });
});

app.post('/api/logout', (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);
    res.clearCookie('repo1.sid', { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
    res.json({ message: 'Logged out.' });
  });
});

app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'An unexpected server error occurred.' });
});

app.listen(port, () => {
  console.log(`Login app running at http://localhost:${port}`);
});
