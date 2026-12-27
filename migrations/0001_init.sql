-- 0001_init.sql — portfolio contact + passkey admin schema (Stage 2 foundation)
-- Forward-only migration. Never edit after it has been applied anywhere.

CREATE TABLE messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  email TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
  topic TEXT NOT NULL CHECK (topic IN (
    'Full-stack development',
    'Web security',
    'Network security',
    'Web & network penetration testing',
    'Cybersecurity research',
    'Other'
  )),
  message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 4000),
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reviewed', 'replied', 'archived')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_messages_status_created ON messages(status, created_at DESC, id DESC);
CREATE INDEX idx_messages_created ON messages(created_at DESC, id DESC);

CREATE TABLE admin_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  -- Singleton guard for the single-admin design: the initial user row carries
  -- singleton_key='admin'; the UNIQUE constraint makes a second concurrent
  -- initial registration impossible. NULLs (never used by this app) don't collide.
  singleton_key TEXT UNIQUE CHECK (singleton_key IS NULL OR singleton_key = 'admin'),
  user_handle TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT 'Admin' CHECK (length(display_name) BETWEEN 1 AND 80),
  created_at INTEGER NOT NULL,
  disabled_at INTEGER
);

CREATE TABLE passkey_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES admin_users(id),
  credential_id TEXT NOT NULL UNIQUE,
  pubkey_x TEXT NOT NULL,
  pubkey_y TEXT NOT NULL,
  alg TEXT NOT NULL DEFAULT 'ES256' CHECK (alg = 'ES256'),
  sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
  backup_eligible INTEGER NOT NULL DEFAULT 0 CHECK (backup_eligible IN (0, 1)),
  backup_state INTEGER NOT NULL DEFAULT 0 CHECK (backup_state IN (0, 1)),
  label TEXT CHECK (label IS NULL OR length(label) BETWEEN 1 AND 80),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX idx_credentials_user ON passkey_credentials(user_id, revoked_at, created_at);

CREATE TABLE auth_challenges (
  challenge_hash TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN (
    'auth', 'auth_stepup', 'register_initial', 'register_add', 'register_recovery'
  )),
  user_id INTEGER REFERENCES admin_users(id),
  pending_user_handle TEXT,
  session_token_hash TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX idx_challenges_expires ON auth_challenges(expires_at);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('full', 'recovery')),
  user_id INTEGER NOT NULL REFERENCES admin_users(id),
  credential_id INTEGER REFERENCES passkey_credentials(id),
  csrf_hash TEXT NOT NULL,
  step_up_verified_at INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX idx_sessions_user ON sessions(user_id, revoked_at, expires_at);

CREATE TABLE recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES admin_users(id),
  code_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX idx_recovery_user ON recovery_codes(user_id, used_at, revoked_at);

CREATE TABLE rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL CHECK (count >= 0),
  expires_at INTEGER NOT NULL
);
CREATE INDEX idx_rate_limits_expires ON rate_limits(expires_at);

CREATE TABLE security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  user_id INTEGER REFERENCES admin_users(id),
  credential_id INTEGER REFERENCES passkey_credentials(id),
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_security_events_created ON security_events(created_at);
