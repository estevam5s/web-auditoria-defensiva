// Conexão com o Postgres da VPS (database dedicado "seguranca").
const { Pool } = require('pg');

let pool = null;

function getPool() {
  if (pool) return pool;
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL não definido');
  pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 8_000,
  });
  pool.on('error', (err) => console.error('[db] erro no pool:', err.message));
  return pool;
}

const query = (text, params) => getPool().query(text, params);

const SCHEMA = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email            text NOT NULL UNIQUE CHECK (email = lower(email)),
  name             text NOT NULL DEFAULT '',
  password_hash    text NOT NULL,
  role             text NOT NULL DEFAULT 'user' CHECK (role IN ('admin','user')),
  active           boolean NOT NULL DEFAULT true,
  failed_attempts  integer NOT NULL DEFAULT 0,
  locked_until     timestamptz,
  last_login_at    timestamptz,
  last_login_ip    text,
  password_changed_at timestamptz NOT NULL DEFAULT now(),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
  id            text PRIMARY KEY,               -- sha256 do token do cookie
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip            text,
  user_agent    text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);

CREATE TABLE IF NOT EXISTS login_events (
  id          bigserial PRIMARY KEY,
  email       text,
  user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  ip          text,
  user_agent  text,
  success     boolean NOT NULL,
  reason      text,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS login_events_created_idx ON login_events(created_at DESC);

CREATE TABLE IF NOT EXISTS activity_log (
  id          bigserial PRIMARY KEY,
  user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
  action      text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
  ip          text,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS activity_log_created_idx ON activity_log(created_at DESC);

CREATE TABLE IF NOT EXISTS audits (
  audit_id     text PRIMARY KEY,
  user_id      uuid REFERENCES users(id) ON DELETE SET NULL,
  project_url  text NOT NULL,
  score        integer NOT NULL DEFAULT 0,
  grade        text,
  grade_label  text,
  total_checks integer NOT NULL DEFAULT 0,
  passed       integer NOT NULL DEFAULT 0,
  failed       integer NOT NULL DEFAULT 0,
  warnings     integer NOT NULL DEFAULT 0,
  duration     text,
  data         jsonb NOT NULL,
  ip           text,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audits_user_idx ON audits(user_id, created_at DESC);
`;

async function migrate() {
  await query(SCHEMA);
}

module.exports = { query, getPool, migrate };
