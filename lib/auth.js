// Autenticação por sessão (cookie HttpOnly) com usuários no Postgres da VPS.
// Não existe rota de cadastro: contas são criadas só pelo admin (painel ou scripts/create-admin.js).
const crypto = require('crypto');
const path = require('path');
const { query } = require('./db');

const COOKIE = 'sg_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;   // validade máxima: 12 h
const IDLE_TTL_MS = 2 * 60 * 60 * 1000;       // expira após 2 h sem uso
const MAX_FAILS = 5;                           // tentativas antes do bloqueio
const LOCK_MS = 15 * 60 * 1000;                // bloqueio de 15 min
const isProd = process.env.NODE_ENV === 'production';

// ─── Senhas: scrypt (N=2^15, r=8, p=1) ────────────────────────────
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16);
    crypto.scrypt(password, salt, 64, SCRYPT, (err, key) => {
      if (err) return reject(err);
      resolve(`scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`);
    });
  });
}

function verifyPassword(password, stored) {
  return new Promise((resolve) => {
    try {
      const [alg, N, r, p, saltB64, hashB64] = String(stored).split('$');
      if (alg !== 'scrypt') return resolve(false);
      const expected = Buffer.from(hashB64, 'base64');
      crypto.scrypt(password, Buffer.from(saltB64, 'base64'), expected.length,
        { N: +N, r: +r, p: +p, maxmem: SCRYPT.maxmem }, (err, key) => {
          if (err) return resolve(false);
          resolve(crypto.timingSafeEqual(key, expected));
        });
    } catch { resolve(false); }
  });
}

// Hash fixo para gastar o mesmo tempo quando o e-mail não existe (evita enumeração por tempo).
let DUMMY_HASH = null;
hashPassword(crypto.randomBytes(12).toString('hex')).then(h => { DUMMY_HASH = h; });

function passwordProblems(pw) {
  const p = [];
  if (typeof pw !== 'string' || pw.length < 10) p.push('mínimo de 10 caracteres');
  if (!/[a-z]/.test(pw || '')) p.push('uma letra minúscula');
  if (!/[A-Z]/.test(pw || '')) p.push('uma letra maiúscula');
  if (!/\d/.test(pw || '')) p.push('um número');
  if (!/[^A-Za-z0-9]/.test(pw || '')) p.push('um símbolo');
  if ((pw || '').length > 200) p.push('no máximo 200 caracteres');
  return p;
}

// ─── Helpers ──────────────────────────────────────────────────────
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const clientIp = (req) => req.ip || req.socket?.remoteAddress || 'unknown';
const normEmail = (e) => String(e || '').trim().toLowerCase();
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;

function parseCookies(header) {
  const out = {};
  (header || '').split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function setSessionCookie(res, token, maxAgeMs) {
  const attrs = [`${COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${Math.floor(maxAgeMs / 1000)}`];
  if (isProd) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}
const clearSessionCookie = (res) => setSessionCookie(res, '', 0);

async function logActivity(userId, action, detail, ip) {
  try {
    await query('INSERT INTO activity_log (user_id, action, detail, ip) VALUES ($1,$2,$3,$4)',
      [userId || null, action, JSON.stringify(detail || {}), ip || null]);
  } catch (e) { console.error('[auth] activity_log:', e.message); }
}

// Limite simples em memória por chave (IP / e-mail).
const buckets = new Map();
function allow(key, max, windowMs) {
  const now = Date.now();
  const b = buckets.get(key);
  if (!b || now > b.reset) { buckets.set(key, { c: 1, reset: now + windowMs }); return true; }
  if (b.c >= max) return false;
  b.c++; return true;
}
setInterval(() => { const n = Date.now(); for (const [k, b] of buckets) if (n > b.reset) buckets.delete(k); }, 60_000).unref();

// ─── Sessão ───────────────────────────────────────────────────────
async function loadSession(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (!token || token.length < 40) return null;
  const sid = sha256(token);
  const { rows } = await query(
    `SELECT s.id AS sid, s.last_seen_at, s.expires_at, u.id, u.email, u.name, u.role, u.active
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now()`, [sid]);
  const row = rows[0];
  if (!row || !row.active) return null;
  if (Date.now() - new Date(row.last_seen_at).getTime() > IDLE_TTL_MS) {
    await query('UPDATE sessions SET revoked_at = now() WHERE id = $1', [sid]);
    return null;
  }
  // Atualiza last_seen no máximo 1x por minuto.
  if (Date.now() - new Date(row.last_seen_at).getTime() > 60_000) {
    query('UPDATE sessions SET last_seen_at = now() WHERE id = $1', [sid]).catch(() => {});
  }
  return { sid, user: { id: row.id, email: row.email, name: row.name, role: row.role } };
}

// ─── Controle de acesso ───────────────────────────────────────────
// Tudo é privado, exceto a landing, o login, a Academia e os arquivos visuais do site.
const PUBLIC_EXACT = new Set([
  '/', '/index.html', '/login', '/login.html', '/learn', '/learn.html',
  '/styles.css', '/login.css', '/login.js', '/landing.js', '/manifest.json', '/sw.js', '/robots.txt', '/favicon.ico',
  '/logo.png', '/logo.svg', '/brand-logo.png',
  '/api/auth/login', '/api/auth/me', '/api/health', '/api/version',
]);

function isPublic(req) {
  return PUBLIC_EXACT.has(req.path);
}

function wantsHtml(req) {
  return req.method === 'GET' && !req.path.startsWith('/api/') && (req.headers.accept || '').includes('text/html');
}

// Bloqueia requisições de outras origens em métodos que alteram estado (defesa extra contra CSRF).
function sameOrigin(req) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
  const origin = req.headers.origin || req.headers.referer;
  if (!origin) return true; // clientes sem navegador (curl) não carregam o cookie SameSite=Strict de terceiros
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

function gate() {
  return async (req, res, next) => {
    if (!sameOrigin(req)) return res.status(403).json({ error: 'Origem não permitida' });
    try {
      req.session = await loadSession(req);
    } catch (e) {
      console.error('[auth] sessão:', e.message);
      req.session = null;
    }
    req.user = req.session?.user || null;
    if (req.user || isPublic(req)) return next();
    if (wantsHtml(req)) return res.redirect(302, '/login?next=' + encodeURIComponent(req.originalUrl));
    return res.status(401).json({ error: 'Sessão expirada. Faça login novamente.' });
  };
}

function requireAdmin(req, res, next) {
  if (req.user?.role === 'admin') return next();
  return res.status(403).json({ error: 'Acesso restrito ao administrador' });
}

// ─── Rotas ────────────────────────────────────────────────────────
function mount(rawApp, deps = {}) {
  // Encaminha erros de handlers async para o tratador de erros do Express.
  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
  const app = {};
  ['get', 'post', 'patch', 'delete', 'all'].forEach((m) => {
    app[m] = (p, ...fns) => rawApp[m](p, ...fns.map(wrap));
  });
  const pub = (f) => path.join(__dirname, '..', 'public', f);

  app.get('/login', (req, res) => {
    if (req.user) return res.redirect(302, '/painel');
    res.sendFile(pub('login.html'));
  });
  app.get('/painel', (req, res) => res.sendFile(pub('painel.html')));
  // Logado: a raiz leva direto ao painel (as páginas de ferramenta têm links "Voltar" para "/").
  app.get('/', (req, res, next) => (req.user ? res.redirect(302, '/painel') : next()));
  app.get('/painel.html', (req, res) => res.redirect(302, '/painel'));
  // Rotas antigas de cadastro/planos não existem mais.
  ['/dashboard.html', '/admin.html', '/precos.html', '/register', '/signup', '/cadastro'].forEach((p) =>
    app.all(p, (req, res) => res.redirect(302, req.user ? '/painel' : '/login')));

  // Login
  app.post('/api/auth/login', async (req, res) => {
    const ip = clientIp(req);
    const email = normEmail(req.body?.email);
    const password = req.body?.password;
    const ua = String(req.headers['user-agent'] || '').slice(0, 300);
    const fail = async (status, msg, reason, userId) => {
      await query('INSERT INTO login_events (email, user_id, ip, user_agent, success, reason) VALUES ($1,$2,$3,$4,false,$5)',
        [email.slice(0, 254) || null, userId || null, ip, ua, reason]).catch(() => {});
      return res.status(status).json({ error: msg });
    };

    if (!allow('login-ip:' + ip, 10, 60_000)) return fail(429, 'Muitas tentativas. Aguarde 1 minuto.', 'rate_limit_ip');
    if (!EMAIL_RE.test(email) || typeof password !== 'string' || !password || password.length > 200) {
      return fail(400, 'Informe e-mail e senha válidos.', 'invalid_input');
    }
    if (!allow('login-email:' + email, 20, 15 * 60_000)) return fail(429, 'Muitas tentativas para esta conta. Tente mais tarde.', 'rate_limit_email');

    const { rows } = await query('SELECT * FROM users WHERE email = $1', [email]);
    const user = rows[0];
    if (!user) {
      await verifyPassword(password, DUMMY_HASH || 'scrypt$1$1$1$AA$AA');
      return fail(401, 'E-mail ou senha incorretos.', 'unknown_email');
    }
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      const min = Math.ceil((new Date(user.locked_until) - Date.now()) / 60_000);
      return fail(423, `Conta bloqueada temporariamente por excesso de tentativas. Tente em ${min} min.`, 'locked', user.id);
    }
    const ok = await verifyPassword(password, user.password_hash);
    if (!ok) {
      const fails = user.failed_attempts + 1;
      const lock = fails >= MAX_FAILS;
      await query('UPDATE users SET failed_attempts = $2, locked_until = $3, updated_at = now() WHERE id = $1',
        [user.id, lock ? 0 : fails, lock ? new Date(Date.now() + LOCK_MS) : null]);
      if (lock) await logActivity(user.id, 'account.locked', { reason: 'too_many_failures' }, ip);
      return fail(401, lock ? 'Conta bloqueada por 15 minutos após várias tentativas.' : 'E-mail ou senha incorretos.', 'bad_password', user.id);
    }
    if (!user.active) return fail(403, 'Esta conta está desativada.', 'inactive', user.id);

    const token = crypto.randomBytes(32).toString('base64url');
    await query('INSERT INTO sessions (id, user_id, ip, user_agent, expires_at) VALUES ($1,$2,$3,$4,$5)',
      [sha256(token), user.id, ip, ua, new Date(Date.now() + SESSION_TTL_MS)]);
    await query('UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = now(), last_login_ip = $2, updated_at = now() WHERE id = $1', [user.id, ip]);
    await query('INSERT INTO login_events (email, user_id, ip, user_agent, success, reason) VALUES ($1,$2,$3,$4,true,$5)', [email, user.id, ip, ua, 'ok']);
    setSessionCookie(res, token, SESSION_TTL_MS);
    res.json({ ok: true, user: { email: user.email, name: user.name, role: user.role } });
  });

  app.post('/api/auth/logout', async (req, res) => {
    if (req.session) {
      await query('UPDATE sessions SET revoked_at = now() WHERE id = $1', [req.session.sid]);
      await logActivity(req.user.id, 'auth.logout', {}, clientIp(req));
    }
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  app.get('/api/auth/me', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'not_authenticated' });
    res.json({ user: req.user });
  });

  // Conta do próprio usuário
  app.post('/api/account/password', async (req, res) => {
    const { current, next: newPw } = req.body || {};
    if (!allow('pw:' + req.user.id, 5, 15 * 60_000)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde.' });
    const { rows } = await query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!rows[0] || !(await verifyPassword(String(current || ''), rows[0].password_hash))) {
      return res.status(400).json({ error: 'Senha atual incorreta.' });
    }
    const probs = passwordProblems(newPw);
    if (probs.length) return res.status(400).json({ error: 'A nova senha precisa ter: ' + probs.join(', ') + '.' });
    await query('UPDATE users SET password_hash = $2, password_changed_at = now(), updated_at = now() WHERE id = $1', [req.user.id, await hashPassword(newPw)]);
    // Encerra todas as outras sessões.
    await query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL', [req.user.id, req.session.sid]);
    await logActivity(req.user.id, 'account.password_changed', {}, clientIp(req));
    res.json({ ok: true });
  });

  app.patch('/api/account/profile', async (req, res) => {
    const name = String(req.body?.name || '').trim().slice(0, 120);
    await query('UPDATE users SET name = $2, updated_at = now() WHERE id = $1', [req.user.id, name]);
    res.json({ ok: true });
  });

  app.get('/api/account/sessions', async (req, res) => {
    const { rows } = await query(
      `SELECT id, ip, user_agent, created_at, last_seen_at, expires_at FROM sessions
        WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY last_seen_at DESC`, [req.user.id]);
    res.json({ sessions: rows.map((s) => ({ ...s, id: s.id.slice(0, 16), current: s.id === req.session.sid })) });
  });

  app.post('/api/account/sessions/revoke-others', async (req, res) => {
    const r = await query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL', [req.user.id, req.session.sid]);
    await logActivity(req.user.id, 'account.sessions_revoked', { count: r.rowCount }, clientIp(req));
    res.json({ ok: true, revoked: r.rowCount });
  });

  app.get('/api/account/logins', async (req, res) => {
    const { rows } = await query('SELECT ip, user_agent, success, reason, created_at FROM login_events WHERE user_id = $1 ORDER BY created_at DESC LIMIT 30', [req.user.id]);
    res.json({ events: rows });
  });

  // Estatísticas do painel (do usuário; admin vê tudo com ?scope=all)
  app.get('/api/panel/stats', async (req, res) => {
    const all = req.user.role === 'admin' && req.query.scope === 'all';
    const where = all ? '' : 'WHERE user_id = $1';
    const params = all ? [] : [req.user.id];
    const [agg, recent, grades] = await Promise.all([
      query(`SELECT count(*)::int AS total, coalesce(round(avg(score)),0)::int AS avg_score,
                    coalesce(sum(failed),0)::int AS failed, coalesce(sum(warnings),0)::int AS warnings,
                    count(*) FILTER (WHERE created_at > now() - interval '30 days')::int AS last30,
                    count(DISTINCT project_url)::int AS targets
               FROM audits ${where}`, params),
      query(`SELECT a.audit_id, a.project_url, a.score, a.grade, a.grade_label, a.total_checks, a.passed, a.failed,
                    a.warnings, a.duration, a.created_at, u.email AS user_email
               FROM audits a LEFT JOIN users u ON u.id = a.user_id ${all ? '' : 'WHERE a.user_id = $1'}
              ORDER BY a.created_at DESC LIMIT 100`, params),
      query(`SELECT coalesce(grade,'?') AS grade, count(*)::int AS n FROM audits ${where} GROUP BY 1 ORDER BY 1`, params),
    ]);
    res.json({ ...agg.rows[0], recent: recent.rows, grades: grades.rows });
  });

  app.delete('/api/panel/audits/:auditId', async (req, res) => {
    const admin = req.user.role === 'admin';
    const r = await query(`DELETE FROM audits WHERE audit_id = $1 ${admin ? '' : 'AND user_id = $2'}`,
      admin ? [req.params.auditId] : [req.params.auditId, req.user.id]);
    if (deps.forgetAudit) deps.forgetAudit(req.params.auditId);
    await logActivity(req.user.id, 'audit.deleted', { auditId: req.params.auditId }, clientIp(req));
    res.json({ ok: r.rowCount > 0 });
  });

  // ─── Admin ──────────────────────────────────────────────────────
  app.get('/api/admin/users', requireAdmin, async (req, res) => {
    const { rows } = await query(
      `SELECT u.id, u.email, u.name, u.role, u.active, u.failed_attempts, u.locked_until, u.last_login_at, u.last_login_ip, u.created_at,
              (SELECT count(*) FROM audits a WHERE a.user_id = u.id)::int AS audits,
              (SELECT count(*) FROM sessions s WHERE s.user_id = u.id AND s.revoked_at IS NULL AND s.expires_at > now())::int AS sessions
         FROM users u ORDER BY u.created_at`);
    res.json({ users: rows });
  });

  app.post('/api/admin/users', requireAdmin, async (req, res) => {
    const email = normEmail(req.body?.email);
    const name = String(req.body?.name || '').trim().slice(0, 120);
    const role = req.body?.role === 'admin' ? 'admin' : 'user';
    const pw = req.body?.password;
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'E-mail inválido.' });
    const probs = passwordProblems(pw);
    if (probs.length) return res.status(400).json({ error: 'A senha precisa ter: ' + probs.join(', ') + '.' });
    try {
      const { rows } = await query('INSERT INTO users (email, name, role, password_hash) VALUES ($1,$2,$3,$4) RETURNING id',
        [email, name, role, await hashPassword(pw)]);
      await logActivity(req.user.id, 'admin.user_created', { email, role }, clientIp(req));
      res.json({ ok: true, id: rows[0].id });
    } catch (e) {
      if (e.code === '23505') return res.status(409).json({ error: 'Já existe um usuário com este e-mail.' });
      throw e;
    }
  });

  app.patch('/api/admin/users/:id', requireAdmin, async (req, res) => {
    const id = req.params.id;
    const b = req.body || {};
    const self = id === req.user.id;
    if (self && (b.active === false || b.role === 'user')) {
      return res.status(400).json({ error: 'Você não pode desativar nem rebaixar a própria conta.' });
    }
    const sets = []; const vals = [id];
    if (typeof b.name === 'string') { vals.push(b.name.trim().slice(0, 120)); sets.push(`name = $${vals.length}`); }
    if (b.role === 'admin' || b.role === 'user') { vals.push(b.role); sets.push(`role = $${vals.length}`); }
    if (typeof b.active === 'boolean') { vals.push(b.active); sets.push(`active = $${vals.length}`); }
    if (b.unlock) sets.push('failed_attempts = 0', 'locked_until = NULL');
    if (b.password) {
      const probs = passwordProblems(b.password);
      if (probs.length) return res.status(400).json({ error: 'A senha precisa ter: ' + probs.join(', ') + '.' });
      vals.push(await hashPassword(b.password)); sets.push(`password_hash = $${vals.length}`, 'password_changed_at = now()');
    }
    if (!sets.length) return res.status(400).json({ error: 'Nada para alterar.' });
    const r = await query(`UPDATE users SET ${sets.join(', ')}, updated_at = now() WHERE id = $1`, vals);
    if (!r.rowCount) return res.status(404).json({ error: 'Usuário não encontrado.' });
    if (b.password || b.active === false) {
      await query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL' + (self ? ' AND id <> $2' : ''),
        self ? [id, req.session.sid] : [id]);
    }
    const { password, ...logged } = b;
    await logActivity(req.user.id, 'admin.user_updated', { id, ...logged, password_reset: !!password }, clientIp(req));
    res.json({ ok: true });
  });

  app.delete('/api/admin/users/:id', requireAdmin, async (req, res) => {
    if (req.params.id === req.user.id) return res.status(400).json({ error: 'Você não pode excluir a própria conta.' });
    const r = await query('DELETE FROM users WHERE id = $1 RETURNING email', [req.params.id]);
    if (!r.rowCount) return res.status(404).json({ error: 'Usuário não encontrado.' });
    await logActivity(req.user.id, 'admin.user_deleted', { email: r.rows[0].email }, clientIp(req));
    res.json({ ok: true });
  });

  app.get('/api/admin/sessions', requireAdmin, async (req, res) => {
    const { rows } = await query(
      `SELECT s.id, s.ip, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, u.email
         FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.revoked_at IS NULL AND s.expires_at > now() ORDER BY s.last_seen_at DESC`);
    res.json({ sessions: rows.map((s) => ({ ...s, id: s.id.slice(0, 16), current: s.id === req.session.sid })) });
  });

  app.delete('/api/admin/sessions/:prefix', requireAdmin, async (req, res) => {
    const prefix = String(req.params.prefix).replace(/[^a-f0-9]/g, '');
    if (prefix.length !== 16) return res.status(400).json({ error: 'Sessão inválida.' });
    const r = await query("UPDATE sessions SET revoked_at = now() WHERE left(id,16) = $1 AND revoked_at IS NULL", [prefix]);
    await logActivity(req.user.id, 'admin.session_revoked', { prefix }, clientIp(req));
    res.json({ ok: r.rowCount > 0 });
  });

  app.get('/api/admin/logins', requireAdmin, async (req, res) => {
    const { rows } = await query('SELECT email, ip, user_agent, success, reason, created_at FROM login_events ORDER BY created_at DESC LIMIT 200');
    res.json({ events: rows });
  });

  app.get('/api/admin/activity', requireAdmin, async (req, res) => {
    const { rows } = await query(
      `SELECT l.action, l.detail, l.ip, l.created_at, u.email FROM activity_log l LEFT JOIN users u ON u.id = l.user_id
        ORDER BY l.created_at DESC LIMIT 200`);
    res.json({ events: rows });
  });
}

// Limpeza periódica de sessões e logs antigos.
function startHousekeeping() {
  const run = () => Promise.all([
    query("DELETE FROM sessions WHERE expires_at < now() - interval '7 days' OR revoked_at < now() - interval '7 days'"),
    query("DELETE FROM login_events WHERE created_at < now() - interval '180 days'"),
  ]).catch((e) => console.error('[auth] limpeza:', e.message));
  run();
  setInterval(run, 6 * 60 * 60 * 1000).unref();
}

module.exports = { gate, mount, requireAdmin, hashPassword, verifyPassword, passwordProblems, logActivity, startHousekeeping, clientIp };
