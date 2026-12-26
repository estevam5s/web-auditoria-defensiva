// Auditoria de código-fonte: dependências (scan-deps.cjs da skill Cloudflare → OSV) e segredos commitados.
// Nunca executa código do repositório: clone raso sem hooks, leitura de arquivos e lockfiles.
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { promisify } = require('util');
const { query } = require('./db');

const run = promisify(execFile);
const SCAN_DEPS = path.join(__dirname, '..', 'vendor', 'cloudflare-security-audit', 'deps', 'scan-deps.cjs');
const REPO_RE = /^https:\/\/(github\.com|gitlab\.com|codeberg\.org)\/([A-Za-z0-9_.-]{1,100})\/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?\/?$/;
const LOCKFILE_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'go.mod', 'Cargo.lock',
  'poetry.lock', 'uv.lock', 'pdm.lock', 'requirements.txt', 'Pipfile.lock', 'Gemfile.lock', 'composer.lock', 'pubspec.lock', 'mix.lock', 'packages.lock.json']);

// Segredos de alta confiança (formato de provedor). Placeholders e exemplos são descartados.
const SECRET_RULES = [
  ['AWS Access Key', /\bAKIA[0-9A-Z]{16}\b/g, 'critical'],
  ['Stripe Secret Key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, 'critical'],
  ['GitHub Token', /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, 'critical'],
  ['Slack Token', /\bxox[bpors]-[0-9]{10,}-[A-Za-z0-9-]{10,}\b/g, 'critical'],
  ['SendGrid Key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, 'critical'],
  ['OpenAI Key', /\bsk-(?!ant-|or-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b/g, 'critical'],
  ['OpenRouter Key', /\bsk-or-v1-[a-f0-9]{64}\b/g, 'critical'],
  ['Anthropic Key', /\bsk-ant-[A-Za-z0-9_-]{40,}\b/g, 'critical'],
  ['Google API Key', /\bAIza[0-9A-Za-z_-]{35}\b/g, 'high'],
  ['Private Key (PEM)', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]{200,}/g, 'critical'],
  ['Database URL com senha', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:'"@/]+:[^\s'"@/]{4,}@[^\s'"]+/g, 'critical'],
  ['Supabase service_role JWT', /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['Telegram Bot Token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, 'high'],
];
const PLACEHOLDER = /(x{6,}|your[_-]?|example|placeholder|changeme|dummy|<[^>]+>|\$\{|\*{4,}|0{10,}|1234567890|:\/\/(user|usuario|username|postgres|root|admin):(pass|password|senha|secret|postgres)@|@localhost\b|@127\.0\.0\.1\b)/i;

function isServiceRole(jwt) {
  try { return JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString()).role === 'service_role'; } catch { return false; }
}

async function listFiles(dir) {
  const { stdout } = await run('git', ['-C', dir, 'ls-files'], { maxBuffer: 32 * 1024 * 1024 });
  return stdout.split('\n').filter(Boolean).filter((f) => !/(^|\/)(node_modules|vendor|dist|build|\.next)\//.test(f));
}

async function scanSecrets(dir, files) {
  const findings = [];
  const seen = new Set();
  const committedEnv = files.filter((f) => /(^|\/)\.env(\.[\w-]+)?$/.test(f) && !/\.(example|sample|template)$/.test(f));
  for (const f of committedEnv) findings.push({ type: 'Arquivo .env versionado', file: f, line: null, severity: 'high', preview: '(conteúdo omitido)' });
  let scanned = 0;
  for (const f of files.slice(0, 6000)) {
    if (/\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|woff2?|ttf|mp4|lock|map|min\.js)$/i.test(f) || LOCKFILE_NAMES.has(path.basename(f))) continue;
    if (/\.(example|sample|template|dist)$|(^|\/)(examples?|fixtures?|__fixtures__|testdata)\//i.test(f)) continue; // valores de exemplo
    const full = path.join(dir, f);
    let st; try { st = fs.lstatSync(full); } catch { continue; }
    if (!st.isFile() || st.size > 1_000_000) continue;
    const text = fs.readFileSync(full, 'utf8');
    if (text.includes('\u0000')) continue;
    scanned++;
    for (const [type, re, severity] of SECRET_RULES) {
      for (const m of text.matchAll(re)) {
        const val = m[0];
        if (PLACEHOLDER.test(val)) continue;
        if (type === 'Supabase service_role JWT' && !isServiceRole(val)) continue;
        const key = type + val;
        if (seen.has(key)) continue;
        seen.add(key);
        const line = text.slice(0, m.index).split('\n').length;
        findings.push({ type, file: f, line, severity, preview: val.slice(0, 6) + '…' + val.slice(-4) });
      }
    }
  }
  return { findings, scanned };
}

async function depsScan(dir, outDir) {
  try {
    await run(process.execPath, [SCAN_DEPS, '--repo', dir, '--out', outDir, '--advisories', '--yes'], { timeout: 180_000, maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    // exit 3 = resultado incompleto (rede); o deps.json ainda é escrito
    if (!fs.existsSync(path.join(outDir, 'deps.json'))) throw new Error('scan-deps falhou: ' + (e.stderr || e.message).toString().slice(0, 300));
  }
  return JSON.parse(fs.readFileSync(path.join(outDir, 'deps.json'), 'utf8'));
}

function summarize(deps) {
  const adv = deps.advisories || [];
  const byPkg = new Map();
  for (const a of adv) {
    const k = `${a.ecosystem} ${a.package}@${a.version}`;
    const e = byPkg.get(k) || { ecosystem: a.ecosystem, package: a.package, version: a.version, direct: a.direct, dev: a.dev, lockfiles: a.lockfiles, advisories: [] };
    e.advisories.push({ id: a.id, cve: (a.aliases || []).find((x) => x.startsWith('CVE-')) || null, summary: a.summary, severity: a.severity, fixed: a.fixed, url: a.url });
    byPkg.set(k, e);
  }
  const rank = (s) => ({ CRITICAL: 4, HIGH: 3, MODERATE: 2, MEDIUM: 2, LOW: 1 }[String(s || '').toUpperCase()] || (parseFloat(s) >= 9 ? 4 : parseFloat(s) >= 7 ? 3 : parseFloat(s) >= 4 ? 2 : 1));
  const packages = [...byPkg.values()].map((p) => ({ ...p, worst: Math.max(...p.advisories.map((a) => rank(a.severity))) }))
    .sort((a, b) => b.worst - a.worst || (a.dev - b.dev));
  return {
    lockfiles: deps.lockfiles || [],
    totalPackages: (deps.packages || []).length,
    publicPackages: (deps.packages || []).filter((p) => !p.private).length,
    advisoriesCount: adv.length,
    vulnerablePackages: packages,
    production: packages.filter((p) => !p.dev).length,
    errors: deps.errors || [],
  };
}

async function auditRepo({ repoUrl, lockfile, token, userId }) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-repo-'));
  const work = path.join(tmp, 'src');
  let source;
  try {
    if (repoUrl) {
      const m = String(repoUrl).trim().match(REPO_RE);
      if (!m) throw Object.assign(new Error('Informe a URL de um repositório público do GitHub, GitLab ou Codeberg (https://github.com/dono/repo).'), { status: 400 });
      source = `https://${m[1]}/${m[2]}/${m[3]}`;
      const env = { PATH: process.env.PATH, GIT_TERMINAL_PROMPT: '0', HOME: tmp };
      if (token) {
        // Repositório privado: o token vai só por variável de ambiente (não aparece na URL, nos argumentos, no banco nem no log)
        if (!/^[A-Za-z0-9_-]{20,255}$/.test(String(token))) throw Object.assign(new Error('Token em formato inválido.'), { status: 400 });
        const user = m[1] === 'gitlab.com' ? 'oauth2' : 'x-access-token';
        Object.assign(env, { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'http.extraHeader',
          GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + Buffer.from(`${user}:${token}`).toString('base64') });
      }
      await run('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'protocol.file.allow=never', 'clone', '--depth', '1', '--single-branch', '--no-tags', '--filter=blob:limit=2m', '--', source + '.git', work],
        { timeout: 120_000, env })
        .catch((e) => { throw Object.assign(new Error('Não foi possível clonar: repositório inexistente, grande demais ou privado (informe um token de leitura).'), { status: 400, cause: e }); });
    } else if (lockfile && lockfile.name && typeof lockfile.content === 'string') {
      const name = path.basename(String(lockfile.name));
      if (!LOCKFILE_NAMES.has(name)) throw Object.assign(new Error('Arquivo não suportado. Envie package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, poetry.lock, go.mod, Cargo.lock, composer.lock ou Gemfile.lock.'), { status: 400 });
      if (lockfile.content.length > 15 * 1024 * 1024) throw Object.assign(new Error('Arquivo maior que 15 MB.'), { status: 400 });
      fs.mkdirSync(work);
      fs.writeFileSync(path.join(work, name), lockfile.content);
      await run('git', ['init', '-q', work]);
      await run('git', ['-C', work, 'add', name]);
      source = `upload:${name}`;
    } else {
      throw Object.assign(new Error('Informe a URL do repositório ou envie um lockfile.'), { status: 400 });
    }

    const files = await listFiles(work);
    const [deps, secrets] = await Promise.all([depsScan(work, path.join(tmp, 'out')), repoUrl ? scanSecrets(work, files) : { findings: [], scanned: 0 }]);
    const summary = summarize(deps);
    let commit = null;
    try { commit = (await run('git', ['-C', work, 'rev-parse', '--short', 'HEAD'])).stdout.trim(); } catch (_) {}

    const id = crypto.randomUUID();
    await query(
      `INSERT INTO repo_audits (id, user_id, source, commit, files, summary, secrets) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [id, userId, source, commit, files.length, JSON.stringify(summary), JSON.stringify(secrets)]);
    return { id, source, commit, files: files.length, summary, secrets };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS repo_audits (
  id uuid PRIMARY KEY,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  source text NOT NULL,
  commit text,
  files integer NOT NULL DEFAULT 0,
  summary jsonb NOT NULL,
  secrets jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS repo_audits_user_idx ON repo_audits(user_id, created_at DESC);
`;

function mount(rawApp, { logActivity, clientIp }) {
  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
  const running = new Set();

  rawApp.post('/api/repo-audit', wrap(async (req, res) => {
    if (running.has(req.user.id)) return res.status(429).json({ error: 'Já existe uma análise de código em andamento para sua conta.' });
    running.add(req.user.id);
    try {
      const out = await auditRepo({ repoUrl: req.body?.repoUrl, lockfile: req.body?.lockfile, token: req.body?.token || null, userId: req.user.id });
      await logActivity(req.user.id, 'repo.audited', { source: out.source, advisories: out.summary.advisoriesCount, secrets: out.secrets.findings.length }, clientIp(req));
      res.json(out);
    } catch (e) {
      if (e.status) return res.status(e.status).json({ error: e.message });
      throw e;
    } finally { running.delete(req.user.id); }
  }));

  rawApp.get('/api/repo-audits', wrap(async (req, res) => {
    const admin = req.user.role === 'admin';
    const { rows } = await query(
      `SELECT r.id, r.source, r.commit, r.files, r.created_at, (r.summary->>'advisoriesCount')::int AS advisories,
              jsonb_array_length(r.summary->'vulnerablePackages') AS packages, jsonb_array_length(r.secrets->'findings') AS secrets, u.email
         FROM repo_audits r LEFT JOIN users u ON u.id = r.user_id ${admin ? '' : 'WHERE r.user_id = $1'} ORDER BY r.created_at DESC LIMIT 50`,
      admin ? [] : [req.user.id]);
    res.json({ audits: rows });
  }));

  rawApp.get('/api/repo-audit/:id', wrap(async (req, res) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) return res.status(400).json({ error: 'ID inválido.' });
    const admin = req.user.role === 'admin';
    const { rows } = await query(`SELECT * FROM repo_audits WHERE id = $1 ${admin ? '' : 'AND user_id = $2'}`, admin ? [req.params.id] : [req.params.id, req.user.id]);
    if (!rows[0]) return res.status(404).json({ error: 'Não encontrado.' });
    res.json(rows[0]);
  }));
}

module.exports = { auditRepo, mount, SCHEMA };
