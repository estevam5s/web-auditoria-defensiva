'use strict';
// Funções do painel: alvos, escopo autorizado, gestão de achados, comparação e agendamento.
// Todas as consultas ficam restritas ao dono (admin enxerga tudo onde indicado).

const { query } = require('./db');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS scope_targets (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host        text NOT NULL,
  owner       text NOT NULL DEFAULT '',
  note        text NOT NULL DEFAULT '',
  include_subdomains boolean NOT NULL DEFAULT true,
  valid_until date,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, host)
);
CREATE TABLE IF NOT EXISTS audit_schedules (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_url  text NOT NULL,
  frequency    text NOT NULL CHECK (frequency IN ('daily','weekly','monthly')),
  hour_utc     integer NOT NULL DEFAULT 6 CHECK (hour_utc BETWEEN 0 AND 23),
  active       boolean NOT NULL DEFAULT true,
  next_run_at  timestamptz NOT NULL,
  last_run_at  timestamptz,
  last_audit_id text,
  last_status  text,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_schedules_due_idx ON audit_schedules(next_run_at) WHERE active;
CREATE TABLE IF NOT EXISTS finding_status (
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  host        text NOT NULL,
  fingerprint text NOT NULL,
  status      text NOT NULL CHECK (status IN ('aberto','em_correcao','corrigido','risco_aceito','falso_positivo')),
  note        text NOT NULL DEFAULT '',
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, host, fingerprint)
);
`;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const STATUSES = ['aberto', 'em_correcao', 'corrigido', 'risco_aceito', 'falso_positivo'];

// Os módulos que geram carga ou tentam credenciais ficam fora das execuções agendadas.
const SAFE_OPTIONS = {
  checkDDoS: false, checkBruteForce: false, checkHydra: false, checkDosAdvanced: false,
  checkPortScan: false, crawlSubdomains: false, checkScreenshot: false, checkHTTPSmuggling: false,
  passiveMode: true, crawlDepth: 2, requestDelay: 250,
};

function hostOf(url) {
  try { return new URL(/^https?:\/\//i.test(url) ? url : 'https://' + url).hostname.toLowerCase(); } catch { return null; }
}
function normalizeUrl(raw) {
  const s = String(raw || '').trim().replace(/\/+$/, '');
  if (!s || s.length > 2048) return null;
  const u = /^https?:\/\//i.test(s) ? s : 'https://' + s;
  try { const p = new URL(u); return p.protocol === 'https:' || p.protocol === 'http:' ? p.origin + p.pathname.replace(/\/+$/, '') : null; } catch { return null; }
}
function isPrivateHost(h) {
  return !h || /^(localhost|metadata(\.google\.internal)?|instance-data)$/.test(h) || /\.(local|internal|localhost)$/.test(h)
    || /^(127\.|10\.|192\.168\.|169\.254\.|0\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h)
    || /^\[?(::1?|f[cde])/.test(h) || /^\d+\.\d+\.\d+\.\d+$/.test(h) === false && !h.includes('.');
}
const inScope = (host, scopes) => scopes.some((s) => {
  if (s.valid_until && new Date(s.valid_until + 'T23:59:59Z') < new Date()) return false;
  return host === s.host || (s.include_subdomains && host.endsWith('.' + s.host));
});

function nextRun(freq, hour, from = new Date()) {
  const d = new Date(Date.UTC(from.getUTCFullYear(), from.getUTCMonth(), from.getUTCDate(), hour, 0, 0));
  while (d <= from) d.setUTCDate(d.getUTCDate() + 1);
  if (freq === 'weekly') d.setUTCDate(d.getUTCDate() + 6);
  if (freq === 'monthly') d.setUTCMonth(d.getUTCMonth() + 1, d.getUTCDate() - 1);
  return d;
}

// Achados validados de uma auditoria (formato salvo em audits.data.validation).
function findingsOf(data) {
  const v = data?.validation;
  if (!v) return [];
  const pick = (list, verdict) => (list || []).map((f) => ({
    fingerprint: f.fingerprint, check: f.check, title: f.title, verdict, attackClass: f.attackClass, cwe: f.cwe,
    severity: f.severity || f.originalSeverity || null, recommendation: f.recommendation || null, ownerCheck: f.ownerCheck || null,
  }));
  return [...pick(v.confirmed, 'confirmed'), ...pick(v.needs_validation, 'needs_validation'), ...pick(v.hardening, 'hardening')]
    .filter((f) => f.fingerprint);
}

async function scopesOf(userId) {
  const { rows } = await query('SELECT id, host, owner, note, include_subdomains, to_char(valid_until, \'YYYY-MM-DD\') AS valid_until, created_at FROM scope_targets WHERE user_id = $1 ORDER BY host', [userId]);
  return rows;
}

async function loadAudit(req, id) {
  if (!UUID.test(id || '')) return null;
  const admin = req.user.role === 'admin';
  const { rows } = await query(
    `SELECT audit_id, project_url, score, grade, failed, warnings, total_checks, created_at, data FROM audits WHERE audit_id = $1 ${admin ? '' : 'AND user_id = $2'}`,
    admin ? [id] : [id, req.user.id]);
  return rows[0] || null;
}

function mount(app, deps) {
  const { logActivity, clientIp, runFullAudit, storeAudit } = deps;
  const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
  const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

  // ─── Painel: tendências e riscos ──────────────────────────────
  app.get('/api/panel/insights', wrap(async (req, res) => {
    const uid = req.user.id;
    const [trend, latest, schedules, alerts] = await Promise.all([
      query(`SELECT audit_id, project_url, score, grade, created_at FROM audits WHERE user_id = $1 ORDER BY created_at DESC LIMIT 30`, [uid]),
      query(`SELECT DISTINCT ON (project_url) audit_id, project_url, score, grade, created_at, data->'validation'->'summary' AS summary,
                    data->'validation' AS validation
               FROM audits WHERE user_id = $1 ORDER BY project_url, created_at DESC`, [uid]),
      query(`SELECT count(*) FILTER (WHERE active)::int AS active, min(next_run_at) FILTER (WHERE active) AS next FROM audit_schedules WHERE user_id = $1`, [uid]),
      query(`SELECT action, detail, created_at FROM activity_log WHERE user_id = $1 AND action IN ('schedule.regression','schedule.failed','schedule.completed')
              ORDER BY created_at DESC LIMIT 8`, [uid]),
    ]);
    const { rows: st } = await query('SELECT host, fingerprint, status FROM finding_status WHERE user_id = $1', [uid]);
    const stMap = new Map(st.map((r) => [r.host + '|' + r.fingerprint, r.status]));
    const verdicts = { confirmed: 0, needs_validation: 0, hardening: 0 };
    const byClass = {};
    let resolved = 0;
    const targets = latest.rows.map((a) => {
      const host = hostOf(a.project_url);
      const open = findingsOf({ validation: a.validation }).filter((f) => {
        const s = stMap.get(host + '|' + f.fingerprint);
        if (s && s !== 'aberto' && s !== 'em_correcao') { resolved++; return false; }
        return true;
      });
      open.forEach((f) => { verdicts[f.verdict]++; byClass[f.attackClass || 'Outros'] = (byClass[f.attackClass || 'Outros'] || 0) + 1; });
      return { project_url: a.project_url, audit_id: a.audit_id, score: a.score, grade: a.grade, created_at: a.created_at,
        confirmed: open.filter((f) => f.verdict === 'confirmed').length, needs: open.filter((f) => f.verdict === 'needs_validation').length };
    }).sort((x, y) => (y.confirmed - x.confirmed) || (x.score - y.score));
    const scopes = await scopesOf(uid);
    res.json({
      scopedTargets: latest.rows.filter((a) => inScope(hostOf(a.project_url) || '', scopes)).length,
      trend: trend.rows.reverse(), verdicts, resolved,
      classes: Object.entries(byClass).map(([k, n]) => ({ k, n })).sort((a, b) => b.n - a.n),
      targets: targets.slice(0, 6), schedules: schedules.rows[0], alerts: alerts.rows,
    });
  }));

  // ─── Alvos ────────────────────────────────────────────────────
  app.get('/api/panel/targets', wrap(async (req, res) => {
    const uid = req.user.id;
    const { rows } = await query(`
      SELECT project_url, count(*)::int AS audits, min(created_at) AS first_at, max(created_at) AS last_at,
             max(score)::int AS best, min(score)::int AS worst,
             (array_agg(score ORDER BY created_at DESC))[1:12] AS series,
             (array_agg(grade ORDER BY created_at DESC))[1] AS grade,
             (array_agg(audit_id ORDER BY created_at DESC))[1] AS last_audit_id,
             (array_agg(failed ORDER BY created_at DESC))[1] AS failed
        FROM audits WHERE user_id = $1 GROUP BY project_url ORDER BY max(created_at) DESC`, [uid]);
    const scopes = await scopesOf(uid);
    const { rows: sch } = await query('SELECT project_url, frequency, next_run_at, active FROM audit_schedules WHERE user_id = $1', [uid]);
    res.json({
      targets: rows.map((t) => ({ ...t, series: (t.series || []).reverse(), host: hostOf(t.project_url),
        in_scope: inScope(hostOf(t.project_url) || '', scopes),
        schedule: sch.find((s) => s.project_url === t.project_url) || null })),
    });
  }));

  // ─── Escopo autorizado ────────────────────────────────────────
  app.get('/api/panel/scope', wrap(async (req, res) => res.json({ scopes: await scopesOf(req.user.id) })));
  app.post('/api/panel/scope', wrap(async (req, res) => {
    const host = String(req.body?.host || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '').replace(/^\*\./, '');
    if (!HOST_RE.test(host) || isPrivateHost(host)) return bad(res, 'Informe um domínio público válido, por exemplo exemplo.com.br.');
    if (req.body?.confirm !== true) return bad(res, 'Confirme que você tem autorização para testar esse domínio.');
    const owner = String(req.body?.owner || '').slice(0, 160);
    const note = String(req.body?.note || '').slice(0, 500);
    const until = /^\d{4}-\d{2}-\d{2}$/.test(req.body?.validUntil || '') ? req.body.validUntil : null;
    const { rows } = await query(
      `INSERT INTO scope_targets (user_id, host, owner, note, include_subdomains, valid_until) VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (user_id, host) DO UPDATE SET owner = EXCLUDED.owner, note = EXCLUDED.note,
         include_subdomains = EXCLUDED.include_subdomains, valid_until = EXCLUDED.valid_until RETURNING id`,
      [req.user.id, host, owner, note, req.body?.includeSubdomains !== false, until]);
    await logActivity(req.user.id, 'scope.added', { host, owner }, clientIp(req));
    res.json({ ok: true, id: rows[0].id });
  }));
  app.delete('/api/panel/scope/:sid', wrap(async (req, res) => {
    if (!UUID.test(req.params.sid)) return bad(res, 'ID inválido');
    const { rows } = await query('DELETE FROM scope_targets WHERE id = $1 AND user_id = $2 RETURNING host', [req.params.sid, req.user.id]);
    if (rows[0]) await logActivity(req.user.id, 'scope.removed', { host: rows[0].host }, clientIp(req));
    res.json({ ok: !!rows[0] });
  }));
  app.get('/api/panel/scope/check', wrap(async (req, res) => {
    const host = hostOf(String(req.query.url || ''));
    if (!host) return res.json({ inScope: false, host: null, hasScopes: false });
    const scopes = await scopesOf(req.user.id);
    res.json({ host, inScope: inScope(host, scopes), hasScopes: scopes.length > 0 });
  }));

  // ─── Achados (gestão de vulnerabilidades) ─────────────────────
  app.get('/api/panel/findings', wrap(async (req, res) => {
    const uid = req.user.id;
    const { rows } = await query(`SELECT DISTINCT ON (project_url) audit_id, project_url, created_at, data->'validation' AS validation
                                    FROM audits WHERE user_id = $1 ORDER BY project_url, created_at DESC`, [uid]);
    const { rows: st } = await query('SELECT host, fingerprint, status, note, updated_at FROM finding_status WHERE user_id = $1', [uid]);
    const stMap = new Map(st.map((r) => [r.host + '|' + r.fingerprint, r]));
    // Contagem de quantas auditorias seguidas cada achado aparece (idade do achado).
    const { rows: firsts } = await query(`
      SELECT project_url, f->>'fingerprint' AS fp, min(created_at) AS first_seen
        FROM audits, LATERAL jsonb_array_elements(coalesce(data->'validation'->'confirmed','[]'::jsonb) || coalesce(data->'validation'->'needs_validation','[]'::jsonb) || coalesce(data->'validation'->'hardening','[]'::jsonb)) f
       WHERE user_id = $1 GROUP BY 1, 2`, [uid]);
    const firstMap = new Map(firsts.map((r) => [r.project_url + '|' + r.fp, r.first_seen]));
    const out = [];
    for (const a of rows) {
      const host = hostOf(a.project_url);
      for (const f of findingsOf({ validation: a.validation })) {
        const s = stMap.get(host + '|' + f.fingerprint);
        out.push({ ...f, host, project_url: a.project_url, audit_id: a.audit_id, last_seen: a.created_at,
          first_seen: firstMap.get(a.project_url + '|' + f.fingerprint) || a.created_at,
          status: s?.status || 'aberto', note: s?.note || '', status_at: s?.updated_at || null });
      }
    }
    res.json({ findings: out });
  }));
  app.put('/api/panel/findings/status', wrap(async (req, res) => {
    const host = String(req.body?.host || '').toLowerCase();
    const fp = String(req.body?.fingerprint || '');
    const status = String(req.body?.status || '');
    if (!HOST_RE.test(host) || !/^[a-f0-9]{16}$/.test(fp) || !STATUSES.includes(status)) return bad(res, 'Dados inválidos');
    const note = String(req.body?.note || '').slice(0, 1000);
    await query(`INSERT INTO finding_status (user_id, host, fingerprint, status, note) VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (user_id, host, fingerprint) DO UPDATE SET status = EXCLUDED.status, note = EXCLUDED.note, updated_at = now()`,
      [req.user.id, host, fp, status, note]);
    await logActivity(req.user.id, 'finding.status', { host, fingerprint: fp, status }, clientIp(req));
    res.json({ ok: true });
  }));

  // ─── Comparação entre duas auditorias ─────────────────────────
  app.get('/api/panel/compare', wrap(async (req, res) => {
    const [a, b] = await Promise.all([loadAudit(req, req.query.a), loadAudit(req, req.query.b)]);
    if (!a || !b) return bad(res, 'Auditoria não encontrada', 404);
    const [older, newer] = new Date(a.created_at) <= new Date(b.created_at) ? [a, b] : [b, a];
    const fo = new Map(findingsOf(older.data).map((f) => [f.fingerprint, f]));
    const fn = new Map(findingsOf(newer.data).map((f) => [f.fingerprint, f]));
    const statusMap = (d) => new Map((d?.results || []).map((r) => [r.check, r.status]));
    const so = statusMap(older.data), sn = statusMap(newer.data);
    const changedChecks = [];
    for (const [check, st] of sn) {
      const prev = so.get(check);
      if (prev && prev !== st) changedChecks.push({ check, from: prev, to: st });
    }
    const meta = (x) => ({ audit_id: x.audit_id, project_url: x.project_url, score: x.score, grade: x.grade, failed: x.failed,
      warnings: x.warnings, total_checks: x.total_checks, created_at: x.created_at });
    res.json({
      older: { ...meta(older), validated: !!older.data?.validation }, newer: { ...meta(newer), validated: !!newer.data?.validation }, sameTarget: hostOf(older.project_url) === hostOf(newer.project_url),
      introduced: [...fn.values()].filter((f) => !fo.has(f.fingerprint)),
      fixed: [...fo.values()].filter((f) => !fn.has(f.fingerprint)),
      persistent: [...fn.values()].filter((f) => fo.has(f.fingerprint)),
      changedChecks: changedChecks.slice(0, 200),
    });
  }));

  // ─── Agendamento ──────────────────────────────────────────────
  app.get('/api/panel/schedules', wrap(async (req, res) => {
    const { rows } = await query(`SELECT s.*, a.score AS last_score, a.grade AS last_grade FROM audit_schedules s
      LEFT JOIN audits a ON a.audit_id = s.last_audit_id WHERE s.user_id = $1 ORDER BY s.created_at DESC`, [req.user.id]);
    res.json({ schedules: rows, safeOptions: Object.keys(SAFE_OPTIONS).filter((k) => SAFE_OPTIONS[k] === false) });
  }));
  app.post('/api/panel/schedules', wrap(async (req, res) => {
    const url = normalizeUrl(req.body?.url);
    const host = url && hostOf(url);
    if (!host || isPrivateHost(host)) return bad(res, 'URL inválida ou não permitida.');
    const freq = ['daily', 'weekly', 'monthly'].includes(req.body?.frequency) ? req.body.frequency : null;
    if (!freq) return bad(res, 'Escolha a frequência.');
    const hour = Number.isInteger(req.body?.hourUtc) && req.body.hourUtc >= 0 && req.body.hourUtc <= 23 ? req.body.hourUtc : 6;
    if (!inScope(host, await scopesOf(req.user.id))) return bad(res, `Cadastre ${host} no escopo autorizado antes de agendar.`, 403);
    const { rows: n } = await query('SELECT count(*)::int AS n FROM audit_schedules WHERE user_id = $1', [req.user.id]);
    if (n[0].n >= 20) return bad(res, 'Limite de 20 agendamentos por conta.');
    const { rows } = await query(`INSERT INTO audit_schedules (user_id, project_url, frequency, hour_utc, next_run_at) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [req.user.id, url, freq, hour, nextRun(freq, hour)]);
    await logActivity(req.user.id, 'schedule.created', { url, frequency: freq }, clientIp(req));
    res.json({ ok: true, id: rows[0].id });
  }));
  app.patch('/api/panel/schedules/:sid', wrap(async (req, res) => {
    if (!UUID.test(req.params.sid)) return bad(res, 'ID inválido');
    if (req.body?.runNow === true) {
      const { rowCount } = await query('UPDATE audit_schedules SET next_run_at = now(), active = true WHERE id = $1 AND user_id = $2', [req.params.sid, req.user.id]);
      setTimeout(tick, 500);
      return res.json({ ok: rowCount > 0 });
    }
    const { rowCount } = await query('UPDATE audit_schedules SET active = $3 WHERE id = $1 AND user_id = $2', [req.params.sid, req.user.id, req.body?.active === true]);
    res.json({ ok: rowCount > 0 });
  }));
  app.delete('/api/panel/schedules/:sid', wrap(async (req, res) => {
    if (!UUID.test(req.params.sid)) return bad(res, 'ID inválido');
    const { rowCount } = await query('DELETE FROM audit_schedules WHERE id = $1 AND user_id = $2', [req.params.sid, req.user.id]);
    res.json({ ok: rowCount > 0 });
  }));

  // Executor: uma auditoria por vez, só para alvos ainda dentro do escopo, sem módulos de carga.
  let busy = false;
  async function tick() {
    if (busy) return;
    busy = true;
    try {
      const { rows } = await query(`UPDATE audit_schedules SET next_run_at = now() + interval '1 hour'
        WHERE id = (SELECT id FROM audit_schedules WHERE active AND next_run_at <= now() ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING *`);
      const s = rows[0];
      if (!s) return;
      const host = hostOf(s.project_url);
      if (!inScope(host, await scopesOf(s.user_id))) {
        await query(`UPDATE audit_schedules SET active = false, last_status = 'fora do escopo' WHERE id = $1`, [s.id]);
        await logActivity(s.user_id, 'schedule.failed', { url: s.project_url, reason: 'escopo vencido ou removido' }, null);
        return;
      }
      let status = 'ok', auditId = null;
      try {
        const results = await runFullAudit({ projectUrl: s.project_url, projectRef: (s.project_url.match(/https?:\/\/([a-z0-9]+)\.supabase\.co/) || [])[1] || null,
          anonKey: null, options: { checkREST: true, checkRPC: true, checkGraphQL: true, checkStorage: true, checkEdgeFunctions: true,
            checkRealtime: true, checkAuth: true, checkEnvExposure: true, checkRLS: true, checkCORS: true, checkSecurityHeaders: true,
            checkSSL: true, checkGitExposure: true, checkOpenRedirect: true, checkDependencies: true, guestMode: true, userMode: false, ...SAFE_OPTIONS } }, () => {});
        auditId = results?.evidence?.auditId || null;
        storeAudit(results, null, 'agendamento', s.user_id);
        // Regressão: achados novos em relação à auditoria anterior do mesmo alvo.
        const { rows: prev } = await query(`SELECT data FROM audits WHERE user_id = $1 AND project_url = $2 AND audit_id <> $3 ORDER BY created_at DESC LIMIT 1`,
          [s.user_id, s.project_url, auditId || '']);
        const before = new Set(findingsOf(prev[0]?.data).map((f) => f.fingerprint));
        const novos = findingsOf(results).filter((f) => !before.has(f.fingerprint) && f.verdict !== 'hardening');
        if (prev[0] && novos.length) {
          status = `${novos.length} achado(s) novo(s)`;
          await logActivity(s.user_id, 'schedule.regression', { url: s.project_url, auditId, novos: novos.map((f) => f.check).slice(0, 10), score: results?.score }, null);
        } else {
          await logActivity(s.user_id, 'schedule.completed', { url: s.project_url, auditId, score: results?.score }, null);
        }
      } catch (e) {
        status = 'falhou: ' + String(e.message).slice(0, 120);
        await logActivity(s.user_id, 'schedule.failed', { url: s.project_url, reason: String(e.message).slice(0, 200) }, null);
      }
      await query(`UPDATE audit_schedules SET last_run_at = now(), last_audit_id = coalesce($2, last_audit_id), last_status = $3, next_run_at = $4 WHERE id = $1`,
        [s.id, auditId, status, nextRun(s.frequency, s.hour_utc)]);
    } catch (e) {
      console.error('[agenda] erro:', e.message);
    } finally { busy = false; }
  }
  return { start: () => { setInterval(tick, 5 * 60 * 1000).unref(); setTimeout(tick, 30 * 1000).unref(); } };
}

module.exports = { mount, SCHEMA, findingsOf, hostOf };
