/*  ═══════════════════════════════════════════════════════════════════
    VALIDAÇÃO DE ACHADOS ("segunda checagem")
    Metodologia adaptada da skill security-audit da Cloudflare (MIT, vendor/cloudflare-security-audit):
      - só é "confirmado" o que tem evidência reproduzida de uma fronteira de confiança quebrada;
      - "precisa validar" quando um fato decisivo está fora do alcance do scanner (o dono confirma);
      - falta de camada extra (headers, HSTS, info de servidor) é "hardening", não vulnerabilidade;
      - a severidade não pode passar do impacto demonstrado;
      - quem confirma não é quem achou: as exposições são reverificadas por um caminho de código independente.
    Toda reverificação é passiva (GET/HEAD simples, sem payload destrutivo, sem carga).
    ═══════════════════════════════════════════════════════════════════ */

const crypto = require('crypto');
const { safeFetch } = require('./helpers/http');

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const capSeverity = (sev, max) => (SEV_RANK[sev] ?? 0) > SEV_RANK[max] ? max : sev;

// Classes de ataque da skill (ATTACK-CLASSES.md e companheiros) + CWE consagrados.
// kind: 'vuln' (pode ser confirmada), 'hardening' (defesa em profundidade), 'availability' (exige validação do dono)
const RULES = [
  { re: /git exposure|\.git/i,                         klass: 'Resource and file handling', cwe: 'CWE-527', kind: 'vuln', verify: 'git' },
  { re: /env\/source|\.env|env\/key/i,                 klass: 'Cryptography and secrets', cwe: 'CWE-538', kind: 'vuln', verify: 'env' },
  { re: /source maps?/i,                               klass: 'Feature abuse and data leakage', cwe: 'CWE-540', kind: 'vuln', verify: 'sourcemap' },
  { re: /open redirect/i,                              klass: 'Injection (redirect)', cwe: 'CWE-601', kind: 'vuln', verify: 'redirect' },
  { re: /^cors|cors —|origin reflection/i,             klass: 'Client-side: CORS', cwe: 'CWE-942', kind: 'vuln', verify: 'cors' },
  { re: /service.?key|service role|chaves supabase cr|credenciais cr|bundle — chaves privadas|secrets detected|chaves de alto risco|api keys expostas|gateway de pagamento|connection strings|credenciais cloud|chaves de ia|urls de database/i,
                                                       klass: 'Cryptography and secrets', cwe: 'CWE-798', kind: 'vuln', verify: 'secret' },
  { re: /rls|rest\/rpc|rest api — (no auth|table)|rest deep|relationship|graphql — (data|no auth)|rpc — no auth|storage — (listagem|arquivos|buckets p)|saas customer|realtime — acesso/i,
                                                       klass: 'Access control (data isolation)', cwe: 'CWE-284', kind: 'vuln', verify: 'engine-data' },
  { re: /edge function.*(no auth|sem auth|jwt)/i,      klass: 'Access control', cwe: 'CWE-306', kind: 'vuln', verify: null },
  { re: /webhooks? sem assinatura/i,                   klass: 'Web protocol and auth', cwe: 'CWE-345', kind: 'vuln', verify: null },
  { re: /jwt — algorithm none/i,                       klass: 'Web protocol and auth', cwe: 'CWE-347', kind: 'vuln', verify: null },
  { re: /ssl\/tls — (certificado expirado|certificado auto|cn mismatch|protocolo obsoleto)/i,
                                                       klass: 'Cryptography and secrets (transport)', cwe: 'CWE-295', kind: 'vuln', verify: 'deterministic' },
  { re: /port scan — servi/i,                          klass: 'Cloud and deployment (exposição de serviço)', cwe: 'CWE-668', kind: 'vuln', verify: 'deterministic' },
  { re: /routes — hidden|exposed endpoints/i,          klass: 'Absent and uneven controls', cwe: 'CWE-425', kind: 'vuln', verify: 'routes' },
  { re: /brute force|hydra|lockout|signup rate|otp rate|rate limit/i,
                                                       klass: 'Web protocol and auth (attempt counters)', cwe: 'CWE-307', kind: 'needs', verify: null },
  { re: /open signup|signup active|email confirmation|auto confirm/i,
                                                       klass: 'Business logic', cwe: 'CWE-287', kind: 'needs', verify: null },
  { re: /ddos|dos —|dos avan|slowloris|redos|payload attack|header flooding|rapid reset|connection exhaustion|burst/i,
                                                       klass: 'Resource exhaustion and availability', cwe: 'CWE-400', kind: 'availability', verify: null },
  { re: /security headers|x-frame|content-type-options|referrer|permissions-policy|hsts|clickjacking|weak csp|ssl\/tls configuration/i,
                                                       klass: 'Client-side (defesa em profundidade)', cwe: 'CWE-693', kind: 'hardening', verify: null },
  { re: /information disclosure/i,                    klass: 'Feature abuse and data leakage', cwe: 'CWE-200', kind: 'vuln', verify: 'infodisc' },
  { re: /server info leak|ip leakage|stack detection|x-powered|performance|broken resources|javascript code issues|insecure patterns|contatos e ips|jwt — long expiry|source code — errors/i,
                                                       klass: 'Feature abuse and data leakage (informativo)', cwe: 'CWE-200', kind: 'hardening', verify: null },
  { re: /pii|dados — |sensitive data|credential\/pii/i, klass: 'Feature abuse and data leakage', cwe: 'CWE-359', kind: 'needs', verify: null },
  { re: /depend|osv|vulnerable library|bibliotec/i,    klass: 'Supply chain and release', cwe: 'CWE-1395', kind: 'needs', verify: null },
];

function ruleFor(check) {
  const c = String(check || '').replace(/^[^\p{L}]+/u, '');
  return RULES.find((r) => r.re.test(c)) || { klass: 'Outros', cwe: null, kind: 'needs', verify: null };
}

const fingerprint = (url, check) => crypto.createHash('sha256')
  .update(String(check).replace(/\d+/g, '#') + '|' + (() => { try { return new URL(url).host; } catch { return url; } })())
  .digest('hex').slice(0, 16);

// ─── Reverificações independentes (passivas) ─────────────────────
async function verifyGit(base) {
  const head = await safeFetch(base + '/.git/HEAD', { timeout: 8000 });
  const cfg = await safeFetch(base + '/.git/config', { timeout: 8000 });
  const headOk = head.status === 200 && /^ref:\s*refs\/|^[0-9a-f]{40}\s*$/m.test((head.text || '').slice(0, 200));
  const cfgOk = cfg.status === 200 && /\[core\]/.test((cfg.text || '').slice(0, 2000));
  if (headOk || cfgOk) return { ok: true, evidence: `${headOk ? '/.git/HEAD devolve referência de branch' : ''}${headOk && cfgOk ? '; ' : ''}${cfgOk ? '/.git/config devolve seção [core]' : ''} (HTTP 200).` };
  return { ok: false, evidence: `/.git/HEAD → HTTP ${head.status}, /.git/config → HTTP ${cfg.status}; nenhuma assinatura de repositório git no corpo.` };
}

async function verifyEnv(base) {
  for (const p of ['/.env', '/.env.local', '/.env.production']) {
    const r = await safeFetch(base + p, { timeout: 8000 });
    const t = (r.text || '').slice(0, 4000);
    const isHtml = /<html|<!doctype/i.test(t);
    const kv = (t.match(/^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/gm) || []).length;
    if (r.status === 200 && !isHtml && kv >= 2) {
      const keys = (t.match(/^[A-Z][A-Z0-9_]{2,}(?=\s*=)/gm) || []).slice(0, 8);
      return { ok: true, evidence: `${p} devolve ${kv} variáveis (${keys.join(', ')}). Valores omitidos.` };
    }
  }
  return { ok: false, evidence: 'Nenhum /.env, /.env.local ou /.env.production devolveu pares CHAVE=VALOR (respostas HTML/404 descartadas).' };
}

async function verifySourcemap(base, result) {
  const candidates = [];
  const d = result.details || {};
  JSON.stringify(d).replace(/https?:\/\/[^"'\s]+\.map\b/g, (u) => { candidates.push(u); return u; });
  if (!candidates.length) {
    const page = await safeFetch(base, { timeout: 8000 });
    const js = [...(page.text || '').matchAll(/src=["']([^"']+\.js)["']/g)].map((m) => new URL(m[1], page.url || base).href).slice(0, 5);
    js.forEach((u) => candidates.push(u + '.map'));
  }
  for (const u of candidates.slice(0, 6)) {
    const r = await safeFetch(u, { timeout: 8000 });
    if (r.status === 200 && r.json && Array.isArray(r.json.sources) && (r.json.sourcesContent || r.json.mappings)) {
      return { ok: true, evidence: `${u} é um source map válido com ${r.json.sources.length} arquivo(s) de origem${r.json.sourcesContent ? ' e código-fonte embutido' : ''}.` };
    }
  }
  return { ok: false, evidence: `Nenhum dos ${Math.min(candidates.length, 6)} .map testados devolveu um source map válido.` };
}

async function verifyRedirect(base) {
  const params = ['redirect', 'redirect_to', 'url', 'next', 'return', 'returnTo', 'callback', 'continue', 'dest', 'target'];
  for (const p of params) {
    const r = await safeFetch(`${base}/?${p}=https://example.org/sg-check`, { timeout: 6000, redirect: 'manual' });
    const loc = r.headers?.location || '';
    if (r.status >= 300 && r.status < 400 && /^(https?:)?\/\/example\.org/i.test(loc)) {
      return { ok: true, evidence: `GET /?${p}=https://example.org/sg-check → HTTP ${r.status}, Location: ${loc}` };
    }
  }
  return { ok: false, evidence: `Nenhum dos ${params.length} parâmetros comuns gerou redirect para domínio externo na raiz.` };
}

async function verifyCors(base, result) {
  const urls = new Set([base]);
  JSON.stringify(result.details || {}).replace(/https?:\/\/[^"'\s]+/g, (u) => { if (u.startsWith(base)) urls.add(u); return u; });
  for (const u of [...urls].slice(0, 5)) {
    const r = await safeFetch(u, { timeout: 6000, headers: { Origin: 'https://sg-cors-check.example.org' } });
    const acao = r.headers?.['access-control-allow-origin'];
    const acac = r.headers?.['access-control-allow-credentials'];
    if (acao === 'https://sg-cors-check.example.org' && acac === 'true') {
      return { ok: true, evidence: `${u} reflete Origin arbitrária com Access-Control-Allow-Credentials: true.` };
    }
    if (acao === 'https://sg-cors-check.example.org') {
      return { ok: 'partial', evidence: `${u} reflete Origin arbitrária, mas sem credenciais: leitura cruzada só de dados públicos.` };
    }
  }
  return { ok: false, evidence: 'Origem arbitrária não foi refletida com credenciais nas URLs testadas.' };
}

// Segredos: o formato validado + bundle público = exposição confirmada. Se a chave está ATIVA o scanner não testa
// (usar credencial de terceiros não é permitido): fica como fato para o dono, junto com o pedido de rotação.
const HIGH_CONFIDENCE_SECRET = /service[_ ]role|sk_live|rk_live|AKIA|PRIVATE KEY|PEM|gh[pousr]_|xox[bpors]-|SG\.|postgres(ql)?:\/\/[^:]+:[^@]+@/i;

function verifySecret(result) {
  const text = JSON.stringify(result.details || {}) + ' ' + (result.message || '');
  if (HIGH_CONFIDENCE_SECRET.test(text)) {
    return { ok: true, evidence: 'Formato validado de credencial de alto privilégio em arquivo servido publicamente. Se ainda está ativa não foi testado (não se usa credencial alheia).', owner: 'Rotacione a credencial e confirme no provedor se houve uso indevido.' };
  }
  return { ok: 'needs', evidence: 'Padrão genérico de chave/token no código público; o tipo e o privilégio não foram determinados.', owner: 'Identifique a chave, confirme se é pública por design (ex.: anon key, publishable key) e rotacione se for secreta.' };
}

function verifyEngineData(result) {
  const d = result.details || {};
  const blob = JSON.stringify(d);
  const rows = Number(d.rowCount ?? d.rows ?? d.totalRows ?? 0) || (blob.match(/"(rows?Count|recordCount|count)":\s*([1-9]\d*)/) ? 1 : 0);
  const hasSample = /"sample(Data|Rows)?":\s*\[\s*\{/.test(blob) || /"data":\s*\[\s*\{/.test(blob);
  if (rows > 0 || hasSample) return { ok: true, evidence: 'O scanner leu registros reais sem autenticação de usuário (dados omitidos do relatório).' };
  return { ok: 'needs', evidence: 'A API aceitou a requisição anônima, mas nenhum registro foi lido (tabela vazia ou filtro por política).', owner: 'Confira as políticas RLS da tabela com um usuário de teste: anônimo não deve ler nem escrever.' };
}

function verifyRoutes(result) {
  const d = result.details || {};
  const crit = (d.criticalRoutes || []).filter((r) => !r.protection && r.status >= 200 && r.status < 300);
  if (crit.length) {
    return { ok: 'needs', evidence: `${crit.length} rota(s) sensível(is) respondem 200 sem redirecionar para login: ${crit.slice(0, 5).map((r) => r.path).join(', ')}.`, owner: 'Abra cada rota numa janela anônima: se mostrar dados ou ações de admin, é exposição; se for a própria tela de login ou página pública, descarte.' };
  }
  return { ok: false, evidence: 'As rotas sensíveis encontradas redirecionam para login, pedem autenticação ou são página genérica (SPA).' };
}

// Vazamento só de banner (X-Powered-By, Server, Via) é hardening; stack trace, caminho interno ou segredo não.
function verifyInfoDisclosure(result) {
  const leaks = (result.details && result.details.leaks) || [];
  const banner = /^(x-powered-by|server|via|x-aspnet(mvc)?-version|x-generator)$/i;
  if (leaks.length && leaks.every((l) => banner.test(String(l.type || l.header || '')))) {
    return { ok: 'partial', evidence: `Só banners de tecnologia: ${leaks.map((l) => `${l.type}: ${l.value}`).join(', ')}.` };
  }
  return { ok: 'needs', evidence: result.message, owner: 'Confira se a resposta expõe stack trace, caminho interno, versão vulnerável ou dado de usuário.' };
}

// ─── Classificação ───────────────────────────────────────────────
const OWNER_CHECK = {
  needs: 'Confirme o comportamento com uma conta de teste e o painel do provedor; o scanner externo não enxerga a configuração interna.',
  availability: 'Resiliência a carga não se confirma contra produção. Valide em ambiente de homologação ou pelos relatórios do CDN/WAF.',
};

async function validateAudit(audit, emit = () => {}) {
  const base = (audit.projectUrl || '').replace(/\/+$/, '');
  const out = { methodology: 'Cloudflare security-audit (adaptado para varredura externa)', confirmed: [], needs_validation: [], hardening: [], rejected: [], inconclusive: [], passed: 0 };
  const cache = {};
  const once = (k, fn) => (cache[k] = cache[k] || fn());

  // Checagem cruzada: um teste ativo que DETECTOU rate limiting refuta o "não detectado" de uma heurística passiva.
  const rateLimitPass = (audit.results || []).find((r) => r.status === 'PASS' && /rate limit/i.test(r.check) && /detectado/i.test(r.message || ''));

  for (const r of audit.results || []) {
    if (r.status === 'PASS') { out.passed++; continue; }
    if (r.status === 'INFO') continue;
    if (r.status === 'ERROR') { out.inconclusive.push({ check: r.check, message: r.message }); continue; }

    const rule = ruleFor(r.check);
    const rec = {
      fingerprint: fingerprint(base, r.check), check: r.check, title: r.message, attackClass: rule.klass, cwe: rule.cwe,
      originalSeverity: r.severity, severity: r.severity, status: r.status, evidence: null, ownerCheck: null,
      recommendation: r.details?.recommendation || null,
    };

    try {
      if (rule.kind === 'hardening') {
        rec.severity = capSeverity(r.severity, 'low');
        rec.evidence = r.message;
        out.hardening.push(rec);
        continue;
      }
      if (rule.kind === 'availability') {
        rec.evidence = r.message; rec.ownerCheck = OWNER_CHECK.availability; delete rec.severity;
        out.needs_validation.push(rec);
        continue;
      }

      let v = null;
      if (rateLimitPass && /rate limit/i.test(r.check) && /não detectado|ausente|missing/i.test(r.message || '')) {
        rec.reason = `Refutado por "${rateLimitPass.check}": ${rateLimitPass.message}`; delete rec.severity;
        out.rejected.push(rec);
        continue;
      }
      switch (rule.verify) {
        case 'infodisc': v = verifyInfoDisclosure(r); break;
        case 'git': v = await once('git', () => verifyGit(base)); break;
        case 'env': v = await once('env', () => verifyEnv(base)); break;
        case 'sourcemap': v = await once('map', () => verifySourcemap(base, r)); break;
        case 'redirect': v = await once('redir', () => verifyRedirect(base)); break;
        case 'cors': v = await verifyCors(base, r); break;
        case 'secret': v = verifySecret(r); break;
        case 'engine-data': v = verifyEngineData(r); break;
        case 'routes': v = verifyRoutes(r); break;
        case 'deterministic': v = { ok: true, evidence: r.message }; break;
        default: v = { ok: 'needs', evidence: r.message, owner: OWNER_CHECK.needs };
      }
      rec.evidence = v.evidence;
      if (v.ok === true) {
        out.confirmed.push(rec);
        if (v.owner) rec.ownerCheck = v.owner;
      } else if (v.ok === 'partial') {
        rec.severity = capSeverity(r.severity, 'low');
        out.hardening.push(rec);
      } else if (v.ok === 'needs') {
        rec.ownerCheck = v.owner || OWNER_CHECK.needs; delete rec.severity;
        out.needs_validation.push(rec);
      } else {
        rec.reason = v.evidence; delete rec.severity;
        out.rejected.push(rec);
      }
    } catch (e) {
      out.inconclusive.push({ check: r.check, message: 'Reverificação falhou: ' + e.message });
    }
  }

  const bySev = (a, b) => (SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0);
  out.confirmed.sort(bySev); out.hardening.sort(bySev);
  out.summary = {
    confirmed: out.confirmed.length,
    confirmedBySeverity: out.confirmed.reduce((m, f) => ((m[f.severity] = (m[f.severity] || 0) + 1), m), {}),
    needs_validation: out.needs_validation.length,
    hardening: out.hardening.length,
    rejected: out.rejected.length,
    inconclusive: out.inconclusive.length,
    passed: out.passed,
  };
  out.posture = out.confirmed.some((f) => f.severity === 'critical') ? 'crítica'
    : out.confirmed.some((f) => f.severity === 'high') ? 'alta exposição'
    : out.confirmed.length ? 'exposição moderada'
    : out.needs_validation.length ? 'sem vulnerabilidade confirmada; há pontos para o dono validar'
    : 'sem vulnerabilidade confirmada';
  emit({ type: 'log', level: 'info', message: `[Validação] ${out.summary.confirmed} confirmado(s), ${out.summary.needs_validation} a validar, ${out.summary.hardening} hardening, ${out.summary.rejected} descartado(s) como falso positivo.` });
  return out;
}

module.exports = { validateAudit, ruleFor };
