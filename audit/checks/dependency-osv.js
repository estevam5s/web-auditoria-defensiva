/*  CHECK: Bibliotecas do front-end com vulnerabilidade conhecida (OSV)
    Detecta versões nos bundles públicos e consulta api.osv.dev (mesma base da checagem de dependências
    da skill security-audit da Cloudflare). Envia só nome + versão de pacotes públicos do npm.
    Uma versão afetada é "precisa validar": a advisory existe, mas se o código do site alcança a parte
    vulnerável depende do uso (decisão de alcance, como na skill). */

const { safeFetch } = require('../helpers/http');

const OSV = 'https://api.osv.dev/v1';

// [pacote npm, regex com a versão no grupo 1, onde procurar]
const DETECTORS = [
  ['next', /window\.next\s*=\s*\{\s*version:\s*"(\d+\.\d+\.\d+[\w.-]*)"/, 'js'],
  ['next', /"next":"(\d+\.\d+\.\d+)"/, 'js'],
  ['react-dom', /reconcilerVersion:\s*"(\d+\.\d+\.\d+)"/, 'js'],
  ['react', /\bversion:\s*"(1[6-9]\.\d+\.\d+|2\d\.\d+\.\d+)"[^"]{0,40}?(?:__SECRET_INTERNALS|__CLIENT_INTERNALS)/, 'js'],
  ['jquery', /jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/, 'js'],
  ['jquery', /jquery[.-](\d+\.\d+\.\d+)(?:\.min)?\.js/i, 'src'],
  ['bootstrap', /Bootstrap v(\d+\.\d+\.\d+)/, 'js'],
  ['bootstrap', /bootstrap@(\d+\.\d+\.\d+)/, 'src'],
  ['vue', /Vue\.js v(\d+\.\d+\.\d+)/, 'js'],
  ['@angular/core', /ng-version="(\d+\.\d+\.\d+)"/, 'html'],
  ['lodash', /@license\s+Lodash[^\n]{0,80}?(\d+\.\d+\.\d+)/i, 'js'],
  ['lodash', /lodash@(\d+\.\d+\.\d+)/, 'src'],
  ['moment', /moment@(\d+\.\d+\.\d+)/, 'src'],
  ['@supabase/supabase-js', /supabase-js(?:-web)?\/(\d+\.\d+\.\d+)/, 'js'],
  ['axios', /axios\/(\d+\.\d+\.\d+)/, 'js'],
  ['dompurify', /DOMPurify (\d+\.\d+\.\d+)/, 'js'],
  ['three', /REVISION\s*=\s*"(1\d\d)"/, 'js'],
];

async function postJson(url, body) {
  const res = await safeFetch(url, { method: 'POST', timeout: 15000, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`OSV HTTP ${res.status}`);
  return res.json;
}

function osvSeverity(v) {
  const s = (v.database_specific && v.database_specific.severity) || '';
  const map = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
  return map[String(s).toUpperCase()] || 'medium';
}

function fixedFor(v, name) {
  const out = new Set();
  for (const a of v.affected || []) {
    if (a.package?.name !== name) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) out.add(e.fixed);
  }
  return [...out];
}

async function checkDependencyOSV(config, emit = () => {}) {
  const base = config.projectUrl;
  const results = [];
  const page = config._baseline && config._baseline.status === 200 ? config._baseline : await safeFetch(base, { timeout: 12000 });
  if (!page.text) {
    return [{ check: 'Dependências — Bibliotecas do front-end', status: 'ERROR', severity: 'info', message: 'Página principal indisponível; bibliotecas não identificadas.' }];
  }
  const pageUrl = page.url || base;
  const srcs = [...page.text.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => { try { return new URL(m[1], pageUrl).href; } catch { return null; } }).filter(Boolean);
  const origin = new URL(pageUrl).origin;
  const sameOrigin = srcs.filter((u) => u.startsWith(origin)).slice(0, 25);

  const found = new Map(); // name -> {version, where}
  const scan = (text, kind, where) => {
    for (const [name, re, k] of DETECTORS) {
      if (k !== kind || found.has(name)) continue;
      const m = text.match(re);
      if (m) found.set(name, { version: name === 'three' ? `0.${m[1]}.0` : m[1], where });
    }
  };
  scan(page.text, 'html', pageUrl);
  srcs.forEach((u) => scan(u, 'src', u));
  emit({ type: 'log', level: 'info', message: `[Dependências] Lendo ${sameOrigin.length} script(s) do site para identificar versões...` });
  let fetched = 0;
  for (const u of sameOrigin) {
    const r = await safeFetch(u, { timeout: 10000 });
    if (r.status === 200 && r.text) { fetched++; scan(r.text.slice(0, 3_000_000), 'js', u); }
  }
  if (sameOrigin.length && !fetched && !found.size) {
    return [{ check: 'Dependências — Bibliotecas do front-end', status: 'ERROR', severity: 'info', message: `Inconclusivo: nenhum dos ${sameOrigin.length} scripts do site foi servido ao scanner (bloqueio do CDN/WAF ou erro).` }];
  }

  const pkgs = [...found.entries()].map(([name, v]) => ({ name, ...v }));
  if (!pkgs.length) {
    results.push({ check: 'Dependências — Bibliotecas do front-end', status: 'INFO', severity: 'info', message: 'Nenhuma versão de biblioteca conhecida foi identificada nos bundles públicos.', details: { scripts: sameOrigin.length } });
    return results;
  }
  emit({ type: 'log', level: 'info', message: `[Dependências] Identificadas: ${pkgs.map((p) => p.name + '@' + p.version).join(', ')}. Consultando OSV...` });

  let batch;
  try {
    batch = await postJson(`${OSV}/querybatch`, { queries: pkgs.map((p) => ({ package: { name: p.name, ecosystem: 'npm' }, version: p.version })) });
  } catch (e) {
    return [{ check: 'Dependências — Consulta OSV', status: 'ERROR', severity: 'info', message: `Não foi possível consultar a base OSV: ${e.message}`, details: { packages: pkgs } }];
  }

  const affected = [];
  for (let i = 0; i < pkgs.length; i++) {
    const ids = (batch.results?.[i]?.vulns || []).map((v) => v.id).slice(0, 20);
    if (!ids.length) continue;
    const vulns = [];
    for (const id of ids) {
      const v = await safeFetch(`${OSV}/vulns/${encodeURIComponent(id)}`, { timeout: 10000 });
      if (!v.json) continue;
      vulns.push({
        id, aliases: (v.json.aliases || []).filter((a) => a.startsWith('CVE-')), summary: (v.json.summary || '').slice(0, 200),
        severity: osvSeverity(v.json), fixed: fixedFor(v.json, pkgs[i].name), url: `https://osv.dev/vulnerability/${id}`,
      });
    }
    affected.push({ ...pkgs[i], vulns });
  }

  results.push({
    check: 'Dependências — Bibliotecas identificadas',
    status: 'INFO', severity: 'info',
    message: `${pkgs.length} biblioteca(s) com versão identificada: ${pkgs.map((p) => p.name + '@' + p.version).join(', ')}.`,
    details: { packages: pkgs, source: 'bundles públicos do site', database: 'OSV (api.osv.dev)' },
  });

  for (const a of affected) {
    const worst = a.vulns.reduce((w, v) => (['low', 'medium', 'high', 'critical'].indexOf(v.severity) > ['low', 'medium', 'high', 'critical'].indexOf(w) ? v.severity : w), 'low');
    const fixes = [...new Set(a.vulns.flatMap((v) => v.fixed))].sort((x, y) => x.localeCompare(y, undefined, { numeric: true }));
    results.push({
      check: `Dependências — ${a.name}@${a.version} com advisory conhecida`,
      status: ['high', 'critical'].includes(worst) ? 'FAIL' : 'WARN',
      severity: worst,
      message: `${a.name}@${a.version} tem ${a.vulns.length} advisory(ies) na OSV (${a.vulns.map((v) => v.aliases[0] || v.id).slice(0, 5).join(', ')}).`,
      details: {
        package: a.name, version: a.version, detectedIn: a.where, advisories: a.vulns,
        recommendation: fixes.length ? `Atualize ${a.name} para uma versão corrigida (a menor listada: ${fixes[0]}; prefira a última estável da sua linha).` : `Atualize ${a.name} para a última versão estável.`,
        reachability: 'Não verificado: o scanner externo não sabe se o site usa a função afetada. Confira o resumo de cada advisory contra o uso real.',
      },
    });
  }
  if (!affected.length) {
    results.push({ check: 'Dependências — Advisories conhecidas', status: 'PASS', severity: 'info', message: `Nenhuma advisory na OSV para as ${pkgs.length} versão(ões) identificada(s).` });
  }
  return results;
}

module.exports = { checkDependencyOSV };
