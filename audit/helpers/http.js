/*  ═══════════════════════════════════════════════════════════════════
    HTTP Helper — Shared fetch wrapper with timeout and error handling
    ═══════════════════════════════════════════════════════════════════ */

const fetch = require('node-fetch');

const DEFAULT_TIMEOUT = 10000;

async function safeFetch(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeout || DEFAULT_TIMEOUT);

  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'User-Agent': 'SupabaseGuard/1.0 SecurityAudit',
        ...options.headers
      }
    });

    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch {}

    return {
      ok: res.ok,
      status: res.status,
      statusText: res.statusText,
      headers: Object.fromEntries(res.headers.entries()),
      text,
      json,
      url: res.url
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      statusText: err.name === 'AbortError' ? 'Timeout' : err.message,
      headers: {},
      text: '',
      json: null,
      error: err.message,
      url
    };
  } finally {
    clearTimeout(timeout);
  }
}

// Build standard Supabase headers
function supabaseHeaders(anonKey) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json'
  };
  if (anonKey) {
    headers['apikey'] = anonKey;
    headers['Authorization'] = `Bearer ${anonKey}`;
  }
  return headers;
}

// Resposta serve para analisar headers do site? (bloqueio de WAF, 429, 5xx e falha de rede não servem)
function usableForHeaders(res) {
  return !!res && res.status >= 200 && res.status < 400;
}

// Página principal: usa a resposta atual se for válida; senão a captura feita no início da auditoria.
function pickMainPage(res, config) {
  if (usableForHeaders(res)) return res;
  if (usableForHeaders(config && config._baseline)) return config._baseline;
  return null;
}

// Desafio de WAF / proteção anti-bot (o CDN parou de servir o site ao scanner).
function detectChallenge(res) {
  if (!res) return null;
  const h = res.headers || {};
  const body = (res.text || '').slice(0, 4000);
  if (/Vercel Security Checkpoint/i.test(body) || h['x-vercel-mitigated'] === 'challenge') return 'Vercel Security Checkpoint';
  if (h['cf-mitigated'] === 'challenge' || /<title>Just a moment\.\.\.<\/title>|cf-browser-verification|challenge-platform/i.test(body)) return 'Cloudflare challenge';
  if (/Request unsuccessful\. Incapsula|_Incapsula_Resource/i.test(body)) return 'Imperva/Incapsula';
  if (/akamai.*(Access Denied|Reference #)/is.test(body)) return 'Akamai';
  if ((res.status === 403 || res.status === 429) && /aws-?waf|awselb/i.test(JSON.stringify(h))) return 'AWS WAF';
  return null;
}

// O alvo expõe uma API Supabase (Kong/GoTrue)? Evita rodar 20 checks de Supabase contra um site comum.
async function probeSupabase(baseUrl) {
  const r = await safeFetch(baseUrl.replace(/\/+$/, '') + '/auth/v1/health', { timeout: 8000 });
  const t = (r.text || '').slice(0, 500);
  if (r.status === 200 && /gotrue|"name"\s*:\s*"GoTrue"|"version"/i.test(t)) return true;
  if ((r.status === 401 || r.status === 400) && /No API key found|apikey|Invalid API key/i.test(t)) return true;
  return false;
}

module.exports = { safeFetch, supabaseHeaders, usableForHeaders, pickMainPage, detectChallenge, probeSupabase };
