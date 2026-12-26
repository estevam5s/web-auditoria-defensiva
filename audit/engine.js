/*  ═══════════════════════════════════════════════════════════════════
    AUDIT ENGINE — Orchestrator
    Runs all security checks in sequence, streams results via SSE
    ═══════════════════════════════════════════════════════════════════ */

const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');

const { checkRESTExposure } = require('./checks/rest');
const { checkRPCExposure } = require('./checks/rpc');
const { checkGraphQLExposure } = require('./checks/graphql');
const { checkStorageExposure } = require('./checks/storage');
const { checkEdgeFunctions } = require('./checks/edge-functions');
const { checkRealtimeExposure } = require('./checks/realtime');
const { checkAuthEndpoints } = require('./checks/auth');
const { checkEnvExposure } = require('./checks/env-exposure');
const { checkRLSStatus } = require('./checks/rls');
const { checkCORSConfig } = require('./checks/cors-headers');
const { checkServiceKeyLeak } = require('./checks/service-key');
const { checkOpenSignup } = require('./checks/open-signup');
const { checkJWTConfig } = require('./checks/jwt');
const { checkDNSInfo } = require('./checks/dns');

// ── Deep Analysis Modules ────────────────────────────────────────
const { deepSourceCodeAnalysis } = require('./checks/source-code');
const { deepRouteDiscovery } = require('./checks/route-discovery');
const { deepVulnerabilityScanner } = require('./checks/vulnerability-scanner');
const { deepSensitiveDataDetector } = require('./checks/sensitive-data');
const { deepErrorDetector } = require('./checks/error-detector');

// ── Deep Analysis v2 — Targeted Security Modules ─────────────────
const { deepRLSCheck } = require('./checks/rls-deep');
const { deepRESTRPCLeakCheck } = require('./checks/rest-rpc-leak');
const { deepEdgeFunctionCheck } = require('./checks/edge-deep');
const { deepBundleKeyScanner } = require('./checks/bundle-keys');
const { deepStorageCheck } = require('./checks/storage-deep');
const { deepCredentialPIIDetector } = require('./checks/credential-pii');
const { detectStack } = require('./checks/stack-detector');
const { saasCustomerDataCheck } = require('./checks/saas-pii');

// ── New Advanced Modules ───────────────────────────────────────────────
const { runAutoDetect } = require('./checks/auto-detect');
const { openAPIIntrospection } = require('./checks/openapi-introspection');
const { restScanDeep } = require('./checks/rest-scan-deep');
const { relationshipRLSScan } = require('./checks/relationship-rls');
const { graphqlScan } = require('./checks/graphql-scan');
const { authSettingsScan } = require('./checks/auth-settings');
const { hardeningCheck } = require('./checks/hardening-check');

// ── New v3.3 Modules ──────────────────────────────────────────────────
const { checkPortScan }      = require('./checks/port-scanner');
const { checkSSL }           = require('./checks/ssl-analysis');
const { checkGitExposure }   = require('./checks/git-exposure');
const { checkOpenRedirect }  = require('./checks/open-redirect');

// ── DDoS, Brute Force & Security Modules ──────────────────────────────
const { checkDDoSResilience } = require('./checks/ddos-check');
const { checkBruteForce } = require('./checks/brute-force');
const { checkSecurityHeaders } = require('./checks/headers-security');
const { checkDependencyOSV } = require('./checks/dependency-osv');
const { validateAudit, ruleFor } = require('./validation');
const { probeSupabase, detectChallenge, safeFetch } = require('./helpers/http');
// Verificações que só fazem sentido contra uma API Supabase.
const SUPABASE_ONLY = new Set(['REST API Exposure', 'RPC Exposure', 'GraphQL Exposure', '🔷 GraphQL Deep Scan', 'Storage Buckets', 'Edge Functions',
  'Realtime Channels', 'Auth Endpoints', '🔐 Auth Settings Deep', 'RLS Policy Check', 'Open Signup', 'JWT Configuration', '📡 OpenAPI Introspection',
  '🔍 REST Scan Deep', '🔗 Relationship RLS Scan', '🔒 Deep RLS Misconfiguration', '🔓 REST/RPC Data Leak (GUEST/USER)', '⚡ Edge Function Role Control',
  '📦 Deep Storage Abuse', '🧑‍💼 SaaS Customer Data Exposure']);
const { checkHydraSimulation } = require('./checks/hydra-simulation');
const { checkTailscaleNetwork } = require('./checks/tailscale-network');
const { checkDosAdvanced } = require('./checks/dos-advanced');

// ── Evidence signing ─────────────────────────────────────────────
function signEvidence(data) {
  const payload = JSON.stringify(data);
  const hash = crypto.createHash('sha256').update(payload).digest('hex');
  return {
    ...data,
    evidence: {
      sha256: hash,
      timestamp: new Date().toISOString(),
      auditId: uuidv4()
    }
  };
}

// ── Severity scoring ─────────────────────────────────────────────
// Scoring logic v3 (enhanced):
//  - Semantic grouping: combines related checks (RLS Policy + Deep RLS + Relationship RLS → group 'rls')
//  - Weighted penalties: security-critical categories (RLS, Service Key, DDoS, Brute Force) penalize more
//  - Bonus: +1/+2/+3 for key controls that pass
//  - DDoS/Brute Force/SSL/Security Headers now included
//  - Floor 0, Cap 100
function calculateScore(results) {
  // ── Semantic groups — same definitions, unchanged ─────────────
  const SEMANTIC_GROUPS = [
    { group: 'rls',          pattern: /RLS|Row Level/i,                                           weight: 1.8, keyControl: true  },
    { group: 'service-key',  pattern: /Service Key/i,                                             weight: 2.0, keyControl: true  },
    { group: 'auth',         pattern: /Auth(?!or)|Open Signup/i,                                  weight: 1.4, keyControl: true  },
    { group: 'jwt',          pattern: /JWT/i,                                                      weight: 1.3, keyControl: true  },
    { group: 'bundle-keys',  pattern: /Bundle Key/i,                                              weight: 1.6, keyControl: true  },
    { group: 'credential',   pattern: /Credential|PII/i,                                          weight: 1.5, keyControl: true  },
    { group: 'env',          pattern: /\.env|Key Exposure/i,                                      weight: 1.6, keyControl: true  },
    { group: 'rest',         pattern: /REST|RPC/i,                                                 weight: 1.1                   },
    { group: 'cors',         pattern: /CORS/i,                                                     weight: 1.2, keyControl: true  },
    { group: 'storage',      pattern: /Storage/i,                                                  weight: 1.1                   },
    { group: 'graphql',      pattern: /GraphQL/i,                                                  weight: 1.0                   },
    { group: 'edge',         pattern: /Edge/i,                                                     weight: 1.0                   },
    { group: 'vuln',         pattern: /Vulnerability/i,                                            weight: 1.1                   },
    { group: 'routes',       pattern: /Route|Hidden/i,                                             weight: 0.7                   },
    { group: 'source',       pattern: /Source Code/i,                                              weight: 1.0                   },
    { group: 'sensitive',    pattern: /Sensitive Data/i,                                           weight: 1.1                   },
    { group: 'hardening',    pattern: /Hardening|Rate Limit/i,                                     weight: 0.9                   },
    { group: 'stack',        pattern: /Stack/i,                                                    weight: 0.0                   },
    { group: 'dns',          pattern: /DNS/i,                                                      weight: 0.5                   },
    { group: 'realtime',     pattern: /Realtime/i,                                                 weight: 0.8                   },
    { group: 'ddos',         pattern: /DDoS|ATTACK/i,                                              weight: 1.5, keyControl: true  },
    { group: 'brute-force',  pattern: /Brute Force|Lockout/i,                                      weight: 1.4, keyControl: true  },
    { group: 'ssl',          pattern: /SSL|TLS/i,                                                  weight: 1.3, keyControl: true  },
    { group: 'security-headers', pattern: /Security Headers/i,                                    weight: 0.8                   },
    { group: 'hydra',        pattern: /Hydra/i,                                                    weight: 1.5, keyControl: true  },
    { group: 'network',      pattern: /Network|Tailscale|VPN/i,                                    weight: 1.2, keyControl: true  },
    { group: 'dos-advanced', pattern: /DoS Avançado|Slowloris|ReDoS|Connection Exhaustion/i,       weight: 1.3, keyControl: true  },
    { group: 'port-scan',    pattern: /Port Scan|Serviços.*Expostos|Portas.*Abertas/i,             weight: 2.0, keyControl: true  },
    { group: 'git-exposure', pattern: /Git Exposure|\.git|docker-compose|\.env\b/i,               weight: 2.0, keyControl: true  },
    { group: 'open-redirect',pattern: /Open Redirect|Redirecionamento.*Aberto/i,                  weight: 1.5, keyControl: true  },
    { group: 'saas-pii',     pattern: /SaaS Customer|Customer Data/i,                             weight: 1.8, keyControl: true  },
  ];

  // ── Severity → base penalty ───────────────────────────────────
  const FAIL_PEN = { critical: 22, high: 13, medium: 6, low: 2, info: 0 };
  const WARN_PEN = { critical:  7, high:  4, medium: 2, low: 1, info: 0 };
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

  function getGroup(check) {
    if (!check) return 'other';
    for (const { group, pattern } of SEMANTIC_GROUPS) {
      if (pattern.test(check)) return group;
    }
    const raw = check.replace(/^[^\w]*/u, '');
    return raw.split(' — ')[0].trim() || 'other';
  }

  // ── Collect all failures/warnings per semantic group ──────────
  const groups = {};
  for (const result of results) {
    const s = result.status;
    if (s !== 'FAIL' && s !== 'WARN') continue;
    const group = getGroup(result.check);
    if (!groups[group]) {
      const def = SEMANTIC_GROUPS.find(g => g.group === group);
      groups[group] = { items: [], weight: def?.weight ?? 1.0, keyControl: def?.keyControl ?? false };
    }
    groups[group].items.push(result);
  }

  // ── Compute penalty per group ─────────────────────────────────
  let penaltyTotal = 0;
  let criticalFailCount = 0;
  let highFailCount = 0;

  for (const [, { items, weight }] of Object.entries(groups)) {
    if (weight === 0) continue;

    // Sort: FAIL first, then by severity descending
    items.sort((a, b) => {
      const sr = { FAIL: 2, WARN: 1 };
      return (sr[b.status] * 10 + SEV_RANK[b.severity]) - (sr[a.status] * 10 + SEV_RANK[a.severity]);
    });

    const worst = items[0];
    const isFail = worst.status === 'FAIL';
    const sev = worst.severity || 'low';

    // Base penalty from worst result
    const base = isFail ? (FAIL_PEN[sev] ?? 4) : (WARN_PEN[sev] ?? 1);

    // Depth multiplier: each additional failure in same group adds 12%, capped at 1.6×
    const extraCount = Math.min(items.length - 1, 5);
    const depthMult = 1 + extraCount * 0.12;

    // Raw group penalty
    const groupPenalty = Math.round(base * weight * depthMult);
    penaltyTotal += groupPenalty;

    if (isFail && sev === 'critical') criticalFailCount++;
    if (isFail && (sev === 'critical' || sev === 'high')) highFailCount++;
  }

  // ── Amplification: many critical failures compound risk ────────
  // 3+ critical groups: +10%; 5+: +20%; 7+: +30%
  if (criticalFailCount >= 7) {
    penaltyTotal = Math.round(penaltyTotal * 1.30);
  } else if (criticalFailCount >= 5) {
    penaltyTotal = Math.round(penaltyTotal * 1.20);
  } else if (criticalFailCount >= 3) {
    penaltyTotal = Math.round(penaltyTotal * 1.10);
  }

  let score = 100 - penaltyTotal;

  // ── Bonuses for key controls that genuinely pass ───────────────
  const KEY_PASS_BONUSES = [
    { pattern: /RLS Policy/i,                 bonus: 2 },
    { pattern: /Service Key/i,                bonus: 2 },
    { pattern: /JWT/i,                        bonus: 1 },
    { pattern: /CORS/i,                       bonus: 1 },
    { pattern: /Auth Endpoints/i,             bonus: 1 },
    { pattern: /DDoS — Proteção CDN/i,        bonus: 3 },
    { pattern: /DDoS — WAF/i,                 bonus: 2 },
    { pattern: /DDoS — Rate Limiting/i,        bonus: 2 },
    { pattern: /Brute Force.*PASS/i,           bonus: 2 },
    { pattern: /Account Lockout.*PASS/i,       bonus: 2 },
    { pattern: /SSL\/TLS.*PASS/i,              bonus: 2 },
    { pattern: /Security Headers.*PASS/i,      bonus: 1 },
    { pattern: /Credential\/PII.*PASS/i,       bonus: 3 },
    { pattern: /Git Exposure.*PASS/i,          bonus: 2 },
    { pattern: /Port Scan.*PASS/i,             bonus: 1 },
  ];
  for (const { pattern, bonus } of KEY_PASS_BONUSES) {
    const passing = results.filter(r => pattern.test(r.check || '') && r.status === 'PASS');
    if (passing.length > 0) score += bonus;
  }

  return Math.max(0, Math.min(100, Math.round(score)));
}

function getScoreGrade(score) {
  if (score >= 88) return { grade: 'A', color: '#00ff41', label: 'Excelente' };
  if (score >= 72) return { grade: 'B', color: '#7fff00', label: 'Bom' };
  if (score >= 52) return { grade: 'C', color: '#ffff00', label: 'Atenção' };
  if (score >= 32) return { grade: 'D', color: '#ff8c00', label: 'Risco Elevado' };
  return { grade: 'F', color: '#ff0040', label: 'Crítico — Ação Imediata' };
}

// ── Production Readiness Verdict ─────────────────────────────────
function getProductionVerdict(score, results) {
  const criticalFails = results.filter(r => r.status === 'FAIL' && r.severity === 'critical');
  const credentialFails = results.filter(r =>
    r.status === 'FAIL' && /Service Key|\.env|Credential|PII|saas/i.test(r.check)
  );
  const criticalWarns = results.filter(r => r.status === 'WARN' && r.severity === 'critical');

  const hasCriticalFail   = criticalFails.length > 0;
  const hasCredentialFail = credentialFails.length > 0;
  const hasCriticalWarn   = criticalWarns.length > 0;
  const scoreOk           = score >= 85;

  const reasons  = [];
  const blockers = [];

  if (scoreOk && !hasCriticalFail && !hasCredentialFail && !hasCriticalWarn) {
    reasons.push(`Score ${score}/100 ≥ 85`);
    reasons.push('Zero falhas críticas');
    reasons.push('Nenhuma credencial exposta');
    reasons.push('Sem alertas críticos');
    return { verdict: 'APTO', label: 'Apto para Produção', color: '#00ff41', reasons, blockers };
  }

  if (scoreOk && !hasCriticalFail && !hasCredentialFail && hasCriticalWarn) {
    reasons.push(`Score ${score}/100 ≥ 85`);
    reasons.push('Zero falhas críticas');
    criticalWarns.forEach(w => blockers.push(`Alerta crítico: ${w.check}`));
    return { verdict: 'APTO_COM_RESSALVAS', label: 'Apto com Ressalvas', color: '#ffaa00', reasons, blockers };
  }

  if (!scoreOk) blockers.push(`Score ${score}/100 abaixo do mínimo (85)`);
  criticalFails.forEach(f => blockers.push(`Falha crítica: ${f.check}`));
  credentialFails.forEach(f => blockers.push(`Credencial exposta: ${f.check}`));
  return { verdict: 'NAO_APTO', label: 'Não Apto para Produção', color: '#ff0040', reasons, blockers };
}

// ── Main audit runner ────────────────────────────────────────────
async function runFullAudit(config, emit) {
  const auditStart = Date.now();
  const results = [];

  // Store original website URL before auto-detect may override projectUrl with supabase URL
  config._websiteUrl = config.projectUrl;

  // Captura base do site ANTES das varreduras pesadas: se o WAF/CDN bloquear o scanner depois
  // (429, desafio, 5xx), as verificações de headers usam esta resposta em vez de acusar falha falsa.
  try {
    config._baseline = await safeFetch(config._websiteUrl, { timeout: 15000 });
    emit({ type: 'log', level: 'info', message: `[Baseline] ${config._websiteUrl} → HTTP ${config._baseline.status}${config._baseline.url && config._baseline.url !== config._websiteUrl ? ' (final: ' + config._baseline.url + ')' : ''}` });
  } catch (_) { config._baseline = null; }

  const checks = [
    { name: '🔑 Auto-Detect Credentials', fn: runAutoDetect, enabled: config.options.checkAutoDetect !== false, usesEmit: true },
    { name: 'DNS & Connectivity', fn: checkDNSInfo, enabled: true },
    { name: 'REST API Exposure', fn: checkRESTExposure, enabled: config.options.checkREST },
    { name: 'RPC Exposure', fn: checkRPCExposure, enabled: config.options.checkRPC },
    { name: 'GraphQL Exposure', fn: checkGraphQLExposure, enabled: config.options.checkGraphQL },
    { name: '🔷 GraphQL Deep Scan', fn: graphqlScan, enabled: config.options.checkGraphQLDeep !== false, usesEmit: true },
    { name: 'Storage Buckets', fn: checkStorageExposure, enabled: config.options.checkStorage },
    { name: 'Edge Functions', fn: checkEdgeFunctions, enabled: config.options.checkEdgeFunctions },
    { name: 'Realtime Channels', fn: checkRealtimeExposure, enabled: config.options.checkRealtime },
    { name: 'Auth Endpoints', fn: checkAuthEndpoints, enabled: config.options.checkAuth },
    { name: '🔐 Auth Settings Deep', fn: authSettingsScan, enabled: config.options.checkAuthDeep !== false, usesEmit: true },
    { name: '.env / Key Exposure', fn: checkEnvExposure, enabled: config.options.checkEnvExposure },
    { name: 'RLS Policy Check', fn: checkRLSStatus, enabled: config.options.checkRLS },
    { name: 'CORS Headers', fn: checkCORSConfig, enabled: config.options.checkCORS },
    { name: 'Service Key Leak', fn: checkServiceKeyLeak, enabled: true },
    { name: 'Open Signup', fn: checkOpenSignup, enabled: true },
    { name: 'JWT Configuration', fn: checkJWTConfig, enabled: true },
    // ── NEW v3.3: Port Scan, SSL, Git Exposure, Open Redirect ──
    { name: '🔌 Port Scan', fn: checkPortScan, enabled: config.options.checkPortScan !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔒 SSL/TLS Analysis', fn: checkSSL, enabled: config.options.checkSSL !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔍 Git Exposure Check', fn: checkGitExposure, enabled: config.options.checkGitExposure !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔗 Open Redirect Check', fn: checkOpenRedirect, enabled: config.options.checkOpenRedirect !== false, usesEmit: true, useWebsiteUrl: true },
    // ── NEW v3: DDoS, Brute Force & Security Headers ──
    { name: '🌐 DDoS & DoS Resilience', fn: checkDDoSResilience, enabled: config.options.checkDDoS !== false, usesEmit: true },
    { name: '🔓 Brute Force Login Check', fn: checkBruteForce, enabled: config.options.checkBruteForce !== false, usesEmit: true },
    { name: '🛡️ Security Headers Analysis', fn: checkSecurityHeaders, enabled: config.options.checkSecurityHeaders !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔱 Hydra Credential Attack Check', fn: checkHydraSimulation, enabled: config.options.checkHydra !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🌐 Tailscale & Network Security', fn: checkTailscaleNetwork, enabled: config.options.checkTailscale !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🌊 Advanced DoS Analysis', fn: checkDosAdvanced, enabled: config.options.checkDosAdvanced !== false, usesEmit: true, useWebsiteUrl: true },
    // ── Advanced Supabase Modules (dependem de credenciais) ──
    { name: '📡 OpenAPI Introspection', fn: openAPIIntrospection, enabled: config.options.checkOpenAPI !== false, usesEmit: true },
    { name: '🔍 REST Scan Deep', fn: restScanDeep, enabled: config.options.checkRESTDeep !== false, usesEmit: true },
    { name: '🔗 Relationship RLS Scan', fn: relationshipRLSScan, enabled: config.options.checkRelationshipRLS !== false, usesEmit: true },
    { name: '⚙️ Hardening & Rate Limiting', fn: hardeningCheck, enabled: config.options.checkHardening !== false, usesEmit: true },
    // ── Deep Analysis Modules — use _websiteUrl for web checks ──
    { name: '🔬 Deep Source Code Analysis', fn: deepSourceCodeAnalysis, enabled: config.options.checkDeepSource !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🗺️ Hidden Route Discovery', fn: deepRouteDiscovery, enabled: config.options.checkDeepRoutes !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🛡️ Vulnerability Scanner', fn: deepVulnerabilityScanner, enabled: config.options.checkDeepVuln !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔍 Sensitive Data Detector', fn: deepSensitiveDataDetector, enabled: config.options.checkDeepSensitive !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🐛 Error Detector', fn: deepErrorDetector, enabled: config.options.checkDeepErrors !== false, usesEmit: true, useWebsiteUrl: true },
    // ── Deep Analysis v2 — Targeted Security ──
    { name: '🔒 Deep RLS Misconfiguration', fn: deepRLSCheck, enabled: config.options.checkDeepRLS !== false, usesEmit: true },
    { name: '🔓 REST/RPC Data Leak (GUEST/USER)', fn: deepRESTRPCLeakCheck, enabled: config.options.checkDeepRESTRPC !== false, usesEmit: true },
    { name: '⚡ Edge Function Role Control', fn: deepEdgeFunctionCheck, enabled: config.options.checkDeepEdge !== false, usesEmit: true },
    { name: '🔑 Bundle Key Scanner', fn: deepBundleKeyScanner, enabled: config.options.checkDeepBundleKeys !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '📦 Deep Storage Abuse', fn: deepStorageCheck, enabled: config.options.checkDeepStorage !== false, usesEmit: true },
    { name: '🕵️ Credential & PII Detector', fn: deepCredentialPIIDetector, enabled: config.options.checkDeepCredPII !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🧑‍💼 SaaS Customer Data Exposure', fn: saasCustomerDataCheck, enabled: config.options.checkSaasPII !== false, usesEmit: true },
    // ── Dependências do front-end × base OSV (checagem de dependências da skill Cloudflare) ──
    { name: '📦 Dependências conhecidas (OSV)', fn: checkDependencyOSV, enabled: config.options.checkDependencies !== false, usesEmit: true, useWebsiteUrl: true },
    { name: '🔧 Stack Detection', fn: detectStack, enabled: true, usesEmit: true, useWebsiteUrl: true },
  ];

  const enabledChecks = checks.filter(c => c.enabled);

  emit({
    type: 'info',
    message: `Executando ${enabledChecks.length} verificações de segurança...`,
    total: enabledChecks.length
  });

  let supabaseApi = null; // decidido depois do auto-detect
  const skippedSupabase = [];
  for (let i = 0; i < enabledChecks.length; i++) {
    const check = enabledChecks[i];
    if (SUPABASE_ONLY.has(check.name)) {
      if (supabaseApi === null) {
        supabaseApi = await probeSupabase(config.projectUrl).catch(() => false);
        emit({ type: 'log', level: 'info', message: supabaseApi
          ? `[Escopo] API Supabase confirmada em ${config.projectUrl}.`
          : `[Escopo] ${config.projectUrl} não expõe API Supabase: as verificações específicas de Supabase serão puladas.` });
      }
      if (!supabaseApi) { skippedSupabase.push(check.name.replace(/^[^\p{L}]+/u, '')); continue; }
    }
    
    emit({
      type: 'progress',
      message: `[${i + 1}/${enabledChecks.length}] Verificando: ${check.name}...`,
      step: i + 1,
      total: enabledChecks.length
    });

    try {
      // Web-focused checks should analyze the original website URL, not the Supabase API URL
      const checkConfig = check.useWebsiteUrl && config._websiteUrl && config._websiteUrl !== config.projectUrl
        ? { ...config, projectUrl: config._websiteUrl }
        : config;

      const result = check.usesEmit
        ? await check.fn(checkConfig, emit)
        : await check.fn(checkConfig);
      
      let items = [];
      let catalogData = null;
      
      if (result && typeof result === 'object') {
        if (Array.isArray(result)) {
          items = result;
        } else if (result.results) {
          items = Array.isArray(result.results) ? result.results : [result.results];
          catalogData = result;
        } else if (result.detected) {
          items = Array.isArray(result.results) ? result.results : [result];
          catalogData = result;
        }
      } else {
        items = [result];
      }
      
      for (const item of items) {
        results.push(item);
        emit({
          type: 'result',
          data: item
        });
      }
      
      if (catalogData) {
        if (catalogData.catalog) config._catalog = catalogData.catalog;
        if (catalogData.tableTests) config._restScanResults = catalogData.tableTests;
        if (catalogData.findings) config._relationshipResults = catalogData.findings;
        if (catalogData.schema) config._graphqlResults = catalogData.schema;
        if (catalogData.detected) {
          let supabaseAlive = !!catalogData.detected.supabaseUrl;
          if (supabaseAlive) {
            // Só troca o alvo se o projeto detectado existir: refs mortas no bundle geravam falsos críticos.
            try {
              await require('dns').promises.lookup(new URL(catalogData.detected.supabaseUrl).hostname);
            } catch (_) {
              supabaseAlive = false;
              const dead = {
                check: 'Auto-Detect — Projeto Supabase inexistente',
                status: 'INFO',
                severity: 'info',
                message: `O bundle referencia ${catalogData.detected.supabaseUrl}, mas o domínio não resolve (projeto removido ou pausado). As verificações seguem no site original.`,
                details: { detectedUrl: catalogData.detected.supabaseUrl, recommendation: 'Remova referências a projetos antigos do código do front-end.' }
              };
              results.push(dead);
              emit({ type: 'result', data: dead });
            }
          }
          if (supabaseAlive) {
            // Update projectUrl to the Supabase API URL for subsequent Supabase checks
            // _websiteUrl keeps the original website URL for web-focused checks
            config.projectUrl = catalogData.detected.supabaseUrl;
            config._supabaseUrl = catalogData.detected.supabaseUrl;
            // Also extract and store the project ref from the detected Supabase URL
            const detectedRef = catalogData.detected.supabaseUrl.match(/https?:\/\/([a-z0-9]+)\.supabase\.co/);
            if (detectedRef) config.projectRef = detectedRef[1];
          }
          if (catalogData.detected.anonKey) config.anonKey = catalogData.detected.anonKey;
          if (catalogData.detected.serviceRoleKey) config._serviceRoleKey = catalogData.detected.serviceRoleKey;
        }
      }
    } catch (err) {
      const errorResult = {
        check: check.name,
        status: 'ERROR',
        severity: 'info',
        message: `Erro ao executar: ${err.message}`,
        details: null
      };
      results.push(errorResult);
      emit({ type: 'result', data: errorResult });
    }

    // Small delay between checks for readability
    await new Promise(r => setTimeout(r, 300));
  }

  if (skippedSupabase.length) {
    const r = { check: 'Escopo — Verificações de Supabase', status: 'INFO', severity: 'info',
      message: `${skippedSupabase.length} verificação(ões) específicas de Supabase não se aplicam: ${config.projectUrl} não expõe /auth/v1 nem /rest/v1.`,
      details: { skipped: skippedSupabase, recommendation: 'Para auditar o banco, informe a URL do projeto Supabase (https://<ref>.supabase.co) e a anon key.' } };
    results.push(r); emit({ type: 'result', data: r });
  }
  // O CDN/WAF passou a bloquear o scanner? Os resultados depois do bloqueio ficam incompletos.
  try {
    const after = await safeFetch(config._websiteUrl || config.projectUrl, { timeout: 10000 });
    const ch = detectChallenge(after);
    if (ch) {
      const r = { check: 'Escopo — Proteção anti-bot ativa', status: 'INFO', severity: 'info',
        message: `${ch} passou a desafiar o scanner durante a varredura (HTTP ${after.status}). É uma defesa funcionando; verificações feitas depois do bloqueio podem ter ficado inconclusivas.`,
        details: { protection: ch, status: after.status, recommendation: 'Para uma varredura completa, libere o IP do scanner no WAF durante a janela de teste.' } };
      results.push(r); emit({ type: 'result', data: r });
      config._challenge = ch;
    }
  } catch (_) {}

  // ── Segunda checagem (metodologia Cloudflare security-audit) ──
  // Reverifica exposições por um caminho independente, separa confirmado / a validar / hardening / descartado
  // e ajusta a severidade ao impacto demonstrado ANTES de calcular a nota.
  emit({ type: 'progress', message: 'Validando achados (segunda checagem)...', step: enabledChecks.length, total: enabledChecks.length });
  let validation = null;
  try {
    validation = await validateAudit({ projectUrl: config._websiteUrl || config.projectUrl, results }, emit);
    const byCheck = new Map();
    for (const [verdict, list] of [['confirmed', validation.confirmed], ['needs_validation', validation.needs_validation], ['hardening', validation.hardening], ['rejected', validation.rejected]]) {
      for (const f of list) byCheck.set(f.check, { verdict, f });
    }
    for (const r of results) {
      const hit = byCheck.get(r.check);
      if (!hit) continue;
      r.verdict = hit.verdict;
      r.attackClass = hit.f.attackClass;
      r.cwe = hit.f.cwe;
      if (hit.f.evidence) r.validationEvidence = hit.f.evidence;
      if (hit.verdict === 'rejected') {
        r.originalStatus = r.status; r.originalSeverity = r.severity;
        r.status = 'INFO'; r.severity = 'info';
        r.message = `[Descartado na reverificação] ${r.message}`;
      } else if (hit.verdict === 'hardening' && hit.f.severity !== r.severity) {
        r.originalSeverity = r.severity; r.severity = hit.f.severity;
      }
    }
  } catch (e) {
    emit({ type: 'log', level: 'warn', message: `[Validação] falhou: ${e.message}` });
  }

  const score = calculateScore(results);
  const grade = getScoreGrade(score);
  const productionReady = getProductionVerdict(score, results);
  const duration = ((Date.now() - auditStart) / 1000).toFixed(1);

  const summary = {
    // Always use the original website URL entered by the user, not the Supabase API URL
    // that auto-detect may have set on config.projectUrl for internal checks
    projectUrl: config._websiteUrl || config.projectUrl,
    // Keep the Supabase project ref (may have been populated by auto-detect)
    projectRef: config.projectRef,
    // If auto-detect found a Supabase URL different from the original input, store it separately
    supabaseUrl: config._supabaseUrl && config._supabaseUrl !== (config._websiteUrl || config.projectUrl)
      ? config._supabaseUrl
      : undefined,
    score,
    grade,
    productionReady,
    totalChecks: results.length,
    passed: results.filter(r => r.status === 'PASS').length,
    failed: results.filter(r => r.status === 'FAIL').length,
    warnings: results.filter(r => r.status === 'WARN').length,
    errors: results.filter(r => r.status === 'ERROR').length,
    info: results.filter(r => r.status === 'INFO').length,
    duration: `${duration}s`,
    validation,
    results,
    catalogData: {
      openapi: config._catalog,
      restScan: config._restScanResults,
      relationship: config._relationshipResults,
      graphql: config._graphqlResults,
      edgeFunctions: config._edgeFunctionsResults,
      allResults: results
    }
  };

  return signEvidence(summary);
}

module.exports = { runFullAudit };
