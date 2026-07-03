# Relatório de Segurança — SupabaseGuard (web-auditoria-defensiva)

**Data:** 2026-07-03 · **Escopo:** app Express + Puppeteer/scraper + Supabase (uso autorizado, defensivo)
**Alvo:** https://web-auditoria-defensiva.vercel.app · Supabase `zvzqeagukvbfpblxenuw`

## Sumário executivo

O app (uma ferramenta de auditoria de segurança de projetos Supabase) já tinha boa base: headers de
segurança, rate limiting (Retry-After) e um guard SSRF parcial. Pentest reforçou o SSRF (faltava
bloquear **metadata da cloud 169.254**), adicionou CSP e removeu X-Powered-By, e corrigiu deps. RLS
efetivo, webhook idempotente. **1 achado real pendente de ação do usuário: GitHub token no histórico git.**

| Antes | Depois |
|---|---|
| SSRF sem metadata, CSP ausente, X-Powered-By, uuid moderate | SSRF metadata bloqueado, CSP+headers, 0 deps vulns |

## Findings & correções

### ✅ Hardening — SSRF: metadata da cloud não bloqueada (A10) — CORRIGIDO
- **Risco:** o endpoint `/api/audit` recebe uma URL do usuário e a busca (scraper/puppeteer). O guard
  existente bloqueava localhost/127./10./192.168./172.16-31, **mas NÃO `169.254.169.254` (metadata AWS/GCP),
  `0.0.0.0`, CGNAT `100.64/10`, nem IPv6 loopback/ULA**.
- **Correção:** guard reescrito em `server.js` — extrai o host e bloqueia metadata (169.254 + hostnames
  metadata.google.internal/instance-data), loopback, privados, CGNAT, `.local`/`.internal` e IPv6 (::1/fc/fd/fe8-b).
- **Retest (live):** `POST /api/audit` com `169.254.169.254`, `localhost`, `127.0.0.1` → **HTTP 400**.

### ✅ Corrigido — CSP ausente + X-Powered-By (A05)
- Adicionado `Content-Security-Policy` (allowlist Supabase/Stripe, frame-ancestors 'none') ao middleware
  de headers existente + `app.disable('x-powered-by')`. Retest: 2 → 1 finding.

### ✅ Corrigido — uuid <11.1.1 (A06 · MÉDIO)
- `uuid ^9 → ^11.1.1` (+ override). O app usa `uuid.v4()` (compatível). `npm audit` → **0 vulnerabilidades**.

### 🟠 ALTO — GitHub token no histórico git (A07) — ⚠️ AÇÃO DO USUÁRIO
- **Evidência:** `ghp_5Nfx3K…` presente em commits antigos (ex.: 16e4999) — **já removido do HEAD** mas
  recuperável no histórico.
- **Ação obrigatória:** **rotacionar** esse token no GitHub e **expurgar o histórico** (git filter-repo/BFG).
  Não é possível "corrigir" só removendo do HEAD.

### ✅ OK — RLS · Webhook · Rate limiting
- RLS efetivo (0 tabelas com leitura anônima). Webhook Stripe valida assinatura + idempotência.
  Rate limiting já presente (Retry-After); `/api/health` é isento (esperado).

### ℹ️ Falsos-positivos
- Os "Private Key" CRÍTICOS do scanner de segredos são os **próprios regex de detecção** da ferramenta
  (audit/checks/*.js) — não são segredos reais. O `role:service_role` em python-scripts-generator.js é um
  payload de teste de forja de JWT (parte do produto), não uma credencial.

## Residual (aceito · LOW)
- CSP `unsafe-inline` (necessário para o front atual).

## Mapa OWASP 2021
A01 ✅ · A05 ✅ (CSP/headers) · A06 ✅ (uuid) · A07 ⚠️ (token no histórico — rotacionar) · A10 ✅ (SSRF metadata)
