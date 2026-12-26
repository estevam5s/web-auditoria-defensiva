# Cloudflare security-audit skill (vendored)

Origem: https://github.com/cloudflare/security-audit-skill (commit b76cf16), licença MIT (ver LICENSE).
Copyright (c) 2025-2026 Cloudflare, Inc.

Uso no Supabase Guard:
- `deps/scan-deps.cjs`: checagem de dependências (lockfiles → OSV) na aba "Código e dependências".
- A metodologia de validação (`VALIDATION-AND-REPORTING.md`, `ATTACK-CLASSES.md`) orienta `audit/validation.js`:
  veredito confirmado / precisa validar / hardening / descartado, "severidade exige impacto" e segunda checagem independente.
Arquivos sem modificação; testes e exemplos removidos.
