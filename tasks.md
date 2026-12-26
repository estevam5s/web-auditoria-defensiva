✅ Planos no site + painel admin

- precos.html (planos do site, busca do Supabase, toggle mensal/anual) + links 💳 Planos e 🛡️  Painel na navegação do index.html.
- admin.html (restrito a admin): Dashboard (MRR/ARR/ARPU/receita/conversão), Usuários (criar/excluir/mudar plano), Assinaturas, Financeiro,
Suporte (responder), Cancelamentos, Visitantes e Logs.

Verificação local (servidor Express)

/api/checkout → 401 · /api/webhook → 400 · /api/admin → 403 · signup-check ok · dashboard.html e precos.html → 200. Commit e push feitos em
estevam5s/web-auditoria-defensiva. .env não foi versionado (nenhum segredo vazou).

Pontos a finalizar (transparente)

1. Deploy: este app roda em servidor real (PM2/Docker/Railway — puppeteer não roda em serverless). Configurei o webhook para
https://supabase-guard.up.railway.app/api/webhook. Quando você definir o domínio real, me diga que eu atualizo a URL do webhook na Stripe e o
SITE_URL. No servidor, defina as variáveis do .env (Supabase + Stripe) no host.
2. O /api/audit existente é o motor real de varredura; liguei o gating de cota por plano antes de cada auditoria.

Quer que eu já deixe pronto o deploy (ex.: um railway.json/Dockerfile com as envs) e atualize o webhook assim que você passar o domínio?