<div align="center">

<img src="public/brand-logo.png" alt="Supabase Guard" width="130" />

# Supabase Guard — Console de Auditoria Defensiva e Scanner de Segurança

**Audite a superfície de segurança de um sistema e gere relatórios (PDF/HTML) com base em normas ISO: varredura defensiva, coleta de evidências e um terminal com IA.**

O **Supabase Guard** é um **console de auditoria defensiva e scanner de segurança**: recebe um alvo, faz a **varredura** (headers, TLS, exposições, coleta de páginas via Puppeteer), avalia contra **padrões ISO** e gera **relatórios em PDF/HTML** com evidências — além de um **terminal com IA** para investigar cada auditoria. Backend em Node/Express.

🔗 **Produção:** [web-auditoria-defensiva.vercel.app](https://web-auditoria-defensiva.vercel.app)

<br/>

![Node.js](https://img.shields.io/badge/Node.js-5FA04E?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-000000?style=for-the-badge&logo=express&logoColor=white)
![Supabase](https://img.shields.io/badge/Supabase-3FCF8E?style=for-the-badge&logo=supabase&logoColor=white)
![Puppeteer](https://img.shields.io/badge/Puppeteer-40B5A4?style=for-the-badge&logo=puppeteer&logoColor=white)
![PDFKit](https://img.shields.io/badge/PDFKit-EC1C24?style=for-the-badge&logo=adobeacrobatreader&logoColor=white)
![IA](https://img.shields.io/badge/IA-8A2BE2?style=for-the-badge&logo=openai&logoColor=white)
![Segurança](https://img.shields.io/badge/Segurança-D32F2F?style=for-the-badge&logo=letsencrypt&logoColor=white)
![Stripe](https://img.shields.io/badge/Stripe-635BFF?style=for-the-badge&logo=stripe&logoColor=white)

</div>

---

## 🎯 O que é o Supabase Guard

Um **scanner de segurança defensivo**: audita a superfície pública de um sistema, coleta evidências, compara com normas ISO e entrega um relatório profissional — para avaliar e documentar a postura de segurança.

## 👥 Para quem serve

- **Times de segurança** que precisam auditar e documentar sistemas.
- Quem quer **relatórios de conformidade** (ISO) automatizados.
- Auditoria **defensiva** de sistemas próprios, com evidências.

## ✨ Funcionalidades

- **Auditoria** — varredura de segurança de um alvo (`POST /api/audit`, `GET /api/audits`, `/api/audit/:id`)
- **Relatórios** — geração em PDF e HTML (`/api/report/pdf`, `/api/report/html`, `/api/report/html/view`)
- **Coleta de evidências** — scraping com **Puppeteer**/website-scraper (`/api/scrape`)
- **Normas ISO** — checagens por padrão (`/api/iso/standards`)
- **Terminal com IA** — investigação por auditoria (`/terminal/:auditId`, `/api/terminal/:auditId/ai`)
- **Aprender** — material educativo (`/learn`)
- **Health/version** — (`/api/health`, `/api/version`)

## 🧰 Stack tecnológica

- **Node.js** + **Express** (backend, `server.js`)
- **Puppeteer** + **website-scraper** (coleta de evidências)
- **PDFKit** (relatórios PDF) + HTML
- **Supabase** (persistência das auditorias) · **Stripe** (planos)
- **archiver**, **node-fetch**, **uuid**, **cors** · **Vercel**

## 🧭 Rotas principais

- **Auditoria**: `POST /api/audit`, `GET /api/audits`, `GET /api/audit/:id`, `GET /audit/:id`
- **Relatórios**: `GET /api/report/pdf`, `/api/report/html`, `/api/report/html/view`
- **Coleta**: `POST /api/scrape`
- **ISO/IA**: `GET /api/iso/standards`, `GET /terminal/:auditId`, `POST /api/terminal/:auditId/ai`
- **Infra**: `GET /api/health`, `/api/version`, `/learn`

## 🔐 Variáveis de ambiente

```env
SUPABASE_URL=...
SUPABASE_SERVICE_ROLE_KEY=...
AI_API_KEY=...
STRIPE_SECRET_KEY=sk_live_...
PORT=3000
```

## ▶️ Como rodar localmente

```bash
npm install
cp .env.example .env    # Supabase, IA, Stripe
npm start               # node server.js (porta 3000)
```

## 📜 Scripts

| Script | Ação |
|---|---|
| `npm start` | sobe o servidor Express (`node server.js`) |
| `npm run dev` | mesmo, para desenvolvimento |

## 🛡️ Segurança

- **Auditoria defensiva**: uso autorizado, foco em avaliar e documentar a segurança.
- Coleta de evidências com **Puppeteer** em ambiente controlado.
- Relatórios com base em **normas ISO**; dados de auditoria no Supabase.
- `service_role` restrito ao servidor; sem exposição de segredos ao cliente.

## 🗺️ Roadmap

- Mais checagens (dependências, DNS, e-mail)
- Agendamento de auditorias recorrentes
- Painel web para as auditorias
- Exportação para SIEM/ticketing

## 📄 Licença

Projeto proprietário. Todos os direitos reservados ao autor.

---

<div align="center">
Feito com ❤ · <a href="https://web-auditoria-defensiva.vercel.app">web-auditoria-defensiva.vercel.app</a>
</div>
