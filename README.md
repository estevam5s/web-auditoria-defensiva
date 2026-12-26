<div align="center">

<img src="public/brand-logo.png" alt="Supabase Guard" width="120" />

# Supabase Guard

**Console de auditoria defensiva e scanner de segurança para projetos Supabase e aplicações web, com relatórios em PDF e HTML baseados em normas ISO.**

Recebe um alvo, faz a varredura da superfície exposta (cabeçalhos, TLS, exposições, coleta de páginas), guarda as evidências e gera o relatório. Um terminal com IA ajuda a investigar cada auditoria. Node.js, Express e Puppeteer.

[Produção](https://seguranca.estevamsouza.com.br) · [Relatório de segurança](SECURITY-REPORT.md)

![Node.js](https://img.shields.io/badge/Node.js-339933?style=flat-square&logo=nodedotjs&logoColor=white)
![Express](https://img.shields.io/badge/Express-000000?style=flat-square&logo=express&logoColor=white)
![Puppeteer](https://img.shields.io/badge/Puppeteer-40B5A4?style=flat-square&logo=puppeteer&logoColor=white)
![Supabase](https://img.shields.io/badge/Supabase-3FCF8E?style=flat-square&logo=supabase&logoColor=white)
![Stripe](https://img.shields.io/badge/Stripe-635BFF?style=flat-square&logo=stripe&logoColor=white)
![PDFKit](https://img.shields.io/badge/PDFKit-relatórios-111827?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)

</div>

> **Vai continuar o projeto (pessoa ou agente de IA)?** Use só contra sistemas seus ou com autorização por escrito.
> Segredos ficam no `.env` (fora do git); o `SECURITY-REPORT.md` lista o que já foi corrigido.

---

## Sumário

1. [Em números](#em-números)
2. [Como funciona em 30 segundos](#como-funciona-em-30-segundos)
3. [O que é o Supabase Guard](#o-que-é-o-supabase-guard)
4. [Para quem serve](#para-quem-serve)
5. [Funcionalidades](#funcionalidades)
6. [Stack tecnológica](#stack-tecnológica)
7. [Rotas principais](#rotas-principais)
8. [Variáveis de ambiente](#variáveis-de-ambiente)
9. [Como rodar localmente](#como-rodar-localmente)
10. [Scripts](#scripts)
11. [Segurança](#segurança)
12. [Roadmap](#roadmap)
13. [Licença](#licença)

---

## Em números

| Item | Quantidade |
|---|---|
| Commits | 81 |
| Arquivos JavaScript | 78 (mais 15 `.cjs`) |
| Páginas HTML | 14 |
| Documentos Markdown | 53 |
| Formatos de relatório | 2 (PDF e HTML) |
| Linhas de código | ~54 mil |

---

## Como funciona em 30 segundos

1. Você informa o alvo e inicia a auditoria (`POST /api/audit`).
2. O scanner confere cabeçalhos, TLS e exposições e coleta páginas com Puppeteer como evidência.
3. As checagens são cruzadas com as normas ISO cadastradas.
4. O relatório sai em PDF ou HTML, e o terminal com IA ajuda a investigar cada achado.

---

## O que é o Supabase Guard

Um **scanner de segurança defensivo**: audita a superfície pública de um sistema, coleta evidências, compara com normas ISO e entrega um relatório profissional, para avaliar e documentar a postura de segurança.

---

## Para quem serve

- **Times de segurança** que precisam auditar e documentar sistemas.
- Quem quer **relatórios de conformidade** (ISO) automatizados.
- Auditoria **defensiva** de sistemas próprios, com evidências.

---

## Funcionalidades

- **Auditoria**: varredura de segurança de um alvo (`POST /api/audit`, `GET /api/audits`, `/api/audit/:id`)
- **Relatórios**: geração em PDF e HTML (`/api/report/pdf`, `/api/report/html`, `/api/report/html/view`)
- **Coleta de evidências**: scraping com **Puppeteer**/website-scraper (`/api/scrape`)
- **Normas ISO**: checagens por padrão (`/api/iso/standards`)
- **Terminal com IA**: investigação por auditoria (`/terminal/:auditId`, `/api/terminal/:auditId/ai`)
- **Aprender**: material educativo (`/learn`)
- **Health/version**: (`/api/health`, `/api/version`)

---

## Stack tecnológica

- **Node.js** + **Express** (backend, `server.js`)
- **Puppeteer** + **website-scraper** (coleta de evidências)
- **PDFKit** (relatórios PDF) + HTML
- **Supabase** (persistência das auditorias) · **Stripe** (planos)
- **archiver**, **node-fetch**, **uuid**, **cors** · **Vercel**

---

## Rotas principais

- **Auditoria**: `POST /api/audit`, `GET /api/audits`, `GET /api/audit/:id`, `GET /audit/:id`
- **Relatórios**: `GET /api/report/pdf`, `/api/report/html`, `/api/report/html/view`
- **Coleta**: `POST /api/scrape`
- **ISO/IA**: `GET /api/iso/standards`, `GET /terminal/:auditId`, `POST /api/terminal/:auditId/ai`
- **Infra**: `GET /api/health`, `/api/version`, `/learn`

---

## Variáveis de ambiente

```env
SUPABASE_URL=...
SUPABASE_SERVICE_ROLE_KEY=...
AI_API_KEY=...
STRIPE_SECRET_KEY=sk_live_...
PORT=3000
```

---

## Como rodar localmente

```bash
npm install
cp .env.example .env    # Supabase, IA, Stripe
npm start               # node server.js (porta 3000)
```

---

## Scripts

| Script | Ação |
|---|---|
| `npm start` | sobe o servidor Express (`node server.js`) |
| `npm run dev` | mesmo, para desenvolvimento |

---

## Segurança

- **Auditoria defensiva**: uso autorizado, foco em avaliar e documentar a segurança.
- Coleta de evidências com **Puppeteer** em ambiente controlado.
- Relatórios com base em **normas ISO**; dados de auditoria no Supabase.
- `service_role` restrito ao servidor; sem exposição de segredos ao cliente.

---

## Roadmap

- Mais checagens (dependências, DNS, e-mail)
- Agendamento de auditorias recorrentes
- Painel web para as auditorias
- Exportação para SIEM/ticketing

---

## Licença

Software proprietário. Todos os direitos reservados. Uso restrito ao titular do repositório e a quem ele autorizar.

## Camadas de segurança

Em **Conta, Camadas de segurança**: YubiKey (só original da Yubico, sempre com PIN), biometria, Google Authenticator e 8 códigos de
recuperação. Com qualquer uma ligada, a senha sozinha não abre mais a conta, e criar, alterar ou excluir usuários pede confirmação.
O agente (`AGENTE_TOKEN`) continua auditando e não mexe nas camadas.

- Precisa de `CAMADAS_KEY` (64 caracteres hex) no `.env` da VPS. Trocar essa chave invalida o autenticador e os códigos.
- O módulo vem pronto de `portal-sistemas/camadas` (`lib/camadas.cjs`, `public/camadas.js`, `public/camadas.css`).
- Perdeu tudo: `docker exec -e ADMIN_EMAIL=... seguranca node scripts/tirar-camadas.js` na VPS. A senha não muda.

## Site público

O site é um projeto Next.js em `site/`, exportado em arquivos estáticos e servido pelo próprio `server.js` (`lib/site.js`). Nada a mais roda na VPS.

- Textos, verificações, perguntas e artigos: `site/src/lib/site.ts`.
- Desenho: `site/src/app/globals.css` (Urbanist nos títulos, DM Sans no texto, azul `#4a81d3` e roxo `#514a9d` sobre `#12132c`).
- Imagens em `site/public/site/`: ilustrações próprias, feitas em three.js, e telas do painel com o domínio fictício `lojaexemplo.com.br`.
- Ver no Mac: `cd site && npm ci && npm run dev` (fora do HD, que não aceita `node_modules`).
- Publicar: `./deploy-vps.sh` compila o site no Mac, monta `site-out/` e envia tudo. `SEM_SITE=1` reaproveita o `site-out/` que já existe. Volta: imagem `seguranca:anterior`.

Só os arquivos de `site-out/` são públicos. Painel, relatórios e API continuam exigindo login.
