// Site público (Next.js exportado em arquivos estáticos). O código fica em site/ e o resultado em site-out/.
// Só o que existe em site-out/ é público: a lista é montada ao iniciar, sem ler caminho vindo do pedido.
const fs = require('fs');
const path = require('path');

const RAIZ = process.env.SITE_DIR || path.join(__dirname, '..', 'site-out');
const arquivos = new Map();

function ler(dir, base) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('._')) continue;
    const completo = path.join(dir, e.name), rota = `${base}/${e.name}`;
    if (e.isDirectory()) { ler(completo, rota); continue; }
    arquivos.set(rota, completo);
    if (rota === '/index.html') arquivos.set('/', completo);
    else if (rota.endsWith('.html') && !/^\/(404|_not-found)/.test(rota)) arquivos.set(rota.slice(0, -5), completo);
  }
}
if (fs.existsSync(RAIZ)) ler(RAIZ, '');
else console.warn('[site] site-out/ não existe: rode deploy-vps.sh ou compile site/. A raiz vai responder com o login.');

const chave = (p) => (p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p);
const MUDOU = { '/privacidade': '/legal/privacidade', '/termos': '/legal/termos' };
const ehDoSite = (p) => arquivos.has(chave(p)) || chave(p) in MUDOU;

function servir(req, res, next) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return next();
  const p = chave(req.path), arquivo = arquivos.get(p);
  if (MUDOU[p]) return res.redirect(301, MUDOU[p]);
  if (!arquivo) return next();
  if (p !== req.path) return res.redirect(301, p);
  const cache = p.startsWith('/_next/static/') ? 'public, max-age=31536000, immutable'
    : p.startsWith('/site/') ? 'public, max-age=86400' : 'no-cache';
  ['Pragma', 'Expires'].forEach((h) => res.removeHeader(h));
  res.sendFile(arquivo, { cacheControl: false, headers: { 'Cache-Control': cache } });
}

// Página 404 do site. Vale para o que não existe nem no site nem no painel.
function naoAchou(res) {
  const f = arquivos.get('/404.html');
  res.status(404).set('Cache-Control', 'no-store');
  return f ? res.sendFile(f, { cacheControl: false }) : res.type('text').send('Página não encontrada.');
}

module.exports = { ehDoSite, servir, naoAchou, total: () => arquivos.size };
