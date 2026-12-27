'use strict';
/**
 * Trava de rede: este servidor abre endereços que a pessoa digita, e fica na mesma rede do banco e dos outros sistemas.
 * Toda conexão de saída passa por aqui. Endereço interno (rede privada, a própria máquina, metadados da nuvem) é recusado
 * na hora de conectar, já com o IP resolvido. Vale também para redirecionamento e para domínio que aponta para dentro.
 * Só passam os endereços internos do próprio .env (ex.: DATABASE_URL), e só na porta deles.
 */
const net = require('net');
const dns = require('dns');

const lista = new net.BlockList();
for (const [ip, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]]) lista.addSubnet(ip, n, 'ipv4');
for (const [ip, n] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2002::', 16]]) lista.addSubnet(ip, n, 'ipv6');

function ipInterno(ip) {
  const s = String(ip).replace(/^\[|\]$/g, '').split('%')[0];
  const v = net.isIP(s);
  if (!v) return false;
  if (v === 6) {
    // IPv4 dentro de IPv6 (::ffff:10.0.0.1 ou ::ffff:a00:1)
    const h = new URL(`http://[${s}]/`).hostname.slice(1, -1);
    const m = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
    if (m) { const a = parseInt(m[1], 16), b = parseInt(m[2], 16); return ipInterno(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`); }
  }
  return lista.check(s, v === 6 ? 'ipv6' : 'ipv4');
}

const PADRAO = { 'postgres:': '5432', 'postgresql:': '5432', 'https:': '443', 'http:': '80' };
const permitidos = new Set();
for (const v of Object.values(process.env)) {
  if (!/^(postgres(ql)?|https?):\/\//.test(v || '')) continue;
  try { const u = new URL(v); permitidos.add(`${u.hostname}:${u.port || PADRAO[u.protocol]}`); } catch { /* não é endereço */ }
}

const recusa = (alvo) => Object.assign(new Error(`Destino não permitido: ${alvo}`), { code: 'EREDEINTERNA' });

const conectar = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const o = Array.isArray(args[0]) ? args[0][0] : args[0];
  if (!o || typeof o !== 'object' || o.path || !o.port) return conectar.apply(this, args);
  const host = String(o.host || 'localhost');
  if (permitidos.has(`${host}:${o.port}`)) return conectar.apply(this, args);
  if (net.isIP(host)) {
    if (ipInterno(host)) { process.nextTick(() => this.destroy(recusa(host))); return this; }
    return conectar.apply(this, args);
  }
  const procurar = o.lookup || dns.lookup;
  o.lookup = (nome, opc, cb) => procurar(nome, opc, (e, r, fam) => {
    if (e) return cb(e);
    const ips = Array.isArray(r) ? r.map((x) => x.address) : [r];
    if (ips.some(ipInterno)) return cb(recusa(nome));
    cb(null, r, fam);
  });
  return conectar.apply(this, args);
};

/** Confere o que a pessoa digitou. Devolve o endereço limpo ou null. */
function alvoValido(texto) {
  if (typeof texto !== 'string' || !texto.trim() || texto.length > 2048) return null;
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(texto.trim()) ? texto.trim() : `https://${texto.trim()}`); } catch { return null; }
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) return null;
  const h = u.hostname.replace(/\.$/, '').toLowerCase();
  if (net.isIP(h.replace(/^\[|\]$/g, '')) ? ipInterno(h) : !h.includes('.') || /\.(local|internal|localhost|lan|home\.arpa)$/.test(h)) return null;
  return u.href.replace(/\/+$/, '');
}

module.exports = { alvoValido, ipInterno };
