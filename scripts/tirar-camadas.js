// Emergência: perdeu a YubiKey, o celular e os códigos? Tira as camadas da conta e encerra as sessões. A senha não muda.
// Uso, na VPS: docker exec -e ADMIN_EMAIL=... seguranca node scripts/tirar-camadas.js
const { query, getPool } = require('../lib/db');
(async () => {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const u = (await query('SELECT id FROM users WHERE email = $1', [email])).rows[0];
  if (!u) { console.error('Conta não encontrada.'); process.exitCode = 1; return getPool().end(); }
  for (const t of ['cam_chaves', 'cam_codigos', 'cam_conta', 'cam_etapas']) await query(`DELETE FROM ${t} WHERE conta = $1`, [u.id]);
  await query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [u.id]);
  await query("INSERT INTO activity_log (user_id, action, detail, ip) VALUES ($1,'camadas.removidas_no_servidor','{}','servidor')", [u.id]);
  console.log('Camadas removidas. Entre com a senha e cadastre de novo.'); await getPool().end();
})();
