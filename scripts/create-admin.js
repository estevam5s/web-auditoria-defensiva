// Cria (ou redefine a senha de) um usuário admin no Postgres da VPS.
// Uso: ADMIN_EMAIL=... ADMIN_PASSWORD=... node scripts/create-admin.js
// A senha só passa pela variável de ambiente deste comando: não fica gravada no .env.
require('dotenv').config();
const { query, migrate, getPool } = require('../lib/db');
const { hashPassword } = require('../lib/auth');

(async () => {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const pw = process.env.ADMIN_PASSWORD;
  const name = process.env.ADMIN_NAME || 'Administrador';
  if (!email || !pw) { console.error('Defina ADMIN_EMAIL e ADMIN_PASSWORD.'); process.exit(1); }
  await migrate();
  const hash = await hashPassword(pw);
  const { rows } = await query(
    `INSERT INTO users (email, name, role, password_hash) VALUES ($1,$2,'admin',$3)
     ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = 'admin', active = true,
       failed_attempts = 0, locked_until = NULL, password_changed_at = now(), updated_at = now()
     RETURNING id, (xmax = 0) AS inserted`, [email, name, hash]);
  console.log(rows[0].inserted ? 'Admin criado:' : 'Admin atualizado:', email, rows[0].id);
  await getPool().end();
  process.exit(0);
})().catch((e) => { console.error(e.message); process.exit(1); });
