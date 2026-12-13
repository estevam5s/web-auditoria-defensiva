#!/bin/bash
# Publica o Supabase Guard na VPS (contêiner "seguranca" atrás do Traefik do EasyPanel).
# Uso: ./deploy-vps.sh            (usa sua chave SSH)
#      SSHPASS=... ./deploy-vps.sh (senha root via variável, sem gravar em disco)
# O .env de produção fica só na VPS em /opt/seguranca/.env.
set -euo pipefail
HOST="${VPS_HOST:-root@77.216.203.35}"
SSH="ssh"; [ -n "${SSHPASS:-}" ] && SSH="sshpass -e ssh -o PubkeyAuthentication=no"
cd "$(dirname "$0")"

rsync -az --delete -e "$SSH" \
  --exclude '._*' --exclude .DS_Store --exclude .git --exclude G0DM0D3 --exclude node_modules \
  --exclude contabo.md --exclude 'Captura*' --exclude supabase.txt --exclude '.md' --exclude '.env' --exclude doc --exclude CLAUDE.md \
  ./ "$HOST:/opt/seguranca/app/"

$SSH "$HOST" 'set -e
cd /opt/seguranca/app
BH=$(date +%s | sha256sum | cut -c1-12)
sed -i "s/^BUILD_HASH=.*/BUILD_HASH=$BH/" /opt/seguranca/.env
docker build -q -t seguranca:latest . >/dev/null
docker rm -f seguranca >/dev/null 2>&1 || true
docker run -d --name seguranca --restart unless-stopped --env-file /opt/seguranca/.env --memory 768m --network easypanel seguranca:latest >/dev/null
docker network connect supabase_supabase_default seguranca
sleep 5
docker exec seguranca node -e "fetch(\"http://127.0.0.1:3000/api/health\").then(r=>r.json()).then(j=>{console.log(\"health:\",j.status,\"db:\",j.database);process.exit(j.database===\"connected\"?0:1)})"
docker image prune -f >/dev/null'
echo "Publicado: https://seguranca.estevamsouza.com.br"
