#!/usr/bin/env bash
# One-shot setup for an Ubuntu 24.04 EC2 instance (t3.micro / t2.micro free tier).
# Run on the instance:  curl -fsSL https://raw.githubusercontent.com/nomad-gokul/securesign/main/deploy/aws/setup.sh | sudo bash
set -euo pipefail

FRONTEND_ORIGIN="${FRONTEND_ORIGIN:-https://nomad-gokul.github.io}"
RP_ID="${RP_ID:-nomad-gokul.github.io}"
REPO="${REPO:-https://github.com/nomad-gokul/securesign.git}"
APP_DIR=/opt/securesign

echo "==> Installing Docker"
if ! command -v docker >/dev/null; then
  apt-get update -y
  apt-get install -y ca-certificates curl git openssl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi

# A t3.micro has 1 GB RAM: add swap so image builds don't run out of memory.
if ! swapon --show | grep -q swapfile; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo "/swapfile none swap sw 0 0" >> /etc/fstab
fi

echo "==> Fetching code"
if [ -d "$APP_DIR/.git" ]; then git -C "$APP_DIR" pull --ff-only; else git clone "$REPO" "$APP_DIR"; fi
cd "$APP_DIR/deploy/aws"

if [ ! -f .env ]; then
  echo "==> Generating secrets (.env, readable by root only)"
  TOKEN=$(curl -sX PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
  PUBLIC_IP=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)
  JWT_KEY=$(openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt | awk '{printf "%s\\n", $0}')
  umask 077
  cat > .env <<ENV
API_DOMAIN=${API_DOMAIN:-${PUBLIC_IP//./-}.sslip.io}
FRONTEND_ORIGIN=$FRONTEND_ORIGIN
RP_ID=$RP_ID
POSTGRES_PASSWORD=$(openssl rand -hex 24)
DATA_ENCRYPTION_KEY=$(openssl rand -base64 32)
KEY_ENCRYPTION_KEY=$(openssl rand -base64 32)
JWT_PRIVATE_KEY_PEM="$JWT_KEY"
ENV
fi

echo "==> Starting stack"
docker compose up -d --build

API_DOMAIN=$(grep '^API_DOMAIN=' .env | cut -d= -f2)
echo
echo "Done. API: https://$API_DOMAIN  (health: https://$API_DOMAIN/auth/healthz)"
echo "Set the GitHub repository variable API_URL to https://$API_DOMAIN and re-run the Pages workflow."
