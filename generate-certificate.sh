#!/usr/bin/env bash
set -euo pipefail
mkdir -p certs
openssl req -x509 -nodes -days 825 -newkey rsa:3072 \
  -keyout certs/server.key \
  -out certs/server.crt \
  -sha256 \
  -subj "/CN=192.168.50.59" \
  -addext "subjectAltName=IP:192.168.50.59"
chmod 600 certs/server.key
chmod 644 certs/server.crt
cp certs/server.crt agents/server.crt
printf 'Certificaat gemaakt. Kopieer certs/server.crt naar agents/server.crt op iedere Linux-agent.\n'
