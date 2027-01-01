#!/usr/bin/env bash
set -euo pipefail
mkdir -p certs
# CA
openssl req -x509 -newkey rsa:2048 -keyout certs/ca.key -out certs/ca.crt -days 365 -nodes -subj "/CN=telemetry-ca"
# server cert
openssl req -newkey rsa:2048 -keyout certs/server.key -out certs/server.csr -nodes -subj "/CN=localhost"
openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -out certs/server.crt -days 365
echo "certs generated"
echo "TLS_CERT=$(pwd)/certs/server.crt"
echo "TLS_KEY=$(pwd)/certs/server.key"
