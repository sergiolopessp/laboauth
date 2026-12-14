#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Executa cenários práticos de conformidade OAuth 2.1 contra o laboratório Java
# (Authorization Server em :9000 e Resource Server em :8081) e consulta a trilha
# de auditoria no LocalStack via AWS CLI oficial (sem awslocal).
# ==============================================================================

AUTH_URL="${AUTH_URL:-http://localhost:9000}"
API_URL="${API_URL:-http://localhost:8081}"
LOCALSTACK_ENDPOINT="${LOCALSTACK_ENDPOINT:-http://localhost:4566}"
REDIRECT_URI="https://app.empresa.com/callback"
AUDIENCE="https://orders.api.empresa.com"

export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"

echo "=================================================================="
echo " Cenários Práticos OAuth 2.1 (Authorization Server + Resource Server)"
echo "=================================================================="

# Gera par PKCE S256 (code_verifier e code_challenge) via openssl
CODE_VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CODE_CHALLENGE=$(printf '%s' "${CODE_VERIFIER}" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')

echo ""
echo "[1/8] Metadata RFC 8414 (Authorization Server) e RFC 9728 (Protected Resource)"
curl -s "${AUTH_URL}/.well-known/oauth-authorization-server" | python3 -m json.tool
curl -s "${API_URL}/.well-known/oauth-protected-resource" | python3 -m json.tool

echo ""
echo "[2/8] Tentativa de Implicit Grant (response_type=token) -> Esperado: 400 BLOQUEADO"
curl -s -w "\nHTTP %{http_code}\n" \
  "${AUTH_URL}/oauth2/authorize?response_type=token&client_id=mobile-pkce-client&redirect_uri=${REDIRECT_URI}"

echo ""
echo "[3/8] Tentativa de Password Grant / ROPC (grant_type=password) -> Esperado: 400 BLOQUEADO"
curl -s -w "\nHTTP %{http_code}\n" -X POST "${AUTH_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password&client_id=mobile-pkce-client&username=sergio&password=123"

echo ""
echo "[4/8] Tentativa de Redirect URI com prefixo extra (Open Redirect) -> Esperado: 400 BLOQUEADO"
curl -s -w "\nHTTP %{http_code}\n" \
  "${AUTH_URL}/oauth2/authorize?response_type=code&client_id=mobile-pkce-client&redirect_uri=${REDIRECT_URI}/evil&code_challenge=${CODE_CHALLENGE}&code_challenge_method=S256"

echo ""
echo "[5/8] Fluxo OAuth 2.1 Legítimo (Authorization Code + PKCE S256 + Exact Redirect URI + RFC 8707 resource)"
AUTH_JSON=$(curl -s -G "${AUTH_URL}/oauth2/authorize" \
  --data-urlencode "response_type=code" \
  --data-urlencode "client_id=mobile-pkce-client" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "code_challenge=${CODE_CHALLENGE}" \
  --data-urlencode "code_challenge_method=S256" \
  --data-urlencode "scope=orders:read" \
  --data-urlencode "resource=${AUDIENCE}")
echo "${AUTH_JSON}"
AUTH_CODE=$(printf '%s' "${AUTH_JSON}" | python3 -c 'import sys, json; print(json.load(sys.stdin)["code"])')

TOKEN_JSON=$(curl -s -X POST "${AUTH_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=mobile-pkce-client" \
  --data-urlencode "code=${AUTH_CODE}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "code_verifier=${CODE_VERIFIER}")
ACCESS_TOKEN=$(printf '%s' "${TOKEN_JSON}" | python3 -c 'import sys, json; print(json.load(sys.stdin)["access_token"])')
RT1=$(printf '%s' "${TOKEN_JSON}" | python3 -c 'import sys, json; print(json.load(sys.stdin)["refresh_token"])')
echo "Access Token emitido (RS256) + Refresh Token RT1=${RT1:0:18}..."

echo ""
echo "[6/8] Chamando API protegida com Bearer Token no header Authorization -> Esperado: 200 OK"
curl -s -w "\nHTTP %{http_code}\n" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  "${API_URL}/api/v1/orders"

echo ""
echo "[7/8] Tentativa de enviar Bearer Token na Query String (?access_token=) -> Esperado: 400 BLOQUEADO"
curl -s -w "\nHTTP %{http_code}\n" \
  "${API_URL}/api/v1/orders?access_token=${ACCESS_TOKEN}"

echo ""
echo "[8/8] Refresh Token Rotation + Detecção de Reuso (replay de RT1 revoga toda a família!)"
RT2_JSON=$(curl -s -X POST "${AUTH_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "client_id=mobile-pkce-client" \
  --data-urlencode "refresh_token=${RT1}")
RT2=$(printf '%s' "${RT2_JSON}" | python3 -c 'import sys, json; print(json.load(sys.stdin)["refresh_token"])')
echo "Rotação legítima RT1 -> RT2=${RT2:0:18}..."

echo "Simulando atacante reutilizando RT1 já rotacionado -> Esperado: 400 REVOGAÇÃO DA FAMÍLIA"
curl -s -w "\nHTTP %{http_code}\n" -X POST "${AUTH_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "client_id=mobile-pkce-client" \
  --data-urlencode "refresh_token=${RT1}"

echo "Verificando que até o RT2 legítimo foi invalidado após o alerta -> Esperado: 400"
curl -s -w "\nHTTP %{http_code}\n" -X POST "${AUTH_URL}/oauth2/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=refresh_token" \
  --data-urlencode "client_id=mobile-pkce-client" \
  --data-urlencode "refresh_token=${RT2}"

echo ""
echo "=== Consultando últimos eventos de auditoria no LocalStack CloudWatch Logs (via aws --endpoint-url) ==="
aws --endpoint-url="${LOCALSTACK_ENDPOINT}" logs get-log-events \
  --log-group-name "/secops/oauth21/compliance-audit" \
  --log-stream-name "oauth21-lab-01" \
  --limit 10 \
  --query 'events[].message' \
  --output text 2>/dev/null || echo "(LocalStack não está em execução neste host; rode 'docker compose up -d' para ver os logs no CloudWatch emulado.)"
