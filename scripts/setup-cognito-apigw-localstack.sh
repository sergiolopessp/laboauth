#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Provisiona Cognito User Pool (somente Authorization Code / PKCE, sem Implicit)
# + API Gateway HTTP API V2 com JWT Authorizer no LocalStack usando AWS CLI oficial.
# Nota: cognito-idp completo requer LocalStack Pro/Team; no Community, aponte
# o Issuer do API Gateway diretamente para o Keycloak em http://keycloak:8080.
# ==============================================================================

ENDPOINT="${LOCALSTACK_ENDPOINT:-http://localhost:4566}"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"

echo "=== 1. Criando Cognito User Pool e App Client compatível com OAuth 2.1 ==="
POOL_ID=$(aws --endpoint-url="${ENDPOINT}" cognito-idp create-user-pool \
  --pool-name oauth21-lab-pool \
  --query 'UserPool.Id' --output text)

CLIENT_ID=$(aws --endpoint-url="${ENDPOINT}" cognito-idp create-user-pool-client \
  --user-pool-id "${POOL_ID}" \
  --client-name mobile-pkce-client \
  --no-generate-secret \
  --allowed-o-auth-flows "code" \
  --allowed-o-auth-flows-user-pool-client \
  --allowed-o-auth-scopes "openid" "email" "profile" \
  --supported-identity-providers "COGNITO" \
  --callback-urls "https://app.empresa.com/callback" \
  --prevent-user-existence-errors ENABLED \
  --query 'UserPoolClient.ClientId' --output text)

echo "=== 2. Criando HTTP API no API Gateway V2 com JWT Authorizer (somente Header Authorization) ==="
API_ID=$(aws --endpoint-url="${ENDPOINT}" apigatewayv2 create-api \
  --name orders-oauth21-api \
  --protocol-type HTTP \
  --query 'ApiId' --output text)

AUTHORIZER_ID=$(aws --endpoint-url="${ENDPOINT}" apigatewayv2 create-authorizer \
  --api-id "${API_ID}" \
  --authorizer-type JWT \
  --name oauth21-jwt-authorizer \
  --identity-source '$request.header.Authorization' \
  --jwt-configuration "Issuer=http://localhost:4566/${POOL_ID},Audience=${CLIENT_ID}" \
  --query 'AuthorizerId' --output text)

aws --endpoint-url="${ENDPOINT}" apigatewayv2 create-route \
  --api-id "${API_ID}" \
  --route-key "GET /v1/orders" \
  --authorization-type JWT \
  --authorizer-id "${AUTHORIZER_ID}" >/dev/null

echo ""
echo "Lab AWS (LocalStack) provisionado com sucesso!"
echo "  Pool ID:       ${POOL_ID}"
echo "  Client ID:     ${CLIENT_ID}"
echo "  API ID:        ${API_ID}"
echo "  Authorizer ID: ${AUTHORIZER_ID}"
