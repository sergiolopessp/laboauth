#!/usr/bin/env bash
set -euo pipefail

# Provisionamento usando AWS CLI oficial apontando diretamente para o LocalStack
ENDPOINT="${LOCALSTACK_ENDPOINT:-http://localhost:4566}"
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"
export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-test}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-test}"

LOG_GROUP="/secops/oauth21/compliance-audit"
LOG_STREAM="oauth21-lab-01"

echo "[INIT-LOCALSTACK] Provisionando auditoria OAuth 2.1 no CloudWatch Logs (${ENDPOINT})..."

aws --endpoint-url="${ENDPOINT}" logs create-log-group \
  --log-group-name "${LOG_GROUP}" 2>/dev/null || true

aws --endpoint-url="${ENDPOINT}" logs create-log-stream \
  --log-group-name "${LOG_GROUP}" \
  --log-stream-name "${LOG_STREAM}" 2>/dev/null || true

aws --endpoint-url="${ENDPOINT}" logs put-metric-filter \
  --log-group-name "${LOG_GROUP}" \
  --filter-name "DetectOAuth21Violations" \
  --filter-pattern '{ $.resultStatus = "DENIED" || $.resultStatus = "REVOKED_FAMILY" }' \
  --metric-transformations \
    metricName=OAuth21PolicyViolations,metricNamespace=SecOps/OAuth21,metricValue=1

echo "[INIT-LOCALSTACK] Auditoria provisionada: ${LOG_GROUP} / ${LOG_STREAM}"
