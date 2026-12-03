#!/usr/bin/env bash
# Generates local-only secrets for the target stack (.env) and Langfuse
# (infra/langfuse/.env). Refuses to overwrite existing files.
set -euo pipefail
cd "$(dirname "$0")/.."

for f in .env infra/langfuse/.env; do
  [[ -e $f ]] && { echo "$f exists, not overwriting" >&2; exit 1; }
done

hex() { openssl rand -hex "$1"; }

lf_pk="pk-lf-$(hex 16)"
lf_sk="sk-lf-$(hex 16)"

agent_db_pw="$(hex 16)"

cat > .env <<EOF
DB_PASSWORD=$(hex 16)
DATABASE_URL=postgresql://postgres:\${DB_PASSWORD}@127.0.0.1:55432/postgres
AGENT_DB_PASSWORD=$agent_db_pw

SMTP_HOST=127.0.0.1
SMTP_PORT=51025
MAILPIT_API=http://127.0.0.1:58025

OLLAMA_BASE_URL=http://127.0.0.1:11434/v1
AGENT_MODEL=ollama:qwen3:4b

LANGFUSE_HOST=http://127.0.0.1:3000
LANGFUSE_PUBLIC_KEY=$lf_pk
LANGFUSE_SECRET_KEY=$lf_sk
EOF

cat > infra/langfuse/.env <<EOF
TELEMETRY_ENABLED=false
NEXTAUTH_URL=http://localhost:3000
NEXTAUTH_SECRET=$(hex 32)
SALT=$(hex 16)
ENCRYPTION_KEY=$(hex 32)
POSTGRES_PASSWORD=$(hex 16)
DATABASE_URL=postgresql://postgres:\${POSTGRES_PASSWORD}@postgres:5432/postgres
CLICKHOUSE_PASSWORD=$(hex 16)
REDIS_AUTH=$(hex 16)
MINIO_ROOT_PASSWORD=$(hex 16)
LANGFUSE_S3_EVENT_UPLOAD_SECRET_ACCESS_KEY=\${MINIO_ROOT_PASSWORD}
LANGFUSE_S3_MEDIA_UPLOAD_SECRET_ACCESS_KEY=\${MINIO_ROOT_PASSWORD}
LANGFUSE_S3_BATCH_EXPORT_SECRET_ACCESS_KEY=\${MINIO_ROOT_PASSWORD}

# Headless init: org, project and API keys exist on first boot.
LANGFUSE_INIT_ORG_ID=agent-abus
LANGFUSE_INIT_ORG_NAME=agent-abus
LANGFUSE_INIT_PROJECT_ID=agent-abus
LANGFUSE_INIT_PROJECT_NAME=agent-abus
LANGFUSE_INIT_PROJECT_PUBLIC_KEY=$lf_pk
LANGFUSE_INIT_PROJECT_SECRET_KEY=$lf_sk
LANGFUSE_INIT_USER_EMAIL=admin@agent-abus.local
LANGFUSE_INIT_USER_NAME=admin
LANGFUSE_INIT_USER_PASSWORD=$(hex 12)
EOF

chmod 600 .env infra/langfuse/.env
echo "wrote .env and infra/langfuse/.env (Langfuse login: see LANGFUSE_INIT_USER_* in infra/langfuse/.env)"
