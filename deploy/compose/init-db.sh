#!/bin/bash
set -e

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" \
  -v kratos_password="$KRATOS_DB_PASSWORD" \
  -v hydra_password="$HYDRA_DB_PASSWORD" \
  -v forseti_password="$FORSETI_DB_PASSWORD" <<'EOSQL'
  CREATE USER kratos WITH PASSWORD :'kratos_password';
  CREATE DATABASE kratos OWNER kratos;
  CREATE USER hydra WITH PASSWORD :'hydra_password';
  CREATE DATABASE hydra OWNER hydra;
  CREATE USER forseti WITH PASSWORD :'forseti_password';
  CREATE DATABASE forseti OWNER forseti;
EOSQL
