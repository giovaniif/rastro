#!/bin/sh
set -eu
umask 077
set -C
{
 for name in POSTGRES_PASSWORD RASTRO_DB_PASSWORD RASTRO_READ_TOKEN RASTRO_WRITE_TOKEN RASTRO_DATA_KEY RASTRO_ADMIN_TOKEN; do
   value=$(openssl rand -hex 32)
   printf '%s=%s\n' "$name" "$value"
 done
} >.env
