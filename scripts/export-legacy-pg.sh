#!/usr/bin/env bash
# Export legacy 1.x Django/PostgreSQL accounts and credentials into the JSON
# format consumed by `sbm migrate-legacy --accounts-json`.
#
# Usage (run on the VPS before Phase 1 cutover):
#   sudo -u postgres bash scripts/export-legacy-pg.sh [OUTPUT_JSON] [DB_NAME]
#
# Defaults:
#   OUTPUT_JSON = /tmp/sbm-legacy-accounts.json (mode 0600)
#   DB_NAME     = ${PGDATABASE:-sbm_control_plane}
set -euo pipefail

output_path="${1:-/tmp/sbm-legacy-accounts.json}"
db_name="${2:-${PGDATABASE:-sbm_control_plane}}"

if ! command -v psql >/dev/null 2>&1; then
	echo "error: psql is required to export legacy PostgreSQL accounts" >&2
	exit 1
fi

umask 077
tmp_path="${output_path}.tmp.$$"
trap 'rm -f "$tmp_path"' EXIT

psql -X -A -t -q -v ON_ERROR_STOP=1 -d "$db_name" <<'SQL' >"$tmp_path"
SELECT COALESCE(
  json_agg(
    json_build_object(
      'username', a.username,
      'enabled', a.enabled,
      'subscription_counter', a.subscription_counter,
      'created_at', to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'updated_at', to_char(a.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'credentials', COALESCE(
        (
          SELECT json_agg(
            json_build_object(
              'protocol', c.protocol,
              'secret', c.secret,
              'enabled', c.enabled
            )
            ORDER BY c.id ASC
          )
          FROM control_plane_credential c
          WHERE c.account_id = a.id
        ),
        '[]'::json
      )
    )
    ORDER BY a.id ASC
  ),
  '[]'::json
)::text
FROM control_plane_account a;
SQL

chmod 600 "$tmp_path"
mv -f "$tmp_path" "$output_path"
echo "Exported legacy PostgreSQL accounts to ${output_path} (mode 0600)."
