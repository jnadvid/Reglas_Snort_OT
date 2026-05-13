#!/usr/bin/env bash
set -euo pipefail

CONF="${1:-/etc/snort/snort.lua}"
RULES="${2:-rules/ocs_ot_modbus.rules}"

if ! command -v snort >/dev/null 2>&1; then
  echo "snort no está en PATH" >&2
  exit 127
fi

snort -c "$CONF" -T -R "$RULES"
