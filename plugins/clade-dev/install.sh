#!/usr/bin/env bash
# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.
#
# Installs the CladeDB Development & Principal DBA (clade-dev) plugin bundle into
# Antigravity / Gemini (${GEMINI_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/clade-dev).
#
# Binary resolution order:
#   1. $CLADE_MCP_BIN (explicit prebuilt binary path)
#   2. clade-mcp on $PATH (from a CladeDB Community Edition release tarball)
#   3. ${REPO_ROOT}/bin/clade-mcp (if extracted alongside the tarball)
#   4. Local source build via `go build ./cmd/clade-mcp` (when inside the private source tree)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PLUGINS_BASE="${GEMINI_PLUGINS_DIR:-${HOME}/.gemini/config/plugins}"
INSTALL_DIR="${PLUGINS_BASE}/clade-dev"
CLADE_SERVER_DEFAULT="${CLADE_SERVER:-127.0.0.1:7443}"

mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/assets" "${INSTALL_DIR}/skills/clade-dev" "${INSTALL_DIR}/agents" "${INSTALL_DIR}/rules"

BIN_PATH="${INSTALL_DIR}/bin/clade-mcp"

if [ -n "${CLADE_MCP_BIN:-}" ] && [ -x "${CLADE_MCP_BIN}" ]; then
  echo "==> Using CLADE_MCP_BIN=${CLADE_MCP_BIN}..."
  cp "${CLADE_MCP_BIN}" "${BIN_PATH}"
elif command -v clade-mcp >/dev/null 2>&1; then
  FOUND_BIN="$(command -v clade-mcp)"
  echo "==> Using preinstalled clade-mcp at ${FOUND_BIN}..."
  cp "${FOUND_BIN}" "${BIN_PATH}"
elif [ -x "${REPO_ROOT}/bin/clade-mcp" ]; then
  echo "==> Using local clade-mcp at ${REPO_ROOT}/bin/clade-mcp..."
  cp "${REPO_ROOT}/bin/clade-mcp" "${BIN_PATH}"
elif [ -d "${REPO_ROOT}/cmd/clade-mcp" ]; then
  GO_BIN="${GO_BIN:-${BILLET_GO:-${CLADE_GO:-}}}"
  if [ -z "${GO_BIN}" ]; then
    if [ -x "${REPO_ROOT}/../billet/bin/go" ]; then
      GO_BIN="${REPO_ROOT}/../billet/bin/go"
    elif command -v go >/dev/null 2>&1; then
      GO_BIN="$(command -v go)"
    else
      echo "clade-dev install: could not find billet or go compiler (set GO_BIN or CLADE_MCP_BIN)" >&2
      exit 1
    fi
  fi
  echo "==> Building clade-mcp from source with ${GO_BIN}..."
  (
    cd "${REPO_ROOT}"
    "${GO_BIN}" build -o "${BIN_PATH}" ./cmd/clade-mcp
  )
else
  cat >&2 <<EOF
clade-dev install: could not locate a clade-mcp binary.
Download the CladeDB Community Edition tarball for your platform from:
  https://github.com/stratum42/cladedb/releases
Then either put bin/clade-mcp on your PATH or re-run with:
  CLADE_MCP_BIN=/path/to/clade-mcp ./plugins/clade-dev/install.sh
EOF
  exit 1
fi
chmod 0755 "${BIN_PATH}"

echo "==> Staging plugin bundle into ${INSTALL_DIR}..."
cp "${SCRIPT_DIR}/plugin.json" "${INSTALL_DIR}/plugin.json"
cp "${SCRIPT_DIR}/README.md" "${INSTALL_DIR}/README.md"
cp "${SCRIPT_DIR}/assets/logo.svg" "${INSTALL_DIR}/assets/logo.svg"
cp "${SCRIPT_DIR}/skills/clade-dev/SKILL.md" "${INSTALL_DIR}/skills/clade-dev/SKILL.md"
cp "${SCRIPT_DIR}/agents/principal-dba.md" "${INSTALL_DIR}/agents/principal-dba.md"
cp "${SCRIPT_DIR}/rules/AGENTS.md" "${INSTALL_DIR}/rules/AGENTS.md"

awk -v bin="${BIN_PATH}" -v srv="${CLADE_SERVER_DEFAULT}" '{
  gsub("__CLADE_MCP_BIN__", bin);
  gsub("__CLADE_SERVER__", srv);
  print;
}' "${SCRIPT_DIR}/mcp_config.json.tmpl" > "${INSTALL_DIR}/mcp_config.json"

if command -v jq >/dev/null 2>&1; then
  jq empty "${INSTALL_DIR}/plugin.json" "${INSTALL_DIR}/mcp_config.json"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m json.tool "${INSTALL_DIR}/plugin.json" >/dev/null
  python3 -m json.tool "${INSTALL_DIR}/mcp_config.json" >/dev/null
fi

cat <<EOF

Installed CladeDB Development & Principal DBA plugin:
  Plugin Dir : ${INSTALL_DIR}
  MCP Binary : ${BIN_PATH} (--transport stdio, full dev/DBA mode)
  Target     : CLADE_SERVER=${CLADE_SERVER_DEFAULT} (override via mcp_config.json env)

Next steps:
  1. Start claded (default QUIC listener 127.0.0.1:7443) or retarget CLADE_SERVER in:
       ${INSTALL_DIR}/mcp_config.json
  2. Confirm "CladeDB Development & Principal DBA" (clade-dev) is enabled in your MCP client.
  3. Try asking:
       "Design a hierarchical CladeDB schema for orders and line items, validate the DDL, and generate a Go client."
EOF
