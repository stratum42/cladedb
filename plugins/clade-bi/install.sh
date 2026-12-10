#!/usr/bin/env bash
# Copyright 2026 The CladeDB Authors. All rights reserved.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.
#
# Installs the CladeDB Natural Language BI (clade-bi) plugin bundle into
# Antigravity / Gemini (${GEMINI_PLUGINS_DIR:-$HOME/.gemini/config/plugins}/clade-bi),
# compiling a fresh read-only-capable clade-mcp binary inside the bundle.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PLUGINS_BASE="${GEMINI_PLUGINS_DIR:-${HOME}/.gemini/config/plugins}"
INSTALL_DIR="${PLUGINS_BASE}/clade-bi"
CLADE_SERVER_DEFAULT="${CLADE_SERVER:-127.0.0.1:7443}"

mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/assets" "${INSTALL_DIR}/skills/clade-nlbi" "${INSTALL_DIR}/agents" "${INSTALL_DIR}/rules"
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
  # Locate Billet compiler first (required for CladeDB's billet/decimal + billet/vec packages).
  GO_BIN="${GO_BIN:-${BILLET_GO:-${CLADE_GO:-}}}"
  if [ -z "${GO_BIN}" ]; then
    if [ -x "${REPO_ROOT}/../billet/bin/go" ]; then
      GO_BIN="${REPO_ROOT}/../billet/bin/go"
    elif command -v go >/dev/null 2>&1; then
      GO_BIN="$(command -v go)"
    else
      echo "clade-bi install: could not find billet or go compiler (set GO_BIN or CLADE_MCP_BIN)" >&2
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
clade-bi install: could not locate a clade-mcp binary.
Download the CladeDB Community Edition tarball for your platform from:
  https://github.com/stratum42/cladedb/releases
Then either put bin/clade-mcp on your PATH or re-run with:
  CLADE_MCP_BIN=/path/to/clade-mcp ./plugins/clade-bi/install.sh
EOF
  exit 1
fi
chmod 0755 "${BIN_PATH}"

echo "==> Staging plugin bundle into ${INSTALL_DIR}..."
cp "${SCRIPT_DIR}/plugin.json" "${INSTALL_DIR}/plugin.json"
cp "${SCRIPT_DIR}/README.md" "${INSTALL_DIR}/README.md"
cp "${SCRIPT_DIR}/assets/logo.svg" "${INSTALL_DIR}/assets/logo.svg"
cp "${SCRIPT_DIR}/skills/clade-nlbi/SKILL.md" "${INSTALL_DIR}/skills/clade-nlbi/SKILL.md"
cp "${SCRIPT_DIR}/agents/bi-analyst.md" "${INSTALL_DIR}/agents/bi-analyst.md"
cp "${SCRIPT_DIR}/rules/AGENTS.md" "${INSTALL_DIR}/rules/AGENTS.md"

# Render mcp_config.json with portable absolute binary path (no hardcoded user home in repo).
BIN_PATH="${INSTALL_DIR}/bin/clade-mcp"
awk -v bin="${BIN_PATH}" -v srv="${CLADE_SERVER_DEFAULT}" '{
  gsub("__CLADE_MCP_BIN__", bin);
  gsub("__CLADE_SERVER__", srv);
  print;
}' "${SCRIPT_DIR}/mcp_config.json.tmpl" > "${INSTALL_DIR}/mcp_config.json"

# Validate generated JSON files if python3 or jq is available.
if command -v jq >/dev/null 2>&1; then
  jq empty "${INSTALL_DIR}/plugin.json" "${INSTALL_DIR}/mcp_config.json"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m json.tool "${INSTALL_DIR}/plugin.json" >/dev/null
  python3 -m json.tool "${INSTALL_DIR}/mcp_config.json" >/dev/null
fi

cat <<EOF

Installed CladeDB Natural Language BI plugin:
  Plugin Dir : ${INSTALL_DIR}
  MCP Binary : ${BIN_PATH} (--transport stdio --read-only)
  Target     : CLADE_SERVER=${CLADE_SERVER_DEFAULT} (override via mcp_config.json env)

Next steps:
  1. Start claded (default QUIC listener 127.0.0.1:7443) or retarget CLADE_SERVER in:
       ${INSTALL_DIR}/mcp_config.json
  2. Open Antigravity Customizations to confirm "CladeDB Natural Language BI" (clade-bi) is active.
  3. Try asking:
       "Discover our live CladeDB business data model and build an executive revenue dashboard."
EOF
