#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_DIR="$ROOT_DIR/plugins/universal"
OUT_DIR="$ROOT_DIR/dist"
VERSION="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$PLUGIN_DIR/plugin.json")"
OUT_ZIP="$OUT_DIR/tacive-openai-plugin-v${VERSION}.zip"

mkdir -p "$OUT_DIR"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

# Package only the canonical portable Agent Plugins v1.0.0 surface so OpenAI's
# uploader sees a clean root plugin.json + mcp.json with no duplicate legacy manifests.
cp "$PLUGIN_DIR/plugin.json" "$STAGE_DIR/plugin.json"
cat > "$STAGE_DIR/mcp.json" <<'JSON'
{
  "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
  "mcpServers": {
    "tacive": {
      "type": "streamable-http",
      "url": "https://tacive.com/mcp",
      "extensions": {
        "com.openai": {
          "auth": {
            "type": "oauth",
            "authorizationUrl": "https://tacive.com/oauth/authorize",
            "tokenUrl": "https://tacive.com/oauth/token",
            "registrationUrl": "https://tacive.com/oauth/register",
            "authorizationServerBase": "https://tacive.com",
            "resource": "https://tacive.com/mcp",
            "baseScopes": [
              "mcp:use"
            ],
            "client": {
              "mode": "dcr"
            }
          }
        }
      }
    }
  }
}
JSON
cp "$PLUGIN_DIR/README.md" "$STAGE_DIR/README.md"
cp "$PLUGIN_DIR/LICENSE" "$STAGE_DIR/LICENSE"
cp -R "$PLUGIN_DIR/assets" "$STAGE_DIR/assets"
cp -R "$PLUGIN_DIR/skills" "$STAGE_DIR/skills"

# Strip any macOS/Windows junk if present.
find "$STAGE_DIR" \( -name '.DS_Store' -o -name 'Thumbs.db' -o -name 'desktop.ini' \) -delete

rm -f "$OUT_ZIP"
python3 - "$STAGE_DIR" "$OUT_ZIP" <<'PY'
import os
import sys
import zipfile

stage_dir, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(stage_dir):
        dirs.sort()
        files.sort()
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage_dir).replace(os.sep, "/")
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())
PY

echo "Built OpenAI plugin package: $OUT_ZIP"
