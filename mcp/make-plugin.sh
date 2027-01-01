#!/usr/bin/env bash
# Usage: mcp/make-plugin.sh https://your-host/mcp/your-secret   -> dist/roe-plugin.zip
set -euo pipefail
url="${1:?give the public https URL of your Roe server, ending in /mcp or /mcp/<secret>}"
[[ "$url" =~ ^https://[A-Za-z0-9._~:/-]+$ ]] || { echo "that does not look like an https URL" >&2; exit 1; }
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cp -R "$root/plugin" "$tmp/roe"
sed -i.bak "s#https://YOUR-ROE-HOST.example.com/mcp#$url#" "$tmp/roe/.mcp.json" && rm "$tmp/roe/.mcp.json.bak"
mkdir -p "$root/dist"; rm -f "$root/dist/roe-plugin.zip"
(cd "$tmp" && zip -qr "$root/dist/roe-plugin.zip" roe)
echo "wrote dist/roe-plugin.zip"
