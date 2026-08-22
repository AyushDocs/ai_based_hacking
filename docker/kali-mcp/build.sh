#!/bin/bash
# Build the Kali MCP Docker image
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "[*] Building Kali MCP Docker image..."
docker build -t kali-mcp "$SCRIPT_DIR"

echo "[+] Build complete. Image: kali-mcp"
echo "[*] Test with: docker run --rm -i kali-mcp python3 -c 'from mcp.server.fastmcp import FastMCP; print(\"MCP OK\")'"
