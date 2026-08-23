"""MCP Bridge — Connects Kali Docker MCP server to LangGraph agent.

Manages Docker container lifecycle and converts MCP tools to LangChain BaseTools.
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
import threading
from typing import Any

from langchain_core.tools import BaseTool
from langchain_core.tools import StructuredTool

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Docker container management
# ---------------------------------------------------------------------------

KALI_IMAGE = "kali-mcp"
CONTAINER_NAME = "kali-mcp-agent"


def _docker_available() -> bool:
    """Check if Docker is available."""
    try:
        result = subprocess.run(
            ["docker", "info"], capture_output=True, timeout=10
        )
        return result.returncode == 0
    except Exception:
        return False


def _image_exists(image: str = KALI_IMAGE) -> bool:
    """Check if Docker image exists."""
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


def start_container() -> str | None:
    """Start Kali MCP container in interactive mode. Returns container ID or None."""
    if not _docker_available():
        logger.error("Docker is not available")
        return None

    if not _image_exists():
        logger.error(
            f"Docker image '{KALI_IMAGE}' not found. "
            f"Build it first: cd docker/kali-mcp && bash build.sh"
        )
        return None

    # Remove existing container if any
    subprocess.run(
        ["docker", "rm", "-f", CONTAINER_NAME],
        capture_output=True, timeout=10,
    )

    try:
        result = subprocess.run(
            [
                "docker", "run", "-d",
                "--name", CONTAINER_NAME,
                "-i",  # Interactive (stdin open for MCP stdio)
                "--rm",  # Auto-remove on stop
                KALI_IMAGE,
            ],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            container_id = result.stdout.strip()
            logger.info(f"Started Kali MCP container: {container_id[:12]}")
            return container_id
        else:
            logger.error(f"Failed to start container: {result.stderr}")
            return None
    except Exception as e:
        logger.error(f"Error starting container: {e}")
        return None


def stop_container():
    """Stop and remove the Kali MCP container."""
    try:
        subprocess.run(
            ["docker", "stop", CONTAINER_NAME],
            capture_output=True, timeout=15,
        )
        logger.info("Kali MCP container stopped")
    except Exception:
        pass


def exec_in_container(command: str, timeout: int = 120) -> str:
    """Execute a command inside the running container."""
    try:
        result = subprocess.run(
            ["docker", "exec", CONTAINER_NAME] + command.split(),
            capture_output=True, text=True, timeout=timeout,
        )
        output = result.stdout
        if result.stderr:
            output += f"\n[stderr]\n{result.stderr}"
        return output.strip()
    except Exception as e:
        return f"Error executing in container: {e}"


# ---------------------------------------------------------------------------
# MCP Client (simplified — uses docker exec for MCP protocol over JSON-RPC)
# ---------------------------------------------------------------------------


class KaliMCPClient:
    """Client that communicates with the Kali MCP server via Docker exec.

    Uses a JSON-RPC over stdin/stdout protocol via docker exec -i.
    """

    def __init__(self, image: str = KALI_IMAGE):
        self.image = image
        self.container_id: str | None = None
        self._tools_cache: list[dict] | None = None

    def connect(self) -> bool:
        """Start container and verify MCP server is running."""
        self.container_id = start_container()
        if not self.container_id:
            return False

        # Verify MCP server starts
        result = subprocess.run(
            ["docker", "exec", CONTAINER_NAME, "python3", "-c",
             "from mcp.server.mcpserver.server import MCPServer; print('OK')"],
            capture_output=True, text=True, timeout=15,
        )
        if "OK" in result.stdout:
            logger.info("Kali MCP server verified")
            return True
        else:
            logger.error(f"MCP server verification failed: {result.stderr}")
            self.disconnect()
            return False

    def disconnect(self):
        """Stop the container."""
        stop_container()
        self.container_id = None
        self._tools_cache = None

    def is_connected(self) -> bool:
        if not self.container_id:
            return False
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.Running}}", CONTAINER_NAME],
                capture_output=True, text=True, timeout=5,
            )
            return "true" in result.stdout.lower()
        except Exception:
            return False

    def list_tools(self) -> list[dict]:
        """Get list of available MCP tools from the server."""
        if self._tools_cache:
            return self._tools_cache

        # Run a Python script inside the container that imports the MCP server
        # and calls list_tools via the MCPServer API
        script = '''
import json
import sys
import asyncio
sys.path.insert(0, "/opt/kali-mcp")
from mcp_server import mcp

# Get tool list from the server
tools = asyncio.run(mcp.list_tools())
result = []
for t in tools:
    result.append({
        "name": t.name,
        "description": t.description,
        "input_schema": t.input_schema if hasattr(t, "input_schema") else {},
    })
print(json.dumps(result))
'''
        try:
            result = subprocess.run(
                ["docker", "exec", CONTAINER_NAME, "python3", "-c", script],
                capture_output=True, text=True, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                tools = json.loads(result.stdout.strip())
                self._tools_cache = tools
                logger.info(f"Found {len(tools)} Kali MCP tools")
                return tools
            else:
                logger.error(f"Failed to list tools: {result.stderr}")
                # Return hardcoded fallback list
                return self._fallback_tools()
        except Exception as e:
            logger.error(f"Error listing tools: {e}")
            return self._fallback_tools()

    def call_tool(self, name: str, arguments: dict[str, Any], timeout: int = 300) -> str:
        """Call an MCP tool by name with arguments."""
        if not self.is_connected():
            return "Error: Kali MCP container is not running. Call connect() first."

        # Build a Python script that calls the tool via MCPServer API
        args_json = json.dumps(arguments)
        script = f'''
import json
import sys
import asyncio
sys.path.insert(0, "/opt/kali-mcp")
from mcp_server import mcp

tool_name = {json.dumps(name)}
arguments = json.loads({json.dumps(args_json)})

# Call the tool through MCPServer.call_tool
result = asyncio.run(mcp.call_tool(tool_name, arguments))
if result.is_error:
    print(f"ERROR: {{result.content}}")
else:
    # Extract text from content
    for c in result.content:
        if hasattr(c, "text"):
            print(c.text)
        else:
            print(c)
'''
        try:
            result = subprocess.run(
                ["docker", "exec", CONTAINER_NAME, "python3", "-c", script],
                capture_output=True, text=True, timeout=timeout,
            )
            output = result.stdout
            if result.stderr:
                output += f"\n[stderr]\n{result.stderr}"
            return output.strip() or "(no output)"
        except subprocess.TimeoutExpired:
            return f"Error: tool '{name}' timed out after {timeout}s"
        except Exception as e:
            return f"Error calling tool '{name}': {e}"

    def _fallback_tools(self) -> list[dict]:
        """Hardcoded fallback tool list if dynamic discovery fails."""
        return [
            {"name": "hydra_brute", "description": "Brute-force login credentials using Hydra", "input_schema": {}},
            {"name": "john_crack", "description": "Crack password hashes using John the Ripper", "input_schema": {}},
            {"name": "hashcat_crack", "description": "Crack password hashes using Hashcat", "input_schema": {}},
            {"name": "sqlmap_scan", "description": "Automated SQL injection detection and exploitation", "input_schema": {}},
            {"name": "nikto_scan", "description": "Web server vulnerability scanner", "input_schema": {}},
            {"name": "whatweb_scan", "description": "Fingerprint web technologies", "input_schema": {}},
            {"name": "gobuster_dir", "description": "Directory and file bruteforce", "input_schema": {}},
            {"name": "wfuzz_brute", "description": "Web application fuzzer", "input_schema": {}},
            {"name": "nmap_scan", "description": "Network port scanner and service detector", "input_schema": {}},
            {"name": "netdiscover_scan", "description": "Active network discovery using ARP", "input_schema": {}},
            {"name": "searchsploit_search", "description": "Search ExploitDB for known exploits", "input_schema": {}},
            {"name": "dnsrecon_scan", "description": "DNS reconnaissance and enumeration", "input_schema": {}},
            {"name": "dnsenum_scan", "description": "Enumerate DNS information", "input_schema": {}},
            {"name": "header_security_check", "description": "Check HTTP security headers", "input_schema": {}},
            {"name": "host_header_injection", "description": "Test for Host header injection", "input_schema": {}},
            {"name": "open_redirect_check", "description": "Test for open redirect vulnerabilities", "input_schema": {}},
            {"name": "crlf_injection_check", "description": "Test for CRLF injection vulnerabilities", "input_schema": {}},
            {"name": "list_wordlists", "description": "List available wordlists", "input_schema": {}},
        ]


# ---------------------------------------------------------------------------
# LangChain tool conversion
# ---------------------------------------------------------------------------

# Category mapping for organizing Kali tools
KALI_CATEGORIES = {
    "hydra_brute": "password_cracking",
    "john_crack": "password_cracking",
    "hashcat_crack": "password_cracking",
    "sqlmap_scan": "sql_injection",
    "nikto_scan": "web_vuln",
    "whatweb_scan": "web_vuln",
    "gobuster_dir": "directory_bruteforce",
    "wfuzz_brute": "directory_bruteforce",
    "nmap_scan": "network",
    "netdiscover_scan": "network",
    "searchsploit_search": "exploit_search",
    "dnsrecon_scan": "dns_enum",
    "dnsenum_scan": "dns_enum",
    "header_security_check": "header_analysis",
    "host_header_injection": "header_injection",
    "open_redirect_check": "header_injection",
    "crlf_injection_check": "header_injection",
    "list_wordlists": "utility",
}


def _make_kali_tool(mcp_client: KaliMCPClient, tool_def: dict) -> BaseTool:
    """Convert an MCP tool definition to a LangChain BaseTool."""

    name = f"kali_{tool_def['name']}"
    description = f"[Kali Linux] {tool_def['description']}"

    # Build input schema from MCP definition
    schema = tool_def.get("input_schema", {})
    properties = schema.get("properties", {})
    required = schema.get("required", [])

    # Create a dynamic tool function with proper signature
    # For simplicity, use a JSON string argument pattern
    def _make_handler(t_name: str):
        def handler(arguments: str) -> str:
            """Execute a Kali Linux tool. Pass arguments as a JSON string.

            Example: {"target": "192.168.1.1", "ports": "1-1000"}
            """
            try:
                args = json.loads(arguments) if arguments else {}
            except json.JSONDecodeError:
                args = {"target": arguments}

            return mcp_client.call_tool(t_name, args)
        return handler

    handler = _make_handler(tool_def["name"])

    # Build parameter descriptions
    param_desc = ""
    if properties:
        param_desc = "\n\nArguments (JSON string):\n"
        for pname, pinfo in properties.items():
            desc = pinfo.get("description", "")
            param_desc += f"  - {pname}: {desc}\n"

    lc_tool = StructuredTool(
        name=name,
        description=description + param_desc,
        func=handler,
        args_schema=None,
    )

    return lc_tool


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# Global client instance
_kali_client: KaliMCPClient | None = None


def get_kali_client() -> KaliMCPClient | None:
    """Get or create the global Kali MCP client."""
    global _kali_client
    if _kali_client is None:
        _kali_client = KaliMCPClient()
    return _kali_client


def connect_kali() -> bool:
    """Connect to the Kali MCP container."""
    client = get_kali_client()
    if client and not client.is_connected():
        return client.connect()
    return client is not None and client.is_connected()


def disconnect_kali():
    """Disconnect from the Kali MCP container."""
    global _kali_client
    if _kali_client:
        _kali_client.disconnect()
        _kali_client = None


def get_kali_tools() -> list[BaseTool]:
    """Get all Kali tools as LangChain BaseTool instances.

    Connects to the Docker container if not already connected.
    Returns empty list if connection fails.
    """
    client = get_kali_client()
    if not client:
        return []

    if not client.is_connected():
        if not client.connect():
            logger.warning("Could not connect to Kali MCP container")
            return []

    try:
        tool_defs = client.list_tools()
        return [_make_kali_tool(client, td) for td in tool_defs]
    except Exception as e:
        logger.error(f"Error creating Kali tools: {e}")
        return []


def get_kali_tools_offline() -> list[BaseTool]:
    """Get Kali tool definitions without connecting (for registration purposes).

    These tools will fail at runtime if the container isn't running,
    but they can be registered with the agent for planning purposes.
    """
    client = get_kali_client()
    if not client:
        client = KaliMCPClient()

    tool_defs = client._fallback_tools()
    return [_make_kali_tool(client, td) for td in tool_defs]
