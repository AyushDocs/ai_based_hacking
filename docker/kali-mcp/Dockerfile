FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

# Install core offensive tools
RUN apt-get update && apt-get install -y \
    # Password cracking
    hydra john hashcat \
    # SQL injection
    sqlmap \
    # Web vulnerability scanning
    nikto whatweb \
    # Directory bruteforce
    gobuster dirb wfuzz \
    # Network scanning
    nmap netdiscover arping \
    # Exploit search
    exploitdb \
    # DNS enumeration
    dnsrecon dnsenum fierce \
    # Wordlists
    seclists wordlists \
    # Utilities
    curl wget net-tools \
    # Python
    python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Install MCP server dependencies
RUN python3 -m pip install --break-system-packages mcp pydantic

# Copy MCP server
COPY mcp_server.py /opt/kali-mcp/mcp_server.py

WORKDIR /opt/kali-mcp

# MCP server listens on stdio by default
CMD ["python3", "mcp_server.py"]
