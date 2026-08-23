FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update

# Core offensive tools
RUN apt-get install -y --fix-missing --no-install-recommends \
    john hashcat \
    sqlmap \
    nikto whatweb \
    gobuster dirb wfuzz \
    nmap netdiscover arping \
    exploitdb \
    dnsrecon dnsenum fierce \
    seclists wordlists \
    curl wget net-tools

# Hydra separately — depends on freerdp which has mirror issues
RUN apt-get install -y --fix-missing --no-install-recommends \
    hydra \
    || echo "WARN: hydra install failed (libwinpr3-3 404), skipping"

RUN apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --break-system-packages -r /tmp/requirements.txt && rm /tmp/requirements.txt

COPY mcp_server.py /opt/kali-mcp/mcp_server.py

WORKDIR /opt/kali-mcp

CMD ["python3", "mcp_server.py"]
