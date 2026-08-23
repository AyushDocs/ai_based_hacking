"""Kali Linux MCP Server — exposes offensive security tools via MCP protocol.

Runs inside a Kali Docker container. Uses stdio transport.
Each tool wraps a Kali CLI tool via subprocess.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from mcp.server.mcpserver.server import MCPServer

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("kali-mcp")

mcp = MCPServer(
    "kali-offensive",
    version="1.0.0",
)

WORDLIST_DIR = Path("/usr/share/wordlists")
SECLISTS_DIR = Path("/usr/share/seclists")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run(cmd: list[str], timeout: int = 120, input_text: str | None = None) -> str:
    """Run a command and return stdout+stderr. Returns error string on failure."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
        )
        parts = []
        if result.stdout:
            parts.append(result.stdout)
        if result.stderr:
            parts.append(f"[stderr]\n{result.stderr}")
        output = "\n".join(parts).strip()
        if not output:
            output = f"(no output from {' '.join(cmd[:3])}...)"
        return output
    except FileNotFoundError:
        return f"Error: {' '.join(cmd[:1])} not found on this system"
    except subprocess.TimeoutExpired:
        return f"Error: command timed out after {timeout}s"
    except Exception as e:
        return f"Error running {' '.join(cmd[:1])}: {e}"


def _which(tool_name: str) -> str | None:
    return shutil.which(tool_name)


def _check_wordlist(name: str) -> str | None:
    """Find a wordlist by name across common locations."""
    for base in [WORDLIST_DIR, SECLISTS_DIR]:
        path = base / name
        if path.exists():
            return str(path)
    # Fallback: search for it
    for base in [WORDLIST_DIR, SECLISTS_DIR]:
        for root, dirs, files in os.walk(base):
            if name in files:
                return os.path.join(root, name)
    return None


# ═══════════════════════════════════════════════════════════════════════════
# CRACKING TOOLS
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def hydra_brute(
    target: str,
    service: str,
    username: str = "",
    userlist: str = "",
    passlist: str = "",
    password: str = "",
    port: int = 0,
    threads: int = 16,
    timeout: int = 300,
) -> str:
    """Brute-force login credentials using Hydra. Supports SSH, FTP, HTTP, MySQL, etc.

    Args:
        target: Target IP or hostname.
        service: Service to attack (ssh, ftp, http-get, http-post-form, mysql, etc.).
        username: Single username to try (mutually exclusive with userlist).
        userlist: Path to username wordlist file.
        passlist: Path to password wordlist file.
        password: Single password to try (for single-pass mode).
        port: Service port (0 = default).
        threads: Number of parallel threads (default 16).
        timeout: Max seconds before timeout.
    """
    if not _which("hydra"):
        return "Error: hydra not installed in this container"

    cmd = ["hydra", "-t", str(threads), "-V"]

    if username:
        cmd += ["-l", username]
    elif userlist:
        cmd += ["-L", userlist]
    else:
        return "Error: provide either username or userlist"

    if password:
        cmd += ["-p", password]
    elif passlist:
        cmd += ["-P", passlist]
    else:
        # Use default common passwords
        wl = _check_wordlist("rockyou.txt") or _check_wordlist("common.txt")
        if wl:
            cmd += ["-P", wl]
        else:
            return "Error: no password list found. Provide passlist or password."

    if port > 0:
        cmd += ["-s", str(port)]

    cmd += [target, service]
    return _run(cmd, timeout=timeout)


@mcp.tool()
def john_crack(
    hash_file: str,
    wordlist: str = "",
    format: str = "",
    mode: str = "",
    timeout: int = 300,
) -> str:
    """Crack password hashes using John the Ripper.

    Args:
        hash_file: Path to file containing hashes (one per line).
        wordlist: Path to wordlist file (default: uses John's built-in rules).
        format: Hash format (e.g., md5, sha256, bcrypt, raw-md5). Auto-detect if empty.
        mode: Cracking mode (single, wordlist, incremental). Default: wordlist if wordlist given.
        timeout: Max seconds before timeout.
    """
    if not _which("john"):
        return "Error: john not installed in this container"

    cmd = ["john"]

    if format:
        cmd += ["--format", format]

    if wordlist:
        cmd += ["--wordlist", wordlist]
    elif mode == "single":
        cmd += ["--single"]
    elif mode == "incremental":
        cmd += ["--incremental"]
    else:
        wl = _check_wordlist("rockyou.txt") or _check_wordlist("common.txt")
        if wl:
            cmd += ["--wordlist", wl]

    cmd.append(hash_file)
    result = _run(cmd, timeout=timeout)

    # Also show cracked hashes
    show_result = _run(["john", "--show", hash_file], timeout=30)
    if show_result and "0 password hashes" not in show_result:
        result += f"\n\n[CRACKED PASSWORDS]\n{show_result}"

    return result


@mcp.tool()
def hashcat_crack(
    hash_file: str,
    hash_type: int = 0,
    attack_mode: int = 0,
    wordlist: str = "",
    rules: str = "",
    timeout: int = 600,
) -> str:
    """Crack password hashes using Hashcat (GPU-accelerated).

    Args:
        hash_file: Path to file containing hashes.
        hash_type: Hashcat hash type number (0=MD5, 1000=NTLM, 1400=SHA256, etc.).
        attack_mode: Attack mode (0=straight, 3=brute-force, 6=hybrid-wordlist+mask).
        wordlist: Path to wordlist file.
        rules: Path to rules file (e.g., best64.rule).
        timeout: Max seconds before timeout.
    """
    if not _which("hashcat"):
        return "Error: hashcat not installed in this container"

    cmd = ["hashcat", "-m", str(hash_type), "-a", str(attack_mode), "--force"]

    if wordlist:
        cmd.append(wordlist)
    else:
        wl = _check_wordlist("rockyou.txt") or _check_wordlist("common.txt")
        if wl:
            cmd.append(wl)
        else:
            return "Error: no wordlist found. Provide wordlist path."

    if rules:
        cmd += ["-r", rules]

    cmd.append(hash_file)
    result = _run(cmd, timeout=timeout)

    # Show cracked
    show = _run(["hashcat", "--show", "-m", str(hash_type), hash_file], timeout=30)
    if show and "No hashes" not in show:
        result += f"\n\n[CRACKED]\n{show}"

    return result


# ═══════════════════════════════════════════════════════════════════════════
# SQL INJECTION
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def sqlmap_scan(
    target_url: str,
    data: str = "",
    cookie: str = "",
    level: int = 1,
    risk: int = 1,
    batch: bool = True,
    forms: bool = False,
    tamper: str = "",
    timeout: int = 300,
) -> str:
    """Automated SQL injection detection and exploitation using sqlmap.

    Args:
        target_url: Target URL with potential injectable parameter (e.g., http://site.com/page?id=1).
        data: POST data string (e.g., "user=admin&pass=123").
        cookie: HTTP cookie header value.
        level: Test level (1-5, default 1). Higher = more tests.
        risk: Risk level (1-3, default 1). Higher = more invasive.
        batch: Non-interactive mode (default True).
        forms: Auto-detect and test forms.
        tamper: Tamper script (e.g., "space2comment,between").
        timeout: Max seconds before timeout.
    """
    if not _which("sqlmap"):
        return "Error: sqlmap not installed in this container"

    cmd = ["sqlmap", "-u", target_url, "--batch", f"--level={level}", f"--risk={risk}"]

    if data:
        cmd += ["--data", data]
    if cookie:
        cmd += ["--cookie", cookie]
    if forms:
        cmd.append("--forms")
    if tamper:
        cmd += ["--tamper", tamper]

    cmd.append("--output-dir=/tmp/sqlmap_out")

    result = _run(cmd, timeout=timeout)

    # Try to read sqlmap output
    out_dir = Path("/tmp/sqlmap_out")
    if out_dir.exists():
        for f in out_dir.rglob("log"):
            if f.stat().st_size > 0:
                result += f"\n\n[SQLMAP LOG {f}]\n{f.read_text(errors='replace')[:3000]}"
                break

    return result


# ═══════════════════════════════════════════════════════════════════════════
# WEB VULNERABILITY SCANNING
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def nikto_scan(target: str, port: int = 80, timeout: int = 300) -> str:
    """Web server vulnerability scanner using Nikto.

    Args:
        target: Target hostname or IP.
        port: Target port (default 80).
        timeout: Max seconds before timeout.
    """
    if not _which("nikto"):
        return "Error: nikto not installed in this container"

    cmd = ["nikto", "-h", target, "-p", str(port), "-nointeractive"]
    return _run(cmd, timeout=timeout)


@mcp.tool()
def whatweb_scan(target: str, timeout: int = 60) -> str:
    """Fingerprint web technologies using WhatWeb.

    Args:
        target: Target URL or hostname.
        timeout: Max seconds before timeout.
    """
    if not _which("whatweb"):
        return "Error: whatweb not installed in this container"

    cmd = ["whatweb", "--color=never", target]
    return _run(cmd, timeout=timeout)


# ═══════════════════════════════════════════════════════════════════════════
# DIRECTORY / BRUTEFORCE
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def gobuster_dir(
    target_url: str,
    wordlist: str = "",
    extensions: str = "php,html,js,txt",
    threads: int = 20,
    status_codes: str = "200,204,301,302,307,401,403",
    timeout: int = 300,
) -> str:
    """Directory and file bruteforce using Gobuster.

    Args:
        target_url: Target URL (e.g., http://example.com/).
        wordlist: Path to wordlist. Defaults to common web wordlists.
        extensions: File extensions to search for.
        threads: Number of threads (default 20).
        status_codes: HTTP status codes to include.
        timeout: Max seconds.
    """
    if not _which("gobuster"):
        return "Error: gobuster not installed in this container"

    cmd = ["gobuster", "dir", "-u", target_url, "-t", str(threads), "-q"]

    if not wordlist:
        for name in ["common.txt", "directory-list-2.3-medium.txt", "raft-small-directories.txt"]:
            wl = _check_wordlist(name)
            if wl:
                wordlist = wl
                break
    if not wordlist:
        return "Error: no wordlist found. Provide wordlist path."

    cmd += ["-w", wordlist, "-x", extensions, "-s", status_codes]
    return _run(cmd, timeout=timeout)


@mcp.tool()
def wfuzz_brute(
    target_url: str,
    wordlist: str = "",
    postdata: str = "",
    header: str = "",
    filter_code: str = "",
    threads: int = 20,
    timeout: int = 300,
) -> str:
    """Web application fuzzer using Wfuzz. Use FUZZ keyword in target_url.

    Args:
        target_url: Target URL with FUZZ keyword (e.g., http://site.com/FUZZ).
        wordlist: Path to wordlist.
        postdata: POST data (use FUZZ in data too).
        header: Custom header (e.g., "Host: FUZZ").
        filter_code: Filter by HTTP code (e.g., "!404").
        threads: Number of threads.
        timeout: Max seconds.
    """
    if not _which("wfuzz"):
        return "Error: wfuzz not installed in this container"

    cmd = ["wfuzz", "-c", "-t", str(threads), "-q"]

    if not wordlist:
        wl = _check_wordlist("common.txt") or _check_wordlist("rockyou.txt")
        if wl:
            wordlist = wl
    if not wordlist:
        return "Error: no wordlist found. Provide wordlist path."

    cmd += ["-w", wordlist]

    if postdata:
        cmd += ["-d", postdata]
    if header:
        cmd += ["-H", header]
    if filter_code:
        cmd += ["--hc", filter_code] if filter_code.startswith("!") else ["--sc", filter_code]

    cmd.append(target_url)
    return _run(cmd, timeout=timeout)


# ═══════════════════════════════════════════════════════════════════════════
# NETWORK SCANNING
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def nmap_scan(
    target: str,
    ports: str = "",
    scan_type: str = "",
    scripts: str = "",
    service_version: bool = True,
    os_detection: bool = False,
    timeout: int = 300,
) -> str:
    """Network port scanner and service detector using Nmap.

    Args:
        target: Target IP, hostname, or CIDR range.
        ports: Port range (e.g., "1-1000", "80,443", "21-25,80,443"). Default: top 1000.
        scan_type: Scan type (sS=syn, sT=connect, sU=udp, sV=version detect).
        scripts: NSE scripts (e.g., "vuln", "default", "http-*").
        service_version: Detect service versions (-sV).
        os_detection: OS detection (-O).
        timeout: Max seconds.
    """
    if not _which("nmap"):
        return "Error: nmap not installed in this container"

    cmd = ["nmap"]

    if scan_type:
        cmd += [f"-{scan_type}"]
    else:
        cmd.append("-sS")  # SYN scan by default

    if service_version:
        cmd.append("-sV")
    if os_detection:
        cmd.append("-O")
    if ports:
        cmd += ["-p", ports]
    if scripts:
        cmd += ["--script", scripts]

    cmd += ["-oN", "/tmp/nmap_out.txt", target]
    _run(cmd, timeout=timeout)

    out = Path("/tmp/nmap_out.txt")
    if out.exists():
        return out.read_text(errors="replace")[:5000]
    return "Nmap scan completed but no output file found."


@mcp.tool()
def netdiscover_scan(
    target_range: str = "",
    interface: str = "",
    timeout: int = 120,
) -> str:
    """Active network discovery using ARP requests (Netdiscover).

    Args:
        target_range: IP range (e.g., "192.168.1.0/24"). Empty = passive mode.
        interface: Network interface (e.g., "eth0"). Auto-detect if empty.
        timeout: Max seconds.
    """
    if not _which("netdiscover"):
        return "Error: netdiscover not installed in this container"

    cmd = ["netdiscover", "-r", target_range] if target_range else ["netdiscover", "-p"]
    if interface:
        cmd += ["-i", interface]

    return _run(cmd, timeout=timeout)


# ═══════════════════════════════════════════════════════════════════════════
# EXPLOIT SEARCH
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def searchsploit_search(query: str, exact: bool = False, json_out: bool = True) -> str:
    """Search ExploitDB for known exploits using SearchSploit.

    Args:
        query: Search term (e.g., "apache 2.4.49", "wordpress 5.8", "CVE-2021-44228").
        exact: Exact match only.
        json_out: Output as JSON (default True).
    """
    if not _which("searchsploit"):
        return "Error: searchsploit not installed in this container"

    cmd = ["searchsploit"]
    if exact:
        cmd.append("-e")
    if json_out:
        cmd.append("--json")
    cmd.append(query)

    return _run(cmd, timeout=60)


# ═══════════════════════════════════════════════════════════════════════════
# DNS ENUMERATION
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def dnsrecon_scan(target: str, scan_type: str = "std", timeout: int = 120) -> str:
    """DNS reconnaissance and enumeration using DNSrecon.

    Args:
        target: Target domain (e.g., example.com) or IP for reverse lookup.
        scan_type: Type of scan (std=standard, brt=bruteforce, zt=zone transfer, rvl=reverse).
        timeout: Max seconds.
    """
    if not _which("dnsrecon"):
        return "Error: dnsrecon not installed in this container"

    cmd = ["dnsrecon"]

    if scan_type == "brt":
        cmd += ["-D", str(WORDLIST_DIR / "dns-names.txt")]  # Default brute list
    elif scan_type == "zt":
        cmd += ["-t", "zonetransfer"]
    elif scan_type == "rvl":
        cmd += ["-r", target]
        return _run(cmd, timeout=timeout)
    else:
        cmd += ["-d", target]

    if scan_type == "brt":
        cmd += ["-d", target]

    return _run(cmd, timeout=timeout)


@mcp.tool()
def dnsenum_scan(domain: str, timeout: int = 120) -> str:
    """Enumerate DNS information using dnsenum.

    Args:
        domain: Target domain to enumerate.
        timeout: Max seconds.
    """
    if not _which("dnsenum"):
        return "Error: dnsenum not installed in this container"

    cmd = ["dnsenum", "--noreverse", domain]
    return _run(cmd, timeout=timeout)


# ═══════════════════════════════════════════════════════════════════════════
# HEADER & HTTP CHECKS
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def header_security_check(target_url: str, timeout: int = 30) -> str:
    """Check HTTP security headers and identify misconfigurations.

    Args:
        target_url: Full URL to check (e.g., https://example.com).
    """
    import urllib.request

    result = [f"Security Header Check: {target_url}\n"]

    try:
        req = urllib.request.Request(target_url, method="HEAD")
        req.add_header("User-Agent", "Mozilla/5.0 (compatible; KaliMCP/1.0)")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = dict(resp.headers)
    except Exception:
        # Fallback: try GET
        try:
            req = urllib.request.Request(target_url)
            req.add_header("User-Agent", "Mozilla/5.0 (compatible; KaliMCP/1.0)")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                headers = dict(resp.headers)
        except Exception as e:
            return f"Error: could not fetch headers from {target_url}: {e}"

    # Security header checks
    checks = {
        "Strict-Transport-Security": ("HSTS", "Missing HSTS — vulnerable to SSL stripping"),
        "Content-Security-Policy": ("CSP", "Missing CSP — vulnerable to XSS"),
        "X-Frame-Options": ("X-Frame-Options", "Missing X-Frame-Options — vulnerable to clickjacking"),
        "X-Content-Type-Options": ("X-Content-Type-Options", "Missing X-Content-Type-Options — MIME sniffing possible"),
        "X-XSS-Protection": ("X-XSS-Protection", "Missing X-XSS-Protection"),
        "Referrer-Policy": ("Referrer-Policy", "Missing Referrer-Policy"),
        "Permissions-Policy": ("Permissions-Policy", "Missing Permissions-Policy"),
        "Cross-Origin-Opener-Policy": ("COOP", "Missing COOP"),
        "Cross-Origin-Resource-Policy": ("CORP", "Missing CORP"),
        "Cross-Origin-Embedder-Policy": ("COEP", "Missing COEP"),
    }

    found = 0
    missing = 0
    for header, (name, warning) in checks.items():
        val = headers.get(header)
        if val:
            result.append(f"  [+] {name}: {val}")
            found += 1
        else:
            result.append(f"  [-] {name}: {warning}")
            missing += 1

    result.append(f"\n  Score: {found}/{found + missing} headers present")

    # Additional checks
    server = headers.get("Server", "")
    if server:
        result.append(f"  [!] Server header leaks version: {server}")

    x_powered = headers.get("X-Powered-By", "")
    if x_powered:
        result.append(f"  [!] X-Powered-By leaks tech: {x_powered}")

    return "\n".join(result)


@mcp.tool()
def host_header_injection(
    target_url: str,
    fake_host: str = "evil.com",
    timeout: int = 30,
) -> str:
    """Test for Host header injection vulnerabilities.

    Args:
        target_url: Target URL to test.
        fake_host: Malicious Host header value to inject.
        timeout: Request timeout in seconds.
    """
    import urllib.request

    result = [f"Host Header Injection Test: {target_url}", f"Injected Host: {fake_host}\n"]

    try:
        req = urllib.request.Request(target_url)
        req.add_header("Host", fake_host)
        req.add_header("User-Agent", "Mozilla/5.0 (compatible; KaliMCP/1.0)")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(errors="replace").decode("utf-8", errors="replace")[:2000]
            status = resp.status

            result.append(f"  Response status: {status}")

            # Check if fake host appears in response
            if fake_host.lower() in body.lower():
                result.append(f"  [!] VULNERABLE: Fake host '{fake_host}' reflected in response body!")
            elif fake_host.lower() in str(dict(resp.headers)).lower():
                result.append(f"  [!] VULNERABLE: Fake host '{fake_host}' reflected in response headers!")
            else:
                result.append(f"  [-] Host header not reflected in response")

            # Check for password reset poisoning indicators
            if "reset" in target_url.lower() or "forgot" in target_url.lower():
                if fake_host.lower() in body.lower():
                    result.append(f"  [!] CRITICAL: Password reset poisoning possible!")

    except Exception as e:
        result.append(f"  Error: {e}")

    return "\n".join(result)


@mcp.tool()
def open_redirect_check(
    target_url: str,
    redirect_payloads: str = "",
    timeout: int = 30,
) -> str:
    """Test for open redirect vulnerabilities.

    Args:
        target_url: Target URL with redirect parameter (e.g., http://site.com/redirect?url=FUZZ).
        redirect_payloads: Comma-separated payloads. Default: common redirect payloads.
        timeout: Request timeout in seconds.
    """
    import urllib.request
    from urllib.parse import urlencode

    result = [f"Open Redirect Test: {target_url}\n"]

    payloads = [
        "http://evil.com",
        "//evil.com",
        "////evil.com",
        "https://evil.com",
        "javascript:alert(1)",
        "%2f%2fevil.com",
        "//evil.com%23",
    ]

    if redirect_payloads:
        payloads = [p.strip() for p in redirect_payloads.split(",")]

    for payload in payloads:
        try:
            test_url = target_url.replace("FUZZ", payload)
            req = urllib.request.Request(test_url)
            req.add_header("User-Agent", "Mozilla/5.0 (compatible; KaliMCP/1.0)")

            # Don't follow redirects
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(NoRedirect)
            resp = opener.open(req, timeout=timeout)

            location = resp.headers.get("Location", "")
            if "evil.com" in location.lower() or "evil.com" in resp.url.lower():
                result.append(f"  [!] VULNERABLE: payload={payload} -> redirect to {location}")
            else:
                result.append(f"  [-] Safe: payload={payload} -> status={resp.status}")

        except urllib.error.HTTPError as e:
            location = e.headers.get("Location", "") if e.headers else ""
            if "evil.com" in location.lower():
                result.append(f"  [!] VULNERABLE: payload={payload} -> redirect to {location}")
            else:
                result.append(f"  [-] Safe: payload={payload} -> HTTP {e.code}")
        except Exception as e:
            result.append(f"  Error: payload={payload} -> {e}")

    return "\n".join(result)


@mcp.tool()
def crlf_injection_check(target_url: str, timeout: int = 30) -> str:
    """Test for CRLF injection vulnerabilities.

    Args:
        target_url: Target URL with parameter to inject (e.g., http://site.com/page?val=FUZZ).
        timeout: Request timeout in seconds.
    """
    import urllib.request

    result = [f"CRLF Injection Test: {target_url}\n"]

    payloads = [
        "%0d%0aInjected-Header:kali",
        "%0D%0AInjected-Header:kali",
        "\r\nInjected-Header:kali",
        "%5cr%5cnInjected-Header:kali",
        "%E5%98%8A%E5%98%8DInjected-Header:kali",
    ]

    for payload in payloads:
        try:
            test_url = target_url.replace("FUZZ", payload)
            req = urllib.request.Request(test_url)
            req.add_header("User-Agent", "Mozilla/5.0 (compatible; KaliMCP/1.0)")

            with urllib.request.urlopen(req, timeout=timeout) as resp:
                headers = dict(resp.headers)
                if "Injected-Header" in headers:
                    result.append(f"  [!] VULNERABLE: payload={payload}")
                    result.append(f"      Injected header found: {headers['Injected-Header']}")
                else:
                    result.append(f"  [-] Safe: payload={payload}")

        except Exception as e:
            result.append(f"  Error: payload={payload} -> {e}")

    return "\n".join(result)


# ═══════════════════════════════════════════════════════════════════════════
# WORDLIST UTILITIES
# ═══════════════════════════════════════════════════════════════════════════


@mcp.tool()
def list_wordlists(category: str = "all") -> str:
    """List available wordlists in the container.

    Args:
        category: Filter by category (all, dns, web, passwords, crypto). Default: all.
    """
    result = ["Available Wordlists:\n"]

    search_dirs = [WORDLIST_DIR, SECLISTS_DIR]
    keywords = {
        "dns": ["dns", "subdomain", "domain"],
        "web": ["directory", "common", "raft", "dirb", "dirbuster"],
        "passwords": ["rockyou", "password", "pass", "credential"],
        "crypto": ["hash", "md5", "sha"],
    }

    found = 0
    for base in search_dirs:
        if not base.exists():
            continue
        for root, dirs, files in os.walk(base):
            for f in files:
                fp = os.path.join(root, f)
                rel = os.path.relpath(fp, base)
                if category != "all":
                    kws = keywords.get(category, [])
                    if not any(kw in rel.lower() for kw in kws):
                        continue
                size = os.path.getsize(fp)
                result.append(f"  {rel} ({size:,} bytes)")
                found += 1
                if found >= 50:
                    result.append(f"\n  ... showing first 50 of many")
                    return "\n".join(result)

    if found == 0:
        result.append(f"  No wordlists found in {search_dirs}")
    else:
        result.insert(1, f"  Found {found} wordlists")

    return "\n".join(result)


# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    logger.info("Starting Kali MCP server on stdio...")
    import asyncio
    asyncio.run(mcp.run_stdio_async())
