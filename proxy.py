"""Proxy Manager — Tor/SOCKS5/HTTP proxy configuration for all tools."""
from __future__ import annotations

import logging
import os
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Any

import requests

logger = logging.getLogger(__name__)


@dataclass
class ProxyConfig:
    proxy_type: str = ""  # socks5, socks4, http, https, tor
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""
    active: bool = False

    @property
    def url(self) -> str:
        if not self.host:
            return ""
        scheme = {"socks5": "socks5h", "socks4": "socks4a", "http": "http", "https": "https"}.get(self.proxy_type, "socks5h")
        auth = f"{self.username}:{self.password}@" if self.username else ""
        return f"{scheme}://{auth}{self.host}:{self.port}"

    @property
    def env_dict(self) -> dict[str, str]:
        url = self.url
        if not url:
            return {}
        return {"http_proxy": url, "https_proxy": url, "ALL_PROXY": url}


_current_proxy: ProxyConfig | None = None


def set_proxy(
    proxy_type: str = "socks5",
    host: str = "127.0.0.1",
    port: int = 9050,
    username: str = "",
    password: str = "",
) -> str:
    """Set the global proxy for all HTTP requests.

    Args:
        proxy_type: socks5, socks4, http, https, or tor (alias for socks5h on 127.0.0.1:9050).
        host: Proxy host.
        port: Proxy port.
        username: Optional auth username.
        password: Optional auth password.
    """
    global _current_proxy

    if proxy_type.lower() == "tor":
        proxy_type = "socks5"
        host = "127.0.0.1"
        port = 9050

    _current_proxy = ProxyConfig(
        proxy_type=proxy_type.lower(),
        host=host,
        port=port,
        username=username,
        password=password,
        active=True,
    )

    # Set environment variables (requests reads these automatically)
    env = _current_proxy.env_dict
    for k, v in env.items():
        os.environ[k] = v

    # Install PySocks transport if SOCKS
    if proxy_type.startswith("socks"):
        try:
            import socks
            socks.set_default_proxy(
                socks.SOCKS5 if proxy_type == "socks5" else socks.SOCKS4,
                host,
                port,
                username=username or None,
                password=password or None,
            )
            socket.socket = socks.socksocket
        except ImportError:
            pass

    return f"Proxy set: {_current_proxy.url}"


def unset_proxy() -> str:
    """Remove the global proxy."""
    global _current_proxy
    _current_proxy = None
    for k in ["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]:
        os.environ.pop(k, None)
    return "Proxy cleared"


def get_proxy() -> ProxyConfig | None:
    """Get current proxy config."""
    return _current_proxy


def get_proxied_session() -> requests.Session:
    """Return a requests.Session configured with the current proxy."""
    session = requests.Session()
    if _current_proxy and _current_proxy.active:
        proxies = {"http": _current_proxy.url, "https": _current_proxy.url}
        session.proxies.update(proxies)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"})
    return session


def check_proxy() -> str:
    """Check if the current proxy is working."""
    if not _current_proxy or not _current_proxy.active:
        return "No proxy configured"

    try:
        session = get_proxied_session()
        resp = session.get("https://httpbin.org/ip", timeout=15)
        ip = resp.json().get("origin", "unknown")
        return f"Proxy working. External IP: {ip}"
    except Exception as e:
        return f"Proxy check failed: {e}"


def check_tor() -> str:
    """Check if Tor is running and accessible."""
    # Check if Tor is listening on 9050
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        result = s.connect_ex(("127.0.0.1", 9050))
        s.close()
        if result != 0:
            return "Tor not listening on 127.0.0.1:9050. Start with: sudo systemctl start tor"
    except Exception as e:
        return f"Tor check error: {e}"

    # Check via Tor
    old_proxy = _current_proxy
    set_proxy("tor")
    try:
        session = get_proxied_session()
        resp = session.get("https://check.torproject.org/api/ip", timeout=15)
        data = resp.json()
        ip = data.get("IP", "unknown")
        is_tor = data.get("IsTor", False)
        if is_tor:
            result = f"Tor working. Exit IP: {ip}"
        else:
            result = f"Connected but NOT Tor. IP: {ip}"
    except Exception as e:
        result = f"Tor check failed: {e}"
    finally:
        if old_proxy:
            set_proxy(old_proxy.proxy_type, old_proxy.host, old_proxy.port, old_proxy.username, old_proxy.password)
        else:
            unset_proxy()

    return result


def proxy_status() -> str:
    """Show current proxy status."""
    if not _current_proxy or not _current_proxy.active:
        return "Proxy: OFF (direct connection)"

    lines = [
        f"Proxy: ON",
        f"  Type: {_current_proxy.proxy_type}",
        f"  Host: {_current_proxy.host}:{_current_proxy.port}",
        f"  URL:  {_current_proxy.url}",
    ]
    if _current_proxy.username:
        lines.append(f"  Auth: {_current_proxy.username}:***")
    return "\n".join(lines)
