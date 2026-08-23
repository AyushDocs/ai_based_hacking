"""Target Profiling Wordlist Generator - builds custom wordlists from OSINT data."""
from __future__ import annotations
import logging
import re
import itertools
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def generate_wordlist(kg: Any, target: str, output_path: str = "") -> str:
    """Generate a target-specific wordlist from knowledge graph data.

    Collects names, dates, subdomains, email prefixes, tech stack keywords,
    and generates permutations for password cracking / dir bruteforce.
    """
    words = set()

    # 1. Extract from KG entities
    if kg and kg.graph.number_of_nodes() > 0:
        for eid, data in kg.graph.nodes(data=True):
            etype = data.get("type", "")
            name = data.get("name", str(eid))
            if etype == "subdomain":
                parts = name.replace(target, "").strip(".").split(".")
                words.update(parts)
                words.add(name.split(".")[0])
            elif etype == "email":
                prefix = name.split("@")[0]
                words.add(prefix)
                words.update(prefix.split("."))
                words.update(prefix.split("_"))
                words.update(prefix.split("-"))
            elif etype == "person":
                parts = name.split()
                words.update(p.lower() for p in parts)
            elif etype == "username":
                words.add(name.lower())
            elif etype in ("service", "technology"):
                words.add(name.lower().replace(" ", ""))

    # 2. Common patterns from target
    base = target.split(".")[0]
    words.add(base)
    words.update([base + "123", base + "!", base + "@", base + "#1"])

    # 3. Year permutations
    import datetime
    year = datetime.datetime.now().year
    words.update(str(y) for y in range(year - 5, year + 2))
    words.add(f"{base}{year}")

    # 4. Common password patterns
    common_suffixes = ["123", "1234", "!", "@", "#", "1", "01", "admin", "pass", "pwd"]
    base_words = list(words)[:50]
    for w in base_words:
        for s in common_suffixes:
            words.add(w + s)

    # 5. Leet speak variations
    leet_map = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
    base_words = list(words)[:30]
    for w in base_words:
        leet = ""
        for c in w:
            leet += leet_map.get(c, c)
        if leet != w:
            words.add(leet)

    # Filter and clean
    cleaned = set()
    for w in words:
        w = w.strip().lower()
        if 2 <= len(w) <= 30 and w.isprintable():
            cleaned.add(w)

    # Sort by length then alpha
    sorted_words = sorted(cleaned, key=lambda x: (len(x), x))

    # Write output
    if not output_path:
        output_path = f"/tmp/wordlist_{target.replace('.', '_')}.txt"
    Path(output_path).write_text("\n".join(sorted_words) + "\n")

    return f"Generated {len(sorted_words)} words -> {output_path}"


def generate_dirlist(target: str, tech_stack: list[str] | None = None) -> str:
    """Generate a directory bruteforce wordlist customized for the target's tech stack."""
    dirs = set()

    # Default common paths
    defaults = [
        "admin", "login", "wp-admin", "wp-login.php", "phpmyadmin",
        "backup", "config", "db", "database", "sql", "test", "dev",
        "api", "v1", "v2", "graphql", "swagger", "docs",
        "robots.txt", "sitemap.xml", ".env", ".git", ".htaccess",
        "wp-content", "wp-includes", "uploads", "images", "static",
        "js", "css", "assets", "media", "fonts",
        "cgi-bin", "scripts", "bin", "etc", "tmp", "var",
        "server-status", "server-info",
    ]
    dirs.update(defaults)

    # Tech-stack specific paths
    tech_paths = {
        "wordpress": ["wp-admin", "wp-content", "wp-includes", "wp-login.php", "xmlrpc.php", "wp-json"],
        "drupal": ["user/login", "admin/content", "node", "sites/default", "core"],
        "joomla": ["administrator", "components", "modules", "templates", "configuration.php"],
        "laravel": ["storage", "vendor", "public", ".env", "artisan"],
        "django": ["admin", "static", "media", "accounts/login"],
        "spring": ["actuator", "actuator/env", "actuator/health", "swagger-ui"],
        "nginx": [".nginx", "nginx_status"],
        "apache": ["server-status", "server-info", ".htaccess"],
        "tomcat": ["manager", "host-manager", "manager/html"],
    }
    if tech_stack:
        for tech in tech_stack:
            tech_lower = tech.lower()
            for key, paths in tech_paths.items():
                if key in tech_lower:
                    dirs.update(paths)

    # Generate case variations
    final = set()
    for d in dirs:
        final.add(d)
        final.add(d.upper())
        final.add(d.capitalize())

    sorted_dirs = sorted(final, key=lambda x: (len(x), x))
    output_path = f"/tmp/dirlist_{target.replace('.', '_')}.txt"
    Path(output_path).write_text("\n".join(sorted_dirs) + "\n")

    return f"Generated {len(sorted_dirs)} directories -> {output_path}"