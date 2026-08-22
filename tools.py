"""OSINT tools for AI-based hacking assistant."""

import json
import os
import re
import socket
import subprocess
import tempfile
from io import BytesIO
from urllib.parse import urljoin

import requests

# --- Proxy-aware patching: all requests.get/post/head go through proxy if configured ---
try:
    from proxy import get_proxied_session as _gps
    _orig_get = requests.get
    _orig_post = requests.post
    _orig_head = requests.head
    def _pget(*a, **kw): return _gps().get(*a, **kw)
    def _ppost(*a, **kw): return _gps().post(*a, **kw)
    def _phead(*a, **kw): return _gps().head(*a, **kw)
    requests.get = _pget
    requests.post = _ppost
    requests.head = _phead
except ImportError:
    pass
# --- End proxy patching ---

import whois
from bs4 import BeautifulSoup
from langchain_core.tools import tool
from PIL import Image
from PIL.ExifTags import TAGS

# ---------------------------------------------------------------------------
# Web / Search
# ---------------------------------------------------------------------------

@tool
def serpapi_search(query: str) -> str:
    """Search the web for information using SerpAPI. Input is a search query string."""
    from langchain_community.utilities import SerpAPIWrapper
    search = SerpAPIWrapper()
    return search.run(query)


@tool
def web_content_reader(url: str) -> str:
    """Read and return the main text content from a given URL. Input is a full URL."""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        paragraphs = soup.find_all("p")
        text_content = " ".join([p.get_text() for p in paragraphs])
        return text_content.strip()
    except requests.exceptions.RequestException as e:
        return f"Error reading content from {url}: {e}"
    except Exception as e:
        return f"An unexpected error occurred: {e}"


@tool
def email_harvester(target: str) -> str:
    """Scrape a URL or domain for email addresses. Returns a list of unique emails."""
    if not target.startswith(("http://", "https://")):
        url = "http://" + target
    else:
        url = target

    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        email_regex = r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
        found_emails = set(re.findall(email_regex, response.text))
        if not found_emails:
            return f"No email addresses found on {target}."
        return str(list(found_emails))
    except requests.exceptions.RequestException as e:
        return f"Error accessing {target}: {e}"
    except Exception as e:
        return f"An unexpected error occurred while harvesting emails from {target}: {e}"


@tool
def domain_file_inspector(domain: str) -> str:
    """Check a domain for robots.txt and sitemap.xml files and return their content."""
    base_url = f"http://{domain}"
    results = []

    robots_url = urljoin(base_url, "/robots.txt")
    try:
        robots_response = requests.get(robots_url, timeout=5)
        if robots_response.status_code == 200:
            results.append(
                f"robots.txt found at {robots_url}.\nContent:\n---\n{robots_response.text[:500]}...\n---"
            )
        else:
            results.append(f"robots.txt not found or inaccessible at {robots_url} (Status: {robots_response.status_code}).")
    except requests.exceptions.RequestException as e:
        results.append(f"Error checking robots.txt for {domain}: {e}")

    sitemap_url = urljoin(base_url, "/sitemap.xml")
    try:
        sitemap_response = requests.get(sitemap_url, timeout=5)
        if sitemap_response.status_code == 200:
            results.append(
                f"sitemap.xml found at {sitemap_url}.\nContent:\n---\n{sitemap_response.text[:500]}...\n---"
            )
        else:
            results.append(f"sitemap.xml not found or inaccessible at {sitemap_url} (Status: {sitemap_response.status_code}).")
    except requests.exceptions.RequestException as e:
        results.append(f"Error checking sitemap.xml for {domain}: {e}")

    return "\n".join(results)


# ---------------------------------------------------------------------------
# Document Handling
# ---------------------------------------------------------------------------

@tool
def document_link_finder(url: str) -> str:
    """Find downloadable links to PDF, DOCX, and PPTX documents on a webpage. Input is a URL."""
    try:
        response = requests.get(url, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        links = []
        for a_tag in soup.find_all("a", href=True):
            link_url = a_tag["href"]
            if not link_url.startswith("http"):
                link_url = requests.compat.urljoin(url, link_url)
            if re.search(r"\.(pdf|docx|pptx)$", link_url, re.IGNORECASE):
                links.append(link_url)
        return str(list(set(links)))
    except requests.exceptions.RequestException as e:
        return f"Error finding document links from {url}: {e}"
    except Exception as e:
        return f"An unexpected error occurred while finding document links: {e}"


@tool
def document_content_loader(doc_url: str) -> str:
    """Download a PDF, DOCX, or PPTX document from a URL and extract its text content."""
    try:
        response = requests.get(doc_url, timeout=30, stream=True)
        response.raise_for_status()

        file_extension = os.path.splitext(doc_url.lower())[1]
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=file_extension)

        for chunk in response.iter_content(chunk_size=8192):
            temp_file.write(chunk)
        temp_file.close()

        content = ""
        if file_extension == ".pdf":
            from langchain_community.document_loaders import PyPDFLoader
            loader = PyPDFLoader(temp_file.name)
            pages = loader.load_and_split()
            content = " ".join([page.page_content for page in pages])
        elif file_extension == ".docx":
            from langchain_community.document_loaders import Docx2txtLoader
            loader = Docx2txtLoader(temp_file.name)
            data = loader.load()
            content = " ".join([d.page_content for d in data])
        else:
            content = f"Unsupported document type: {file_extension}"

        os.remove(temp_file.name)
        return content.strip()

    except requests.exceptions.RequestException as e:
        return f"Error downloading document from {doc_url}: {e}"
    except Exception as e:
        if "temp_file" in locals() and os.path.exists(temp_file.name):
            os.remove(temp_file.name)
        return f"An unexpected error occurred while processing document {doc_url}: {e}"


@tool
def pdf_content_loader(url: str) -> str:
    """Load and extract text content from a PDF document at the given URL."""
    try:
        from langchain_community.document_loaders import PyPDFLoader
        loader = PyPDFLoader(url)
        pages = loader.load_and_split()
        content = " ".join([page.page_content for page in pages])
        return content.strip()
    except Exception as e:
        return f"Error loading PDF from {url}: {e}"


# ---------------------------------------------------------------------------
# Image / EXIF
# ---------------------------------------------------------------------------

@tool
def image_link_finder(url: str) -> str:
    """Find direct links to image files (JPG, PNG, GIF, BMP, SVG) on a webpage. Input is a URL."""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        image_links = []
        for img_tag in soup.find_all("img"):
            src = img_tag.get("src")
            if src:
                absolute_url = urljoin(url, src)
                if re.search(r"\.(jpg|jpeg|png|gif|bmp|svg)$", absolute_url, re.IGNORECASE):
                    image_links.append(absolute_url)
        return str(list(set(image_links)))
    except requests.exceptions.RequestException as e:
        return f"Error finding image links from {url}: {e}"
    except Exception as e:
        return f"An unexpected error occurred while finding image links: {e}"


@tool
def exif_metadata_extractor(image_url: str) -> str:
    """Download an image from a URL and extract its EXIF metadata."""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }
        response = requests.get(image_url, headers=headers, timeout=10)
        response.raise_for_status()
        img = Image.open(BytesIO(response.content))

        exif_data = {}
        if hasattr(img, "_getexif") and img._getexif() is not None:
            for tag, value in img._getexif().items():
                tag_name = TAGS.get(tag, tag)
                exif_data[tag_name] = str(value)

        if not exif_data:
            return f"No EXIF metadata found for image at {image_url}."
        return str(exif_data)
    except requests.exceptions.RequestException as e:
        return f"Error downloading image from {image_url}: {e}"
    except Exception as e:
        return f"An unexpected error occurred while extracting EXIF data from {image_url}: {e}"


# ---------------------------------------------------------------------------
# Network Recon
# ---------------------------------------------------------------------------

@tool
def whois_lookup(domain: str) -> str:
    """Perform a WHOIS lookup on a domain name to get registration details. Input is a domain (e.g. example.com)."""
    try:
        domain_info = whois.whois(domain)
        return str(domain_info)
    except Exception as e:
        return f"Error performing WHOIS lookup for {domain}: {e}"


@tool
def nmap_port_scan(target: str) -> str:
    """Perform a fast port scan on a target (IP or domain) using nmap. Returns open ports summary."""
    try:
        command = ["nmap", "-F", "--open", target]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        return f"Nmap scan failed for {target}: {e.stderr.strip()}"
    except FileNotFoundError:
        return "Error: nmap command not found. Please ensure nmap is installed."
    except Exception as e:
        return f"An unexpected error occurred during nmap scan for {target}: {e}"


@tool
def dns_lookup(domain: str) -> str:
    """Perform a DNS lookup on a domain name to get associated IP addresses."""
    try:
        ip_addresses = socket.gethostbyname_ex(domain)[2]
        return f"IP Addresses for {domain}: {', '.join(ip_addresses)}"
    except socket.gaierror:
        return f"Error: Could not resolve domain '{domain}'."
    except Exception as e:
        return f"An unexpected error occurred during DNS lookup for {domain}: {e}"


@tool
def shodan_host_lookup(ip_address: str) -> str:
    """Query Shodan for info about an IP address: open ports, services, vulnerabilities. Input is an IP (e.g. 8.8.8.8)."""
    import shodan as shodan_lib
    api_key = os.environ.get("SHODAN_API_KEY", "")
    if not api_key:
        return "Error: SHODAN_API_KEY environment variable not set."
    try:
        api = shodan_lib.Shodan(api_key)
        host = api.host(ip_address)
        output = [
            f"IP: {host.get('ip_str')}",
            f"Organization: {host.get('org', 'N/A')}",
            f"Operating System: {host.get('os', 'N/A')}",
            "Open Ports and Services:",
        ]
        for item in host["data"]:
            output.append(f"  Port: {item['port']} - Product: {item.get('product', 'N/A')} - Version: {item.get('version', 'N/A')}")
        if "vulns" in host:
            output.append("Vulnerabilities:")
            for vuln in host["vulns"]:
                output.append(f"  - {vuln}")
        return "\n".join(output)
    except Exception as e:
        return f"Shodan lookup error for {ip_address}: {e}"


@tool
def geolocation_lookup(ip_address: str) -> str:
    """Perform geolocation lookup for an IP address using ip-api.com. Returns location details."""
    try:
        response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
        response.raise_for_status()
        data = response.json()
        if data["status"] == "success":
            output = [
                f"IP: {data.get('query')}",
                f"Country: {data.get('country')}",
                f"Region: {data.get('regionName')}",
                f"City: {data.get('city')}",
                f"ZIP: {data.get('zip')}",
                f"Latitude: {data.get('lat')}",
                f"Longitude: {data.get('lon')}",
                f"ISP: {data.get('isp')}",
                f"Organization: {data.get('org')}",
            ]
            return "\n".join(output)
        else:
            return f"Geolocation lookup failed for {ip_address}: {data.get('message', 'Unknown error')}"
    except requests.exceptions.RequestException as e:
        return f"Error performing geolocation lookup for {ip_address}: {e}"
    except Exception as e:
        return f"An unexpected error occurred during geolocation lookup for {ip_address}: {e}"


@tool
def hibp_breach_lookup(email_or_domain: str) -> str:
    """Check Have I Been Pwned for breaches associated with an email or domain. Requires HIBP_API_KEY env var."""
    api_key = os.environ.get("HIBP_API_KEY", "")
    if not api_key:
        return "Error: HIBP_API_KEY environment variable not set."

    headers = {"User-Agent": "OSINTAgent", "hibp-api-key": api_key}
    base_url = "https://haveibeenpwned.com/api/v3"

    try:
        if "@" in email_or_domain:
            endpoint = f"{base_url}/breachedaccount/{email_or_domain}"
        else:
            endpoint = f"{base_url}/breaches?domain={email_or_domain}"

        response = requests.get(endpoint, headers=headers, timeout=10)
        response.raise_for_status()

        if response.status_code == 404:
            return f"No breaches found for {email_or_domain}."

        data = response.json()
        if isinstance(data, list) and data:
            breaches_summary = [f"  - {b['Name']} ({b['BreachDate']})" for b in data]
            return f"Breaches found for {email_or_domain}:\n" + "\n".join(breaches_summary)
        elif isinstance(data, dict) and "Name" in data:
            return f"Breaches found for {email_or_domain}:\n  - {data['Name']} ({data['BreachDate']})"
        else:
            return f"Unexpected response from HIBP API for {email_or_domain}: {response.text}"
    except requests.exceptions.RequestException as e:
        return f"Error accessing HIBP API for {email_or_domain}: {e}"
    except Exception as e:
        return f"An unexpected error occurred during HIBP lookup for {email_or_domain}: {e}"


# ════════════════════════════════════════════════════════════════════════════
# NEW TOOLS — Certificate Transparency, Subdomains, Archives, etc.
# ════════════════════════════════════════════════════════════════════════════

# ---------------------------------------------------------------------------
# Certificate Transparency
# ---------------------------------------------------------------------------

@tool
def crt_sh_search(domain: str) -> str:
    """Search Certificate Transparency logs via crt.sh for a domain. Finds subdomains, cert history, issuers."""
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        response = requests.get(url, timeout=15)
        response.raise_for_status()
        entries = response.json()

        if not entries:
            return f"No certificate transparency entries found for {domain}."

        subdomains = set()
        issuers = set()
        for entry in entries:
            name = entry.get("name_value", "")
            for line in name.split("\n"):
                line = line.strip()
                if line.endswith(f".{domain}") or line == domain:
                    subdomains.add(line)
            issuer = entry.get("issuer_name", "")
            if issuer:
                issuers.add(issuer)

        output = [
            f"Domain: {domain}",
            f"Total certificates found: {len(entries)}",
            f"Unique subdomains: {len(subdomains)}",
            "Subdomains:",
        ]
        for s in sorted(subdomains)[:50]:
            output.append(f"  - {s}")
        if issuers:
            output.append("Certificate Issuers:")
            for i in sorted(issuers)[:10]:
                output.append(f"  - {i}")
        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error querying crt.sh for {domain}: {e}"
    except Exception as e:
        return f"Error parsing crt.sh response for {domain}: {e}"


# ---------------------------------------------------------------------------
# Subdomain Enumeration
# ---------------------------------------------------------------------------

@tool
def subdomain_enum(domain: str) -> str:
    """Enumerate subdomains using DNS brute-force with common prefixes."""
    common_subdomains = [
        "www", "mail", "ftp", "smtp", "pop", "ns1", "ns2", "ns3", "ns4",
        "webmail", "cpanel", "whm", "api", "dev", "staging", "test", "admin",
        "portal", "vpn", "remote", "blog", "shop", "store", "app", "cdn",
        "static", "media", "img", "images", "files", "download", "uploads",
        "backup", "db", "database", "mysql", "postgres", "mongo", "redis",
        "git", "gitlab", "jenkins", "ci", "monitor", "status", "health",
        "grafana", "prometheus", "kibana", "elastic", "search", "auth",
        "sso", "login", "oauth", "api-docs", "swagger", "graphiql",
        "internal", "intranet", "office", "sharepoint", "hr", "crm",
        "erp", "jira", "confluence", "wiki", "docs", "help", "support",
        "mx", "mx1", "mx2", "relay", "proxy", "gateway", "fw", "firewall",
        "ids", "siem", "soc", "noc", "dc", "dc1", "dc2", "ad", "ldap",
    ]

    found = []
    for prefix in common_subdomains:
        fqdn = f"{prefix}.{domain}"
        try:
            ips = socket.gethostbyname_ex(fqdn)[2]
            found.append(f"  {fqdn} -> {', '.join(ips)}")
        except (socket.gaierror, socket.herror, socket.timeout):
            continue

    if not found:
        return f"No subdomains found for {domain} via DNS brute-force."

    output = [
        f"Domain: {domain}",
        f"Subdomains discovered: {len(found)}",
    ]
    output.extend(found)
    return "\n".join(output)


# ---------------------------------------------------------------------------
# Web Archives
# ---------------------------------------------------------------------------

@tool
def wayback_machine(url: str) -> str:
    """Query the Wayback Machine for historical snapshots of a URL. Returns latest 10 snapshots."""
    try:
        api_url = f"https://web.archive.org/web/timemap/link/{url}"
        response = requests.get(api_url, timeout=15)
        response.raise_for_status()

        snapshots = []
        for line in response.text.strip().split("\n"):
            if line.startswith("<"):
                continue
            parts = line.strip().split(", ")
            if len(parts) >= 2:
                timestamp = parts[1].strip()
                snapshots.append(timestamp)

        if not snapshots:
            return f"No Wayback Machine snapshots found for {url}."

        output = [
            f"URL: {url}",
            f"Total snapshots: {len(snapshots)}",
            "Latest 10 snapshots:",
        ]
        for ts in snapshots[-10:]:
            formatted = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]} {ts[8:10]}:{ts[10:12]}:{ts[12:14]}"
            wb_url = f"https://web.archive.org/web/{ts}/{url}"
            output.append(f"  {formatted}  {wb_url}")
        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error querying Wayback Machine for {url}: {e}"
    except Exception as e:
        return f"Error parsing Wayback Machine response: {e}"


# ---------------------------------------------------------------------------
# URL Scanning
# ---------------------------------------------------------------------------

@tool
def urlscan_search(query: str) -> str:
    """Search urlscan.io for publicly scanned URLs matching a query. Returns recent scans."""
    try:
        api_url = f"https://urlscan.io/api/v1/search/?q={query}"
        response = requests.get(api_url, timeout=15)
        response.raise_for_status()
        data = response.json()

        results = data.get("results", [])
        if not results:
            return f"No urlscan.io results found for query: {query}"

        output = [
            f"Query: {query}",
            f"Results found: {len(results)}",
        ]
        for r in results[:10]:
            page = r.get("page", {})
            task = r.get("task", {})
            output.append(
                f"  URL: {page.get('url', 'N/A')}  "
                f"IP: {page.get('ip', 'N/A')}  "
                f"Country: {page.get('country', 'N/A')}  "
                f"Server: {page.get('server', 'N/A')}  "
                f"Scan: {task.get('time', 'N/A')}"
            )
        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error querying urlscan.io: {e}"
    except Exception as e:
        return f"Error parsing urlscan.io response: {e}"


# ---------------------------------------------------------------------------
# Social / People OSINT
# ---------------------------------------------------------------------------

@tool
def linkedin_search(query: str) -> str:
    """Search for LinkedIn profiles and company pages via SerpAPI. Requires SERPAPI_API_KEY."""
    from langchain_community.utilities import SerpAPIWrapper
    search = SerpAPIWrapper()
    try:
        results = search.run(f"site:linkedin.com {query}")
        if not results or "No results" in results:
            return f"No LinkedIn results found for: {query}"
        return f"LinkedIn search results for '{query}':\n{results}"
    except Exception as e:
        return f"Error searching LinkedIn via SerpAPI: {e}"


# ---------------------------------------------------------------------------
# Code / Secrets OSINT
# ---------------------------------------------------------------------------

@tool
def github_dork(query: str) -> str:
    """Search GitHub for code dorks — leaked secrets, config files, emails. Uses GitHub search API."""
    try:
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "OSINT-Agent",
        }
        token = os.environ.get("GITHUB_TOKEN", "")
        if token:
            headers["Authorization"] = f"token {token}"

        api_url = "https://api.github.com/search/code"
        params = {"q": query, "per_page": 10}
        response = requests.get(api_url, headers=headers, params=params, timeout=15)
        response.raise_for_status()
        data = response.json()

        items = data.get("items", [])
        if not items:
            return f"No GitHub code results found for: {query}"

        output = [
            f"GitHub dork query: {query}",
            f"Total results: {data.get('total_count', 0)}",
            "Top 10 results:",
        ]
        for item in items:
            repo = item.get("repository", {}).get("full_name", "N/A")
            path = item.get("path", "N/A")
            output.append(f"  {repo}/{path}")
        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error querying GitHub API: {e}"
    except Exception as e:
        return f"Error parsing GitHub API response: {e}"


# ---------------------------------------------------------------------------
# Network Advanced
# ---------------------------------------------------------------------------

@tool
def traceroute_lookup(target: str) -> str:
    """Perform a traceroute to a target host to map network path and hops."""
    try:
        command = ["traceroute", "-m", "15", "-w", "2", target]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            # fallback to mtr-style output
            command = ["traceroute", target]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        return result.stdout.strip() if result.stdout else f"traceroute failed: {result.stderr.strip()}"
    except FileNotFoundError:
        # try ping-based fallback
        try:
            command = ["nmap", "--traceroute", "--script", "traceroute-geolocation", "-Pn", target]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            return result.stdout.strip()[:2000] if result.stdout else f"traceroute not available: install traceroute"
        except Exception:
            return "Error: traceroute command not found. Please install traceroute."
    except subprocess.TimeoutExpired:
        return f"Traceroute to {target} timed out."
    except Exception as e:
        return f"Error during traceroute to {target}: {e}"


@tool
def redirect_chain_tracker(url: str) -> str:
    """Follow HTTP redirect chains from a URL. Returns full chain of 301/302/303/307/308 redirects with final destination."""
    try:
        headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"}
        chain = []
        current_url = url
        max_redirects = 10

        for i in range(max_redirects):
            try:
                response = requests.get(current_url, headers=headers, timeout=10, allow_redirects=False)
                chain.append({
                    "step": i + 1,
                    "url": current_url,
                    "status": response.status_code,
                    "location": response.headers.get("Location", ""),
                })
                if response.status_code in (301, 302, 303, 307, 308):
                    next_url = response.headers.get("Location", "")
                    if not next_url:
                        break
                    if next_url.startswith("/"):
                        from urllib.parse import urljoin
                        next_url = urljoin(current_url, next_url)
                    current_url = next_url
                else:
                    break
            except Exception:
                break

        result = [f"Redirect Chain ({len(chain)} hops):"]
        for step in chain:
            arrow = " -> " if step.get("location") else ""
            result.append(f"  [{step['status']}] {step['url']}{arrow}")
        return "\n".join(result)
    except Exception as e:
        return f"Error tracking redirects for {url}: {e}"


@tool
def infrastructure_fingerprint(domain: str) -> str:
    """Fingerprint web infrastructure: CDN, hosting, WAF, CMS, analytics, and tech stack."""
    try:
        headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"}
        url = f"https://{domain}" if not domain.startswith("http") else domain
        response = requests.get(url, headers=headers, timeout=10)
        resp_headers = response.headers
        body = response.text.lower()

        fingerprint = {"headers": {}, "technologies": [], "cdn": "None", "waf": "None", "hosting": "None", "cms": "None"}

        # CDN detection
        cdn_headers = {
            "cf-ray": "Cloudflare", "x-cdn": "CDN", "x-amz-cf-id": "AWS CloudFront",
            "x-served-by": "Fastly", "x-fastly-request-id": "Fastly", "x-cdn-debug": "CDN",
            "x-akamai-transformed": "Akamai", "x-mh": "边缘节点CDN",
        }
        for hdr, name in cdn_headers.items():
            if hdr.lower() in [h.lower() for h in resp_headers]:
                fingerprint["cdn"] = name
                break

        # WAF detection
        waf_headers = {
            "x-sucuri-id": "Sucuri WAF", "x-cdn-key": "CDN/WAF", "server": "WAF",
            "x-protected-by": "WAF", "x-firewall": "Firewall",
        }
        for hdr, name in waf_headers.items():
            val = resp_headers.get(hdr, "")
            if val:
                fingerprint["waf"] = name
                break

        # Server/Hosting detection
        server = resp_headers.get("Server", "Unknown")
        fingerprint["server"] = server

        # CMS detection
        cms_signs = {
            "wp-content": "WordPress", "wp-includes": "WordPress",
            "joomla": "Joomla", "drupal": "Drupal", "shopify": "Shopify",
            "wix": "Wix", "squarespace": "Squarespace", "ghost": "Ghost",
            "webflow": "Webflow", "squarespace": "Squarespace",
        }
        for sign, cms in cms_signs.items():
            if sign in body:
                fingerprint["cms"] = cms
                break

        # Technology detection
        tech_signs = {
            "react": "React", "vue": "Vue.js", "angular": "Angular",
            "next": "Next.js", "nuxt": "Nuxt.js", "svelte": "Svelte",
            "jquery": "jQuery", "bootstrap": "Bootstrap", "tailwind": "Tailwind CSS",
            "laravel": "Laravel", "django": "Django", "flask": "Flask",
            "express": "Express.js", "rails": "Ruby on Rails",
            "gtag": "Google Analytics", "gtm": "Google Tag Manager",
            "fbq": "Facebook Pixel", "hotjar": "Hotjar",
            "segment": "Segment", "mixpanel": "Mixpanel",
            "cloudflare": "Cloudflare", "aws": "AWS", "firebase": "Firebase",
        }
        for sign, tech in tech_signs.items():
            if sign in body:
                fingerprint["technologies"].append(tech)

        # Build result
        result = [f"Infrastructure Fingerprint for {domain}:"]
        result.append(f"  CDN: {fingerprint['cdn']}")
        result.append(f"  WAF: {fingerprint['waf']}")
        result.append(f"  Server: {fingerprint['server']}")
        result.append(f"  CMS: {fingerprint['cms']}")
        result.append(f"  Technologies: {', '.join(fingerprint['technologies']) if fingerprint['technologies'] else 'None detected'}")
        return "\n".join(result)
    except Exception as e:
        return f"Error fingerprinting infrastructure for {domain}: {e}"


@tool
def bgp_lookup(asn_or_prefix: str) -> str:
    """Query BGP tools for ASN ownership, prefix announcements, and peering info."""
    try:
        # Try bgp.tools API
        if asn_or_prefix.upper().startswith("AS"):
            url = f"https://bgp.tools/prefix/{asn_or_prefix}"
        else:
            url = f"https://bgp.tools/prefix/{asn_or_prefix}"

        headers = {"User-Agent": "OSINT-Agent/1.0"}
        response = requests.get(url, headers=headers, timeout=10)

        # Fallback to prefix-based search
        if response.status_code != 200:
            url = f"https://stat.ripe.net/data/whois/data.json?resource={asn_or_prefix}"
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            data = response.json()
            records = data.get("data", {}).get("records", [])
            if records:
                output = [f"BGP/WHOIS info for {asn_or_prefix}:"]
                for record in records:
                    for k, v in record.items():
                        output.append(f"  {k}: {v}")
                return "\n".join(output)
            return f"No BGP data found for {asn_or_prefix}"

        # Parse bgp.tools HTML
        soup = BeautifulSoup(response.text, "html.parser")
        text = soup.get_text(separator="\n", strip=True)[:2000]
        return f"BGP info for {asn_or_prefix}:\n{text}"
    except requests.exceptions.RequestException as e:
        return f"Error querying BGP data for {asn_or_prefix}: {e}"
    except Exception as e:
        return f"Error parsing BGP data: {e}"


@tool
def reverse_dns(ip_address: str) -> str:
    """Perform reverse DNS lookup on an IP address to find associated hostnames."""
    try:
        hostname = socket.gethostbyaddr(ip_address)
        aliases = hostname[1] if len(hostname) > 1 else []
        return (
            f"Reverse DNS for {ip_address}:\n"
            f"  Primary hostname: {hostname[0]}\n"
            f"  Aliases: {', '.join(aliases) if aliases else 'None'}\n"
            f"  Addresses: {', '.join(hostname[2]) if len(hostname) > 2 else 'N/A'}"
        )
    except socket.herror:
        return f"No reverse DNS record found for {ip_address}."
    except Exception as e:
        return f"Error during reverse DNS lookup for {ip_address}: {e}"


# ---------------------------------------------------------------------------
# Threat Intelligence
# ---------------------------------------------------------------------------

@tool
def threatfox_lookup(ioc: str) -> str:
    """Check an IOC (IP, domain, URL, hash) against ThreatFox threat intelligence database."""
    try:
        api_url = "https://threatfox-api.abuse.ch/api/v1/"
        payload = {
            "query": "search_ioc",
            "search_term": ioc,
        }
        response = requests.post(api_url, json=payload, timeout=10)
        response.raise_for_status()
        data = response.json()

        if data.get("query_status") == "no_result":
            return f"No ThreatFox entries found for IOC: {ioc}"

        entries = data.get("data", [])
        if not entries:
            return f"No ThreatFox data for: {ioc}"

        output = [
            f"IOC: {ioc}",
            f"ThreatFox matches: {len(entries)}",
        ]
        for entry in entries[:10]:
            output.append(
                f"  malware: {entry.get('malware', 'N/A')}  "
                f"confidence: {entry.get('confidence_level', 'N/A')}  "
                f"first_seen: {entry.get('first_seen_utc', 'N/A')}  "
                f"tags: {entry.get('tags', [])}"
            )
        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error querying ThreatFox for {ioc}: {e}"
    except Exception as e:
        return f"Error parsing ThreatFox response: {e}"


# ---------------------------------------------------------------------------
# Web Recon
# ---------------------------------------------------------------------------

@tool
def html_meta_extractor(url: str) -> str:
    """Extract HTML meta tags, Open Graph data, and technology fingerprints from a webpage."""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        }
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")

        meta_tags = {}
        for tag in soup.find_all("meta"):
            name = tag.get("name") or tag.get("property") or tag.get("http-equiv")
            content = tag.get("content")
            if name and content:
                meta_tags[name] = content

        # detect technologies from script/link patterns
        technologies = set()
        scripts = [s.get("src", "") for s in soup.find_all("script", src=True)]
        for src in scripts:
            if "react" in src.lower():
                technologies.add("React")
            if "angular" in src.lower():
                technologies.add("Angular")
            if "vue" in src.lower():
                technologies.add("Vue.js")
            if "jquery" in src.lower():
                technologies.add("jQuery")
            if "bootstrap" in src.lower():
                technologies.add("Bootstrap")
            if "next" in src.lower():
                technologies.add("Next.js")
            if "nuxt" in src.lower():
                technologies.add("Nuxt.js")
            if "gatsby" in src.lower():
                technologies.add("Gatsby")

        # detect from headers
        server = response.headers.get("Server", "")
        powered_by = response.headers.get("X-Powered-By", "")
        if server:
            technologies.add(f"Server:{server}")
        if powered_by:
            technologies.add(f"PoweredBy:{powered_by}")

        output = [
            f"URL: {url}",
            f"Status: {response.status_code}",
            f"Content-Type: {response.headers.get('Content-Type', 'N/A')}",
            f"Server: {server or 'N/A'}",
            f"X-Powered-By: {powered_by or 'N/A'}",
            f"Technologies detected: {', '.join(technologies) if technologies else 'None detected'}",
            "Meta Tags:",
        ]
        for k, v in list(meta_tags.items())[:20]:
            output.append(f"  {k}: {v[:100]}")

        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error extracting meta from {url}: {e}"
    except Exception as e:
        return f"Error parsing meta from {url}: {e}"


@tool
def screenshot_capture(url: str) -> str:
    """Capture a visual screenshot of a webpage using a screenshot API service."""
    try:
        # Use a free screenshot service
        screenshot_url = f"https://image.thum.io/get/width/1280/crop/900/{url}"
        response = requests.get(screenshot_url, timeout=30)
        response.raise_for_status()

        # Save to temp file and report
        import hashlib
        url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
        filename = f"/tmp/screenshot_{url_hash}.png"
        with open(filename, "wb") as f:
            f.write(response.content)

        return (
            f"Screenshot captured for {url}\n"
            f"Saved to: {filename}\n"
            f"Size: {len(response.content)} bytes\n"
            f"Use exif_metadata_extractor on {filename} for any embedded EXIF data."
        )
    except requests.exceptions.RequestException as e:
        return f"Error capturing screenshot of {url}: {e}"
    except Exception as e:
        return f"Error saving screenshot: {e}"


# ---------------------------------------------------------------------------
# DNS Deep
# ---------------------------------------------------------------------------

@tool
def dns_record_lookup(domain: str) -> str:
    """Perform comprehensive DNS record lookup: A, AAAA, MX, TXT, NS, CNAME, SOA, CAA."""
    results = []
    record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA"]

    for rtype in record_types:
        try:
            command = ["dig", "+short", domain, rtype]
            result = subprocess.run(command, capture_output=True, text=True, timeout=5)
            output = result.stdout.strip()
            if output:
                records = [line.strip() for line in output.split("\n") if line.strip()]
                results.append(f"  {rtype}: {', '.join(records[:10])}")
        except (subprocess.TimeoutExpired, FileNotFoundError):
            # fallback to nslookup
            try:
                command = ["nslookup", "-type=" + rtype, domain]
                result = subprocess.run(command, capture_output=True, text=True, timeout=5)
                if result.stdout and "Address:" in result.stdout:
                    lines = [l.strip() for l in result.stdout.split("\n") if "address" in l.lower() or rtype.lower() in l.lower()]
                    if lines:
                        results.append(f"  {rtype}: {'; '.join(lines[:5])}")
            except Exception:
                continue
        except Exception:
            continue

    if not results:
        return f"No DNS records found for {domain}."

    output = [f"DNS records for {domain}:"]
    output.extend(results)
    return "\n".join(output)


# ---------------------------------------------------------------------------
# Person OSINT — LinkedIn, Instagram, Facebook, Academic
# ---------------------------------------------------------------------------

@tool
def linkedin_profile_lookup(name: str) -> str:
    """Find and scrape a LinkedIn profile for a person. Searches Google for the LinkedIn URL, then extracts profile details."""
    from langchain_community.utilities import SerpAPIWrapper
    search = SerpAPIWrapper()
    try:
        # Step 1: Find LinkedIn URL via Google
        results = search.run(f'"{name}" site:linkedin.com/in')
        if not results or "No results" in results:
            return f"No LinkedIn profile found for: {name}"

        # Extract first LinkedIn URL
        urls = re.findall(r'https?://(?:www\.)?linkedin\.com/in/[^\s"\']+', results)
        if not urls:
            return f"LinkedIn search returned results but no profile URLs for: {name}\nRaw: {results[:500]}"

        profile_url = urls[0].split('?')[0]

        # Step 2: Scrape the profile page
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        resp = requests.get(profile_url, headers=headers, timeout=10)
        soup = BeautifulSoup(resp.text, "html.parser")

        # Extract what we can from the public page
        output = [f"LinkedIn Profile: {profile_url}"]

        # Get meta tags for structured data
        for tag in soup.find_all("meta"):
            prop = tag.get("property", "") or tag.get("name", "")
            content = tag.get("content", "")
            if prop in ("og:title", "og:description", "description"):
                if content:
                    output.append(f"  {prop}: {content[:300]}")

        # Try to find job title, location from page text
        title_tag = soup.find("title")
        if title_tag:
            output.append(f"  Title: {title_tag.text[:200]}")

        # Extract any visible text about the person
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            output.append(f"  Description: {meta_desc.get('content', '')[:300]}")

        # Try JSON-LD structured data
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string)
                if isinstance(data, dict):
                    for key in ("name", "jobTitle", "worksFor", "address", "sameAs"):
                        if key in data:
                            output.append(f"  {key}: {data[key]}")
                elif isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and "name" in item:
                            output.append(f"  name: {item['name']}")
            except (json.JSONDecodeError, TypeError):
                pass

        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error scraping LinkedIn for {name}: {e}"
    except Exception as e:
        return f"Error during LinkedIn lookup for {name}: {e}"


@tool
def instagram_lookup(username: str) -> str:
    """Look up an Instagram profile by username. Extracts bio, followers, post count from public page."""
    try:
        url = f"https://www.instagram.com/{username}/"
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        }
        resp = requests.get(url, headers=headers, timeout=10)
        soup = BeautifulSoup(resp.text, "html.parser")

        output = [f"Instagram Profile: {url}"]

        # Meta tags
        for tag in soup.find_all("meta"):
            prop = tag.get("property", "") or tag.get("name", "")
            content = tag.get("content", "")
            if prop in ("og:title", "og:description", "description", "og:image"):
                if content:
                    output.append(f"  {prop}: {content[:300]}")

        # Try to find structured data
        for script in soup.find_all("script", type="application/ld+json"):
            try:
                data = json.loads(script.string)
                if isinstance(data, dict):
                    for key in ("name", "description", "sameAs", "image"):
                        if key in data:
                            output.append(f"  {key}: {data[key]}")
            except (json.JSONDecodeError, TypeError):
                pass

        # Try to find follower count from meta
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc:
            desc = meta_desc.get("content", "")
            follower_match = re.search(r"([\d,.]+[KkMm]?)\s*followers", desc, re.I)
            if follower_match:
                output.append(f"  Followers: {follower_match.group(1)}")
            following_match = re.search(r"([\d,.]+[KkMm]?)\s*following", desc, re.I)
            if following_match:
                output.append(f"  Following: {following_match.group(1)}")
            post_match = re.search(r"([\d,.]+[KkMm]?)\s*posts", desc, re.I)
            if post_match:
                output.append(f"  Posts: {post_match.group(1)}")

        if len(output) == 1:
            output.append("  (Profile may be private or not found)")

        return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error looking up Instagram @{username}: {e}"
    except Exception as e:
        return f"Error during Instagram lookup: {e}"


@tool
def facebook_lookup(name_or_url: str) -> str:
    """Find a Facebook profile. Accepts a name (searches Google) or a direct Facebook URL."""
    try:
        if "facebook.com" in name_or_url:
            # Direct URL - scrape it
            url = name_or_url if name_or_url.startswith("http") else f"https://{name_or_url}"
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            }
            resp = requests.get(url, headers=headers, timeout=10)
            soup = BeautifulSoup(resp.text, "html.parser")
            output = [f"Facebook Profile: {url}"]
            for tag in soup.find_all("meta"):
                prop = tag.get("property", "") or tag.get("name", "")
                content = tag.get("content", "")
                if prop in ("og:title", "og:description", "description"):
                    if content:
                        output.append(f"  {prop}: {content[:300]}")
            return "\n".join(output)
        else:
            # Search Google for the person's Facebook
            from langchain_community.utilities import SerpAPIWrapper
            search = SerpAPIWrapper()
            results = search.run(f'"{name_or_url}" site:facebook.com')
            if not results or "No results" in results:
                return f"No Facebook profile found for: {name_or_url}"
            urls = re.findall(r'https?://(?:www\.)?facebook\.com/[^\s"\']+', results)
            output = [f"Facebook search results for '{name_or_url}':"]
            for u in urls[:5]:
                u = u.split('?')[0]
                output.append(f"  {u}")
            if len(output) == 1:
                output.append(f"  Raw: {results[:500]}")
            return "\n".join(output)
    except requests.exceptions.RequestException as e:
        return f"Error during Facebook lookup for {name_or_url}: {e}"
    except Exception as e:
        return f"Error during Facebook lookup: {e}"


@tool
def academic_profile_lookup(name: str) -> str:
    """Find academic profiles for a researcher: Google Scholar, arXiv, IEEE papers."""
    from langchain_community.utilities import SerpAPIWrapper
    search = SerpAPIWrapper()
    output = [f"Academic profile search for: {name}"]

    # Google Scholar
    try:
        scholar_results = search.run(f'"{name}" site:scholar.google.com')
        if scholar_results and "No results" not in scholar_results:
            output.append("\n--- Google Scholar ---")
            output.append(scholar_results[:800])
    except Exception:
        pass

    # arXiv
    try:
        arxiv_results = search.run(f'"{name}" site:arxiv.org')
        if arxiv_results and "No results" not in arxiv_results:
            output.append("\n--- arXiv ---")
            output.append(arxiv_results[:800])
    except Exception:
        pass

    # IEEE
    try:
        ieee_results = search.run(f'"{name}" site:ieeexplore.ieee.org')
        if ieee_results and "No results" not in ieee_results:
            output.append("\n--- IEEE Xplore ---")
            output.append(ieee_results[:800])
    except Exception:
        pass

    # General academic search
    try:
        acad_results = search.run(f'"{name}" researcher publications')
        if acad_results and "No results" not in acad_results:
            output.append("\n--- General Academic ---")
            output.append(acad_results[:800])
    except Exception:
        pass

    if len(output) == 1:
        output.append("No academic profiles found.")

    return "\n".join(output)


@tool
def person_profile_builder(person_name: str, context: str = "") -> str:
    """Auto-detect person type from context and run the most relevant OSINT tools.
    
    Provide context like 'software engineer', 'professor', 'social media influencer',
    'CEO', 'security researcher' to help determine which tools to use.
    
    The tool will:
    - Always search LinkedIn (professional profile)
    - If academic context: search Google Scholar, arXiv, IEEE
    - If social media context: search Instagram, Facebook
    - If tech context: search GitHub
    - Always: email harvest, general web search
    """
    output = [f"=== Person Profile Builder: {person_name} ==="]
    output.append(f"Context: {context or 'general'}\n")

    # Always: LinkedIn
    output.append("--- LinkedIn ---")
    output.append(linkedin_profile_lookup(person_name))

    # Always: General web search
    output.append("\n--- Web Search ---")
    output.append(serpapi_search(f'"{person_name}" contact information'))

    ctx_lower = context.lower()

    # Academic indicators
    academic_keywords = ["professor", "researcher", "phd", "dr.", "scientist",
                         "academic", "university", "college", "faculty",
                         "postdoc", "scholar", "lecturer", "assistant professor",
                         "associate professor", "full professor"]
    if any(kw in ctx_lower for kw in academic_keywords):
        output.append("\n--- Academic Profile ---")
        output.append(academic_profile_lookup(person_name))

    # Social media indicators
    social_keywords = ["influencer", "blogger", "youtuber", "tiktok",
                       "content creator", "social media", "instagram",
                       "celebrity", "public figure", "brand"]
    if any(kw in ctx_lower for kw in social_keywords):
        output.append("\n--- Instagram ---")
        output.append(instagram_lookup(person_name.lower().replace(" ", ".").replace(" ", "")))
        output.append("\n--- Facebook ---")
        output.append(facebook_lookup(person_name))

    # Tech indicators
    tech_keywords = ["engineer", "developer", "programmer", "hacker",
                     "security", "devops", "sre", "cto", "ciso",
                     "architect", "analyst", "data scientist", "ml",
                     "software", "cyber", "infosec", "pentester"]
    if any(kw in ctx_lower for kw in tech_keywords):
        output.append("\n--- GitHub ---")
        output.append(github_dork(person_name))

    # Older age indicators (Facebook more likely)
    age_keywords = ["50", "60", "70", "older", "senior", "veteran", "retired"]
    if any(kw in ctx_lower for kw in age_keywords):
        output.append("\n--- Facebook (age indicator) ---")
        output.append(facebook_lookup(person_name))

    # Email search
    output.append("\n--- Email Search ---")
    output.append(email_harvester(person_name.replace(" ", ".").lower() + ".com"))

    return "\n".join(output)


# ═══════════════════════════════════════════════════════════════════════════
# Batch 1: No-API-Key Tools
# ═══════════════════════════════════════════════════════════════════════════

@tool
def username_enum(username: str) -> str:
    """Check username availability across 40+ platforms. Input is a username string."""
    headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"}
    platforms = {
        "GitHub": "https://github.com/{}", "Twitter": "https://x.com/{}",
        "Reddit": "https://reddit.com/user/{}", "Instagram": "https://instagram.com/{}",
        "TikTok": "https://tiktok.com/@{}", "YouTube": "https://youtube.com/@{}",
        "Pinterest": "https://pinterest.com/{}", "Tumblr": "https://{}.tumblr.com",
        "Twitch": "https://twitch.tv/{}", "Steam": "https://steamcommunity.com/id/{}",
        "SoundCloud": "https://soundcloud.com/{}", "Medium": "https://medium.com/@{}",
        "DeviantArt": "https://{}.deviantart.com", "Keybase": "https://keybase.io/{}",
        "GitLab": "https://gitlab.com/{}", "Bitbucket": "https://bitbucket.org/{}/",
        "npm": "https://www.npmjs.com/~{}", "PyPI": "https://pypi.org/user/{}/",
        "HackerNews": "https://news.ycombinator.com/user?id={}",
        "Gravatar": "https://en.gravatar.com/{}", "Linktree": "https://linktr.ee/{}",
        "Spotify": "https://open.spotify.com/user/{}", "Flickr": "https://www.flickr.com/people/{}",
        "Behance": "https://behance.net/{}", "Dribbble": "https://dribbble.com/{}",
        "Etsy": "https://www.etsy.com/people/{}", "Chess.com": "https://www.chess.com/member/{}",
        "Replit": "https://replit.com/{}", "CodePen": "https://codepen.io/{}",
        "Pastebin": "https://pastebin.com/u/{}", "Patreon": "https://www.patreon.com/{}",
        "Mastodon": "https://mastodon.social/@{}", "Bluesky": "https://bsky.app/profile/{}",
        "Telegram": "https://t.me/{}", "CashApp": "https://cash.app/${}",
        "Venmo": "https://venmo.com/{}", "About.me": "https://about.me/{}",
    }
    found = []
    checked = 0
    for name, url_template in platforms.items():
        try:
            url = url_template.format(username)
            resp = requests.get(url, headers=headers, timeout=5, allow_redirects=False)
            if resp.status_code == 200:
                found.append(f"  [FOUND] {name}: {url}")
            checked += 1
        except Exception:
            checked += 1
            continue

    result = [f"Username Enumeration for '{username}' ({checked} platforms checked):"]
    if found:
        result.extend(found)
    else:
        result.append("  No profiles found.")
    return "\n".join(result)


@tool
def email_security_check(domain: str) -> str:
    """Check email security: MX, SPF, DMARC, DKIM records for a domain. Input is a domain name."""
    try:
        import dns.resolver
    except ImportError:
        return "Error: dnspython not installed. Run: pip install dnspython"

    result = [f"Email Security Check for {domain}:"]
    grade_points = 0

    try:
        mx_records = dns.resolver.resolve(domain, "MX")
        mx_list = [str(r.exchange).rstrip(".") for r in mx_records]
        result.append(f"\n  MX Records ({len(mx_list)} found):")
        for mx in mx_list[:5]:
            result.append(f"    - {mx}")
        grade_points += 15
    except Exception:
        result.append("\n  MX Records: NONE FOUND (CRITICAL)")

    try:
        txt_records = dns.resolver.resolve(domain, "TXT")
        spf = [str(r) for r in txt_records if "v=spf1" in str(r)]
        if spf:
            spf_record = spf[0].strip('"')
            result.append(f"\n  SPF: {spf_record}")
            if "-all" in spf_record:
                result.append("    Policy: HardFail (-all) - STRONG")
                grade_points += 20
            elif "~all" in spf_record:
                result.append("    Policy: SoftFail (~all) - MODERATE")
                grade_points += 15
            elif "?all" in spf_record:
                result.append("    Policy: Neutral (?all) - WEAK")
                grade_points += 5
            else:
                result.append("    Policy: No enforcement")
                grade_points += 5
        else:
            result.append("\n  SPF: NOT FOUND (CRITICAL)")
    except Exception:
        result.append("\n  SPF: DNS ERROR")

    try:
        dmarc_records = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        dmarc = [str(r) for r in dmarc_records if "v=DMARC1" in str(r)]
        if dmarc:
            dmarc_record = dmarc[0].strip('"')
            result.append(f"\n  DMARC: {dmarc_record}")
            if "p=reject" in dmarc_record:
                result.append("    Policy: Reject - STRONG")
                grade_points += 25
            elif "p=quarantine" in dmarc_record:
                result.append("    Policy: Quarantine - MODERATE")
                grade_points += 15
            elif "p=none" in dmarc_record:
                result.append("    Policy: None - WEAK (monitoring only)")
                grade_points += 5
        else:
            result.append("\n  DMARC: NOT FOUND (CRITICAL)")
    except dns.resolver.NXDOMAIN:
        result.append("\n  DMARC: NOT FOUND (CRITICAL)")
    except Exception:
        result.append("\n  DMARC: DNS ERROR")

    dkim_selectors = ["default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim"]
    dkim_found = False
    for selector in dkim_selectors:
        try:
            dkim_records = dns.resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            result.append(f"\n  DKIM ({selector}): FOUND")
            dkim_found = True
            grade_points += 10
            break
        except Exception:
            continue
    if not dkim_found:
        result.append("\n  DKIM: NOT FOUND (no common selectors)")

    try:
        dns.resolver.resolve(f"_mta-sts.{domain}", "TXT")
        result.append("\n  MTA-STS: FOUND")
        grade_points += 5
    except Exception:
        result.append("\n  MTA-STS: Not configured")

    if grade_points >= 70:
        grade = "A"
    elif grade_points >= 55:
        grade = "B"
    elif grade_points >= 40:
        grade = "C"
    elif grade_points >= 25:
        grade = "D"
    else:
        grade = "F"
    result.append(f"\n  Security Grade: {grade} ({grade_points}/75 points)")
    return "\n".join(result)


@tool
def source_code_leak_scan(domain: str) -> str:
    """Scan GitHub for leaked API keys, secrets, and credentials in public repos. Input is a domain or org name."""
    headers = {"User-Agent": "OSINT-Agent/1.0", "Accept": "application/vnd.github.v3+json"}
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        headers["Authorization"] = f"token {token}"

    patterns = {
        "AWS Key": r"AKIA[0-9A-Z]{16}",
        "GitHub Token": r"ghp_[A-Za-z0-9]{36}",
        "Stripe Key": r"sk_live_[0-9a-zA-Z]{24,}",
        "Google API": r"AIza[0-9A-Za-z\-_]{35}",
        "Slack Token": r"xox[baprs]-[0-9]{10,13}-[0-9a-zA-Z\-]+",
        "Private Key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
    }

    result = [f"Source Code Leak Scan for '{domain}':"]
    total_findings = 0
    for pattern_name, regex in patterns.items():
        try:
            query = f'"{domain}" {pattern_name.lower().replace(" ", "+")}'
            url = f"https://api.github.com/search/code?q={query}&per_page=5"
            resp = requests.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                items = data.get("items", [])
                if items:
                    result.append(f"\n  {pattern_name} ({len(items)} results):")
                    for item in items[:3]:
                        repo = item.get("repository", {}).get("full_name", "unknown")
                        file_path = item.get("path", "unknown")
                        result.append(f"    - {repo}/{file_path}")
                    total_findings += len(items)
            elif resp.status_code == 403:
                result.append(f"\n  {pattern_name}: Rate limited (set GITHUB_TOKEN)")
        except Exception:
            continue

    if total_findings == 0:
        result.append("\n  No leaked secrets found in public GitHub repos.")
    else:
        result.append(f"\n  Total findings: {total_findings}")
    return "\n".join(result)


@tool
def phone_number_lookup(phone_number: str) -> str:
    """Validate and enrich a phone number: carrier, line type, country, formatting. Input is a phone number with country code."""
    try:
        import phonenumbers
        from phonenumbers import carrier as ph_carrier, geocoder, timezone as ph_tz
    except ImportError:
        return "Error: phonenumbers not installed. Run: pip install phonenumbers"

    try:
        parsed = phonenumbers.parse(phone_number, None)
    except phonenumbers.NumberParseException as e:
        return f"Error parsing phone number: {e}"

    is_valid = phonenumbers.is_valid_number(parsed)
    is_possible = phonenumbers.is_possible_number(parsed)
    number_type = phonenumbers.number_type(parsed)
    type_map = {
        phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed Line",
        phonenumbers.PhoneNumberType.MOBILE: "Mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
        phonenumbers.PhoneNumberType.TOLL_FREE: "Toll Free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
        phonenumbers.PhoneNumberType.VOIP: "VoIP",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
        phonenumbers.PhoneNumberType.PAGER: "Pager",
        phonenumbers.PhoneNumberType.UNKNOWN: "Unknown",
    }

    result = [
        f"Phone Number Analysis: {phone_number}",
        f"  Valid: {is_valid}",
        f"  Possible: {is_possible}",
        f"  Type: {type_map.get(number_type, 'Unknown')}",
        f"  Country Code: +{parsed.country_code}",
        f"  E.164: {phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)}",
        f"  International: {phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}",
        f"  National: {phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)}",
    ]

    carrier_name = ph_carrier.name_for_number(parsed, "en")
    result.append(f"  Carrier: {carrier_name}" if carrier_name else "  Carrier: Unknown")

    location = geocoder.description_for_number(parsed, "en")
    if location:
        result.append(f"  Location: {location}")

    tz_list = ph_tz.time_zones_for_number(parsed)
    if tz_list:
        result.append(f"  Timezone: {', '.join(tz_list[:3])}")

    return "\n".join(result)


# ═══════════════════════════════════════════════════════════════════════════
# Batch 2: Crypto, Cloud, API, Vuln
# ═══════════════════════════════════════════════════════════════════════════

@tool
def crypto_wallet_trace(wallet_address: str) -> str:
    """Trace a cryptocurrency wallet: balance, transactions, and activity. Input is a BTC or ETH wallet address."""
    result = [f"Crypto Wallet Trace: {wallet_address}"]

    if wallet_address.startswith("0x") and len(wallet_address) == 42:
        chain = "ETH"
    elif wallet_address.startswith(("1", "3", "bc1")):
        chain = "BTC"
    else:
        chain = "BTC"

    if chain == "BTC":
        try:
            url = f"https://blockchain.info/rawaddr/{wallet_address}?limit=10"
            resp = requests.get(url, timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                balance = data.get("final_balance", 0) / 1e8
                total_received = data.get("total_received", 0) / 1e8
                total_sent = data.get("total_sent", 0) / 1e8
                n_tx = data.get("n_tx", 0)
                result.extend([
                    "  Chain: Bitcoin",
                    f"  Balance: {balance:.8f} BTC",
                    f"  Total Received: {total_received:.8f} BTC",
                    f"  Total Sent: {total_sent:.8f} BTC",
                    f"  Transactions: {n_tx}",
                ])
                if data.get("txs"):
                    result.append("  Recent Transactions:")
                    for tx in data["txs"][:5]:
                        result.append(f"    - {tx.get('hash', 'N/A')[:16]}...")
            else:
                result.append(f"  Error: HTTP {resp.status_code}")
        except Exception as e:
            result.append(f"  Error querying BTC: {e}")

    elif chain == "ETH":
        etherscan_key = os.environ.get("ETHERSCAN_API_KEY", "")
        if etherscan_key:
            try:
                url = f"https://api.etherscan.io/api?module=account&action=balance&address={wallet_address}&tag=latest&apikey={etherscan_key}"
                resp = requests.get(url, timeout=10)
                data = resp.json()
                if data.get("status") == "1":
                    balance = int(data["result"]) / 1e18
                    result.extend(["  Chain: Ethereum", f"  Balance: {balance:.6f} ETH"])
                else:
                    result.append(f"  Error: {data.get('message', 'Unknown')}")
            except Exception as e:
                result.append(f"  Error querying ETH: {e}")
        else:
            result.append("  ETHERSCAN_API_KEY not set (free tier: https://etherscan.io/apis)")
    return "\n".join(result)


@tool
def cloud_storage_discover(domain: str) -> str:
    """Discover exposed cloud storage buckets (S3, Azure, GCP) for a domain. Input is a domain name."""
    result = [f"Cloud Storage Discovery for {domain}:"]
    headers = {"User-Agent": "OSINT-Agent/1.0"}
    base_name = domain.split(".")[0]
    found = []

    s3_patterns = [
        f"{base_name}", f"{base_name}-assets", f"{base_name}-backup",
        f"{base_name}-dev", f"{base_name}-staging", f"{base_name}-prod",
        f"{domain}", f"{domain}-assets", f"{domain}-backup",
        f"dev.{domain}", f"staging.{domain}", f"assets.{domain}",
    ]
    for bucket in s3_patterns:
        try:
            resp = requests.head(f"https://{bucket}.s3.amazonaws.com", headers=headers, timeout=5)
            if resp.status_code == 200:
                found.append(f"  [PUBLIC] AWS S3: {bucket}.s3.amazonaws.com")
            elif resp.status_code == 403:
                found.append(f"  [EXISTS] AWS S3 (private): {bucket}.s3.amazonaws.com")
        except Exception:
            pass

    for name in [base_name, f"{base_name}-dev", f"{base_name}-backup", f"{domain}"]:
        try:
            resp = requests.head(f"https://{name}.blob.core.windows.net", headers=headers, timeout=5)
            if resp.status_code in (200, 400):
                found.append(f"  [EXISTS] Azure Blob: {name}.blob.core.windows.net")
        except Exception:
            pass

    for name in [f"{base_name}", f"{domain}", f"{base_name}-backup"]:
        try:
            resp = requests.head(f"https://storage.googleapis.com/{name}", headers=headers, timeout=5)
            if resp.status_code == 200:
                found.append(f"  [PUBLIC] GCP Storage: storage.googleapis.com/{name}")
        except Exception:
            pass

    result.extend(found if found else ["  No exposed cloud storage found."])
    return "\n".join(result)


@tool
def api_endpoint_discover(domain: str) -> str:
    """Discover common API endpoints and hidden paths on a domain. Input is a domain name."""
    headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"}
    url_base = f"https://{domain}" if not domain.startswith("http") else domain
    paths = [
        "/api", "/api/v1", "/api/v2", "/graphql", "/swagger", "/swagger-ui",
        "/docs", "/redoc", "/admin", "/admin/login", "/wp-admin",
        "/login", "/register", "/.env", "/.git/HEAD", "/config",
        "/robots.txt", "/sitemap.xml", "/.well-known/", "/actuator",
        "/health", "/healthz", "/debug", "/metrics", "/status",
        "/wp-json", "/wp-json/wp/v2/users",
    ]
    result = [f"API Endpoint Discovery for {domain}:"]
    found = []
    for path in paths:
        try:
            resp = requests.get(f"{url_base}{path}", headers=headers, timeout=5, allow_redirects=False)
            if resp.status_code not in (404, 405, 500, 502, 503):
                result.append(f"  [{resp.status_code}] {path} ({len(resp.content)} bytes)")
                found.append(path)
        except Exception:
            continue
    if not found:
        result.append("  No endpoints discovered.")
    return "\n".join(result)


@tool
def vulnerability_lookup(software_name: str) -> str:
    """Look up known CVE vulnerabilities for a software product. Input is a software name and optional version."""
    result = [f"Vulnerability Lookup for '{software_name}':"]
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={requests.utils.quote(software_name)}&resultsPerPage=10"
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                for v in vulns:
                    cve = v.get("cve", {})
                    cve_id = cve.get("id", "N/A")
                    descs = cve.get("descriptions", [])
                    desc_text = descs[0].get("value", "N/A")[:120] if descs else "N/A"
                    metrics = cve.get("metrics", {})
                    cvss_score = "N/A"
                    severity = "N/A"
                    for mk in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        if mk in metrics and metrics[mk]:
                            cd = metrics[mk][0].get("cvssData", {})
                            cvss_score = cd.get("baseScore", "N/A")
                            severity = cd.get("baseSeverity", "N/A")
                            break
                    result.append(f"\n  {cve_id} (CVSS: {cvss_score} - {severity})")
                    result.append(f"    {desc_text}...")
            else:
                result.append("  No CVEs found.")
        else:
            result.append(f"  NVD API error: HTTP {resp.status_code}")
    except Exception as e:
        result.append(f"  Error: {e}")
    return "\n".join(result)


# ═══════════════════════════════════════════════════════════════════════════
# Batch 3: Person OSINT
# ═══════════════════════════════════════════════════════════════════════════

@tool
def twitter_lookup(username: str) -> str:
    """Look up a Twitter/X profile using web search. Input is a Twitter username."""
    try:
        from langchain_community.utilities import SerpAPIWrapper
        search = SerpAPIWrapper()
        results = search.results(f"site:twitter.com/{username} OR site:x.com/{username}")
        snippets = results.get("organic_results", [])[:3]
        output = [f"Twitter/X Lookup for '{username}':"]
        if snippets:
            for s in snippets:
                output.append(f"  Title: {s.get('title', 'N/A')}")
                output.append(f"  Snippet: {s.get('snippet', 'N/A')[:200]}")
                output.append(f"  URL: {s.get('link', 'N/A')}")
                output.append("")
        else:
            output.append("  No results found.")
        return "\n".join(output)
    except Exception as e:
        return f"Error during Twitter lookup: {e}"


@tool
def reddit_lookup(username: str) -> str:
    """Look up a Reddit user profile using the public JSON API. Input is a Reddit username."""
    try:
        url = f"https://www.reddit.com/user/{username}/about.json"
        headers = {"User-Agent": "OSINT-Agent/1.0"}
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result = [
                f"Reddit Profile: u/{username}",
                f"  Name: {data.get('name', 'N/A')}",
                f"  Link Karma: {data.get('link_karma', 0)}",
                f"  Comment Karma: {data.get('comment_karma', 0)}",
                f"  Created: {data.get('created_utc', 0)}",
                f"  Verified: {data.get('verified', False)}",
                f"  Profile URL: https://reddit.com/user/{username}",
            ]
            if data.get("subreddit", {}).get("public_description"):
                result.append(f"  Bio: {data['subreddit']['public_description'][:200]}")
            return "\n".join(result)
        return f"Reddit lookup for '{username}': HTTP {resp.status_code}"
    except Exception as e:
        return f"Error during Reddit lookup: {e}"


@tool
def telegram_lookup(username: str) -> str:
    """Look up a Telegram username profile. Input is a Telegram username (without @)."""
    try:
        url = f"https://t.me/{username}"
        headers = {"User-Agent": "Mozilla/5.0 (compatible; OSINT-Agent/1.0)"}
        resp = requests.get(url, headers=headers, timeout=10)
        result = [f"Telegram Lookup for '{username}':"]
        if resp.status_code == 200:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.text, "html.parser")
            title = soup.find("meta", property="og:title")
            desc = soup.find("meta", property="og:description")
            img = soup.find("meta", property="og:image")
            if title:
                result.append(f"  Title: {title.get('content', 'N/A')}")
            if desc:
                result.append(f"  Description: {desc.get('content', 'N/A')[:200]}")
            if img:
                result.append(f"  Has Profile Photo: Yes")
            result.append(f"  URL: {url}")
        elif resp.status_code == 404:
            result.append("  Profile not found (404).")
        else:
            result.append(f"  HTTP {resp.status_code}")
        return "\n".join(result)
    except Exception as e:
        return f"Error during Telegram lookup: {e}"


@tool
def domain_to_person(domain: str) -> str:
    """Reverse WHOIS: find registrant info and related domains. Input is a domain name."""
    try:
        w = whois.whois(domain)
        result = [f"Reverse WHOIS for {domain}:"]
        if w.get("registrar"):
            result.append(f"  Registrar: {w['registrar']}")
        emails = w.get("emails", []) or []
        if emails:
            result.append(f"  Registrant Emails: {', '.join(emails[:5])}")
        name = w.get("name") or w.get("org")
        if name:
            result.append(f"  Registrant Name/Org: {name}")
        country = w.get("country")
        if country:
            result.append(f"  Country: {country}")
        creation = w.get("creation_date")
        if creation:
            result.append(f"  Created: {creation}")
        expiry = w.get("expiration_date")
        if expiry:
            result.append(f"  Expires: {expiry}")
        if emails:
            result.append(f"\n  Note: Other domains by same registrant may exist.")
            result.append(f"  Try searching for: {emails[0]}")
        return "\n".join(result)
    except Exception as e:
        return f"Error during reverse WHOIS for {domain}: {e}"


# ═══════════════════════════════════════════════════════════════════════════
# Batch 4: Subdomain Takeover, DNS History, Cert Monitor
# ═══════════════════════════════════════════════════════════════════════════

@tool
def subdomain_takeover_check(domain: str) -> str:
    """Check for subdomain takeover vulnerabilities via dangling CNAMEs. Input is a domain name."""
    result = [f"Subdomain Takeover Check for {domain}:"]
    vulnerable_services = {
        "s3.amazonaws.com": "AWS S3",
        "github.io": "GitHub Pages",
        "herokuapp.com": "Heroku",
        "herokussl.com": "Heroku",
        "amazonaws.com": "AWS",
        "cloudfront.net": "AWS CloudFront",
        "fastly.net": "Fastly",
        "ghost.io": "Ghost",
        "shopify.com": "Shopify",
        "surge.sh": "Surge",
        "zendesk.com": "Zendesk",
        "readme.io": "Readme",
        "pantheonsite.io": "Pantheon",
        "bitbucket.io": "Bitbucket",
        "strikingly.com": "Strikingly",
        "helpjuice.com": "Helpjuice",
        "helpscoutdocs.com": "HelpScout",
        "cargo.site": "Cargo",
        "statuspage.io": "StatusPage",
        "uservoice.com": "UserVoice",
        "surge.sh": "Surge",
        "bitballoon.com": "Netlify",
        "netlify.app": "Netlify",
        "firebaseapp.com": "Firebase",
        "ghost.io": "Ghost",
    }
    try:
        subdomains_result = subprocess.run(
            ["nmap", "--script", "dns-brute", "--script-args", f"dns-brute.domain={domain}", "-oX", "-", domain],
            capture_output=True, text=True, timeout=30,
        )
        import re as _re
        subs = _re.findall(r'hostname="([^"]+)"', subdomains_result.stdout)
        if not subs:
            subs = []
    except Exception:
        subs = []

    if not subs:
        result.append("  No subdomains found via nmap. Using DNS record search...")
        try:
            import dns.resolver
            for prefix in ["www", "mail", "ftp", "dev", "staging", "test", "api", "admin", "cdn"]:
                try:
                    answers = dns.resolver.resolve(f"{prefix}.{domain}", "CNAME")
                    for rdata in answers:
                        subs.append(f"{prefix}.{domain}")
                except Exception:
                    pass
        except ImportError:
            pass

    found = []
    for sub in subs[:20]:
        try:
            import dns.resolver
            answers = dns.resolver.resolve(sub, "CNAME")
            for rdata in answers:
                cname = str(rdata.target).rstrip(".")
                for pattern, service in vulnerable_services.items():
                    if pattern in cname:
                        found.append(f"  [VULNERABLE] {sub} -> {cname} ({service})")
                        break
        except Exception:
            continue

    if found:
        result.extend(found)
    else:
        result.append("  No obvious subdomain takeover vulnerabilities found.")
    result.append(f"\n  Checked {len(subs)} subdomains.")
    return "\n".join(result)


@tool
def dns_history(domain: str) -> str:
    """Look up historical DNS records via Wayback Machine CDX API. Input is a domain name."""
    result = [f"DNS History for {domain} (via Wayback Machine):"]
    try:
        url = f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&limit=20&fl=timestamp,original,statuscode&filter=statuscode:200"
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            if len(data) > 1:
                result.append(f"  Total snapshots: {data[0]}")
                for row in data[1:6]:
                    ts, orig, status = row[0], row[1], row[2]
                    date = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
                    result.append(f"  [{date}] {orig}")
            else:
                result.append("  No historical snapshots found.")
        else:
            result.append(f"  Wayback API error: HTTP {resp.status_code}")
    except Exception as e:
        result.append(f"  Error: {e}")
    return "\n".join(result)


@tool
def certificate_monitor(domain: str) -> str:
    """Monitor certificate transparency logs for new certificates on a domain. Input is a domain name."""
    result = [f"Certificate Transparency Monitor for {domain}:"]
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            seen = set()
            certs = []
            for entry in data[:50]:
                name = entry.get("name_value", "")
                if name not in seen:
                    seen.add(name)
                    issuer = entry.get("issuer_name", "Unknown")
                    not_before = entry.get("not_before", "Unknown")
                    certs.append({"name": name, "issuer": issuer, "date": not_before})
            result.append(f"  Unique certificates: {len(certs)}")
            for c in certs[:15]:
                result.append(f"  [{c['date']}] {c['name']} (issuer: {c['issuer'][:50]})")
        else:
            result.append(f"  crt.sh error: HTTP {resp.status_code}")
    except Exception as e:
        result.append(f"  Error: {e}")
    return "\n".join(result)


# ---------------------------------------------------------------------------
# Collection of all tools
# ---------------------------------------------------------------------------

ALL_TOOLS = [
    # Web / Search
    serpapi_search,
    web_content_reader,
    email_harvester,
    domain_file_inspector,
    # Documents
    document_link_finder,
    document_content_loader,
    pdf_content_loader,
    # Images
    image_link_finder,
    exif_metadata_extractor,
    # Network Recon
    whois_lookup,
    nmap_port_scan,
    dns_lookup,
    shodan_host_lookup,
    geolocation_lookup,
    hibp_breach_lookup,
    # Certs / Subdomains / Archives
    crt_sh_search,
    subdomain_enum,
    wayback_machine,
    # URL / Social / Code
    urlscan_search,
    linkedin_search,
    github_dork,
    # Network Advanced
    traceroute_lookup,
    bgp_lookup,
    reverse_dns,
    # Threat Intel
    threatfox_lookup,
    # Web Recon
    html_meta_extractor,
    screenshot_capture,
    dns_record_lookup,
    # Person OSINT
    linkedin_profile_lookup,
    instagram_lookup,
    facebook_lookup,
    academic_profile_lookup,
    person_profile_builder,
    # Infrastructure
    redirect_chain_tracker,
    infrastructure_fingerprint,
    # Batch 1: No-API-Key
    username_enum,
    email_security_check,
    source_code_leak_scan,
    phone_number_lookup,
    # Batch 2: Crypto, Cloud, API, Vuln
    crypto_wallet_trace,
    cloud_storage_discover,
    api_endpoint_discover,
    vulnerability_lookup,
    # Batch 3: Person OSINT
    twitter_lookup,
    reddit_lookup,
    telegram_lookup,
    domain_to_person,
    # Batch 4: Subdomain, DNS, Certs
    subdomain_takeover_check,
    dns_history,
    certificate_monitor,
]
