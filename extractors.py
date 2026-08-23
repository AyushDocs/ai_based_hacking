"""Entity extraction from OSINT tool outputs into the knowledge graph."""

from __future__ import annotations

import json
import logging
import re
from knowledge_graph import OSINTKnowledgeGraph

logger = logging.getLogger(__name__)


def extract_from_whois(kg: OSINTKnowledgeGraph, whois_text: str, domain: str) -> dict:
    """Parse WHOIS output and add entities/relationships."""
    domain_id = kg.add_entity("domain", domain, {"raw_whois": whois_text[:500]}, discovered_by="whois_lookup")
    org_match = re.search(r"org(?:anization)?[:\s]+(.+)", whois_text, re.I)
    if org_match:
        org_name = org_match.group(1).strip().split("\n")[0][:100]
        org_id = kg.add_entity("organization", org_name, discovered_by="whois_lookup")
        kg.add_relationship(domain_id, org_id, "registrant_of")
    ns_matches = re.findall(r"name[_\s]*server[:\s]+(\S+)", whois_text, re.I)
    for ns in ns_matches[:5]:
        ns_id = kg.add_entity("domain", ns, discovered_by="whois_lookup")
        kg.add_relationship(ns_id, domain_id, "hosts")
    emails = re.findall(r"[\w.+-]+@[\w.-]+\.\w+", whois_text)
    for email in set(emails)[:5]:
        eid = kg.add_entity("email", email, discovered_by="whois_lookup")
        kg.add_relationship(eid, domain_id, "emails_from")
    return {"domain_id": domain_id, "entities_added": kg.graph.number_of_nodes()}


def extract_from_dns(kg: OSINTKnowledgeGraph, dns_text: str, domain: str) -> dict:
    """Parse DNS lookup output and add entities/relationships."""
    domain_id = kg.add_entity("domain", domain, discovered_by="dns_lookup")
    ips = re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", dns_text)
    for ip in set(ips)[:10]:
        ip_id = kg.add_entity("ip", ip, discovered_by="dns_lookup")
        kg.add_relationship(domain_id, ip_id, "resolves_to")
    return {"domain_id": domain_id, "ips_found": len(set(ips))}


def extract_from_shodan(kg: OSINTKnowledgeGraph, shodan_text: str, ip: str) -> dict:
    """Parse Shodan output and add entities/relationships."""
    ip_id = kg.add_entity("ip", ip, {"raw_shodan": shodan_text[:500]}, discovered_by="shodan_host_lookup")
    org_match = re.search(r"Organization:\s*(.+)", shodan_text)
    if org_match:
        org_name = org_match.group(1).strip()
        if org_name and org_name != "N/A":
            org_id = kg.add_entity("organization", org_name, discovered_by="shodan_host_lookup")
            kg.add_relationship(ip_id, org_id, "associated_with")
    ports = re.findall(r"Port:\s*(\d+)\s*-\s*Product:\s*(.+?)(?:\s*-\s*Version:\s*(.+))?$", shodan_text, re.M)
    for port, product, version in ports:
        product = product.strip()
        if product and product != "N/A":
            tech_id = kg.add_entity("technology", f"{product} (port {port})", discovered_by="shodan_host_lookup")
            kg.add_relationship(ip_id, tech_id, "uses_tech", {"port": port, "version": version.strip()})
    vulns = re.findall(r"-\s+(CVE-\d{4}-\d+)", shodan_text)
    for vuln in vulns:
        cve_id = kg.add_entity("cve", vuln, discovered_by="shodan_host_lookup")
        kg.add_relationship(ip_id, cve_id, "exposes_vulnerability")
    return {"ip_id": ip_id, "entities_added": kg.graph.number_of_nodes()}


def extract_from_geolocation(kg: OSINTKnowledgeGraph, geo_text: str, ip: str) -> dict:
    """Parse geolocation output and enrich IP entity."""
    ip_id = kg.add_entity("ip", ip, discovered_by="geolocation_lookup")
    props = {}
    for field in ["Country", "Region", "City", "ISP", "Organization", "Latitude", "Longitude"]:
        match = re.search(rf"{field}:\s*(.+)", geo_text)
        if match:
            props[field.lower()] = match.group(1).strip()
    kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(props), ip_id))
    kg.conn.commit()
    kg.graph.nodes[ip_id].update(props)
    if "isp" in props and props["isp"]:
        org_id = kg.add_entity("organization", props["isp"], discovered_by="geolocation_lookup")
        kg.add_relationship(ip_id, org_id, "associated_with")
    return {"ip_id": ip_id, "properties": props}


def extract_from_nmap(kg: OSINTKnowledgeGraph, nmap_text: str, target: str) -> dict:
    """Parse nmap output and add port/service entities."""
    etype = "ip" if re.match(r"\d+\.\d+\.\d+\.\d+", target) else "domain"
    target_id = kg.add_entity(etype, target, discovered_by="nmap_port_scan")
    ports = re.findall(r"(\d+)/tcp\s+open\s+(\S+)", nmap_text)
    services = []
    for port, service in ports:
        tech_id = kg.add_entity("technology", f"{service} (port {port})", discovered_by="nmap_port_scan")
        kg.add_relationship(target_id, tech_id, "uses_tech", {"port": port})
        services.append({"port": port, "service": service})
    return {"target_id": target_id, "services": services}


def extract_from_emails(kg: OSINTKnowledgeGraph, email_list: list[str], domain: str) -> dict:
    """Add email entities and link to domain."""
    domain_id = kg.add_entity("domain", domain, discovered_by="email_harvester")
    added = 0
    for email in email_list:
        if "@" in email:
            eid = kg.add_entity("email", email, discovered_by="email_harvester")
            kg.add_relationship(eid, domain_id, "emails_from")
            added += 1
    return {"domain_id": domain_id, "emails_added": added}


def extract_from_crtsh(kg: OSINTKnowledgeGraph, crtsh_text: str, domain: str) -> dict:
    """Parse crt.sh output and add subdomain/certificate entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="crt_sh_search")
    subdomains = re.findall(r"  - (.+)", crtsh_text)
    for sub in subdomains[:30]:
        sub = sub.strip()
        if sub:
            sub_id = kg.add_entity("subdomain", sub, discovered_by="crt_sh_search")
            kg.add_relationship(sub_id, domain_id, "subdomain_of")
    # extract cert issuers
    issuers = re.findall(r"Certificate Issuers:\n((?:  - .+\n?)+)", crtsh_text)
    if issuers:
        for issuer_line in issuers[0].split("\n"):
            issuer = issuer_line.strip().lstrip("- ").strip()
            if issuer:
                cert_id = kg.add_entity("certificate", issuer, discovered_by="crt_sh_search")
                kg.add_relationship(cert_id, domain_id, "cert_for")
    return {"domain_id": domain_id, "subdomains_found": len(subdomains)}


def extract_from_subdomain_enum(kg: OSINTKnowledgeGraph, enum_text: str, domain: str) -> dict:
    """Parse subdomain enumeration output."""
    domain_id = kg.add_entity("domain", domain, discovered_by="subdomain_enum")
    subs = re.findall(r"  (\S+\.\S+\.\S+) ->", enum_text)
    for sub in subs[:30]:
        sub_id = kg.add_entity("subdomain", sub.strip(), discovered_by="subdomain_enum")
        kg.add_relationship(sub_id, domain_id, "subdomain_of")
        # extract IPs
        ip_match = re.search(r"-> (\S+)", enum_text.split(sub)[1][:100] if sub in enum_text else "")
        if ip_match:
            for ip in ip_match.group(1).split(","):
                ip = ip.strip()
                if re.match(r"\d+\.\d+\.\d+\.\d+", ip):
                    ip_id = kg.add_entity("ip", ip, discovered_by="subdomain_enum")
                    kg.add_relationship(sub_id, ip_id, "resolves_to")
    return {"domain_id": domain_id, "subdomains_found": len(subs)}


def extract_from_wayback(kg: OSINTKnowledgeGraph, wayback_text: str, url: str) -> dict:
    """Parse Wayback Machine output and add archived snapshot entities."""
    domain_match = re.search(r"https?://([^/]+)", url)
    domain = domain_match.group(1) if domain_match else url
    domain_id = kg.add_entity("domain", domain, discovered_by="wayback_machine")
    snapshots = re.findall(r"(\d{4}-\d{2}-\d{2}) .+ (https?://web\.archive\.org/\S+)", wayback_text)
    props = {"total_snapshots": len(snapshots), "url": url, "latest_snapshots": snapshots[-5:]}
    kg.add_relationship(domain_id, domain_id, "archived_at", properties=props)
    return {"domain_id": domain_id, "snapshots_found": len(snapshots)}


def extract_from_github_dork(kg: OSINTKnowledgeGraph, gh_text: str, query: str) -> dict:
    """Parse GitHub dork results and add code/file entities."""
    repos = re.findall(r"  (\S+/\S+)/", gh_text)
    for repo in set(repos)[:10]:
        tech_id = kg.add_entity("technology", repo, {"type": "github_repo"}, discovered_by="github_dork")
        kg.add_relationship(tech_id, query, "leaked_in") if "@" in query else None
    return {"repos_found": len(set(repos))}


def extract_from_reverse_dns(kg: OSINTKnowledgeGraph, rdns_text: str, ip: str) -> dict:
    """Parse reverse DNS output."""
    ip_id = kg.add_entity("ip", ip, discovered_by="reverse_dns")
    hostname_match = re.search(r"Primary hostname: (\S+)", rdns_text)
    if hostname_match:
        hostname = hostname_match.group(1)
        host_id = kg.add_entity("domain", hostname, discovered_by="reverse_dns")
        kg.add_relationship(ip_id, host_id, "resolves_to")
    return {"ip_id": ip_id}


def extract_from_dns_records(kg: OSINTKnowledgeGraph, dns_text: str, domain: str) -> dict:
    """Parse comprehensive DNS record output."""
    domain_id = kg.add_entity("domain", domain, discovered_by="dns_record_lookup")
    # extract MX records
    mx_match = re.search(r"MX:\s*(.+)", dns_text)
    if mx_match:
        mx_records = mx_match.group(1).split(", ")
        for mx in mx_records[:5]:
            mx = mx.strip().rstrip(".")
            if mx:
                mx_id = kg.add_entity("domain", mx, discovered_by="dns_record_lookup")
                kg.add_relationship(domain_id, mx_id, "hosts", {"record_type": "MX"})
    # extract TXT records (SPF, DMARC, etc.)
    txt_match = re.search(r"TXT:\s*(.+)", dns_text)
    if txt_match:
        for txt in txt_match.group(1).split(", ")[:3]:
            if "v=spf1" in txt:
                kg.graph.nodes[domain_id].setdefault("properties", {})["spf"] = txt
            if "v=DMARC" in txt:
                kg.graph.nodes[domain_id].setdefault("properties", {})["dmarc"] = txt
    return {"domain_id": domain_id}


def extract_from_bgp(kg: OSINTKnowledgeGraph, bgp_text: str, prefix: str) -> dict:
    """Parse BGP output and add ASN entities."""
    asn_match = re.search(r"(AS\d+)", bgp_text)
    if asn_match:
        asn = asn_match.group(1)
        asn_id = kg.add_entity("asn", asn, discovered_by="bgp_lookup")
        prefix_id = kg.add_entity("domain", prefix, discovered_by="bgp_lookup")
        kg.add_relationship(asn_id, prefix_id, "announces")
    return {}


def extract_from_html_meta(kg: OSINTKnowledgeGraph, meta_text: str, url: str) -> dict:
    """Parse HTML meta extractor output and add technology/server entities."""
    domain_match = re.search(r"https?://([^/]+)", url)
    domain = domain_match.group(1) if domain_match else url
    domain_id = kg.add_entity("domain", domain, discovered_by="html_meta_extractor")

    server_match = re.search(r"Server:\s*(.+)", meta_text)
    if server_match and server_match.group(1).strip() != "N/A":
        server = server_match.group(1).strip()
        tech_id = kg.add_entity("technology", f"Server: {server}", discovered_by="html_meta_extractor")
        kg.add_relationship(domain_id, tech_id, "uses_tech")

    powered_match = re.search(r"X-Powered-By:\s*(.+)", meta_text)
    if powered_match and powered_match.group(1).strip() != "N/A":
        powered = powered_match.group(1).strip()
        tech_id = kg.add_entity("technology", f"PoweredBy: {powered}", discovered_by="html_meta_extractor")
        kg.add_relationship(domain_id, tech_id, "uses_tech")

    techs_match = re.search(r"Technologies detected:\s*(.+)", meta_text)
    if techs_match and techs_match.group(1).strip() != "None detected":
        for tech in techs_match.group(1).split(", "):
            tech = tech.strip()
            if tech:
                tech_id = kg.add_entity("technology", tech, discovered_by="html_meta_extractor")
                kg.add_relationship(domain_id, tech_id, "uses_tech")
    return {"domain_id": domain_id}


def extract_from_threatfox(kg: OSINTKnowledgeGraph, tf_text: str, ioc: str) -> dict:
    """Parse ThreatFox output and add malware/vulnerability entities."""
    malware_matches = re.findall(r"malware:\s*(\S+)", tf_text)
    for malware in set(malware_matches)[:5]:
        tech_id = kg.add_entity("technology", f"malware:{malware}", {"type": "malware"}, discovered_by="threatfox_lookup")
        ioc_id = kg.add_entity("domain", ioc, discovered_by="threatfox_lookup") if "." in ioc else kg.add_entity("ip", ioc, discovered_by="threatfox_lookup")
        kg.add_relationship(ioc_id, tech_id, "associated_with", {"threat": True})
    return {"ioc": ioc, "malware_found": len(set(malware_matches))}


def extract_from_linkedin(kg: OSINTKnowledgeGraph, linkedin_text: str, person_name: str) -> dict:
    """Parse LinkedIn profile output and add person/organization entities."""
    person_id = kg.add_entity("person", person_name, discovered_by="linkedin_profile_lookup")

    # Extract job title
    title_match = re.search(r"Title:\s*(.+)", linkedin_text)
    if title_match:
        title = title_match.group(1).strip()
        kg.graph.nodes[person_id].setdefault("properties", {})["job_title"] = title
        # If title contains org name, add it
        org_keywords = ["at ", "@"]
        for kw in org_keywords:
            if kw in title.lower():
                org_name = title.split(kw, 1)[-1].strip()
                if org_name:
                    org_id = kg.add_entity("organization", org_name, discovered_by="linkedin_profile_lookup")
                    kg.add_relationship(person_id, org_id, "works_at")

    # Extract worksFor from JSON-LD
    works_match = re.search(r"worksFor:\s*(.+)", linkedin_text)
    if works_match:
        org_name = works_match.group(1).strip()
        if org_name and org_name != "N/A":
            org_id = kg.add_entity("organization", org_name, discovered_by="linkedin_profile_lookup")
            kg.add_relationship(person_id, org_id, "works_at")

    # Extract location
    loc_match = re.search(r"address:\s*(.+)", linkedin_text)
    if loc_match:
        kg.graph.nodes[person_id].setdefault("properties", {})["location"] = loc_match.group(1).strip()

    return {"person_id": person_id}


def extract_from_academic(kg: OSINTKnowledgeGraph, academic_text: str, person_name: str) -> dict:
    """Parse academic profile output and add researcher/paper entities."""
    person_id = kg.add_entity("person", person_name, {"type": "researcher"}, discovered_by="academic_profile_lookup")

    # Extract arXiv papers
    arxiv_ids = re.findall(r"arxiv\.org/abs/(\d+\.\d+)", academic_text)
    for arxiv_id in set(arxiv_ids)[:10]:
        paper_id = kg.add_entity("technology", f"arXiv:{arxiv_id}", {"type": "paper", "source": "arxiv"}, discovered_by="academic_profile_lookup")
        kg.add_relationship(person_id, paper_id, "associated_with")

    # Extract paper titles from search results
    titles = re.findall(r'"([^"]{10,100})"', academic_text)
    for title in titles[:5]:
        if any(kw in title.lower() for kw in ["paper", "study", "analysis", "system", "method", "approach"]):
            paper_id = kg.add_entity("technology", title, {"type": "paper"}, discovered_by="academic_profile_lookup")
            kg.add_relationship(person_id, paper_id, "associated_with")

    # Extract university/organization
    uni_match = re.search(r"(?:university|institute|college|lab)\s+(?:of\s+)?(\w[\w\s]+)", academic_text, re.I)
    if uni_match:
        org_name = uni_match.group(0).strip()
        org_id = kg.add_entity("organization", org_name, discovered_by="academic_profile_lookup")
        kg.add_relationship(person_id, org_id, "works_at")

    return {"person_id": person_id}


def extract_from_instagram(kg: OSINTKnowledgeGraph, ig_text: str, username: str) -> dict:
    """Parse Instagram output and add person entity with social media properties."""
    person_id = kg.add_entity("person", username, {"type": "social_media", "platform": "instagram"}, discovered_by="instagram_lookup")

    # Extract follower count
    followers_match = re.search(r"Followers:\s*([\d,.]+[KkMm]?)", ig_text)
    if followers_match:
        kg.graph.nodes[person_id].setdefault("properties", {})["instagram_followers"] = followers_match.group(1)

    # Extract bio/description
    desc_match = re.search(r"og:description:\s*(.+)", ig_text)
    if desc_match:
        kg.graph.nodes[person_id].setdefault("properties", {})["bio"] = desc_match.group(1).strip()[:200]

    return {"person_id": person_id}


def extract_from_facebook(kg: OSINTKnowledgeGraph, fb_text: str, name: str) -> dict:
    """Parse Facebook output and add person entity."""
    person_id = kg.add_entity("person", name, {"type": "social_media", "platform": "facebook"}, discovered_by="facebook_lookup")

    # Extract description
    desc_match = re.search(r"og:description:\s*(.+)", fb_text)
    if desc_match:
        kg.graph.nodes[person_id].setdefault("properties", {})["bio"] = desc_match.group(1).strip()[:200]

    return {"person_id": person_id}


def extract_from_person_builder(kg: OSINTKnowledgeGraph, builder_text: str, person_name: str) -> dict:
    """Parse person_profile_builder output and consolidate person entity."""
    person_id = kg.add_entity("person", person_name, discovered_by="person_profile_builder")

    # Collect all tools that found data
    tools_found = []
    if "linkedin" in builder_text.lower():
        tools_found.append("linkedin")
    if "instagram" in builder_text.lower():
        tools_found.append("instagram")
    if "facebook" in builder_text.lower():
        tools_found.append("facebook")
    if "scholar" in builder_text.lower() or "arxiv" in builder_text.lower():
        tools_found.append("academic")
    if "github" in builder_text.lower():
        tools_found.append("github")

    kg.graph.nodes[person_id].setdefault("properties", {})["osint_sources"] = tools_found
    return {"person_id": person_id, "sources": tools_found}


# ═══════════════════════════════════════════════════════════════════════════
# Additional extractors for tools that had none
# ═══════════════════════════════════════════════════════════════════════════

def extract_from_hibp(kg: OSINTKnowledgeGraph, hibp_text: str, target: str) -> dict:
    """Parse HIBP breach output. Sets breached=True on email entities for risk scoring."""
    breach_matches = re.findall(r"-\s+(.+?)\s+\((\d{4}-\d{2}-\d{2})\)", hibp_text)
    if not breach_matches and "no breaches found" in hibp_text.lower():
        return {}

    # If it's an email target
    if "@" in target:
        email_id = kg.add_entity("email", target, discovered_by="hibp_breach_lookup")
        breach_names = [b[0] for b in breach_matches]
        breach_dates = [b[1] for b in breach_matches]
        kg.graph.nodes[email_id].setdefault("properties", {}).update({
            "breached": True,
            "breach_count": len(breach_matches),
            "breach_names": breach_names,
            "breach_dates": breach_dates,
        })
        # Also update in SQLite
        props = kg.graph.nodes[email_id].get("properties", {})
        kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(props), email_id))
        kg.conn.commit()

        # Create breach entities
        for name, date in breach_matches[:10]:
            breach_id = kg.add_entity("technology", f"breach:{name}", {"type": "breach", "date": date}, discovered_by="hibp_breach_lookup")
            kg.add_relationship(email_id, breach_id, "associated_with", {"breach_date": date})
        return {"email_id": email_id, "breaches_found": len(breach_matches)}

    # If it's a domain target
    domain_id = kg.add_entity("domain", target, discovered_by="hibp_breach_lookup")
    for name, date in breach_matches[:10]:
        breach_id = kg.add_entity("technology", f"breach:{name}", {"type": "breach", "date": date}, discovered_by="hibp_breach_lookup")
        kg.add_relationship(domain_id, breach_id, "associated_with", {"breach_date": date})
    return {"domain_id": domain_id, "breaches_found": len(breach_matches)}


def extract_from_exif(kg: OSINTKnowledgeGraph, exif_text: str, image_url: str) -> dict:
    """Parse EXIF metadata output and add image entity with properties."""
    if "no exif metadata" in exif_text.lower():
        return {}

    image_id = kg.add_entity("technology", image_url, {"type": "image"}, discovered_by="exif_metadata_extractor")

    props = {}
    # Extract camera info
    camera_match = re.search(r"Model:\s*(.+)", exif_text)
    if camera_match:
        props["camera"] = camera_match.group(1).strip()

    # Extract GPS coordinates
    lat_match = re.search(r"GPSLatitude:\s*\(([^)]+)\)", exif_text)
    lon_match = re.search(r"GPSLongitude:\s*\(([^)]+)\)", exif_text)
    if lat_match and lon_match:
        props["latitude"] = lat_match.group(1).strip()
        props["longitude"] = lon_match.group(1).strip()
        # Create a geolocation entity
        geo_id = kg.add_entity("ip", f"gps:{props['latitude']},{props['longitude']}", {
            "type": "gps_coords", "latitude": props["latitude"], "longitude": props["longitude"],
        }, discovered_by="exif_metadata_extractor")
        kg.add_relationship(image_id, geo_id, "associated_with")

    # Extract timestamps
    date_match = re.search(r"DateTimeOriginal:\s*(.+)", exif_text)
    if date_match:
        props["date_taken"] = date_match.group(1).strip()

    # Extract software
    sw_match = re.search(r"Software:\s*(.+)", exif_text)
    if sw_match:
        props["software"] = sw_match.group(1).strip()

    # Extract dimensions
    w_match = re.search(r"ImageWidth:\s*(\d+)", exif_text)
    h_match = re.search(r"ImageLength:\s*(\d+)", exif_text)
    if w_match and h_match:
        props["width"] = w_match.group(1)
        props["height"] = h_match.group(1)

    if props:
        kg.graph.nodes[image_id].setdefault("properties", {}).update(props)
        kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(kg.graph.nodes[image_id]["properties"]), image_id))
        kg.conn.commit()

    return {"image_id": image_id, "properties": props}


def extract_from_documents(kg: OSINTKnowledgeGraph, doc_text: str, url: str) -> dict:
    """Parse document link finder output and add document entities."""
    links = re.findall(r"'(https?://[^']+\.(?:pdf|docx|pptx))'", doc_text)
    if not links:
        links = re.findall(r'"(https?://[^"]+\.(?:pdf|docx|pptx))"', doc_text)
    if not links:
        return {}

    domain_match = re.search(r"https?://([^/]+)", url)
    domain = domain_match.group(1) if domain_match else url
    domain_id = kg.add_entity("domain", domain, discovered_by="document_link_finder")

    doc_ids = []
    for link in links[:20]:
        ext = link.rsplit(".", 1)[-1].lower()
        doc_id = kg.add_entity("technology", link, {"type": f"document_{ext}", "url": link}, discovered_by="document_link_finder")
        kg.add_relationship(domain_id, doc_id, "links_to")
        doc_ids.append(doc_id)

    return {"domain_id": domain_id, "documents_found": len(doc_ids)}


def extract_from_urlscan(kg: OSINTKnowledgeGraph, urlscan_text: str, query: str) -> dict:
    """Parse urlscan.io search results and add domain/IP/server entities."""
    results = re.findall(r"URL:\s*(\S+)\s+IP:\s*(\S+)\s+Country:\s*(\S+)\s+Server:\s*(\S+)", urlscan_text)
    if not results:
        return {}

    added = []
    for url, ip, country, server in results[:10]:
        # Add domain
        domain_match = re.search(r"https?://([^/]+)", url)
        if domain_match:
            domain_id = kg.add_entity("domain", domain_match.group(1), {
                "country": country, "server": server,
            }, discovered_by="urlscan_search")
            added.append(domain_id)

        # Add IP
        if re.match(r"\d+\.\d+\.\d+\.\d+", ip):
            ip_id = kg.add_entity("ip", ip, {"country": country}, discovered_by="urlscan_search")
            kg.add_relationship(domain_id, ip_id, "resolves_to")

        # Add server technology
        if server and server != "N/A":
            tech_id = kg.add_entity("technology", server, discovered_by="urlscan_search")
            kg.add_relationship(domain_id, tech_id, "uses_tech")

    return {"entities_added": len(added)}


def extract_from_screenshot(kg: OSINTKnowledgeGraph, screenshot_text: str, url: str) -> dict:
    """Parse screenshot capture output and add screenshot entity."""
    if "screenshot captured" not in screenshot_text.lower():
        return {}

    domain_match = re.search(r"https?://([^/]+)", url)
    domain = domain_match.group(1) if domain_match else url

    # Extract file path
    path_match = re.search(r"Saved to:\s*(\S+)", screenshot_text)
    file_path = path_match.group(1) if path_match else ""

    # Extract size
    size_match = re.search(r"Size:\s*(\d+)", screenshot_text)
    size = int(size_match.group(1)) if size_match else 0

    domain_id = kg.add_entity("domain", domain, discovered_by="screenshot_capture")
    screenshot_id = kg.add_entity("screenshot", f"screenshot:{domain}", {
        "url": url, "file_path": file_path, "size_bytes": size,
    }, discovered_by="screenshot_capture")
    kg.add_relationship(domain_id, screenshot_id, "associated_with")

    return {"domain_id": domain_id, "screenshot_id": screenshot_id}


def extract_from_traceroute(kg: OSINTKnowledgeGraph, traceroute_text: str, target: str) -> dict:
    """Parse traceroute output and add IP entities for each hop."""
    hops = re.findall(r"(\d+)\s+(\d+\.\d+\.\d+\.\d+)", traceroute_text)
    if not hops:
        return {}

    target_id = kg.add_entity("domain" if not re.match(r"\d+\.\d+\.\d+\.\d+", target) else "ip", target, discovered_by="traceroute_lookup")

    prev_ip_id = None
    for hop_num, ip in hops[:15]:
        ip_id = kg.add_entity("ip", ip, {"hop": int(hop_num)}, discovered_by="traceroute_lookup")
        if prev_ip_id:
            kg.add_relationship(prev_ip_id, ip_id, "associated_with", {"hop": int(hop_num)})
        prev_ip_id = ip_id

    # Connect last hop to target
    if prev_ip_id and prev_ip_id != target_id:
        kg.add_relationship(prev_ip_id, target_id, "associated_with")

    return {"target_id": target_id, "hops_found": len(hops)}


def extract_from_redirect_chain(kg: OSINTKnowledgeGraph, chain_text: str, url: str) -> dict:
    """Parse redirect chain output and add redirect path entities."""
    hops = re.findall(r"\[(\d+)\]\s+(\S+)", chain_text)
    if len(hops) < 2:
        return {}

    # Add URL chain as path
    url_id = kg.add_entity("url", url, discovered_by="redirect_chain_tracker")
    prev_id = url_id
    for status, hop_url in hops[1:]:  # skip first (original)
        hop_id = kg.add_entity("url", hop_url, {"status_code": int(status)}, discovered_by="redirect_chain_tracker")
        kg.add_relationship(prev_id, hop_id, "redirects_to")
        prev_id = hop_id

    # Connect final hop to domain
    final_url = hops[-1][1]
    domain_match = re.search(r"https?://([^/]+)", final_url)
    if domain_match:
        domain_id = kg.add_entity("domain", domain_match.group(1), discovered_by="redirect_chain_tracker")
        kg.add_relationship(prev_id, domain_id, "resolves_to")

    return {"url_id": url_id, "hops": len(hops)}


def extract_from_infra_fingerprint(kg: OSINTKnowledgeGraph, fp_text: str, domain: str) -> dict:
    """Parse infrastructure fingerprint output and add technology/server entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="infrastructure_fingerprint")

    # Extract CDN
    cdn_match = re.search(r"CDN:\s*(.+)", fp_text)
    if cdn_match and cdn_match.group(1).strip() != "None":
        cdn_id = kg.add_entity("technology", f"cdn:{cdn_match.group(1).strip()}", {"type": "cdn"}, discovered_by="infrastructure_fingerprint")
        kg.add_relationship(domain_id, cdn_id, "uses_tech")

    # Extract WAF
    waf_match = re.search(r"WAF:\s*(.+)", fp_text)
    if waf_match and waf_match.group(1).strip() != "None":
        waf_id = kg.add_entity("technology", f"waf:{waf_match.group(1).strip()}", {"type": "waf"}, discovered_by="infrastructure_fingerprint")
        kg.add_relationship(domain_id, waf_id, "uses_tech")

    # Extract CMS
    cms_match = re.search(r"CMS:\s*(.+)", fp_text)
    if cms_match and cms_match.group(1).strip() != "None":
        cms_id = kg.add_entity("technology", f"cms:{cms_match.group(1).strip()}", {"type": "cms"}, discovered_by="infrastructure_fingerprint")
        kg.add_relationship(domain_id, cms_id, "uses_tech")

    # Extract Technologies
    tech_match = re.search(r"Technologies:\s*(.+)", fp_text)
    if tech_match:
        techs = [t.strip() for t in tech_match.group(1).split(",") if t.strip() and t.strip() != "None detected"]
        for tech in techs[:10]:
            tech_id = kg.add_entity("technology", tech, {"type": "library"}, discovered_by="infrastructure_fingerprint")
            kg.add_relationship(domain_id, tech_id, "uses_tech")

    # Extract Server
    server_match = re.search(r"Server:\s*(.+)", fp_text)
    if server_match:
        server = server_match.group(1).strip()
        if server and server != "Unknown":
            server_id = kg.add_entity("technology", f"server:{server}", {"type": "web_server"}, discovered_by="infrastructure_fingerprint")
            kg.add_relationship(domain_id, server_id, "uses_tech")

    return {"domain_id": domain_id}


# ═══════════════════════════════════════════════════════════════════════════
# Batch 1-4 extractors
# ═══════════════════════════════════════════════════════════════════════════

def extract_from_username_enum(kg: OSINTKnowledgeGraph, enum_text: str, username: str) -> dict:
    """Parse username enumeration results and add username_profile entities."""
    person_id = kg.add_entity("person", username, discovered_by="username_enum")
    profiles_found = re.findall(r"\[FOUND\]\s+(\w+):\s+(https?://\S+)", enum_text)
    props = {"platforms": [], "profile_urls": {}}
    for platform, url in profiles_found[:20]:
        props["platforms"].append(platform)
        props["profile_urls"][platform] = url
        tech_id = kg.add_entity("technology", f"platform:{platform}", {"type": "social_platform"}, discovered_by="username_enum")
        kg.add_relationship(person_id, tech_id, "has_account_on", {"url": url})

    kg.graph.nodes[person_id].setdefault("properties", {}).update(props)
    kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(kg.graph.nodes[person_id]["properties"]), person_id))
    kg.conn.commit()
    return {"person_id": person_id, "platforms_found": len(profiles_found)}


def extract_from_email_security(kg: OSINTKnowledgeGraph, sec_text: str, domain: str) -> dict:
    """Parse email security check results and add email provider entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="email_security_check")
    grade_match = re.search(r"Security Grade:\s*(\w+)\s*\((\d+)/75", sec_text)
    if grade_match:
        grade = grade_match.group(1)
        score = int(grade_match.group(2))
        kg.graph.nodes[domain_id].setdefault("properties", {}).update({
            "email_security_grade": grade, "email_security_score": score,
        })
        props = kg.graph.nodes[domain_id]["properties"]
        kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(props), domain_id))
        kg.conn.commit()
    return {"domain_id": domain_id}


def extract_from_source_leak(kg: OSINTKnowledgeGraph, leak_text: str, domain: str) -> dict:
    """Parse source code leak scan results and add secret entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="source_code_leak_scan")
    findings = re.findall(r"(\w[\w\s]+)\s+\(\d+ results?\)", leak_text)
    secret_ids = []
    for secret_type in findings[:10]:
        secret_id = kg.add_entity("technology", f"secret:{secret_type.strip()}", {
            "type": "leaked_secret", "secret_type": secret_type.strip(),
        }, discovered_by="source_code_leak_scan")
        kg.add_relationship(domain_id, secret_id, "exposes_secret")
        secret_ids.append(secret_id)
    return {"domain_id": domain_id, "secrets_found": len(secret_ids)}


def extract_from_phone_lookup(kg: OSINTKnowledgeGraph, phone_text: str, phone_number: str) -> dict:
    """Parse phone number lookup results and add person/phone entities."""
    person_id = kg.add_entity("person", phone_number, discovered_by="phone_number_lookup")
    props = {}
    valid_match = re.search(r"Valid:\s*(\w+)", phone_text)
    if valid_match:
        props["phone_valid"] = valid_match.group(1) == "True"
    type_match = re.search(r"Type:\s*(.+)", phone_text)
    if type_match:
        props["phone_type"] = type_match.group(1).strip()
    carrier_match = re.search(r"Carrier:\s*(.+)", phone_text)
    if carrier_match:
        props["phone_carrier"] = carrier_match.group(1).strip()
    location_match = re.search(r"Location:\s*(.+)", phone_text)
    if location_match:
        props["phone_location"] = location_match.group(1).strip()
    e164_match = re.search(r"E\.164:\s*(.+)", phone_text)
    if e164_match:
        props["phone_e164"] = e164_match.group(1).strip()
    kg.graph.nodes[person_id].setdefault("properties", {}).update(props)
    kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(kg.graph.nodes[person_id]["properties"]), person_id))
    kg.conn.commit()
    return {"person_id": person_id}


def extract_from_crypto_trace(kg: OSINTKnowledgeGraph, trace_text: str, wallet: str) -> dict:
    """Parse crypto wallet trace results and add wallet entity."""
    wallet_id = kg.add_entity("crypto_wallet", wallet, discovered_by="crypto_wallet_trace")
    props = {}
    chain_match = re.search(r"Chain:\s*(\w+)", trace_text)
    if chain_match:
        props["chain"] = chain_match.group(1)
    balance_match = re.search(r"Balance:\s*([\d.]+)", trace_text)
    if balance_match:
        props["balance"] = balance_match.group(1)
    kg.graph.nodes[wallet_id].setdefault("properties", {}).update(props)
    kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(kg.graph.nodes[wallet_id]["properties"]), wallet_id))
    kg.conn.commit()
    return {"wallet_id": wallet_id}


def extract_from_cloud_discover(kg: OSINTKnowledgeGraph, cloud_text: str, domain: str) -> dict:
    """Parse cloud storage discovery results and add storage entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="cloud_storage_discover")
    buckets = re.findall(r"\[(PUBLIC|EXISTS)\]\s+(AWS S3|Azure Blob|GCP Storage):\s+(\S+)", cloud_text)
    for access, provider, url in buckets[:10]:
        bucket_id = kg.add_entity("cloud_storage", url, {"provider": provider, "access": access}, discovered_by="cloud_storage_discover")
        kg.add_relationship(domain_id, bucket_id, "associated_with")
    return {"domain_id": domain_id, "buckets_found": len(buckets)}


def extract_from_api_discover(kg: OSINTKnowledgeGraph, api_text: str, domain: str) -> dict:
    """Parse API endpoint discovery results and add URL entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="api_endpoint_discover")
    endpoints = re.findall(r"\[(\d+)\]\s+(\S+)\s+\((\d+)\s+bytes\)", api_text)
    for status, path, size in endpoints[:15]:
        url_id = kg.add_entity("url", f"https://{domain}{path}", {"status_code": int(status)}, discovered_by="api_endpoint_discover")
        kg.add_relationship(domain_id, url_id, "links_to")
    return {"domain_id": domain_id, "endpoints_found": len(endpoints)}


def extract_from_vuln_lookup(kg: OSINTKnowledgeGraph, vuln_text: str, software: str) -> dict:
    """Parse vulnerability lookup results and add CVE entities."""
    tech_id = kg.add_entity("technology", software, discovered_by="vulnerability_lookup")
    cves = re.findall(r"(CVE-\d{4}-\d+)\s+\(CVSS:\s*([\d.]+)\s*-\s*(\w+)\)", vuln_text)
    for cve_id_str, cvss, severity in cves[:10]:
        cve_ent = kg.add_entity("cve", cve_id_str, {"cvss": float(cvss), "severity": severity, "software": software}, discovered_by="vulnerability_lookup")
        kg.add_relationship(tech_id, cve_ent, "vulnerable_to")
    return {"tech_id": tech_id, "cves_found": len(cves)}


def extract_from_reddit(kg: OSINTKnowledgeGraph, reddit_text: str, username: str) -> dict:
    """Parse Reddit lookup results and add person entity with Reddit props."""
    person_id = kg.add_entity("person", username, discovered_by="reddit_lookup")
    props = {"reddit_username": username}
    karma_match = re.search(r"Link Karma:\s*(\d+)", reddit_text)
    if karma_match:
        props["reddit_link_karma"] = int(karma_match.group(1))
    kg.graph.nodes[person_id].setdefault("properties", {}).update(props)
    kg.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(kg.graph.nodes[person_id]["properties"]), person_id))
    kg.conn.commit()
    return {"person_id": person_id}


def extract_from_subdomain_takeover(kg: OSINTKnowledgeGraph, takeover_text: str, domain: str) -> dict:
    """Parse subdomain takeover check results."""
    domain_id = kg.add_entity("domain", domain, discovered_by="subdomain_takeover_check")
    vulns = re.findall(r"\[VULNERABLE\]\s+(\S+)\s+->\s+(\S+)\s+\((\w+)\)", takeover_text)
    for sub, cname, service in vulns[:10]:
        vuln_id = kg.add_entity("technology", f"takeover:{sub}", {"type": "subdomain_takeover", "service": service}, discovered_by="subdomain_takeover_check")
        kg.add_relationship(domain_id, vuln_id, "vulnerable_to")
    return {"domain_id": domain_id, "vulns_found": len(vulns)}


def extract_from_cert_monitor(kg: OSINTKnowledgeGraph, cert_text: str, domain: str) -> dict:
    """Parse certificate monitor results and add certificate entities."""
    domain_id = kg.add_entity("domain", domain, discovered_by="certificate_monitor")
    certs = re.findall(r"\[(\d{4}-\d{2}-\d{2})\]\s+(\S+)\s+\(issuer:\s*(.+?)\)", cert_text)
    for date, name, issuer in certs[:10]:
        cert_id = kg.add_entity("certificate", f"cert:{name}", {"name": name, "issuer": issuer.strip(), "not_before": date}, discovered_by="certificate_monitor")
        kg.add_relationship(domain_id, cert_id, "cert_for")
    return {"domain_id": domain_id, "certs_found": len(certs)}


# ═══════════════════════════════════════════════════════════════════════════
# Master extraction dispatch
# ═══════════════════════════════════════════════════════════════════════════

def extract_entities(
    kg: OSINTKnowledgeGraph, phase_name: str, tool_output: str, query: str,
) -> int:
    """Best-effort entity extraction from any tool output. Returns count of new entities."""
    if not kg or not tool_output:
        return 0

    before = kg.graph.number_of_nodes()
    out = tool_output.lower()

    # extract domain from query
    dm = re.search(r"(?:for|on|of|to)\s+([a-zA-Z0-9][\w.-]+\.[a-zA-Z]{2,})", query)
    domain = dm.group(1) if dm else None
    im = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", query)
    ip = im.group(1) if im else None

    try:
        if "domain_name" in out or "registrar" in out:
            extract_from_whois(kg, tool_output, domain or "unknown.com")
        if "ip_addresses" in out or re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", tool_output):
            extract_from_dns(kg, tool_output, domain or "unknown.com")
        if "open ports" in out or "organization:" in out:
            extract_from_shodan(kg, tool_output, ip or "0.0.0.0")
        if "country:" in out and "isp:" in out:
            extract_from_geolocation(kg, tool_output, ip or "0.0.0.0")
        if "/tcp" in out and "open" in out:
            extract_from_nmap(kg, tool_output, domain or ip or "unknown")
        if "total certificates found" in out:
            extract_from_crtsh(kg, tool_output, domain or "unknown.com")
        if "subdomains discovered" in out:
            extract_from_subdomain_enum(kg, tool_output, domain or "unknown.com")
        if "total snapshots" in out:
            extract_from_wayback(kg, tool_output, domain or "unknown.com")
        if "github dork" in out or "github code results" in out:
            extract_from_github_dork(kg, tool_output, query)
        if "primary hostname:" in out:
            extract_from_reverse_dns(kg, tool_output, ip or "0.0.0.0")
        if "dns records for" in out:
            extract_from_dns_records(kg, tool_output, domain or "unknown.com")
        if "bgp" in out.lower() or "asn" in out.lower():
            extract_from_bgp(kg, tool_output, domain or ip or "unknown")
        if "technologies detected:" in out or "server:" in out.lower():
            extract_from_html_meta(kg, tool_output, domain or "unknown.com")
        if "threatfox" in out or "malware:" in out:
            extract_from_threatfox(kg, tool_output, domain or ip or "unknown")
        # Person OSINT
        if "linkedin.com/in" in out or "linkedin profile" in out:
            extract_from_linkedin(kg, tool_output, query.replace('"', '').strip())
        if "arxiv" in out or "scholar" in out or "ieee" in out:
            extract_from_academic(kg, tool_output, query.replace('"', '').strip())
        if "instagram" in out and ("followers" in out or "posts" in out):
            extract_from_instagram(kg, tool_output, query.replace('"', '').strip())
        if "facebook" in out and ("profile" in out or "og:" in out):
            extract_from_facebook(kg, tool_output, query.replace('"', '').strip())
        if "person profile builder" in out or "osint_sources" in out:
            extract_from_person_builder(kg, tool_output, query.replace('"', '').strip())
        # New extractors
        if "breach" in out or "breaches" in out:
            extract_from_hibp(kg, tool_output, query.replace('"', '').strip())
        if "exif" in out and ("camera" in out or "gps" in out.lower()):
            extract_from_exif(kg, tool_output, query)
        if ".pdf" in out or ".docx" in out or ".pptx" in out:
            extract_from_documents(kg, tool_output, query)
        if "urlscan" in out and "ip:" in out:
            extract_from_urlscan(kg, tool_output, query)
        if "screenshot captured" in out:
            extract_from_screenshot(kg, tool_output, query)
        if "hop" in out and re.search(r"\d+\s+\d+\.\d+\.\d+\.\d+", tool_output):
            extract_from_traceroute(kg, tool_output, query.replace('"', '').strip())
        if "redirect chain" in out or "redirects to" in out:
            extract_from_redirect_chain(kg, tool_output, query)
        if "infrastructure fingerprint" in out or ("cdn:" in out and "waf:" in out):
            extract_from_infra_fingerprint(kg, tool_output, domain or "unknown.com")
        # Batch 1-4 extractors
        if "username enumeration" in out or "[found]" in out:
            extract_from_username_enum(kg, tool_output, query.replace('"', '').strip())
        if "email security check" in out or "security grade:" in out:
            extract_from_email_security(kg, tool_output, domain or "unknown.com")
        if "source code leak" in out or "leaked" in out:
            extract_from_source_leak(kg, tool_output, domain or "unknown.com")
        if "phone number analysis" in out or "e.164:" in out:
            extract_from_phone_lookup(kg, tool_output, query.replace('"', '').strip())
        if "crypto wallet trace" in out or "chain:" in out.lower():
            extract_from_crypto_trace(kg, tool_output, query.replace('"', '').strip())
        if "cloud storage discovery" in out or "aws s3" in out.lower():
            extract_from_cloud_discover(kg, tool_output, domain or "unknown.com")
        if "api endpoint discovery" in out or re.search(r"\[\d{3}\]\s+/", tool_output):
            extract_from_api_discover(kg, tool_output, domain or "unknown.com")
        if "vulnerability lookup" in out or "cve-" in out.lower():
            extract_from_vuln_lookup(kg, tool_output, query.replace('"', '').strip())
        if "reddit profile" in out or "link karma" in out:
            extract_from_reddit(kg, tool_output, query.replace('"', '').strip())
        if "subdomain takeover" in out or "[vulnerable]" in out:
            extract_from_subdomain_takeover(kg, tool_output, domain or "unknown.com")
        if "certificate transparency" in out or "unique certificates" in out:
            extract_from_cert_monitor(kg, tool_output, domain or "unknown.com")

        # generic email extraction
        emails = re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", tool_output)
        if emails:
            extract_from_emails(kg, list(set(emails)), domain or "unknown.com")
    except Exception:
        pass

    return kg.graph.number_of_nodes() - before
