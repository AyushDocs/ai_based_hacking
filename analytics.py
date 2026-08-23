"""Graph analytics: PageRank, attack paths, communities, risk scoring, confidence."""

from __future__ import annotations

import logging
from collections import defaultdict

import networkx as nx
import numpy as np

from knowledge_graph import OSINTKnowledgeGraph

logger = logging.getLogger(__name__)


# 1. PAGERANK & CENTRALITY

def pagerank(kg: OSINTKnowledgeGraph, alpha: float = 0.85) -> list[dict]:
    if kg.graph.number_of_nodes() == 0:
        return []
    pr = nx.pagerank(kg.graph, alpha=alpha)
    ranked = sorted(pr.items(), key=lambda x: x[1], reverse=True)
    results = []
    for eid, score in ranked:
        ent = kg.get_entity(eid)
        if ent:
            results.append({"id": eid, "name": ent["name"], "entity_type": ent["entity_type"], "score": round(score, 6)})
    return results


def betweenness_centrality(kg: OSINTKnowledgeGraph) -> list[dict]:
    if kg.graph.number_of_nodes() < 3:
        return []
    bw = nx.betweenness_centrality(kg.graph)
    ranked = sorted(bw.items(), key=lambda x: x[1], reverse=True)
    results = []
    for eid, score in ranked:
        if score > 0:
            ent = kg.get_entity(eid)
            if ent:
                results.append({"id": eid, "name": ent["name"], "entity_type": ent["entity_type"], "centrality": round(score, 6)})
    return results


def degree_analysis(kg: OSINTKnowledgeGraph) -> dict:
    in_deg: dict[str, list] = defaultdict(list)
    out_deg: dict[str, list] = defaultdict(list)
    for eid in kg.graph.nodes():
        ent = kg.get_entity(eid)
        if not ent:
            continue
        etype = ent["entity_type"]
        in_deg[etype].append(kg.graph.in_degree(eid))
        out_deg[etype].append(kg.graph.out_degree(eid))
    return {
        "in_degree": {k: {"avg": round(float(np.mean(v)), 2), "max": max(v)} for k, v in in_deg.items() if v},
        "out_degree": {k: {"avg": round(float(np.mean(v)), 2), "max": max(v)} for k, v in out_deg.items() if v},
    }


# 2. ATTACK PATH ANALYSIS

def find_attack_paths(
    kg: OSINTKnowledgeGraph,
    source_type: str = "ip",
    target_type: str = "technology",
    max_depth: int = 5,
) -> list[list[dict]]:
    sources = [n for n, d in kg.graph.nodes(data=True) if d.get("entity_type") == source_type]
    targets = [n for n, d in kg.graph.nodes(data=True) if d.get("entity_type") == target_type]
    all_paths = []
    for src in sources:
        for tgt in targets:
            if src == tgt:
                continue
            try:
                paths = list(nx.all_simple_paths(kg.graph, src, tgt, cutoff=max_depth))
                for path in paths:
                    path_entities = []
                    for i, nid in enumerate(path):
                        ent = kg.get_entity(nid)
                        if ent:
                            if i < len(path) - 1:
                                ed = kg.graph.edges[nid, path[i + 1]]
                                ent["traverse_via"] = ed.get("rel_type")
                            path_entities.append(ent)
                    all_paths.append(path_entities)
            except (nx.NodeNotFound, nx.NetworkXError):
                continue
    all_paths.sort(key=lambda p: len(p))
    return all_paths


def shortest_attack_path(
    kg: OSINTKnowledgeGraph,
    source_type: str = "ip",
    target_type: str = "technology",
) -> list[dict] | None:
    paths = find_attack_paths(kg, source_type, target_type, max_depth=6)
    return paths[0] if paths else None


def exposed_services(kg: OSINTKnowledgeGraph) -> list[dict]:
    results = []
    for u, v, data in kg.graph.edges(data=True):
        if data.get("rel_type") == "uses_tech":
            src = kg.get_entity(u)
            tgt = kg.get_entity(v)
            if src and tgt and src["entity_type"] == "ip":
                results.append({
                    "ip": src["name"],
                    "service": tgt["name"],
                    "properties": tgt.get("properties", {}),
                })
    return results


# 3. COMMUNITY DETECTION

def detect_communities(kg: OSINTKnowledgeGraph) -> list[dict]:
    if kg.graph.number_of_nodes() < 3:
        return []
    undirected = kg.graph.to_undirected()
    from networkx.algorithms.community import greedy_modularity_communities
    comms = greedy_modularity_communities(undirected)
    results = []
    for i, comm in enumerate(comms):
        types: dict[str, int] = defaultdict(int)
        names = []
        for nid in comm:
            ent = kg.get_entity(nid)
            if ent:
                types[ent["entity_type"]] += 1
                names.append(ent["name"])
        results.append({
            "community_id": i,
            "size": len(comm),
            "entity_types": dict(types),
            "members": names[:20],
        })
    return results


# 4. RISK SCORING

def compute_risk_score(kg: OSINTKnowledgeGraph) -> dict:
    risk_factors = []
    score = 0.0

    cves = [n for n, d in kg.graph.nodes(data=True) if d.get("entity_type") == "cve"]
    cve_score = min(1.0, len(cves) * 0.15)
    score += cve_score
    if cves:
        risk_factors.append(f"{len(cves)} CVEs discovered (+{cve_score:.2f})")

    exposed = exposed_services(kg)
    svc_score = min(1.0, len(exposed) * 0.1)
    score += svc_score
    if exposed:
        risk_factors.append(f"{len(exposed)} exposed services (+{svc_score:.2f})")

    malware_count = sum(1 for _, d in kg.graph.nodes(data=True)
                        if "malware" in d.get("name", "").lower())
    malware_score = min(1.0, malware_count * 0.2)
    score += malware_score
    if malware_count:
        risk_factors.append(f"{malware_count} malware associations (+{malware_score:.2f})")

    leak_edges = sum(1 for _, _, d in kg.graph.edges(data=True) if d.get("rel_type") == "leaked_in")
    leak_score = min(1.0, leak_edges * 0.15)
    score += leak_score
    if leak_edges:
        risk_factors.append(f"{leak_edges} code leak indicators (+{leak_score:.2f})")

    breach_count = sum(1 for _, d in kg.graph.nodes(data=True)
                       if d.get("properties", {}).get("breached"))
    breach_score = min(1.0, breach_count * 0.2)
    score += breach_score
    if breach_count:
        risk_factors.append(f"{breach_count} breach indicators (+{breach_score:.2f})")

    normalized = min(100.0, score * 25)

    if normalized < 20:
        level = "LOW"
    elif normalized < 50:
        level = "MEDIUM"
    elif normalized < 80:
        level = "HIGH"
    else:
        level = "CRITICAL"

    return {
        "risk_score": round(normalized, 1),
        "risk_level": level,
        "risk_factors": risk_factors,
        "entities_analyzed": kg.graph.number_of_nodes(),
        "relationships_analyzed": kg.graph.number_of_edges(),
    }


# 5. CONFIDENCE ANALYSIS

def compute_confidence(kg: OSINTKnowledgeGraph) -> dict:
    if kg.graph.number_of_nodes() == 0:
        return {"overall_confidence": 0.0, "corroborated_entities": 0}

    confidences = []
    corroborated = 0
    low_confidence = []

    for eid, d in kg.graph.nodes(data=True):
        conf = d.get("confidence", 0.5)
        confidences.append(conf)
        if conf >= 0.7:
            corroborated += 1
        if conf < 0.3:
            ent = kg.get_entity(eid)
            if ent:
                low_confidence.append(ent["name"])

    overall = float(np.mean(confidences)) if confidences else 0.0

    return {
        "overall_confidence": round(overall, 3),
        "total_entities": len(confidences),
        "corroborated_entities": corroborated,
        "low_confidence_entities": low_confidence[:10],
        "confidence_distribution": {
            "high (>0.7)": sum(1 for c in confidences if c > 0.7),
            "medium (0.3-0.7)": sum(1 for c in confidences if 0.3 <= c <= 0.7),
            "low (<0.3)": sum(1 for c in confidences if c < 0.3),
        },
    }


# 6. HYPOTHESIS GENERATION

def generate_hypotheses(kg: OSINTKnowledgeGraph) -> list[str]:
    hypotheses = []
    exposed = exposed_services(kg)
    if exposed:
        svc_names = ", ".join(s["service"].split(" (")[0] for s in exposed[:5])
        hypotheses.append(f"Target has {len(exposed)} exposed services - potential attack surface includes {svc_names}")
    cves = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "cve"]
    if cves:
        hypotheses.append(f"Known vulnerabilities found: {', '.join(cves[:5])} - patch status unknown")
    subs = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "subdomain"]
    if len(subs) > 5:
        hypotheses.append(f"Large subdomain footprint ({len(subs)} subdomains) - may have forgotten/staging environments")
    orgs = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "organization"]
    if orgs:
        hypotheses.append(f"Associated organizations: {', '.join(orgs[:3])} - potential supply chain vectors")
    techs = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "technology"]
    if techs:
        hypotheses.append(f"Technology stack detected: {', '.join(techs[:5])} - known CVEs should be checked")
    emails = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "email"]
    if emails:
        hypotheses.append(f"{len(emails)} email addresses found - social engineering/phishing risk")
    domains = [d.get("name") for _, d in kg.graph.nodes(data=True) if d.get("entity_type") == "domain"]
    if len(domains) > 3:
        hypotheses.append(f"Multiple domains detected ({len(domains)}) - check for shared infrastructure")
    return hypotheses


# 7. DATA QUALITY ASSESSMENT

def assess_data_quality(kg: OSINTKnowledgeGraph) -> dict:
    if kg.graph.number_of_nodes() == 0:
        return {"quality_score": 0.0, "issues": ["No data collected"]}
    issues = []
    total = kg.graph.number_of_nodes()
    orphan_count = sum(1 for eid in kg.graph.nodes() if kg.graph.degree(eid) == 0)
    if orphan_count > 0:
        issues.append(f"{orphan_count} orphan entities (no relationships)")
    low_conf = sum(1 for _, d in kg.graph.nodes(data=True) if d.get("confidence", 0.5) < 0.3)
    if low_conf > 0:
        issues.append(f"{low_conf} entities with low confidence (<0.3)")
    type_counts: dict[str, int] = defaultdict(int)
    for _, d in kg.graph.nodes(data=True):
        type_counts[d.get("entity_type", "?")] += 1
    diversity = len(type_counts)
    edge_count = kg.graph.number_of_edges()
    avg_degree = (2 * edge_count / total) if total > 0 else 0
    quality = min(1.0, (diversity * 0.1) + (min(avg_degree, 5) * 0.1) + (1.0 - orphan_count / max(total, 1)) * 0.5 + (1.0 - low_conf / max(total, 1)) * 0.3)
    return {
        "quality_score": round(quality, 3),
        "total_entities": total,
        "total_relationships": edge_count,
        "entity_type_diversity": diversity,
        "entity_type_counts": dict(type_counts),
        "avg_degree": round(avg_degree, 2),
        "orphan_entities": orphan_count,
        "issues": issues,
    }


# 8. COMPREHENSIVE GRAPH ANALYSIS

def full_analysis(kg: OSINTKnowledgeGraph) -> dict:
    return {
        "pagerank_top5": pagerank(kg)[:5],
        "betweenness_top5": betweenness_centrality(kg)[:5],
        "degree_analysis": degree_analysis(kg),
        "attack_paths": len(find_attack_paths(kg)),
        "shortest_attack_path": shortest_attack_path(kg),
        "exposed_services": exposed_services(kg),
        "communities": detect_communities(kg),
        "risk": compute_risk_score(kg),
        "confidence": compute_confidence(kg),
        "hypotheses": generate_hypotheses(kg),
        "data_quality": assess_data_quality(kg),
        "graph_summary": kg.get_graph_summary(),
    }
