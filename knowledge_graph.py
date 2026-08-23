"""Graph-based OSINT knowledge store with real embeddings, BFS, snapshots."""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import uuid
from collections import defaultdict, deque, Counter
from datetime import datetime, timezone
from enum import Enum
from typing import Any

import networkx as nx
import numpy as np

logger = logging.getLogger(__name__)

# Sentence-transformers for real semantic embeddings
_st_model = None

def _get_st_model():
    global _st_model
    if _st_model is None:
        from sentence_transformers import SentenceTransformer
        _st_model = SentenceTransformer("all-MiniLM-L6-v2")
    return _st_model


# ---------------------------------------------------------------------------
# Entity & Relationship Types
# ---------------------------------------------------------------------------

class EntityType(str, Enum):
    PERSON = "person"
    WEBSITE = "website"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    EMAIL = "email"
    ORGANIZATION = "organization"
    TECHNOLOGY = "technology"
    CVE = "cve"
    CERTIFICATE = "certificate"
    ASN = "asn"
    SCREENSHOT = "screenshot"
    CRYPTO_WALLET = "crypto_wallet"
    CLOUD_STORAGE = "cloud_storage"
    USERNAME_PROFILE = "username_profile"
    URL = "url"


class RelType(str, Enum):
    OWNS = "owns"
    WORKS_AT = "works_at"
    HOSTS = "hosts"
    RESOLVES_TO = "resolves_to"
    EMAILS_FROM = "emails_from"
    LINKS_TO = "links_to"
    USES_TECH = "uses_tech"
    ASSOCIATED_WITH = "associated_with"
    REGISTRANT_OF = "registrant_of"
    SUBDOMAIN_OF = "subdomain_of"
    SIMILAR_TO = "similar_to"
    EXPOSES_VULN = "exposes_vulnerability"
    REDIRECTS_TO = "redirects_to"
    PART_OF_CDN = "part_of_cdn"
    ANNOUNCES = "announces"
    CERT_FOR = "certificate_for"
    SERVED_BY = "served_by"
    ARCHIVED_AT = "archived_at"
    LEAKED_IN = "leaked_in"
    CORROBORATED_BY = "corroborated_by"
    HAS_ACCOUNT_ON = "has_account_on"
    REGISTERED_TO = "registered_to"
    EXPOSES_SECRET = "exposes_secret"
    VULNERABLE_TO = "vulnerable_to"


# ---------------------------------------------------------------------------
# Knowledge Graph
# ---------------------------------------------------------------------------

class OSINTKnowledgeGraph:
    """Hybrid graph + vector knowledge store for OSINT data.

    Uses NetworkX for graph structure, numpy for vector similarity,
    and SQLite for persistence.
    """

    EMBED_DIM = 384  # all-MiniLM-L6-v2 produces 384-dim vectors

    def __init__(self, db_path: str = "osint_knowledge.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()
        self.graph = nx.DiGraph()
        self._load_graph_from_db()
        self._embeddings: dict[str, np.ndarray] = {}
        self._load_embeddings_from_db()
        self._snapshots: list[dict] = []

    # ── schema ───────────────────────────────────────────────────────────

    def _init_schema(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS entities (
                id              TEXT PRIMARY KEY,
                entity_type     TEXT NOT NULL,
                name            TEXT NOT NULL,
                properties      TEXT DEFAULT '{}',
                embedding       BLOB,
                confidence      REAL DEFAULT 0.5,
                discovered_at   TEXT NOT NULL,
                last_seen_at    TEXT NOT NULL,
                discovered_by   TEXT DEFAULT '',
                created_at      TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ent_type ON entities(entity_type);
            CREATE INDEX IF NOT EXISTS idx_ent_name ON entities(name);

            CREATE TABLE IF NOT EXISTS relationships (
                id          TEXT PRIMARY KEY,
                source_id   TEXT NOT NULL,
                target_id   TEXT NOT NULL,
                rel_type    TEXT NOT NULL,
                properties  TEXT DEFAULT '{}',
                weight      REAL DEFAULT 1.0,
                created_at  TEXT NOT NULL,
                FOREIGN KEY (source_id) REFERENCES entities(id),
                FOREIGN KEY (target_id) REFERENCES entities(id)
            );
            CREATE INDEX IF NOT EXISTS idx_rel_src ON relationships(source_id);
            CREATE INDEX IF NOT EXISTS idx_rel_tgt ON relationships(target_id);

            CREATE TABLE IF NOT EXISTS snapshots (
                id          TEXT PRIMARY KEY,
                name        TEXT NOT NULL,
                graph_data  TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );
        """)
        self.conn.commit()

    def _load_graph_from_db(self):
        for r in self.conn.execute(
            "SELECT id, entity_type, name, properties, confidence, "
            "discovered_at, last_seen_at, discovered_by FROM entities"
        ):
            self.graph.add_node(
                r["id"], entity_type=r["entity_type"], name=r["name"],
                properties=json.loads(r["properties"]), confidence=r["confidence"],
                discovered_at=r["discovered_at"], last_seen_at=r["last_seen_at"],
                discovered_by=r["discovered_by"],
            )
        for r in self.conn.execute(
            "SELECT id, source_id, target_id, rel_type, properties, weight FROM relationships"
        ):
            self.graph.add_edge(
                r["source_id"], r["target_id"], rel_id=r["id"],
                rel_type=r["rel_type"], properties=json.loads(r["properties"]),
                weight=r["weight"],
            )

    def _load_embeddings_from_db(self):
        for r in self.conn.execute(
            "SELECT id, embedding FROM entities WHERE embedding IS NOT NULL"
        ):
            if r["embedding"]:
                self._embeddings[r["id"]] = np.frombuffer(r["embedding"], dtype=np.float32)

    # ── embedding ────────────────────────────────────────────────────────

    def _embed(self, text: str) -> np.ndarray:
        """Real embedding via sentence-transformers (all-MiniLM-L6-v2).
        
        Falls back to deterministic pseudo-embedding if model unavailable.
        """
        try:
            model = _get_st_model()
            vec = model.encode(text, normalize_embeddings=True).astype(np.float32)
            return vec
        except Exception:
            # fallback: deterministic pseudo-embedding
            rng = np.random.RandomState(abs(hash(text)) % (2**31))
            vec = rng.randn(self.EMBED_DIM).astype(np.float32)
            vec /= np.linalg.norm(vec) + 1e-9
            return vec

    def _similarity(self, a: np.ndarray, b: np.ndarray) -> float:
        return float(np.dot(a, b))

    # ════════════════════════════════════════════════════════════════════════
    # 3.  CRUD
    # ════════════════════════════════════════════════════════════════════════

    def add_entity(
        self,
        entity_type: str,
        name: str,
        properties: dict | None = None,
        entity_id: str | None = None,
        confidence: float = 0.5,
        discovered_by: str = "",
    ) -> str:
        now = datetime.now(timezone.utc).isoformat()
        existing = self._find_exact_entity(entity_type, name)
        if existing:
            eid = existing["id"]
            new_conf = min(1.0, existing["confidence"] + 0.1)
            merged = {**existing["properties"], **(properties or {})}
            self.conn.execute(
                "UPDATE entities SET last_seen_at=?, confidence=?, properties=? WHERE id=?",
                (now, new_conf, json.dumps(merged), eid),
            )
            self.conn.commit()
            self.graph.nodes[eid].update(
                last_seen_at=now, confidence=new_conf, properties=merged
            )
            return eid

        eid = entity_id or str(uuid.uuid4())
        props = properties or {}
        emb = self._embed(f"{entity_type}: {name} {json.dumps(props)}")
        self.conn.execute(
            "INSERT INTO entities (id,entity_type,name,properties,embedding,"
            "confidence,discovered_at,last_seen_at,discovered_by,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (eid, entity_type, name, json.dumps(props), emb.tobytes(),
             confidence, now, now, discovered_by, now),
        )
        self.conn.commit()
        self.graph.add_node(
            eid, entity_type=entity_type, name=name, properties=props,
            confidence=confidence, discovered_at=now, last_seen_at=now,
            discovered_by=discovered_by,
        )
        self._embeddings[eid] = emb
        return eid

    def _find_exact_entity(self, entity_type: str, name: str) -> dict | None:
        r = self.conn.execute(
            "SELECT id,entity_type,name,properties,confidence FROM entities "
            "WHERE entity_type=? AND name=?",
            (entity_type, name),
        ).fetchone()
        if not r:
            return None
        return dict(r, properties=json.loads(r["properties"]))

    def add_relationship(
        self, source_id: str, target_id: str, rel_type: str,
        properties: dict | None = None, weight: float = 1.0,
    ) -> str:
        now = datetime.now(timezone.utc).isoformat()
        props = properties or {}
        existing = self.conn.execute(
            "SELECT id,weight FROM relationships "
            "WHERE source_id=? AND target_id=? AND rel_type=?",
            (source_id, target_id, rel_type),
        ).fetchone()
        if existing:
            new_w = min(5.0, existing["weight"] + 0.5)
            self.conn.execute(
                "UPDATE relationships SET weight=? WHERE id=?",
                (new_w, existing["id"]),
            )
            self.conn.commit()
            if source_id in self.graph and target_id in self.graph:
                self.graph.edges[source_id, target_id]["weight"] = new_w
            return existing["id"]

        rid = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO relationships (id,source_id,target_id,rel_type,"
            "properties,weight,created_at) VALUES (?,?,?,?,?,?,?)",
            (rid, source_id, target_id, rel_type, json.dumps(props), weight, now),
        )
        self.conn.commit()
        self.graph.add_edge(
            source_id, target_id, rel_id=rid, rel_type=rel_type,
            properties=props, weight=weight,
        )
        return rid

    def find_entity(self, name: str, entity_type: str | None = None) -> list[dict]:
        if entity_type:
            cur = self.conn.execute(
                "SELECT id,entity_type,name,properties,confidence,"
                "discovered_at,discovered_by FROM entities "
                "WHERE name LIKE ? AND entity_type=?",
                (f"%{name}%", entity_type),
            )
        else:
            cur = self.conn.execute(
                "SELECT id,entity_type,name,properties,confidence,"
                "discovered_at,discovered_by FROM entities WHERE name LIKE ?",
                (f"%{name}%",),
            )
        return [
            dict(r, properties=json.loads(r["properties"]))
            for r in cur.fetchall()
        ]

    def get_entity(self, eid: str) -> dict | None:
        r = self.conn.execute(
            "SELECT id,entity_type,name,properties,confidence,"
            "discovered_at,discovered_by FROM entities WHERE id=?",
            (eid,),
        ).fetchone()
        if not r:
            return None
        return dict(r, properties=json.loads(r["properties"]))

    def get_neighbors(self, eid: str, rel_type: str | None = None) -> list[dict]:
        neighbors = []
        for _, tgt, data in self.graph.out_edges(eid, data=True):
            if rel_type and data.get("rel_type") != rel_type:
                continue
            ent = self.get_entity(tgt)
            if ent:
                ent["direction"] = "outgoing"
                ent["relationship"] = data.get("rel_type")
                neighbors.append(ent)
        for src, _, data in self.graph.in_edges(eid, data=True):
            if rel_type and data.get("rel_type") != rel_type:
                continue
            ent = self.get_entity(src)
            if ent:
                ent["direction"] = "incoming"
                ent["relationship"] = data.get("rel_type")
                neighbors.append(ent)
        return neighbors

    # ════════════════════════════════════════════════════════════════════════
    # 4.  BFS & TRAVERSAL
    # ════════════════════════════════════════════════════════════════════════

    def bfs(
        self, start_id: str, max_depth: int = 3,
        rel_type_filter: str | None = None,
    ) -> list[dict]:
        if start_id not in self.graph:
            return []
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start_id, 0)])
        result = []
        while queue:
            node, depth = queue.popleft()
            if node in visited or depth > max_depth:
                continue
            visited.add(node)
            ent = self.get_entity(node)
            if ent:
                ent["depth"] = depth
                result.append(ent)
            if depth < max_depth:
                for nb in self.graph.neighbors(node):
                    ed = self.graph.edges[node, nb]
                    if rel_type_filter and ed.get("rel_type") != rel_type_filter:
                        continue
                    if nb not in visited:
                        queue.append((nb, depth + 1))
        return result

    def shortest_path(self, src: str, tgt: str) -> list[dict] | None:
        try:
            path = nx.shortest_path(self.graph, src, tgt)
            result = []
            for i, nid in enumerate(path):
                ent = self.get_entity(nid)
                if ent and i < len(path) - 1:
                    ent["traverse_via"] = self.graph.edges[nid, path[i + 1]].get("rel_type")
                if ent:
                    result.append(ent)
            return result
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def find_all_paths(self, src: str, tgt: str, max_depth: int = 4) -> list[list[dict]]:
        try:
            paths = list(nx.all_simple_paths(self.graph, src, tgt, cutoff=max_depth))
            result = []
            for path in paths:
                items = []
                for i, nid in enumerate(path):
                    ent = self.get_entity(nid)
                    if ent and i < len(path) - 1:
                        ent["traverse_via"] = self.graph.edges[nid, path[i + 1]].get("rel_type")
                    if ent:
                        items.append(ent)
                result.append(items)
            return result
        except nx.NodeNotFound:
            return []

    def communities(self) -> list[list[str]]:
        undirected = self.graph.to_undirected()
        from networkx.algorithms.community import greedy_modularity_communities
        return [list(c) for c in greedy_modularity_communities(undirected)]

    # ════════════════════════════════════════════════════════════════════════
    # 4b.  CORROBORATION + PERSON PROFILE MERGING
    # ════════════════════════════════════════════════════════════════════════

    def corroborate_entities(self, min_sources: int = 2) -> list[dict]:
        """Link entities that share the same label/type (found by multiple tools).
        Adds 'corroborated_by' edges and sets confidence boost on properties."""
        results = []
        seen = set()
        type_map = defaultdict(list)
        for eid, data in self.graph.nodes(data=True):
            key = (data.get("type", ""), eid.split(":")[1] if ":" in eid else eid)
            if key not in seen:
                type_map[key].append((eid, data))
                seen.add(key)

        for key, entities in type_map.items():
            if len(entities) < 2:
                continue
            sources = set()
            for eid, data in entities:
                src = data.get("discovered_by", "unknown")
                sources.add(src)
            if len(sources) >= min_sources:
                ids = [eid for eid, _ in entities]
                # Connect all entity pairs with corroboration edge
                for i in range(len(ids)):
                    for j in range(i + 1, len(ids)):
                        if not self.graph.has_edge(ids[i], ids[j]):
                            self.add_relationship(ids[i], ids[j], "corroborated_by", {
                                "shared_sources": list(sources),
                                "source_count": len(sources),
                            })
                # Boost confidence
                for eid, data in entities:
                    props = data.get("properties", {})
                    props["confidence_boost"] = props.get("confidence_boost", 0) + (len(sources) - 1) * 0.1
                    self.graph.nodes[eid]["properties"] = props
                    self.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(props), eid))
                results.append({"entity_key": key, "entities": ids, "sources": list(sources)})
        self.conn.commit()
        return results

    def merge_person_profiles(self) -> list[dict]:
        """Merge person entities with same or similar names into composite profiles."""
        persons = [(eid, data) for eid, data in self.graph.nodes(data=True) if data.get("type") == "person"]
        if not persons:
            return []

        # Group by normalized name
        name_groups = defaultdict(list)
        for eid, data in persons:
            name = data.get("label", "").lower().strip()
            name = re.sub(r"[^a-z0-9 ]", "", name)
            name_groups[name].append((eid, data))

        merged = []
        for name, group in name_groups.items():
            if len(group) < 2:
                continue

            # Pick the first as the canonical entity
            canonical_id, canonical_data = group[0]
            all_sources = set()
            all_properties = {}

            for eid, data in group:
                src = data.get("discovered_by", "")
                if src:
                    all_sources.add(src)
                props = data.get("properties", {})
                all_properties.update(props)

            # Update canonical entity
            self.graph.nodes[canonical_id].setdefault("properties", {}).update({
                "merged_from": [eid for eid, _ in group[1:]],
                "sources": list(all_sources),
                "composite": True,
            })
            props = self.graph.nodes[canonical_id]["properties"]
            self.conn.execute("UPDATE entities SET properties=? WHERE id=?", (json.dumps(props), canonical_id))

            # Redirect edges from non-canonical to canonical
            for eid, _ in group[1:]:
                for _, tgt, edata in list(self.graph.in_edges(eid, data=True)):
                    if tgt != canonical_id:
                        self.add_relationship(tgt, canonical_id, edata.get("rel_type", "associated_with"), edata.get("properties", {}))
                for src, _, edata in list(self.graph.out_edges(eid, data=True)):
                    if src != canonical_id:
                        self.add_relationship(canonical_id, src, edata.get("rel_type", "associated_with"), edata.get("properties", {}))
                self.graph.remove_node(eid)
                self.conn.execute("DELETE FROM entities WHERE id=?", (eid,))
                self.conn.execute("DELETE FROM relationships WHERE source_id=? OR target_id=?", (eid, eid))

            merged.append({"canonical_id": canonical_id, "merged_count": len(group), "sources": list(all_sources)})

        self.conn.commit()
        return merged

    def get_entity_importance(self) -> dict[str, float]:
        """Rank entities by importance (degree + betweenness + source count)."""
        if self.graph.number_of_nodes() == 0:
            return {}
        undirected = self.graph.to_undirected()
        bc = nx.betweenness_centrality(undirected)
        importance = {}
        for eid, data in self.graph.nodes(data=True):
            degree = undirected.degree(eid)
            src_count = len(data.get("properties", {}).get("sources", []))
            importance[eid] = degree * 0.4 + bc.get(eid, 0) * 0.3 + src_count * 0.3
        return dict(sorted(importance.items(), key=lambda x: -x[1]))

    # ════════════════════════════════════════════════════════════════════════
    # 5.  VECTOR / SEMANTIC SEARCH
    # ════════════════════════════════════════════════════════════════════════

    def semantic_search(
        self, query: str, entity_type: str | None = None, top_k: int = 10,
    ) -> list[dict]:
        qe = self._embed(query)
        scores = []
        for eid, emb in self._embeddings.items():
            if entity_type:
                ent = self.get_entity(eid)
                if ent and ent["entity_type"] != entity_type:
                    continue
            scores.append((eid, self._similarity(qe, emb)))
        scores.sort(key=lambda x: x[1], reverse=True)
        results = []
        for eid, score in scores[:top_k]:
            ent = self.get_entity(eid)
            if ent:
                ent["similarity"] = round(score, 4)
                results.append(ent)
        return results

    # ════════════════════════════════════════════════════════════════════════
    # 6.  INSIGHTS
    # ════════════════════════════════════════════════════════════════════════

    def get_insights(self, eid: str) -> dict:
        ent = self.get_entity(eid)
        if not ent:
            return {"error": "entity not found"}
        neighbors = self.get_neighbors(eid)
        by_rel: dict[str, list] = defaultdict(list)
        by_type: dict[str, list] = defaultdict(list)
        for n in neighbors:
            by_rel[n.get("relationship", "?")].append(n)
            by_type[n["entity_type"]].append(n)

        centrality = 0.0
        if len(self.graph) > 1:
            deg = nx.degree_centrality(self.graph)
            centrality = deg.get(eid, 0.0)

        betweenness = {}
        if len(self.graph) > 2:
            bw = nx.betweenness_centrality(self.graph)
            betweenness = {k: round(v, 4) for k, v in sorted(bw.items(), key=lambda x: -x[1])[:5]}

        return {
            "entity": ent,
            "neighbors_count": len(neighbors),
            "by_relationship": {k: len(v) for k, v in by_rel.items()},
            "by_entity_type": {k: len(v) for k, v in by_type.items()},
            "top_relationships": {
                k: [{"name": n["name"], "type": n["entity_type"]} for n in v[:5]]
                for k, v in by_rel.items()
            },
            "centrality": round(centrality, 4),
            "hub_entities": betweenness,
        }

    def get_graph_summary(self) -> dict:
        ec = defaultdict(int)
        for _, d in self.graph.nodes(data=True):
            ec[d.get("entity_type", "?")] += 1
        rc = defaultdict(int)
        for _, _, d in self.graph.edges(data=True):
            rc[d.get("rel_type", "?")] += 1
        return {
            "total_entities": self.graph.number_of_nodes(),
            "total_relationships": self.graph.number_of_edges(),
            "entity_counts": dict(ec),
            "relationship_counts": dict(rc),
            "density": round(nx.density(self.graph), 4) if self.graph.number_of_nodes() > 1 else 0,
        }

    # ════════════════════════════════════════════════════════════════════════
    # 7.  SNAPSHOTS
    # ════════════════════════════════════════════════════════════════════════

    def save_snapshot(self, name: str = "") -> str:
        snap_id = str(uuid.uuid4())
        data = self.to_dict()
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO snapshots (id,name,graph_data,created_at) VALUES (?,?,?,?)",
            (snap_id, name or now, json.dumps(data), now),
        )
        self.conn.commit()
        return snap_id

    def list_snapshots(self) -> list[dict]:
        cur = self.conn.execute("SELECT id,name,created_at FROM snapshots ORDER BY created_at DESC")
        return [dict(r) for r in cur.fetchall()]

    def restore_snapshot(self, snap_id: str):
        r = self.conn.execute("SELECT graph_data FROM snapshots WHERE id=?", (snap_id,)).fetchone()
        if not r:
            raise ValueError(f"Snapshot {snap_id} not found")
        data = json.loads(r["graph_data"])
        # wipe current graph
        self.graph.clear()
        self.conn.execute("DELETE FROM entities")
        self.conn.execute("DELETE FROM relationships")
        self.conn.commit()
        # rebuild
        for n in data["nodes"]:
            eid = n["id"]
            props = n.get("properties", {})
            self.conn.execute(
                "INSERT INTO entities (id,entity_type,name,properties,confidence,"
                "discovered_at,last_seen_at,discovered_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (eid, n["entity_type"], n["name"], json.dumps(props),
                 n.get("confidence", 0.5), n.get("discovered_at", ""),
                 n.get("last_seen_at", ""), n.get("discovered_by", ""),
                 n.get("created_at", "")),
            )
            self.graph.add_node(eid, **{k: v for k, v in n.items() if k != "id"})
        for e in data["edges"]:
            self.conn.execute(
                "INSERT INTO relationships (id,source_id,target_id,rel_type,"
                "properties,weight,created_at) VALUES (?,?,?,?,?,?,?)",
                (e.get("rel_id", str(uuid.uuid4())), e["source"], e["target"],
                 e.get("rel_type", ""), json.dumps(e.get("properties", {})),
                 e.get("weight", 1.0), e.get("created_at", "")),
            )
            self.graph.add_edge(e["source"], e["target"],
                                rel_type=e.get("rel_type"), weight=e.get("weight", 1.0))
        self.conn.commit()
        self._embeddings.clear()
        self._load_embeddings_from_db()

    def diff_snapshots(self, snap_a: str, snap_b: str) -> dict:
        ra = self.conn.execute("SELECT graph_data FROM snapshots WHERE id=?", (snap_a,)).fetchone()
        rb = self.conn.execute("SELECT graph_data FROM snapshots WHERE id=?", (snap_b,)).fetchone()
        if not ra or not rb:
            raise ValueError("Snapshot not found")
        da = json.loads(ra["graph_data"])
        db = json.loads(rb["graph_data"])
        nodes_a = {n["id"] for n in da["nodes"]}
        nodes_b = {n["id"] for n in db["nodes"]}
        edges_a = {(e["source"], e["target"]) for e in da["edges"]}
        edges_b = {(e["source"], e["target"]) for e in db["edges"]}
        return {
            "added_entities": len(nodes_b - nodes_a),
            "removed_entities": len(nodes_a - nodes_b),
            "added_relationships": len(edges_b - edges_a),
            "removed_relationships": len(edges_a - edges_b),
            "new_entity_names": [
                n["name"] for n in db["nodes"] if n["id"] in (nodes_b - nodes_a)
            ],
        }

    # ════════════════════════════════════════════════════════════════════════
    # 7b.  WATCH / MONITOR MODE
    # ════════════════════════════════════════════════════════════════════════

    def create_watch(self, target: str, watch_type: str = "entity") -> dict:
        """Create a watch on an entity or domain. Returns watch ID and config."""
        watch_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        props = json.dumps({"target": target, "watch_type": watch_type, "enabled": True, "last_check": None})
        self.conn.execute(
            "INSERT INTO snapshots (id,name,graph_data,created_at) VALUES (?,?,?,?)",
            (watch_id, f"watch:{target}", props, now),
        )
        self.conn.commit()
        return {"watch_id": watch_id, "target": target, "watch_type": watch_type, "created_at": now}

    def check_watch(self, watch_id: str) -> dict:
        """Check a watch: diff current state vs last snapshot for changes."""
        snap = self.conn.execute("SELECT name,graph_data FROM snapshots WHERE id=?", (watch_id,)).fetchone()
        if not snap:
            return {"error": "Watch not found"}

        config = json.loads(snap["graph_data"])
        target = config.get("target", "")
        watch_type = config.get("watch_type", "entity")

        # Find entities matching target
        if watch_type == "entity":
            matches = [(eid, d) for eid, d in self.graph.nodes(data=True)
                      if target.lower() in d.get("name", "").lower() or target in eid]
        elif watch_type == "domain":
            matches = [(eid, d) for eid, d in self.graph.nodes(data=True)
                      if d.get("type") == "domain" and target in d.get("name", "")]
        else:
            matches = list(self.graph.nodes(data=True))[:100]

        # Compare with previous snapshot state
        prev_check = config.get("last_check")
        changes = {
            "target": target,
            "entities_found": len(matches),
            "entities": [{"id": eid, "name": d.get("name"), "type": d.get("type")} for eid, d in matches[:20]],
            "check_time": datetime.now(timezone.utc).isoformat(),
        }

        # Update watch
        config["last_check"] = changes["check_time"]
        self.conn.execute("UPDATE snapshots SET graph_data=? WHERE id=?", (json.dumps(config), watch_id))
        self.conn.commit()

        return changes

    def list_watches(self) -> list[dict]:
        """List all active watches."""
        cur = self.conn.execute("SELECT id,name,graph_data,created_at FROM snapshots WHERE name LIKE 'watch:%'")
        results = []
        for row in cur.fetchall():
            config = json.loads(row["graph_data"])
            results.append({
                "watch_id": row["id"],
                "target": config.get("target"),
                "watch_type": config.get("watch_type"),
                "enabled": config.get("enabled", True),
                "last_check": config.get("last_check"),
                "created_at": row["created_at"],
            })
        return results

    def delete_watch(self, watch_id: str) -> bool:
        """Delete a watch."""
        self.conn.execute("DELETE FROM snapshots WHERE id=?", (watch_id,))
        self.conn.commit()
        return True

    # ════════════════════════════════════════════════════════════════════════
    # 8.  EXPORT
    # ════════════════════════════════════════════════════════════════════════

    def to_dict(self) -> dict:
        nodes = [{"id": n, **d} for n, d in self.graph.nodes(data=True)]
        edges = [{"source": u, "target": v, **d} for u, v, d in self.graph.edges(data=True)]
        return {"nodes": nodes, "edges": edges}

    def to_graphml(self, path: str = "osint_graph.graphml"):
        nx.write_graphml(self.graph, path)
        return path

    def to_jsonld(self) -> list[dict]:
        graph = []
        for nid, d in self.graph.nodes(data=True):
            node = {"@id": f"urn:uuid:{nid}", "@type": d.get("entity_type", ""), "name": d.get("name", "")}
            node.update(d.get("properties", {}))
            graph.append(node)
        for u, v, d in self.graph.edges(data=True):
            graph.append({
                "@type": d.get("rel_type", ""),
                "@source": f"urn:uuid:{u}",
                "@target": f"urn:uuid:{v}",
            })
        return graph

    def subgraph(self, entity_ids: list[str], depth: int = 1) -> dict:
        sub_nodes: set[str] = set()
        for eid in entity_ids:
            for r in self.bfs(eid, max_depth=depth):
                sub_nodes.add(r["id"])
        sub = self.graph.subgraph(sub_nodes)
        nodes = [{"id": n, **sub.nodes[n]} for n in sub.nodes]
        edges = [{"source": u, "target": v, **sub.edges[u, v]} for u, v in sub.edges]
        return {"nodes": nodes, "edges": edges}

    # ════════════════════════════════════════════════════════════════════════
    # 9.  MULTI-TARGET COMPARISON + VISUALIZATION
    # ════════════════════════════════════════════════════════════════════════

    def compare_targets(self, target_a: str, target_b: str) -> dict:
        """Compare two targets: find shared and unique entities/relationships."""
        def get_target_entities(target: str) -> tuple[set, set]:
            entities = set()
            rels = set()
            for eid, d in self.graph.nodes(data=True):
                if target.lower() in d.get("name", "").lower() or target in eid:
                    entities.add(eid)
            for u, v, d in self.graph.edges(data=True):
                if u in entities or v in entities:
                    rels.add((u, v))
            return entities, rels

        ents_a, rels_a = get_target_entities(target_a)
        ents_b, rels_b = get_target_entities(target_b)

        shared_entities = ents_a & ents_b
        unique_a = ents_a - ents_b
        unique_b = ents_b - ents_a
        shared_rels = rels_a & rels_b

        return {
            "target_a": target_a,
            "target_b": target_b,
            "shared_entities": len(shared_entities),
            "unique_to_a": len(unique_a),
            "unique_to_b": len(unique_b),
            "shared_relationships": len(shared_rels),
            "shared_entity_ids": list(shared_entities)[:20],
            "unique_a_ids": list(unique_a)[:20],
            "unique_b_ids": list(unique_b)[:20],
        }

    def visualize_pyvis(self, output_path: str = "osint_graph.html", height: str = "800px", width: str = "100%") -> str:
        """Generate interactive HTML visualization with pyvis."""
        from pyvis.network import Network

        net = Network(height=height, width=width, bgcolor="#1a1a2e", font_color="white")
        net.set_options(json.dumps({
            "physics": {"enabled": True, "stabilization": {"iterations": 100}},
            "interaction": {"hover": True},
        }))

        type_colors = {
            "domain": "#e94560", "ip": "#0f3460", "person": "#16c79a",
            "email": "#f5a623", "technology": "#9b59b6", "url": "#3498db",
            "screenshot": "#e67e22",
        }

        for eid, d in self.graph.nodes(data=True):
            ntype = d.get("type", "unknown")
            color = type_colors.get(ntype, "#95a5a6")
            size = 15 + min(self.graph.degree(eid) * 2, 20)
            net.add_node(eid, label=d.get("name", eid)[:30], color=color, size=size, title=f"Type: {ntype}\nDiscovered by: {d.get('discovered_by', 'N/A')}")

        for u, v, d in self.graph.edges(data=True):
            net.add_edge(u, v, title=d.get("rel_type", ""), color="#555555")

        net.save_graph(output_path)
        return output_path

    def temporal_analysis(self) -> dict:
        """Analyze when entities were discovered over time."""
        from collections import Counter
        from datetime import datetime

        timeline = []
        for eid, d in self.graph.nodes(data=True):
            discovered = d.get("discovered_at", "")
            if discovered:
                try:
                    dt = datetime.fromisoformat(discovered.replace("Z", "+00:00"))
                    timeline.append({
                        "date": dt.strftime("%Y-%m-%d %H:%M"),
                        "entity": d.get("name", eid)[:40],
                        "type": d.get("type", "unknown"),
                        "tool": d.get("discovered_by", "unknown"),
                    })
                except (ValueError, TypeError):
                    pass

        timeline.sort(key=lambda x: x["date"], reverse=True)

        # Activity by hour
        hour_counts = Counter()
        tool_counts = Counter()
        type_counts = Counter()
        for entry in timeline:
            hour = entry["date"].split(" ")[1].split(":")[0] if " " in entry["date"] else ""
            hour_counts[hour] += 1
            tool_counts[entry["tool"]] += 1
            type_counts[entry["type"]] += 1

        return {
            "total_discoveries": len(timeline),
            "timeline": timeline[:50],
            "activity_by_hour": dict(hour_counts.most_common(24)),
            "activity_by_tool": dict(tool_counts.most_common(10)),
            "activity_by_type": dict(type_counts.most_common(10)),
        }

    def breach_correlation(self) -> dict:
        """Find email entities with breaches and correlate with other entities."""
        breached_emails = []
        for eid, d in self.graph.nodes(data=True):
            if d.get("type") == "email":
                props = d.get("properties", {})
                if props.get("breached") or props.get("breach_count", 0) > 0:
                    # Find connected entities
                    connected = list(self.graph.successors(eid)) + list(self.graph.predecessors(eid))
                    breached_emails.append({
                        "email": d.get("name", eid),
                        "breach_count": props.get("breach_count", 0),
                        "breach_names": props.get("breach_names", []),
                        "connected_entities": len(connected),
                    })
        return {
            "total_breached_emails": len(breached_emails),
            "emails": breached_emails[:20],
        }

    def geo_location_map(self) -> list[dict]:
        """Collect all geolocation entities for mapping."""
        geo_data = []
        for eid, d in self.graph.nodes(data=True):
            props = d.get("properties", {})
            lat = props.get("latitude")
            lon = props.get("longitude")
            if lat and lon:
                geo_data.append({
                    "id": eid,
                    "name": d.get("name", eid),
                    "type": d.get("type", "unknown"),
                    "latitude": float(lat),
                    "longitude": float(lon),
                    "country": props.get("country", "Unknown"),
                    "city": props.get("city", "Unknown"),
                    "discovered_by": d.get("discovered_by", "unknown"),
                })
        return geo_data

    # ════════════════════════════════════════════════════════════════════════
    # 10.  ANALYTICS: REPORT, FRESHNESS, HEATMAP, CLUSTER
    # ════════════════════════════════════════════════════════════════════════

    def generate_report(self, target: str = "") -> str:
        """Generate a structured OSINT report from the knowledge graph."""
        from collections import Counter
        report = ["# OSINT Intelligence Report", ""]

        # Summary
        report.append("## Executive Summary")
        report.append(f"- Total entities: {self.graph.number_of_nodes()}")
        report.append(f"- Total relationships: {self.graph.number_of_edges()}")

        # Type breakdown
        type_counts = Counter(d.get("type", "unknown") for _, d in self.graph.nodes(data=True))
        report.append("\n## Entity Breakdown")
        for etype, count in type_counts.most_common():
            report.append(f"- {etype}: {count}")

        # Tool breakdown
        tool_counts = Counter(d.get("discovered_by", "unknown") for _, d in self.graph.nodes(data=True))
        report.append("\n## Data Sources")
        for tool, count in tool_counts.most_common(10):
            report.append(f"- {tool}: {count} entities")

        # Domains
        domains = [(eid, d) for eid, d in self.graph.nodes(data=True) if d.get("type") == "domain"]
        if domains:
            report.append("\n## Domains Investigated")
            for eid, d in domains[:20]:
                props = d.get("properties", {})
                grade = props.get("email_security_grade", "N/A")
                report.append(f"- {d.get('name', eid)} (email_grade={grade})")

        # IPs
        ips = [(eid, d) for eid, d in self.graph.nodes(data=True) if d.get("type") == "ip"]
        if ips:
            report.append("\n## IP Addresses")
            for eid, d in ips[:20]:
                props = d.get("properties", {})
                country = props.get("country", "")
                report.append(f"- {d.get('name', eid)} {country}")

        # People
        persons = [(eid, d) for eid, d in self.graph.nodes(data=True) if d.get("type") == "person"]
        if persons:
            report.append("\n## Person Profiles")
            for eid, d in persons[:20]:
                props = d.get("properties", {})
                platforms = props.get("platforms", [])
                report.append(f"- {d.get('name', eid)} (platforms: {', '.join(platforms[:5]) if platforms else 'N/A'})")

        # Security Findings
        vulns = [(eid, d) for eid, d in self.graph.nodes(data=True) if d.get("type") == "cve"]
        if vulns:
            report.append("\n## Vulnerabilities")
            for eid, d in vulns[:10]:
                props = d.get("properties", {})
                report.append(f"- {d.get('name', eid)} CVSS={props.get('cvss', 'N/A')} ({props.get('severity', 'N/A')})")

        # Breaches
        breached = [(eid, d) for eid, d in self.graph.nodes(data=True)
                     if d.get("type") == "email" and d.get("properties", {}).get("breached")]
        if breached:
            report.append("\n## Breached Emails")
            for eid, d in breached[:10]:
                props = d.get("properties", {})
                report.append(f"- {d.get('name', eid)} ({props.get('breach_count', 0)} breaches)")

        # Risk Score
        risk = self._compute_risk_summary()
        report.append("\n## Risk Assessment")
        for k, v in risk.items():
            report.append(f"- {k}: {v}")

        return "\n".join(report)

    def _compute_risk_summary(self) -> dict:
        """Compute a simple risk summary."""
        risk = {"total_entities": self.graph.number_of_nodes(), "total_relationships": self.graph.number_of_edges()}
        breaches = sum(1 for _, d in self.graph.nodes(data=True)
                       if d.get("properties", {}).get("breached"))
        risk["breached_emails"] = breaches
        cves = sum(1 for _, d in self.graph.nodes(data=True) if d.get("type") == "cve")
        risk["vulnerabilities"] = cves
        return risk

    def entity_freshness(self) -> dict:
        """Score entity freshness based on discovered_at timestamp."""
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        scores = {}
        for eid, d in self.graph.nodes(data=True):
            discovered = d.get("discovered_at", "")
            if discovered:
                try:
                    dt = datetime.fromisoformat(discovered.replace("Z", "+00:00"))
                    days_old = (now - dt).days
                    freshness = max(0.0, 1.0 - (days_old / 30.0))
                    scores[eid] = {"freshness": round(freshness, 3), "days_old": days_old, "name": d.get("name", eid)[:30]}
                except (ValueError, TypeError):
                    scores[eid] = {"freshness": 0.5, "days_old": -1, "name": d.get("name", eid)[:30]}
        return dict(sorted(scores.items(), key=lambda x: -x[1]["freshness"]))

    def risk_heatmap(self) -> dict:
        """Generate risk scores per entity type for visualization."""
        from collections import defaultdict
        type_risks = defaultdict(list)
        for eid, d in self.graph.nodes(data=True):
            etype = d.get("type", "unknown")
            props = d.get("properties", {})
            risk_score = 0
            if props.get("breached"):
                risk_score += 3
            if props.get("email_security_grade") in ("D", "F"):
                risk_score += 2
            if etype == "cve":
                cvss = props.get("cvss", 0)
                risk_score += min(3, int(cvss / 3.3)) if cvss else 1
            if props.get("confidence_boost", 0) > 0.3:
                risk_score += 1
            if etype == "crypto_wallet":
                risk_score += 1
            type_risks[etype].append(risk_score)

        heatmap = {}
        for etype, scores in type_risks.items():
            avg = sum(scores) / len(scores) if scores else 0
            heatmap[etype] = {"avg_risk": round(avg, 2), "count": len(scores), "max_risk": max(scores)}
        return dict(sorted(heatmap.items(), key=lambda x: -x[1]["avg_risk"]))

    def enriched_cluster_analysis(self) -> list[dict]:
        """Enhanced cluster analysis: label clusters by dominant entity type."""
        communities = self.communities()
        labeled = []
        for i, members in enumerate(communities):
            type_counts = Counter()
            for eid in members:
                d = self.graph.nodes.get(eid, {})
                type_counts[d.get("type", "unknown")] += 1
            dominant = type_counts.most_common(1)[0] if type_counts else ("unknown", 0)
            labeled.append({
                "cluster_id": i,
                "size": len(members),
                "dominant_type": dominant[0],
                "dominant_count": dominant[1],
                "type_distribution": dict(type_counts.most_common()),
                "member_ids": members[:10],
            })
        return sorted(labeled, key=lambda x: -x["size"])

    def close(self):
        self.conn.close()

    def __repr__(self):
        return (f"OSINTKnowledgeGraph(entities={self.graph.number_of_nodes()}, "
                f"relationships={self.graph.number_of_edges()}, db={self.db_path})")
