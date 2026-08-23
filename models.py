"""Pydantic models for type-safe VS Code autocompletion across the OSINT agent."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


# ─── Knowledge Graph ────────────────────────────────────────────────────────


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


class EntityData(BaseModel):
    id: str
    name: str
    entity_type: str
    properties: dict[str, Any] = Field(default_factory=dict)
    discovered_by: str = ""
    created_at: str = ""
    updated_at: str = ""


class RelationshipData(BaseModel):
    source: str
    target: str
    rel_type: str
    properties: dict[str, Any] = Field(default_factory=dict)
    weight: float = 1.0


class GraphSummary(BaseModel):
    total_entities: int = 0
    total_relationships: int = 0
    entity_counts: dict[str, int] = Field(default_factory=dict)
    relationship_counts: dict[str, int] = Field(default_factory=dict)
    density: float = 0.0


class BFSResult(BaseModel):
    entity_id: str
    name: str
    entity_type: str
    depth: int
    path: list[str] = Field(default_factory=list)


class SemanticSearchResult(BaseModel):
    entity_id: str
    name: str
    entity_type: str
    similarity: float = 0.0
    properties: dict[str, Any] = Field(default_factory=dict)


class SnapshotInfo(BaseModel):
    id: str
    name: str
    created_at: str
    node_count: int = 0
    edge_count: int = 0


class WatchInfo(BaseModel):
    watch_id: str
    target: str
    watch_type: str
    interval_sec: int = 3600
    last_check: str | None = None
    active: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


# ─── Analytics ──────────────────────────────────────────────────────────────


class PageRankEntry(BaseModel):
    id: str
    name: str
    entity_type: str
    score: float


class RiskAssessment(BaseModel):
    risk_score: float = 0.0
    risk_level: Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "UNKNOWN"
    risk_factors: list[str] = Field(default_factory=list)
    entities_analyzed: int = 0
    relationships_analyzed: int = 0


class ConfidenceResult(BaseModel):
    overall_confidence: float = 0.0
    total_entities: int = 0
    corroborated_entities: int = 0
    low_confidence_entities: list[str] = Field(default_factory=list)
    confidence_distribution: dict[str, int] = Field(default_factory=dict)


class DataQuality(BaseModel):
    quality_score: float = 0.0
    total_entities: int = 0
    orphan_entities: int = 0
    single_source_entities: int = 0
    avg_relationships_per_entity: float = 0.0
    issues: list[str] = Field(default_factory=list)


class CommunityResult(BaseModel):
    community_id: int
    size: int
    entity_types: dict[str, int] = Field(default_factory=dict)
    entities: list[str] = Field(default_factory=list)


class AttackPath(BaseModel):
    path: list[dict[str, Any]] = Field(default_factory=list)
    length: int = 0
    risk_score: float = 0.0


class ExposedService(BaseModel):
    entity_id: str
    name: str
    entity_type: str
    port: str = ""
    service: str = ""


class FullAnalysis(BaseModel):
    pagerank_top5: list[PageRankEntry] = Field(default_factory=list)
    betweenness_top5: list[PageRankEntry] = Field(default_factory=list)
    degree_analysis: dict[str, Any] = Field(default_factory=dict)
    attack_paths: int = 0
    shortest_attack_path: list[dict[str, Any]] | None = None
    exposed_services: list[ExposedService] = Field(default_factory=list)
    communities: list[CommunityResult] = Field(default_factory=list)
    risk: RiskAssessment = Field(default_factory=RiskAssessment)
    confidence: ConfidenceResult = Field(default_factory=ConfidenceResult)
    hypotheses: list[str] = Field(default_factory=list)
    data_quality: DataQuality = Field(default_factory=DataQuality)
    graph_summary: GraphSummary = Field(default_factory=GraphSummary)


# ─── Agent State ────────────────────────────────────────────────────────────


class OrchestratorPlan(BaseModel):
    phases: list[str] = Field(default_factory=lambda: ["recon", "web_intel"])
    reasoning: str = "default fallback"


class ValidationResult(BaseModel):
    consistent: bool = True
    quality: Literal["high", "medium", "low"] = "medium"
    contradictions: list[str] = Field(default_factory=list)
    missing_data: list[str] = Field(default_factory=list)
    reasoning: str = ""


class CrossRefResult(BaseModel):
    corroborated: list[str] = Field(default_factory=list)
    unique_findings: dict[str, list[str]] = Field(default_factory=dict)
    gaps: list[str] = Field(default_factory=list)
    next_steps: list[str] = Field(default_factory=list)


class AnalysisDecision(BaseModel):
    next_action: Literal["synthesize", "gather_more"] = "synthesize"
    reasoning: str = ""
    suggestions: list[str] = Field(default_factory=list)


class ResearchRecommendation(BaseModel):
    recommendations: list[str] = Field(default_factory=list)
    priority: Literal["high", "medium", "low"] = "medium"
    reasoning: str = ""


# ─── Tool Results ───────────────────────────────────────────────────────────


class ToolResult(BaseModel):
    tool_name: str
    target: str
    output: str
    success: bool = True
    duration: float = 0.0
    error: str = ""


class ReconFindings(BaseModel):
    domains: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    raw_output: str = ""


class WebIntelFindings(BaseModel):
    search_results: list[dict[str, str]] = Field(default_factory=list)
    emails_found: list[str] = Field(default_factory=list)
    leaked_data: list[dict[str, Any]] = Field(default_factory=list)
    social_profiles: list[dict[str, str]] = Field(default_factory=list)
    raw_output: str = ""


# ─── Monitor ────────────────────────────────────────────────────────────────


class WatchConfig(BaseModel):
    target: str
    watch_type: Literal["dns", "cert", "port"] = "dns"
    interval_sec: int = 3600
    config: dict[str, Any] = Field(default_factory=dict)


class Alert(BaseModel):
    id: int = 0
    watch_id: str
    target: str
    alert_type: str
    message: str
    data: dict[str, Any] = Field(default_factory=dict)
    created_at: str = ""


# ─── Export ─────────────────────────────────────────────────────────────────


class ReportMetadata(BaseModel):
    query: str = ""
    generated_at: str = ""
    entity_count: int = 0
    relationship_count: int = 0
    risk_score: float = 0.0
    confidence: float = 0.0


# ─── Conversation ───────────────────────────────────────────────────────────


class ConversationTurn(BaseModel):
    id: str
    conversation_id: str
    role: Literal["user", "assistant"]
    content: str
    gathered_data: dict[str, Any] = Field(default_factory=dict)
    created_at: str = ""


class Conversation(BaseModel):
    id: str
    created_at: str
    title: str = ""
    turns: list[ConversationTurn] = Field(default_factory=list)


# ─── Chain Engine ───────────────────────────────────────────────────────────


class ChainStep(BaseModel):
    step_id: int
    tool_name: str
    input_template: str
    resolved_input: str = ""
    output: str = ""
    status: Literal["pending", "running", "completed", "failed", "skipped"] = "pending"
    duration: float = 0.0
    error: str = ""


class AttackChain(BaseModel):
    chain_id: str = ""
    chain_type: str = ""
    target: str = ""
    steps: list[ChainStep] = Field(default_factory=list)
    status: Literal["planned", "running", "completed", "failed"] = "planned"
    total_duration: float = 0.0
    started_at: str = ""
    completed_at: str = ""


# ─── Proxy ──────────────────────────────────────────────────────────────────


class ProxyConfig(BaseModel):
    proxy_type: str = ""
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
