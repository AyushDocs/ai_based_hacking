"""Report Exporter — generates HTML and PDF reports from knowledge graph data."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# HTML template
# ---------------------------------------------------------------------------

REPORT_CSS = """
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Courier New', monospace; background: #0a0a0a; color: #e0e0e0; padding: 30px; line-height: 1.6; }
h1 { color: #00ff41; border-bottom: 2px solid #00ff41; padding-bottom: 10px; margin-bottom: 20px; font-size: 24px; }
h2 { color: #00ccff; margin: 20px 0 10px; font-size: 18px; border-left: 3px solid #00ccff; padding-left: 10px; }
h3 { color: #ffaa00; margin: 15px 0 8px; font-size: 14px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 13px; }
th, td { border: 1px solid #333; padding: 6px 10px; text-align: left; }
th { background: #1a1a1a; color: #00ccff; }
tr:nth-child(even) { background: #111; }
.risk-high { color: #ff4444; }
.risk-med { color: #ffaa00; }
.risk-low { color: #00ff41; }
.meta { color: #888; font-size: 12px; margin-bottom: 20px; }
.section { margin: 15px 0; padding: 15px; border: 1px solid #222; background: #111; }
.finding { padding: 8px; margin: 5px 0; border-left: 3px solid #444; }
.finding.critical { border-left-color: #ff4444; }
.finding.warning { border-left-color: #ffaa00; }
.finding.info { border-left-color: #00ccff; }
pre { background: #1a1a1a; padding: 10px; overflow-x: auto; font-size: 12px; border: 1px solid #333; }
.footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid #333; color: #666; font-size: 11px; }
"""


def _html_report(kg: Any, query: str = "", chain_results: list | None = None) -> str:
    """Generate a full HTML report from knowledge graph data."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = kg.get_graph_summary() if kg else {}
    heatmap = kg.risk_heatmap() if kg else []
    freshness = kg.entity_freshness() if kg else {}
    clusters = kg.enriched_cluster_analysis() if kg else []

    # Gather entities by type
    entity_types = {}
    rel_types = {}
    if kg:
        for eid, data in kg.graph.nodes(data=True):
            etype = data.get("type", "unknown")
            entity_types.setdefault(etype, []).append({"id": str(eid), "name": data.get("name", str(eid)), "props": data})
        for u, v, data in kg.graph.edges(data=True):
            rtype = data.get("type", "unknown")
            rel_types.setdefault(rtype, []).append({"from": str(u), "to": str(v), "props": data})

    # Build HTML
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>OSINT Report - {query or 'Knowledge Graph'}</title>
<style>{REPORT_CSS}</style></head><body>
<h1>OSINT Intelligence Report</h1>
<div class="meta">
  Generated: {now} | Query: {query or '(full graph)'} | Nodes: {summary.get('total_entities', 0)} | Edges: {summary.get('total_relationships', 0)}
</div>
"""

    # Executive summary
    html += '<div class="section"><h2>Executive Summary</h2>'
    html += f"<p>Total entities: <strong>{summary.get('total_entities', 0)}</strong> | "
    html += f"Relationships: <strong>{summary.get('total_relationships', 0)}</strong> | "
    html += f"Entity types: <strong>{len(summary.get('entity_counts', {}))}</strong></p>"

    # Top risks
    if heatmap:
        html += "<h3>Top Risk Areas</h3>"
        items = [{"type": k, **v} for k, v in heatmap.items()] if isinstance(heatmap, dict) else heatmap
        for item in sorted(items, key=lambda x: x.get("avg_risk", 0), reverse=True)[:5]:
            risk = item.get("avg_risk", 0)
            cls = "risk-high" if risk > 0.7 else "risk-med" if risk > 0.4 else "risk-low"
            html += f'<div class="finding {"critical" if risk > 0.7 else "warning" if risk > 0.4 else "info"}">'
            html += f'<span class="{cls}">{item.get("type", "?")}: avg risk {risk:.2f}</span> ({item.get("count", 0)} entities)</div>'
    html += "</div>"

    # Entity breakdown
    html += '<div class="section"><h2>Entities by Type</h2>'
    html += "<table><tr><th>Type</th><th>Count</th><th>Top Entities</th></tr>"
    for etype, ents in sorted(entity_types.items(), key=lambda x: -len(x[1])):
        top = ", ".join(e["name"][:40] for e in ents[:5])
        if len(ents) > 5:
            top += f" (+{len(ents) - 5} more)"
        html += f"<tr><td>{etype}</td><td>{len(ents)}</td><td>{top}</td></tr>"
    html += "</table></div>"

    # Relationships
    if rel_types:
        html += '<div class="section"><h2>Relationships</h2>'
        html += "<table><tr><th>Type</th><th>Count</th><th>Example</th></tr>"
        for rtype, rels in sorted(rel_types.items(), key=lambda x: -len(x[1])):
            ex = rels[0] if rels else {}
            html += f"<tr><td>{rtype}</td><td>{len(rels)}</td><td>{ex.get('from', '')[:30]} -> {ex.get('to', '')[:30]}</td></tr>"
        html += "</table></div>"

    # Clusters
    if clusters:
        html += '<div class="section"><h2>Cluster Analysis</h2>'
        html += "<table><tr><th>Cluster</th><th>Size</th><th>Dominant Type</th><th>Entities</th></tr>"
        for c in clusters[:10]:
            entities = ", ".join(c.get("entities", [])[:3])
            html += f"<tr><td>{c.get('cluster_id', '?')}</td><td>{c.get('size', 0)}</td>"
            html += f"<td>{c.get('dominant_type', '?')}</td><td>{entities}</td></tr>"
        html += "</table></div>"

    # Freshness
    if freshness:
        html += '<div class="section"><h2>Data Freshness</h2>'
        items = [{"name": k, **v} for k, v in freshness.items()] if isinstance(freshness, dict) else freshness
        html += "<table><tr><th>Entity</th><th>Days Old</th><th>Freshness</th></tr>"
        for info in sorted(items, key=lambda x: x.get("days_old", 0), reverse=True)[:20]:
            f = info.get("freshness", 0)
            cls = "risk-low" if f > 0.7 else "risk-med" if f > 0.3 else "risk-high"
            html += f'<tr><td>{info.get("name", eid)[:50]}</td><td>{info.get("days_old", 0)}</td>'
            html += f'<td class="{cls}">{f:.2f}</td></tr>'
        html += "</table></div>"

    # Full entity listing
    html += '<div class="section"><h2>Complete Entity Inventory</h2>'
    for etype, ents in sorted(entity_types.items()):
        html += f"<h3>{etype} ({len(ents)})</h3><table><tr><th>Name</th><th>Properties</th></tr>"
        for e in ents[:50]:
            props = {k: v for k, v in e["props"].items() if k not in ("type", "name", "created_at", "updated_at")}
            html += f"<tr><td>{e['name'][:60]}</td><td>{json.dumps(props)[:100]}</td></tr>"
        if len(ents) > 50:
            html += f"<tr><td colspan='2'>... {len(ents) - 50} more</td></tr>"
        html += "</table>"
    html += "</div>"

    # Chain results
    if chain_results:
        html += '<div class="section"><h2>Attack Chain Results</h2>'
        for chain in chain_results:
            html += f"<h3>Chain: {getattr(chain, 'chain_type', '?')} -> {getattr(chain, 'target', '?')}</h3>"
            html += f"<p>Status: {getattr(chain, 'status', '?')} | Duration: {getattr(chain, 'total_duration', 0):.1f}s</p>"
            html += "<table><tr><th>#</th><th>Tool</th><th>Input</th><th>Status</th><th>Duration</th></tr>"
            for s in getattr(chain, "steps", []):
                html += f"<tr><td>{s.step_id}</td><td>{s.tool_name}</td>"
                html += f"<td>{s.resolved_input[:50]}</td><td>{s.status}</td><td>{s.duration:.1f}s</td></tr>"
            html += "</table>"
        html += "</div>"

    html += f'<div class="footer">OSINT Agent Report | Generated {now} | Confidential</div>'
    html += "</body></html>"
    return html


def export_html(kg: Any, output_path: str = "", query: str = "", chain_results: list | None = None) -> str:
    """Export knowledge graph as HTML report.

    Args:
        kg: OSINTKnowledgeGraph instance.
        output_path: Where to write the HTML file.
        query: Original OSINT query.
        chain_results: Optional list of executed AttackChain objects.
    Returns:
        Path to the generated file.
    """
    html = _html_report(kg, query, chain_results)

    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = query.replace(" ", "_")[:30] if query else "report"
        output_path = f"/tmp/osint_report_{target}_{ts}.html"

    Path(output_path).write_text(html, encoding="utf-8")
    return output_path


def export_pdf(kg: Any, output_path: str = "", query: str = "", chain_results: list | None = None) -> str:
    """Export knowledge graph as PDF.

    Tries weasyprint first, then pdfkit (wkhtmltopdf), then falls back to HTML.
    """
    html = _html_report(kg, query, chain_results)

    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = query.replace(" ", "_")[:30] if query else "report"
        output_path = f"/tmp/osint_report_{target}_{ts}.pdf"

    # Try weasyprint
    try:
        from weasyprint import HTML as WHTML
        WHTML(string=html).write_pdf(output_path)
        return output_path
    except ImportError:
        pass
    except Exception:
        pass

    # Try pdfkit (wkhtmltopdf)
    try:
        import pdfkit
        pdfkit.from_string(html, output_path)
        return output_path
    except (ImportError, Exception):
        pass

    # Fallback: save as HTML and tell user
    html_path = output_path.replace(".pdf", ".html")
    Path(html_path).write_text(html, encoding="utf-8")
    return f"PDF libraries not available. HTML saved to {html_path}. Print to PDF from browser."
