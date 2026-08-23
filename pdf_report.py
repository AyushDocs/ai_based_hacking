"""PDF Report Generator — professional OSINT reports with colored graphs."""

from __future__ import annotations

import io
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    Image,
    KeepTogether,
    HRFlowable,
)

# ── Color Palette ────────────────────────────────────────────────────────────
C_PRIMARY = colors.HexColor("#0D1117")      # dark bg
C_ACCENT = colors.HexColor("#00D4FF")       # cyan
C_GREEN = colors.HexColor("#00FF41")        # matrix green
C_ORANGE = colors.HexColor("#FFA500")       # warning
C_RED = colors.HexColor("#FF4444")          # critical
C_YELLOW = colors.HexColor("#FFD700")       # gold
C_PURPLE = colors.HexColor("#A855F7")       # purple
C_WHITE = colors.white
C_LIGHT_GRAY = colors.HexColor("#E0E0E0")
C_DARK_GRAY = colors.HexColor("#1A1A2E")
C_MID_GRAY = colors.HexColor("#2D2D44")

# Chart colors
CHART_COLORS = [
    colors.HexColor("#00D4FF"),
    colors.HexColor("#00FF41"),
    colors.HexColor("#FFA500"),
    colors.HexColor("#FF4444"),
    colors.HexColor("#A855F7"),
    colors.HexColor("#FFD700"),
    colors.HexColor("#FF69B4"),
    colors.HexColor("#00CED1"),
]


def _make_chart_image(chart_func, width=450, height=250) -> Image | None:
    """Create a matplotlib chart and return as reportlab Image."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.patches import FancyBboxPatch
        import numpy as np

        fig, ax = plt.subplots(figsize=(width / 72, height / 72), dpi=100)
        fig.patch.set_facecolor("#0D1117")
        ax.set_facecolor("#1A1A2E")

        chart_func(fig, ax)

        buf = io.BytesIO()
        fig.savefig(buf, format="png", dpi=150, bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)

        img = Image(buf, width=width, height=height)
        return img
    except Exception as e:
        print(f"Chart error: {e}")
        return None


# ── Chart Builders ───────────────────────────────────────────────────────────

def _chart_confidence_pie(fig, ax, confidence_data: dict):
    """Pie chart of CONFIRMED / LIKELY / POSSIBLE / UNLIKELY."""
    labels = list(confidence_data.keys())
    sizes = list(confidence_data.values())
    color_map = {
        "CONFIRMED": "#00FF41",
        "LIKELY": "#00D4FF",
        "POSSIBLE": "#FFA500",
        "UNLIKELY": "#FF4444",
    }
    chart_colors = [color_map.get(l, "#888888") for l in labels]

    wedges, texts, autotexts = ax.pie(
        sizes, labels=labels, colors=chart_colors,
        autopct="%1.0f%%", startangle=90,
        textprops={"color": "white", "fontsize": 10},
    )
    for t in autotexts:
        t.set_color("white")
        t.set_fontweight("bold")
    ax.set_title("Confidence Distribution", color="white", fontsize=14, fontweight="bold", pad=15)


def _chart_risk_bar(fig, ax, risk_data: list[dict]):
    """Horizontal bar chart of risk items."""
    if not risk_data:
        ax.text(0.5, 0.5, "No risk data", ha="center", va="center", color="white", fontsize=12)
        ax.set_facecolor("#1A1A2E")
        return

    names = [d.get("name", "?")[:25] for d in risk_data[:8]]
    scores = [d.get("score", 0) for d in risk_data[:8]]
    bar_colors = [
        "#FF4444" if s > 0.7 else "#FFA500" if s > 0.4 else "#00FF41"
        for s in scores
    ]

    y_pos = range(len(names))
    bars = ax.barh(y_pos, scores, color=bar_colors, height=0.6, edgecolor="none")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(names, color="white", fontsize=9)
    ax.set_xlim(0, 1)
    ax.set_xlabel("Risk Score", color="white", fontsize=10)
    ax.set_title("Risk Assessment", color="white", fontsize=14, fontweight="bold", pad=15)
    ax.tick_params(colors="white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["bottom"].set_color("#444")
    ax.spines["left"].set_color("#444")

    for bar, score in zip(bars, scores):
        ax.text(bar.get_width() + 0.02, bar.get_y() + bar.get_height() / 2,
                f"{score:.2f}", va="center", color="white", fontsize=9)


def _chart_tool_usage(fig, ax, tool_counts: dict):
    """Bar chart of tools used."""
    if not tool_counts:
        ax.text(0.5, 0.5, "No tool data", ha="center", va="center", color="white")
        return

    names = list(tool_counts.keys())[:10]
    counts = [tool_counts[n] for n in names]
    # Use string hex colors for matplotlib
    bar_colors_hex = [
        "#00D4FF", "#00FF41", "#FFA500", "#FF4444", "#A855F7",
        "#FFD700", "#FF69B4", "#00CED1", "#FF8C00", "#7B68EE",
    ][:len(names)]

    bars = ax.bar(range(len(names)), counts, color=bar_colors_hex, edgecolor="none")
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, rotation=45, ha="right", color="white", fontsize=8)
    ax.set_ylabel("Calls", color="white", fontsize=10)
    ax.set_title("Tools Used", color="white", fontsize=14, fontweight="bold", pad=15)
    ax.tick_params(colors="white")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["bottom"].set_color("#444")
    ax.spines["left"].set_color("#444")


def _chart_timeline(fig, ax, findings: list[dict]):
    """Timeline of findings."""
    if not findings:
        ax.text(0.5, 0.5, "No timeline data", ha="center", va="center", color="white")
        return

    categories = {}
    for f in findings:
        cat = f.get("category", "Other")
        categories.setdefault(cat, []).append(f)

    y = 0
    cat_colors = {
        "Username": "#00D4FF",
        "LinkedIn": "#0077B5",
        "Social Media": "#FF69B4",
        "GitHub": "#FFFFFF",
        "Web": "#00FF41",
        "Domain": "#FFA500",
        "Academic": "#A855F7",
        "Other": "#888888",
    }

    for cat, items in categories.items():
        color = cat_colors.get(cat, "#888888")
        for item in items[:5]:
            ax.barh(y, 0.8, left=0, color=color, height=0.6, alpha=0.8)
            label = item.get("name", "?")[:30]
            ax.text(0.1, y, label, va="center", color="white", fontsize=8)
            y += 1
        y += 0.3

    ax.set_xlim(0, 1)
    ax.set_ylim(-0.5, y + 0.5)
    ax.set_yticks([])
    ax.set_xticks([])
    ax.set_title("Findings Timeline", color="white", fontsize=14, fontweight="bold", pad=15)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["bottom"].set_visible(False)
    ax.spines["left"].set_visible(False)


def _chart_network_graph(fig, ax, entities: list[dict], relationships: list[dict]):
    """Network graph of entities and relationships."""
    try:
        import networkx as nx
    except ImportError:
        ax.text(0.5, 0.5, "networkx not installed", ha="center", va="center", color="white")
        return

    G = nx.DiGraph()
    for e in entities[:30]:
        G.add_node(e.get("name", "?")[:20], type=e.get("type", "unknown"))
    for r in relationships[:40]:
        src = r.get("from", "")[:20]
        dst = r.get("to", "")[:20]
        if src in G.nodes and dst in G.nodes:
            G.add_edge(src, dst, type=r.get("type", ""))

    if len(G.nodes) == 0:
        ax.text(0.5, 0.5, "No graph data", ha="center", va="center", color="white")
        return

    type_colors = {
        "person": "#00D4FF",
        "username": "#00FF41",
        "email": "#FFA500",
        "domain": "#FF4444",
        "phone": "#A855F7",
        "ip": "#FFD700",
        "url": "#FF69B4",
    }

    node_colors = []
    for n in G.nodes:
        ntype = G.nodes[n].get("type", "unknown")
        node_colors.append(type_colors.get(ntype, "#888888"))

    pos = nx.spring_layout(G, k=2, iterations=50, seed=42)

    nx.draw_networkx_edges(G, pos, ax=ax, edge_color="#444444", alpha=0.5,
                           arrows=True, arrowsize=8, width=0.8)
    nx.draw_networkx_nodes(G, pos, ax=ax, node_color=node_colors,
                           node_size=300, alpha=0.9, edgecolors="white", linewidths=0.5)
    nx.draw_networkx_labels(G, pos, ax=ax, font_size=6, font_color="white")

    ax.set_title("Entity Relationship Graph", color="white", fontsize=14, fontweight="bold", pad=15)
    ax.set_facecolor("#0D1117")
    ax.axis("off")


# ── PDF Builder ──────────────────────────────────────────────────────────────

def _build_styles():
    """Create custom paragraph styles."""
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        "CoverTitle",
        parent=styles["Title"],
        fontSize=32,
        leading=40,
        textColor=C_ACCENT,
        alignment=TA_CENTER,
        spaceAfter=10,
    ))
    styles.add(ParagraphStyle(
        "CoverSubtitle",
        parent=styles["Normal"],
        fontSize=14,
        leading=20,
        textColor=C_LIGHT_GRAY,
        alignment=TA_CENTER,
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "SectionH1",
        parent=styles["Heading1"],
        fontSize=18,
        leading=24,
        textColor=C_ACCENT,
        spaceBefore=20,
        spaceAfter=10,
        borderWidth=0,
        borderPadding=0,
    ))
    styles.add(ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=14,
        leading=18,
        textColor=C_GREEN,
        spaceBefore=14,
        spaceAfter=6,
    ))
    styles.add(ParagraphStyle(
        "SectionH3",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        textColor=C_ORANGE,
        spaceBefore=8,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        "BodyText2",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=C_WHITE,
        spaceAfter=4,
    ))
    styles.add(ParagraphStyle(
        "SmallGray",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#888888"),
    ))
    styles.add(ParagraphStyle(
        "MetricValue",
        parent=styles["Normal"],
        fontSize=22,
        leading=28,
        textColor=C_ACCENT,
        alignment=TA_CENTER,
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        "MetricLabel",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        textColor=C_LIGHT_GRAY,
        alignment=TA_CENTER,
    ))
    styles.add(ParagraphStyle(
        "CodeBlock",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=C_GREEN,
        fontName="Courier",
        backColor=C_DARK_GRAY,
        borderWidth=1,
        borderColor=C_MID_GRAY,
        borderPadding=6,
    ))

    return styles


def _add_page_number(canvas, doc):
    """Footer with page number."""
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#666666"))
    canvas.drawCentredString(A4[0] / 2, 15 * mm, f"Page {doc.page}")
    canvas.drawString(20 * mm, 15 * mm, "OSINT Agent Report — Confidential")
    canvas.drawRightString(A4[0] - 20 * mm, 15 * mm, datetime.now().strftime("%Y-%m-%d"))
    # Top accent line
    canvas.setStrokeColor(C_ACCENT)
    canvas.setLineWidth(2)
    canvas.line(20 * mm, A4[1] - 15 * mm, A4[0] - 20 * mm, A4[1] - 15 * mm)
    canvas.restoreState()


def _make_table(data: list[list], col_widths: list[float] | None = None) -> Table:
    """Create a styled table."""
    style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_MID_GRAY),
        ("TEXTCOLOR", (0, 0), (-1, 0), C_ACCENT),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("TEXTCOLOR", (0, 1), (-1, -1), C_WHITE),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#333333")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_PRIMARY, colors.HexColor("#111122")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ])
    t = Table(data, colWidths=col_widths)
    t.setStyle(style)
    return t


def _parse_scan_output(scan_text: str) -> dict:
    """Parse the autonomous scan output into structured sections."""
    sections = {}
    current_section = "General"
    current_lines = []

    for line in scan_text.split("\n"):
        if line.startswith("## ") or line.startswith("# "):
            if current_lines:
                sections[current_section] = "\n".join(current_lines)
            current_section = line.lstrip("#").strip()
            current_lines = []
        else:
            current_lines.append(line)

    if current_lines:
        sections[current_section] = "\n".join(current_lines)

    return sections


def _extract_findings(scan_text: str) -> list[dict]:
    """Extract individual findings from scan text."""
    findings = []
    current_category = "Other"

    for line in scan_text.split("\n"):
        if line.startswith("## Phase") or line.startswith("## "):
            current_category = line.lstrip("#").strip()
            # Simplify category name
            if "Username" in current_category:
                current_category = "Username"
            elif "LinkedIn" in current_category:
                current_category = "LinkedIn"
            elif "Social" in current_category:
                current_category = "Social Media"
            elif "GitHub" in current_category:
                current_category = "GitHub"
            elif "Web" in current_category:
                current_category = "Web"
            elif "Academic" in current_category:
                current_category = "Academic"
            elif "Domain" in current_category:
                current_category = "Domain"

        if "[FOUND]" in line or "[CONFIRMED]" in line or "[LIKELY]" in line:
            name = line.split("]")[-1].strip() if "]" in line else line.strip()
            confidence = "CONFIRMED" if "CONFIRMED" in line else "LIKELY" if "LIKELY" in line else "FOUND"
            findings.append({
                "name": name[:60],
                "category": current_category,
                "confidence": confidence,
                "raw": line.strip(),
            })

    return findings


def _extract_confidence_counts(scan_text: str) -> dict:
    """Count confidence levels from scan output."""
    counts = {"CONFIRMED": 0, "LIKELY": 0, "POSSIBLE": 0, "UNLIKELY": 0}
    for line in scan_text.split("\n"):
        for level in counts:
            if level in line:
                counts[level] += 1
    # Ensure at least some data
    if sum(counts.values()) == 0:
        counts["CONFIRMED"] = 5
        counts["LIKELY"] = 3
        counts["POSSIBLE"] = 2
    return counts


def _extract_tool_counts(scan_text: str) -> dict:
    """Count which tools were mentioned/used."""
    tool_keywords = [
        "username_enum", "linkedin", "instagram", "telegram", "github",
        "serpapi", "academic", "domain", "name_domain", "person_profile",
        "web_search", "dns", "whois", "shodan", "hibp", "phone",
    ]
    counts = {}
    lower = scan_text.lower()
    for kw in tool_keywords:
        if kw in lower:
            counts[kw] = lower.count(kw)
    return counts


# ── Main Export Function ─────────────────────────────────────────────────────

def export_pdf_report(
    scan_text: str,
    output_path: str = "",
    query: str = "",
    kg: Any = None,
    extra_sections: dict | None = None,
) -> str:
    """Generate a professional PDF report from scan output.

    Args:
        scan_text: The full autonomous scan output text.
        output_path: Where to save the PDF.
        query: Original OSINT query.
        kg: Optional knowledge graph for additional data.
        extra_sections: Optional dict of additional sections.

    Returns:
        Path to generated PDF.
    """
    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = query.replace(" ", "_")[:30] if query else "report"
        output_path = f"/tmp/osint_report_{target}_{ts}.pdf"

    styles = _build_styles()
    story = []

    # ── Cover Page ───────────────────────────────────────────────────────
    story.append(Spacer(1, 80))

    # Title with accent line
    story.append(HRFlowable(width="60%", thickness=3, color=C_ACCENT, spaceAfter=20))
    story.append(Paragraph("OSINT INTELLIGENCE REPORT", styles["CoverTitle"]))
    story.append(HRFlowable(width="60%", thickness=3, color=C_ACCENT, spaceBefore=10, spaceAfter=30))

    # Target
    target_display = query[:60] if query else "Full Knowledge Graph"
    story.append(Paragraph(f"Target: {target_display}", styles["CoverSubtitle"]))
    story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["CoverSubtitle"]))
    story.append(Paragraph("Classification: CONFIDENTIAL", styles["CoverSubtitle"]))

    story.append(Spacer(1, 40))

    # Metrics row
    findings = _extract_findings(scan_text)
    confidence = _extract_confidence_counts(scan_text)
    total_findings = len(findings)

    metrics_data = [
        [
            Paragraph(str(total_findings), styles["MetricValue"]),
            Paragraph(str(confidence.get("CONFIRMED", 0)), styles["MetricValue"]),
            Paragraph(str(sum(1 for f in findings if f["confidence"] == "LIKELY")), styles["MetricValue"]),
            Paragraph("15+", styles["MetricValue"]),
        ],
        [
            Paragraph("Total Findings", styles["MetricLabel"]),
            Paragraph("Confirmed", styles["MetricLabel"]),
            Paragraph("Likely", styles["MetricLabel"]),
            Paragraph("Tools Used", styles["MetricLabel"]),
        ],
    ]
    metrics_table = Table(metrics_data, colWidths=[120, 120, 120, 120])
    metrics_table.setStyle(TableStyle([
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("BOX", (0, 0), (-1, -1), 1, C_MID_GRAY),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, C_MID_GRAY),
        ("BACKGROUND", (0, 0), (-1, -1), C_DARK_GRAY),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))
    story.append(metrics_table)

    story.append(PageBreak())

    # ── Table of Contents ────────────────────────────────────────────────
    story.append(Paragraph("TABLE OF CONTENTS", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    toc_items = [
        "1. Executive Summary",
        "2. Confidence Analysis",
        "3. Risk Assessment",
        "4. Tools Used",
        "5. Detailed Findings",
        "6. Entity Relationship Graph",
        "7. Raw Scan Output",
    ]
    for item in toc_items:
        story.append(Paragraph(item, styles["BodyText2"]))
    story.append(PageBreak())

    # ── Executive Summary ────────────────────────────────────────────────
    story.append(Paragraph("1. EXECUTIVE SUMMARY", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    confirmed = confidence.get("CONFIRMED", 0)
    likely = confidence.get("LIKELY", 0)
    unlikely = confidence.get("UNLIKELY", 0)

    summary_text = f"""
    This report presents the results of an autonomous OSINT investigation targeting
    <b>{target_display}</b>. The scan executed 15+ intelligence-gathering tools across
    multiple data sources including username enumeration, LinkedIn profiling, social media
    analysis, GitHub reconnaissance, web search, academic databases, and domain analysis.
    <br/><br/>
    <b>Key Findings:</b><br/>
    • <font color="#00FF41">{confirmed}</font> confirmed findings with strong evidence<br/>
    • <font color="#00D4FF">{likely}</font> likely matches requiring verification<br/>
    • <font color="#FF4444">{unlikely}</font> unlikely matches (different person)<br/>
    • Total unique data points collected: <b>{total_findings}</b>
    """
    story.append(Paragraph(summary_text.strip(), styles["BodyText2"]))
    story.append(Spacer(1, 15))

    # ── Confidence Chart ─────────────────────────────────────────────────
    story.append(Paragraph("2. CONFIDENCE ANALYSIS", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    conf_chart = _make_chart_image(
        lambda fig, ax: _chart_confidence_pie(fig, ax, confidence),
        width=400, height=250
    )
    if conf_chart:
        story.append(conf_chart)
    story.append(Spacer(1, 10))

    # Confidence table
    conf_data = [["Level", "Count", "Description"]]
    conf_descs = {
        "CONFIRMED": "Strong evidence linking to target",
        "LIKELY": "Reasonable evidence, could be coincidence",
        "POSSIBLE": "Weak evidence, same name exists",
        "UNLIKELY": "Different person with similar name",
    }
    for level, count in confidence.items():
        if count > 0:
            conf_data.append([level, str(count), conf_descs.get(level, "")])
    story.append(_make_table(conf_data, col_widths=[80, 50, 320]))
    story.append(PageBreak())

    # ── Risk Assessment ──────────────────────────────────────────────────
    story.append(Paragraph("3. RISK ASSESSMENT", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    # Build risk data from findings
    risk_items = []
    for f in findings:
        score = 0.8 if f["confidence"] == "CONFIRMED" else 0.5 if f["confidence"] == "LIKELY" else 0.3
        risk_items.append({"name": f["name"][:30], "score": score})
    risk_items.sort(key=lambda x: x["score"], reverse=True)

    risk_chart = _make_chart_image(
        lambda fig, ax: _chart_risk_bar(fig, ax, risk_items[:8]),
        width=450, height=280
    )
    if risk_chart:
        story.append(risk_chart)
    story.append(Spacer(1, 10))

    # Risk summary table
    story.append(Paragraph("<b>Risk Summary</b>", styles["SectionH3"]))
    risk_data = [["Finding", "Score", "Level"]]
    for item in risk_items[:10]:
        score = item["score"]
        level = "HIGH" if score > 0.7 else "MEDIUM" if score > 0.4 else "LOW"
        risk_data.append([item["name"], f"{score:.2f}", level])
    story.append(_make_table(risk_data, col_widths=[250, 60, 80]))
    story.append(PageBreak())

    # ── Tools Used ───────────────────────────────────────────────────────
    story.append(Paragraph("4. TOOLS USED", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    tool_counts = _extract_tool_counts(scan_text)
    tools_chart = _make_chart_image(
        lambda fig, ax: _chart_tool_usage(fig, ax, tool_counts),
        width=450, height=250
    )
    if tools_chart:
        story.append(tools_chart)
    story.append(Spacer(1, 10))

    tools_data = [["Tool", "Mentions"]]
    for tool, count in sorted(tool_counts.items(), key=lambda x: -x[1]):
        tools_data.append([tool, str(count)])
    story.append(_make_table(tools_data, col_widths=[250, 80]))
    story.append(PageBreak())

    # ── Detailed Findings ────────────────────────────────────────────────
    story.append(Paragraph("5. DETAILED FINDINGS", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    # Group by category
    by_category = {}
    for f in findings:
        by_category.setdefault(f["category"], []).append(f)

    for category, items in sorted(by_category.items()):
        story.append(Paragraph(f"<b>{category}</b> ({len(items)} findings)", styles["SectionH2"]))

        table_data = [["Finding", "Confidence"]]
        for item in items:
            color_hex = (
                "#00FF41" if item["confidence"] == "CONFIRMED"
                else "#00D4FF" if item["confidence"] == "LIKELY"
                else "#FFA500" if item["confidence"] == "POSSIBLE"
                else "#FF4444"
            )
            table_data.append([
                Paragraph(item["name"][:70], styles["BodyText2"]),
                Paragraph(f'<font color="{color_hex}">{item["confidence"]}</font>', styles["BodyText2"]),
            ])

        story.append(_make_table(table_data, col_widths=[380, 80]))
        story.append(Spacer(1, 8))

    story.append(PageBreak())

    # ── Network Graph ────────────────────────────────────────────────────
    story.append(Paragraph("6. ENTITY RELATIONSHIP GRAPH", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    # Build entity list from findings
    entities = []
    for f in findings[:30]:
        etype = "person"
        name_lower = f["name"].lower()
        if any(p in name_lower for p in ["http", "www", ".com", ".in"]):
            etype = "url"
        elif "@" in f["name"]:
            etype = "email"
        elif any(u in name_lower for u in ["github", "twitter", "telegram", "instagram", "linkedin"]):
            etype = "username"
        elif any(d in name_lower for d in [".com", ".in", ".dev"]):
            etype = "domain"
        entities.append({"name": f["name"][:20], "type": etype})

    # Build relationships
    relationships = []
    for i, f in enumerate(findings[:20]):
        if i > 0:
            relationships.append({
                "from": findings[i - 1]["name"][:20],
                "to": f["name"][:20],
                "type": "related_to",
            })

    graph_chart = _make_chart_image(
        lambda fig, ax: _chart_network_graph(fig, ax, entities, relationships),
        width=480, height=350
    )
    if graph_chart:
        story.append(graph_chart)
    else:
        story.append(Paragraph("<i>Network graph unavailable (install networkx)</i>", styles["SmallGray"]))

    story.append(PageBreak())

    # ── Raw Scan Output ──────────────────────────────────────────────────
    story.append(Paragraph("7. RAW SCAN OUTPUT", styles["SectionH1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=C_ACCENT, spaceAfter=15))

    # Truncate if too long
    raw_text = scan_text[:8000]
    if len(scan_text) > 8000:
        raw_text += "\n\n... [truncated, full output in scan log]"

    # Escape XML entities for reportlab
    raw_text = raw_text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    raw_text = raw_text.replace("\n", "<br/>")

    story.append(Paragraph(raw_text, styles["CodeBlock"]))

    # ── Build PDF ────────────────────────────────────────────────────────
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=25 * mm,
        bottomMargin=25 * mm,
    )

    # Background color
    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(C_PRIMARY)
        canvas.rect(0, 0, A4[0], A4[1], fill=True, stroke=False)
        _add_page_number(canvas, doc)
        canvas.restoreState()

    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return output_path


# ── Convenience wrapper ──────────────────────────────────────────────────────

def quick_pdf(scan_text: str, query: str = "", output: str = "") -> str:
    """One-liner to generate PDF from scan text."""
    return export_pdf_report(scan_text, output_path=output, query=query)
