"""Web Dashboard - Flask UI with knowledge graph visualization and risk heatmap."""
from __future__ import annotations
import json
from pathlib import Path
from flask import Flask, render_template_string, request, jsonify, redirect, url_for

app = Flask(__name__)

_kg = None
_mem = None


def get_kg():
    global _kg
    if _kg is None:
        from knowledge_graph import OSINTKnowledgeGraph
        _kg = OSINTKnowledgeGraph()
    return _kg


def get_mem():
    global _mem
    if _mem is None:
        from osint_agent import get_memory
        _mem = get_memory()
    return _mem


INDEX_HTML = """<!DOCTYPE html>
<html><head><title>OSINT Agent Dashboard</title>
<style>
body{font-family:monospace;background:#0a0a0a;color:#00ff41;margin:20px}
h1{color:#00ff41;border-bottom:1px solid #00ff41;padding-bottom:10px}
.card{border:1px solid #333;padding:15px;margin:10px 0;background:#111}
.card h2{color:#00ccff;margin-top:0}
a{color:#00ccff;text-decoration:none}
a:hover{text-decoration:underline}
input,select,textarea{background:#1a1a1a;color:#00ff41;border:1px solid #333;padding:8px;font-family:monospace;width:80%}
button{background:#00ff41;color:#0a0a0a;border:none;padding:8px 16px;cursor:pointer;font-family:monospace;font-weight:bold}
button:hover{background:#00ccff}
table{width:100%;border-collapse:collapse;margin:10px 0}
th,td{border:1px solid #333;padding:8px;text-align:left}
th{background:#1a1a1a;color:#00ccff}
.ok{color:#00ff41}.warn{color:#ffaa00}.err{color:#ff4444}
pre{background:#1a1a1a;padding:10px;overflow-x:auto;max-height:400px;overflow-y:auto}
.nav{margin:10px 0}
.nav a{margin-right:15px;padding:5px 10px;border:1px solid #333}
.nav a:hover{background:#1a1a1a}
</style></head><body>
<h1>OSINT Agent Dashboard</h1>
<div class="nav">
<a href="/">Home</a>
<a href="/graph">Graph</a>
<a href="/risk">Risk</a>
<a href="/entities">Entities</a>
<a href="/report">Report</a>
<a href="/watches">Monitors</a>
<a href="/chain">Chain</a>
</div>
<hr>
{{ content|safe }}
</body></html>"""


@app.route("/")
def index():
    kg = get_kg()
    summary = kg.get_graph_summary()
    content = f"""
    <div class="card"><h2>Knowledge Graph Summary</h2>
    <table>
    <tr><th>Nodes</th><td>{summary.get('total_entities', 0)}</td></tr>
    <tr><th>Edges</th><td>{summary.get('total_relationships', 0)}</td></tr>
    <tr><th>Entity Types</th><td>{len(summary.get('entity_counts', {}))}</td></tr>
    <tr><th>Relationship Types</th><td>{len(summary.get('relationship_counts', {}))}</td></tr>
    </table></div>
    <div class="card"><h2>Quick Scan</h2>
    <form action="/scan" method="post">
    <input name="query" placeholder="Enter target or query..."><br><br>
    <select name="chain_type">
    <option value="auto">Auto (LLM planned)</option>
    <option value="web_recon">Web Recon Chain</option>
    <option value="person_osint">Person OSINT Chain</option>
    <option value="sql_injection">SQL Injection Chain</option>
    <option value="full_stack">Full Stack Chain</option>
    </select><br><br>
    <button type="submit">Start Scan</button></form></div>
    <div class="card"><h2>Recent Alerts</h2>
    <pre>"""
    try:
        from monitor import WatchManager
        wm = WatchManager()
        alerts = wm.get_alerts(limit=10)
        for a in alerts:
            content += f"[{a['created_at'][:16]}] {a['alert_type']}: {a['message']}\n"
        if not alerts:
            content += "No alerts yet."
    except Exception:
        content += "Monitor not initialized."
    content += "</pre></div>"
    return render_template_string(INDEX_HTML, content=content)


@app.route("/scan", methods=["POST"])
def scan():
    query = request.form.get("query", "")
    chain_type = request.form.get("chain_type", "auto")
    if not query:
        return redirect(url_for("index"))
    from osint_agent import run_agent_answer
    kg = get_kg()
    result = run_agent_answer(query, kg=kg)
    content = f"""
    <div class="card"><h2>Scan Results: {query}</h2>
    <pre>{result}</pre></div>"""
    return render_template_string(INDEX_HTML, content=content)


@app.route("/graph")
def graph_viz():
    kg = get_kg()
    try:
        path = kg.visualize_pyvis()
        content = f"""
        <div class="card"><h2>Knowledge Graph Visualization</h2>
        <iframe src="/graph_file" width="100%" height="600px" style="border:1px solid #333"></iframe>
        <p><a href="{path}" target="_blank">Open in new tab</a></p></div>"""
    except Exception as e:
        content = f'<div class="card"><h2>Graph Error</h2><p class="err">{e}</p></div>'
    return render_template_string(INDEX_HTML, content=content)


@app.route("/risk")
def risk():
    kg = get_kg()
    heatmap = kg.risk_heatmap()
    content = '<div class="card"><h2>Risk Heatmap</h2><table><tr><th>Entity Type</th><th>Avg Risk</th><th>Max Risk</th><th>Count</th></tr>'
    for item in heatmap:
        content += f"<tr><td>{item.get('type', '')}</td>"
        content += f'<td class="{"err" if item.get("avg_risk", 0) > 0.7 else "warn" if item.get("avg_risk", 0) > 0.4 else "ok"}">{item.get("avg_risk", 0):.2f}</td>'
        content += f'<td>{item.get("max_risk", 0):.2f}</td>'
        content += f"<td>{item.get('count', 0)}</td></tr>"
    content += "</table></div>"
    return render_template_string(INDEX_HTML, content=content)


@app.route("/entities")
def entities():
    kg = get_kg()
    etype = request.args.get("type", "")
    if etype:
        rows = kg.db.execute("SELECT * FROM entities WHERE type=? ORDER BY created_at DESC LIMIT 100", (etype,)).fetchall()
    else:
        rows = kg.db.execute("SELECT * FROM entities ORDER BY created_at DESC LIMIT 100").fetchall()
    types = kg.db.execute("SELECT DISTINCT type FROM entities").fetchall()
    content = '<div class="card"><h2>Entities</h2><p>Filter: '
    content += f'<a href="/entities">All</a> '
    for t in types:
        content += f'<a href="/entities?type={t[0]}">{t[0]}</a> '
    content += '</p><table><tr><th>Type</th><th>Name</th><th>Properties</th><th>Created</th></tr>'
    for r in rows:
        props = json.loads(r["properties"] or "{}")
        content += f"<tr><td>{r['type']}</td><td>{r['name'][:50]}</td><td>{json.dumps(props)[:80]}</td><td>{str(r['created_at'])[:19]}</td></tr>"
    content += "</table></div>"
    return render_template_string(INDEX_HTML, content=content)


@app.route("/report")
def report():
    kg = get_kg()
    r = kg.generate_report()
    content = f'<div class="card"><h2>OSINT Report</h2><pre>{r}</pre></div>'
    return render_template_string(INDEX_HTML, content=content)


@app.route("/watches")
def watches():
    content = '<div class="card"><h2>Active Monitors</h2>'
    try:
        from monitor import WatchManager
        wm = WatchManager()
        ws = wm.list_watches()
        if ws:
            content += "<table><tr><th>ID</th><th>Target</th><th>Type</th><th>Interval</th><th>Last Check</th></tr>"
            for w in ws:
                content += f"<tr><td>{w['id'][:8]}</td><td>{w['target']}</td><td>{w['watch_type']}</td><td>{w['interval_sec']}s</td><td>{str(w['last_check'] or 'never')[:19]}</td></tr>"
            content += "</table>"
        else:
            content += "<p>No active monitors.</p>"
        alerts = wm.get_alerts(limit=20)
        content += "<h2>Recent Alerts</h2><pre>"
        for a in alerts:
            content += f"[{a['created_at'][:16]}] {a['alert_type']}: {a['message']}\n"
        content += "</pre>"
    except Exception:
        content += "<p>Monitor not initialized.</p>"
    content += "</div>"
    return render_template_string(INDEX_HTML, content=content)


@app.route("/chain")
def chain_page():
    from chain_engine import CHAIN_TEMPLATES
    content = '<div class="card"><h2>Attack Chains</h2><p>Available templates:</p><ul>'
    for name, steps in CHAIN_TEMPLATES.items():
        content += f"<li><b>{name}</b>: {len(steps)} steps</li>"
    content += '</ul></div><div class="card"><h2>Run Chain</h2>'
    content += '<form action="/chain/run" method="post">'
    content += '<input name="target" placeholder="Target domain or IP"><br><br>'
    content += '<select name="chain_type">'
    content += '<option value="auto">Auto (LLM planned)</option>'
    for name in CHAIN_TEMPLATES:
        content += f'<option value="{name}">{name}</option>'
    content += '</select><br><br><button type="submit">Execute Chain</button></form></div>'
    return render_template_string(INDEX_HTML, content=content)


@app.route("/chain/run", methods=["POST"])
def chain_run():
    target = request.form.get("target", "")
    chain_type = request.form.get("chain_type", "auto")
    from chain_engine import plan_chain
    from tools import ALL_TOOLS
    tools_dict = {t.name: t for t in ALL_TOOLS}
    chain = plan_chain(target, ALL_TOOLS, chain_type)
    from chain_engine import execute_chain, chain_summary
    chain = execute_chain(chain, tools_dict, kg=get_kg())
    summary = chain_summary(chain)
    content = f'<div class="card"><h2>Chain Result: {target}</h2><pre>{summary}</pre></div>'
    return render_template_string(INDEX_HTML, content=content)