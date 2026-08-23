"""REST API Server - exposes the OSINT agent via HTTP endpoints."""
from __future__ import annotations
import json
import threading
import uuid
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(title="OSINT Agent API", version="1.0.0")

# Global state
_agent_memory = None
_agent_kg = None
_running_scans: dict[str, dict] = {}


class ScanRequest(BaseModel):
    query: str = Field(..., min_length=1, description="OSINT query or target")
    chain_type: str = Field(default="auto", description="Chain type: auto, web_recon, person_osint, sql_injection, full_stack")
    max_iterations: int = Field(default=3, ge=1, le=10)


class WatchRequest(BaseModel):
    target: str = Field(..., min_length=1)
    watch_type: str = Field(default="dns", description="dns, cert, or port")
    interval_sec: int = Field(default=3600, ge=60)


def get_memory():
    global _agent_memory
    if _agent_memory is None:
        from osint_agent import get_memory as _gm
        _agent_memory = _gm()
    return _agent_memory


def get_kg():
    global _agent_kg
    if _agent_kg is None:
        from osint_agent import get_knowledge_graph as _gk
        _agent_kg = _gk()
    return _agent_kg


@app.get("/")
def root():
    return {"status": "ok", "agent": "OSINT LangGraph Agent", "version": "1.0.0"}


@app.get("/api/tools")
def list_tools():
    from osint_agent.phase import ALL_TOOLS
    from mcp_bridge import get_kali_tools_offline
    osint = [{"name": t.name, "description": t.description[:100]} for t in ALL_TOOLS]
    kali = [{"name": f"kali_{t.name}", "description": t.description[:100]} for t in get_kali_tools_offline()]
    return {"osint_tools": osint, "kali_tools": kali, "total": len(osint) + len(kali)}


@app.post("/api/scan")
def start_scan(req: ScanRequest):
    scan_id = uuid.uuid4().hex[:8]
    _running_scans[scan_id] = {"status": "running", "query": req.query, "result": None}

    def _run():
        try:
            from osint_agent import run_agent_answer
            mem = get_memory()
            kg = get_kg()
            result = run_agent_answer(req.query, kg=kg)
            _running_scans[scan_id].update({"status": "done", "result": result})
        except Exception as e:
            _running_scans[scan_id].update({"status": "error", "result": str(e)})

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return {"scan_id": scan_id, "status": "running"}


@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: str):
    if scan_id not in _running_scans:
        raise HTTPException(404, "Scan not found")
    return _running_scans[scan_id]


@app.get("/api/scans")
def list_scans():
    return [{"id": k, **v} for k, v in _running_scans.items()]


@app.get("/api/graph")
def get_graph():
    kg = get_kg()
    summary = kg.get_graph_summary()
    return summary


@app.get("/api/graph/entities")
def get_entities(entity_type: str = "", limit: int = 50):
    kg = get_kg()
    if entity_type:
        rows = kg.db.execute(
            "SELECT * FROM entities WHERE type=? ORDER BY created_at DESC LIMIT ?",
            (entity_type, limit),
        ).fetchall()
    else:
        rows = kg.db.execute(
            "SELECT * FROM entities ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/graph/relationships")
def get_relationships(limit: int = 50):
    kg = get_kg()
    rows = kg.db.execute("SELECT * FROM relationships ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/risk")
def get_risk():
    kg = get_kg()
    return kg.risk_heatmap()


@app.get("/api/report")
def get_report():
    kg = get_kg()
    return {"report": kg.generate_report()}


@app.get("/api/health")
def health():
    return {"status": "healthy"}


@app.get("/api/conversations")
def list_conversations():
    mem = get_memory()
    return mem.list_conversations()


@app.post("/api/watch")
def add_watch(req: WatchRequest):
    from monitor import WatchManager
    wm = WatchManager(kg=get_kg())
    wid = wm.add_watch(req.target, req.watch_type, req.interval_sec)
    return {"watch_id": wid, "target": req.target, "type": req.watch_type}


@app.get("/api/watches")
def list_watches():
    from monitor import WatchManager
    wm = WatchManager()
    return wm.list_watches()


@app.get("/api/alerts")
def list_alerts(watch_id: str = "", limit: int = 50):
    from monitor import WatchManager
    wm = WatchManager()
    return wm.get_alerts(watch_id, limit)