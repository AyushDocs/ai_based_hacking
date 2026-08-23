"""CLI command handlers."""

from __future__ import annotations

import json
import logging
from typing import Any

from osint_agent.config import call_llm

logger = logging.getLogger(__name__)


def cli_help() -> None:
    help_text = """
=== OSINT LangGraph Agent (memory + knowledge graph + analytics) ===
Commands:
  /new [title]           - start new conversation
  /list                  - list saved conversations
  /switch <id>           - switch conversation
  /history               - show current conversation
  /graph                 - knowledge graph summary
  /bfs <name>            - BFS from an entity
  /search <query>        - semantic search the graph
  /risk                  - risk assessment
  /confidence            - confidence analysis
  /hypotheses            - generated hypotheses
  /pagerank              - PageRank ranking
  /attack-paths          - attack path analysis
  /communities           - community detection
  /quality               - data quality assessment
  /analysis              - full graph analysis
  /snapshot              - save graph snapshot
  /snapshots             - list snapshots
  /restore <id>          - restore snapshot
  Aliases:
  /imp                   - entity importance ranking
  /temp                  - temporal analysis
  /compare <a> <b>       - compare two targets
  /watch <target>        - create watch on target
  /watches               - list active watches
  /breach                - breach correlation
  /geo                   - geolocation map data
  /vis                   - generate HTML visualization
  /report                - generate OSINT report
  /freshness             - entity freshness scores
  /heatmap               - risk heatmap by entity type
  /clusters              - enhanced cluster analysis
  Kali Linux (MCP):
  /kali-connect          - connect to Kali Docker container
  /kali-disconnect       - disconnect from Kali container
  /kali-status           - check Kali container status
  /kali-tools            - list available Kali tools
  Attack Chains:
  /chain <target> [type] - run attack chain (auto/web_recon/person_osint/sql_injection/full_stack)
  /chains                - list available chain templates
  Wordlists:
  /wordlist <target>     - generate target-specific wordlist
  /dirlist <target>      - generate directory bruteforce wordlist
  Monitors:
  /watch <target> [dns|cert|port] [interval] - start background monitor
  /alerts                - show recent monitor alerts
  Server:
  /api                   - start REST API server (port 8000)
  /dashboard             - start web dashboard (port 5000)
  Proxy:
  /proxy <type> <host> <port> [user] [pass] - set proxy (socks5/http/https/tor)
  /proxy-off             - disable proxy
  /proxy-status          - show current proxy
  /proxy-check           - test proxy connection
  /tor-check             - check Tor connectivity
  Export:
  /export-html [path]    - export report as HTML
  /export-pdf [path]     - export report as PDF
  /quit                  - exit"""
    logger.info(help_text)


def handle_command(q: str, mem: Any, kg: Any, conv_id: str) -> str | None:
    """Handle a CLI command. Returns response string or None if not a command."""
    from analytics import (
        compute_risk_score, compute_confidence, generate_hypotheses,
        pagerank, find_attack_paths, detect_communities,
        assess_data_quality, full_analysis,
    )
    from mcp_bridge import connect_kali, disconnect_kali
    from chain_engine import plan_chain, execute_chain, chain_summary, CHAIN_TEMPLATES
    from wordlist_generator import generate_wordlist, generate_dirlist
    from monitor import WatchManager
    from proxy import set_proxy, unset_proxy, check_proxy, check_tor, proxy_status
    from exporter import export_html, export_pdf
    from osint_agent import run_agent_answer

    if q == "/quit":
        return "/quit"
    elif q == "/new":
        conv_id_new = mem.new_conversation()
        logger.info(f"[new conversation {conv_id_new[:8]}...]")
        return None
    elif q == "/list":
        for c in mem.list_conversations():
            marker = " *" if c["id"] == conv_id else ""
            logger.info(f"  {c['id'][:8]}  {c['created_at'][:19]}  {c['title']}{marker}")
        return None
    elif q.startswith("/switch "):
        target = q.split(" ", 1)[1].strip()
        matched = [c for c in mem.list_conversations() if c["id"].startswith(target)]
        if matched:
            logger.info(f"[switched to {matched[0]['id'][:8]}...]")
        else:
            logger.warning("No matching conversation found.")
        return None
    elif q == "/history":
        logger.info(mem.get_history(conv_id) or "(empty)")
        return None
    elif q == "/graph":
        logger.info(json.dumps(kg.get_graph_summary(), indent=2))
        return None
    elif q.startswith("/bfs "):
        name = q.split(" ", 1)[1].strip()
        ents = kg.find_entity(name)
        if ents:
            for e in kg.bfs(ents[0]["id"], max_depth=2):
                logger.info(f"  depth={e['depth']}  {e['entity_type']}: {e['name']}")
        else:
            logger.warning(f"Entity '{name}' not found.")
        return None
    elif q.startswith("/search "):
        query_text = q.split(" ", 1)[1].strip()
        for r in kg.semantic_search(query_text, top_k=5):
            logger.info(f"  {r['entity_type']}: {r['name']}  (sim={r.get('similarity', 0):.3f})")
        return None
    elif q == "/risk":
        logger.info(json.dumps(compute_risk_score(kg), indent=2))
        return None
    elif q == "/confidence":
        logger.info(json.dumps(compute_confidence(kg), indent=2))
        return None
    elif q == "/hypotheses":
        for h in generate_hypotheses(kg):
            logger.info(f"  - {h}")
        return None
    elif q == "/pagerank":
        for r in pagerank(kg)[:10]:
            logger.info(f"  {r['score']:.6f}  {r['entity_type']}: {r['name']}")
        return None
    elif q == "/attack-paths":
        paths = find_attack_paths(kg)
        for p in paths[:5]:
            logger.info(f"  Path ({len(p)} hops): {' -> '.join(e['name'] for e in p)}")
        return None
    elif q == "/communities":
        for c in detect_communities(kg):
            logger.info(f"  Community {c['community_id']}: {c['size']} entities - {c['entity_types']}")
        return None
    elif q == "/quality":
        logger.info(json.dumps(assess_data_quality(kg), indent=2))
        return None
    elif q == "/analysis":
        logger.info(json.dumps(full_analysis(kg), indent=2, default=str))
        return None
    elif q == "/snapshot":
        snap_id = kg.save_snapshot("CLI snapshot")
        logger.info(f"[saved snapshot {snap_id[:8]}...]")
        return None
    elif q == "/snapshots":
        for s in kg.list_snapshots():
            logger.info(f"  {s['id'][:8]}  {s['created_at'][:19]}  {s['name']}")
        return None
    elif q.startswith("/restore "):
        snap_id = q.split(" ", 1)[1].strip()
        matched = [s for s in kg.list_snapshots() if s["id"].startswith(snap_id)]
        if matched:
            kg.restore_snapshot(matched[0]["id"])
            logger.info(f"[restored snapshot {matched[0]['id'][:8]}...]")
        else:
            logger.warning("No matching snapshot found.")
        return None
    elif q == "/imp":
        imp = kg.get_entity_importance()
        for eid, score in list(imp.items())[:10]:
            d = kg.graph.nodes.get(eid, {})
            logger.info(f"  {score:.4f}  {d.get('type', '?')}: {d.get('name', eid)}")
        return None
    elif q == "/temp":
        logger.info(json.dumps(kg.temporal_analysis(), indent=2))
        return None
    elif q.startswith("/compare "):
        parts = q.split(" ", 2)
        if len(parts) >= 3:
            logger.info(json.dumps(kg.compare_targets(parts[1], parts[2]), indent=2))
        else:
            logger.warning("Usage: /compare <target_a> <target_b>")
        return None
    elif q == "/watches":
        for w in kg.list_watches():
            logger.info(f"  {w['watch_id'][:8]}  {w['target']}  last_check={w['last_check'] or 'never'}")
        return None
    elif q == "/breach":
        logger.info(json.dumps(kg.breach_correlation(), indent=2))
        return None
    elif q == "/geo":
        for g in kg.geo_location_map():
            logger.info(f"  {g['name']}  ({g['latitude']}, {g['longitude']})  {g['country']}  via {g['discovered_by']}")
        return None
    elif q == "/vis":
        path = kg.visualize_pyvis()
        logger.info(f"[generated visualization at {path}]")
        return None
    elif q == "/report":
        logger.info(kg.generate_report())
        return None
    elif q == "/freshness":
        for eid, info in list(kg.entity_freshness().items())[:15]:
            logger.info(f"  {info['freshness']:.3f}  {info['days_old']}d old  {info['name']}")
        return None
    elif q == "/heatmap":
        logger.info(json.dumps(kg.risk_heatmap(), indent=2))
        return None
    elif q == "/clusters":
        for c in kg.enriched_cluster_analysis():
            logger.info(f"  Cluster {c['cluster_id']}: {c['size']} entities, dominant={c['dominant_type']} ({c['dominant_count']})")
        return None
    elif q == "/kali-connect":
        if connect_kali():
            logger.info("[+] Connected to Kali MCP container")
        else:
            logger.error("[-] Failed to connect. Build the image first: cd docker/kali-mcp && bash build.sh")
        return None
    elif q == "/kali-disconnect":
        disconnect_kali()
        logger.info("[+] Disconnected from Kali container")
        return None
    elif q == "/kali-status":
        from mcp_bridge import get_kali_client
        client = get_kali_client()
        if client and client.is_connected():
            tools = client.list_tools()
            logger.info(f"[+] Kali container running ({len(tools)} tools available)")
        else:
            logger.warning("[-] Kali container not running")
        return None
    elif q == "/kali-tools":
        from mcp_bridge import get_kali_client
        client = get_kali_client()
        if client:
            tools = client.list_tools()
            for t in tools:
                logger.info(f"  kali_{t['name']}: {t['description'][:80]}")
        else:
            logger.warning("[-] No Kali client. Run /kali-connect first.")
        return None
    elif q.startswith("/chain "):
        parts = q.split(None, 2)
        target = parts[1] if len(parts) > 1 else ""
        ctype = parts[2] if len(parts) > 2 else "auto"
        if not target:
            logger.warning("Usage: /chain <target> [type]")
        else:
            from tools import ALL_TOOLS as _ALL
            tools_dict = {t.name: t for t in _ALL}
            chain = plan_chain(target, _ALL, ctype)
            logger.info(f"[planned] {chain.chain_type} chain with {len(chain.steps)} steps for {target}")
            for s in chain.steps:
                logger.info(f"  Step {s.step_id}: {s.tool_name} -> {s.resolved_input[:60]}")
            chain = execute_chain(chain, tools_dict, kg=kg)
            logger.info(chain_summary(chain))
        return None
    elif q == "/chains":
        logger.info("Available chain templates:")
        for name, steps in CHAIN_TEMPLATES.items():
            logger.info(f"  {name}: {len(steps)} steps")
            for s in steps:
                logger.info(f"    - {s['tool']}: {s['input']}")
        return None
    elif q.startswith("/wordlist "):
        target = q.split(None, 1)[1].strip() if len(q.split(None, 1)) > 1 else ""
        if target:
            result = generate_wordlist(kg, target)
            logger.info(result)
        else:
            logger.warning("Usage: /wordlist <target>")
        return None
    elif q.startswith("/dirlist "):
        target = q.split(None, 1)[1].strip() if len(q.split(None, 1)) > 1 else ""
        if target:
            result = generate_dirlist(target)
            logger.info(result)
        else:
            logger.warning("Usage: /dirlist <target>")
        return None
    elif q.startswith("/watch "):
        parts = q.split()
        target = parts[1] if len(parts) > 1 else ""
        wtype = parts[2] if len(parts) > 2 else "dns"
        interval = int(parts[3]) if len(parts) > 3 else 3600
        if target:
            wm = WatchManager(kg=kg)
            wid = wm.add_watch(target, wtype, interval)
            logger.info(f"[+] Watch {wid} started: {target} ({wtype}, every {interval}s)")
        else:
            logger.warning("Usage: /watch <target> [dns|cert|port] [interval_sec]")
        return None
    elif q == "/alerts":
        wm = WatchManager()
        alerts = wm.get_alerts(limit=20)
        if alerts:
            for a in alerts:
                logger.info(f"  [{a['created_at'][:16]}] {a['alert_type']}: {a['message']}")
        else:
            logger.info("No alerts yet.")
        return None
    elif q == "/api":
        logger.info("[*] Starting REST API server on http://localhost:8000 ...")
        import subprocess, sys
        subprocess.Popen([sys.executable, "-m", "uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000"])
        logger.info("[+] API server started. Try: curl http://localhost:8000/api/tools")
        return None
    elif q == "/dashboard":
        logger.info("[*] Starting web dashboard on http://localhost:5000 ...")
        import subprocess, sys
        subprocess.Popen([sys.executable, "dashboard.py"])
        logger.info("[+] Dashboard started. Open http://localhost:5000 in browser")
        return None
    elif q.startswith("/proxy ") and q != "/proxy-status" and q != "/proxy-off" and q != "/proxy-check":
        parts = q.split()
        if len(parts) < 4:
            logger.warning("Usage: /proxy <type> <host> <port> [user] [pass]")
            logger.info("  Types: socks5, socks4, http, https, tor")
        else:
            ptype, host, port = parts[1], parts[2], int(parts[3])
            user = parts[4] if len(parts) > 4 else ""
            pw = parts[5] if len(parts) > 5 else ""
            logger.info(set_proxy(ptype, host, port, user, pw))
        return None
    elif q == "/proxy-off":
        logger.info(unset_proxy())
        return None
    elif q == "/proxy-status":
        logger.info(proxy_status())
        return None
    elif q == "/proxy-check":
        logger.info(check_proxy())
        return None
    elif q == "/tor-check":
        logger.info(check_tor())
        return None
    elif q.startswith("/export-html"):
        parts = q.split(None, 1)
        path = parts[1].strip() if len(parts) > 1 else ""
        result = export_html(kg, path, query=q)
        logger.info(f"Report exported: {result}")
        return None
    elif q.startswith("/export-pdf"):
        parts = q.split(None, 1)
        path = parts[1].strip() if len(parts) > 1 else ""
        result = export_pdf(kg, path, query=q)
        logger.info(f"Report exported: {result}")
        return None

    # Not a command - run as agent query
    logger.info(f"\n{'='*60}")
    answer = run_agent_answer(q, conv_id=conv_id, kg=kg)
    logger.info(answer)
    logger.info(f"{'='*60}")
    return None
