"""Passive DNS + Certificate Monitor - background watchers with alerts."""
from __future__ import annotations
import json
import logging
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger(__name__)

DB_PATH = Path(__file__).parent / "monitors.db"


def _get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS watches (
        id TEXT PRIMARY KEY, target TEXT, watch_type TEXT,
        interval_sec INTEGER, last_check TEXT, active INTEGER DEFAULT 1,
        config TEXT DEFAULT "{}"
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS watch_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        watch_id TEXT, target TEXT, alert_type TEXT,
        message TEXT, data TEXT, created_at TEXT
    )""")
    conn.commit()
    return conn


class WatchManager:
    def __init__(self, kg: Any = None):
        self.kg = kg
        self.db = _get_db()
        self._threads: dict[str, threading.Thread] = {}
        self._stop = threading.Event()

    def add_watch(self, target: str, watch_type: str, interval_sec: int = 3600, config: dict | None = None) -> str:
        import uuid
        wid = uuid.uuid4().hex[:8]
        self.db.execute(
            "INSERT INTO watches (id, target, watch_type, interval_sec, config) VALUES (?,?,?,?,?)",
            (wid, target, watch_type, interval_sec, json.dumps(config or {})),
        )
        self.db.commit()
        self._start_watch(wid, target, watch_type, interval_sec, config or {})
        return wid

    def remove_watch(self, watch_id: str) -> bool:
        if watch_id in self._threads:
            self._stop.set()
            self._threads.pop(watch_id, None)
        cur = self.db.execute("DELETE FROM watches WHERE id=?", (watch_id,))
        self.db.commit()
        return cur.rowcount > 0

    def list_watches(self) -> list[dict]:
        rows = self.db.execute("SELECT * FROM watches WHERE active=1").fetchall()
        return [dict(r) for r in rows]

    def get_alerts(self, watch_id: str = "", limit: int = 50) -> list[dict]:
        if watch_id:
            rows = self.db.execute(
                "SELECT * FROM watch_alerts WHERE watch_id=? ORDER BY created_at DESC LIMIT ?",
                (watch_id, limit),
            ).fetchall()
        else:
            rows = self.db.execute(
                "SELECT * FROM watch_alerts ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def _start_watch(self, wid: str, target: str, wtype: str, interval: int, config: dict):
        def _loop():
            while not self._stop.is_set():
                try:
                    self._check(wid, target, wtype, config)
                except Exception as e:
                    logger.error(f"Watch {wid} error: {e}")
                self._stop.wait(interval)

        t = threading.Thread(target=_loop, daemon=True, name=f"watch-{wid}")
        self._threads[wid] = t
        t.start()

    def _check(self, wid: str, target: str, wtype: str, config: dict):
        now = datetime.now(timezone.utc).isoformat()
        self.db.execute("UPDATE watches SET last_check=? WHERE id=?", (now, wid))
        self.db.commit()

        if wtype == "dns":
            self._check_dns(wid, target, config)
        elif wtype == "cert":
            self._check_certs(wid, target, config)
        elif wtype == "port":
            self._check_ports(wid, target, config)

    def _check_dns(self, wid: str, target: str, config: dict):
        import dns.resolver
        current = set()
        for rtype in ["A", "AAAA", "MX", "NS", "CNAME"]:
            try:
                for rdata in dns.resolver.resolve(target, rtype):
                    current.add(f"{rtype}:{rdata}")
            except Exception:
                pass

        prev_key = f"dns_prev_{wid}"
        prev = set(json.loads(self.db.execute("SELECT config FROM watches WHERE id=?", (wid,)).fetchone()["config"]).get("dns_prev", "[]"))

        new_records = current - prev
        if new_records and prev:
            for rec in new_records:
                self._alert(wid, target, "dns_change", f"New DNS record: {rec}", {"record": rec})

        # Store current as previous
        cfg = json.loads(self.db.execute("SELECT config FROM watches WHERE id=?", (wid,)).fetchone()["config"])
        cfg["dns_prev"] = list(current)
        self.db.execute("UPDATE watches SET config=? WHERE id=?", (json.dumps(cfg), wid))
        self.db.commit()

        if self.kg:
            for rec in current:
                rtype, val = rec.split(":", 1)
                self.kg.add_entity("dns_record", val, {"type": rtype, "domain": target, "source": "monitor"})

    def _check_certs(self, wid: str, target: str, config: dict):
        try:
            resp = requests.get(
                f"https://crt.sh/?q=%.{target}&output=json",
                timeout=15,
            )
            if resp.status_code != 200:
                return
            data = resp.json()
            current_certs = set()
            for entry in data[:100]:
                name = entry.get("name_value", "")
                issuer = entry.get("issuer_name", "")
                not_before = entry.get("not_before", "")
                current_certs.add(f"{name}|{issuer}|{not_before}")

            prev_certs = set(config.get("cert_prev", []))
            new_certs = current_certs - prev_certs

            if new_certs and prev_certs:
                for cert in new_certs:
                    name, issuer, date = cert.split("|", 2)
                    self._alert(wid, target, "new_cert", f"New cert: {name} (issuer: {issuer[:50]})", {
                        "name": name, "issuer": issuer, "date": date,
                    })

            cfg = config.copy()
            cfg["cert_prev"] = list(current_certs)
            self.db.execute("UPDATE watches SET config=? WHERE id=?", (json.dumps(cfg), wid))
            self.db.commit()

            if self.kg:
                for cert in current_certs:
                    name, issuer, _ = cert.split("|", 2)
                    self.kg.add_entity("certificate", name, {"issuer": issuer, "domain": target, "source": "monitor"})
        except Exception as e:
            logger.error(f"Cert check failed for {target}: {e}")

    def _check_ports(self, wid: str, target: str, config: dict):
        import socket
        common_ports = [21, 22, 25, 53, 80, 110, 143, 443, 993, 995, 3306, 5432, 8080, 8443]
        current = set()
        for port in common_ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                if s.connect_ex((target, port)) == 0:
                    current.add(port)
                s.close()
            except Exception:
                pass

        prev_ports = set(config.get("port_prev", []))
        new_ports = current - prev_ports
        if new_ports and prev_ports:
            self._alert(wid, target, "new_port", f"New open ports: {new_ports}", {"ports": list(new_ports)})

        cfg = config.copy()
        cfg["port_prev"] = list(current)
        self.db.execute("UPDATE watches SET config=? WHERE id=?", (json.dumps(cfg), wid))
        self.db.commit()

    def _alert(self, watch_id: str, target: str, alert_type: str, message: str, data: dict):
        now = datetime.now(timezone.utc).isoformat()
        self.db.execute(
            "INSERT INTO watch_alerts (watch_id, target, alert_type, message, data, created_at) VALUES (?,?,?,?,?,?)",
            (watch_id, target, alert_type, message, json.dumps(data), now),
        )
        self.db.commit()
        logger.warning(f"ALERT [{alert_type}] {target}: {message}")

    def stop_all(self):
        self._stop.set()
        for t in self._threads.values():
            t.join(timeout=5)
        self._threads.clear()