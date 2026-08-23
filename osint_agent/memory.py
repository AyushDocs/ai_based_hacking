"""SQLite conversation memory."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any


class ConversationMemory:
    def __init__(self, db_path: str = "osint_memory.db") -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS conversations (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, title TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS turns (
                id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL,
                role TEXT NOT NULL, content TEXT NOT NULL,
                gathered_data TEXT DEFAULT '{}', created_at TEXT NOT NULL,
                FOREIGN KEY (conversation_id) REFERENCES conversations(id)
            );
            CREATE INDEX IF NOT EXISTS idx_turns_conv ON turns(conversation_id, created_at);
        """)
        self.conn.commit()

    def new_conversation(self, title: str = "") -> str:
        conv_id = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO conversations (id, created_at, title) VALUES (?, ?, ?)",
            (conv_id, datetime.now(timezone.utc).isoformat(), title),
        )
        self.conn.commit()
        return conv_id

    def list_conversations(self) -> list[dict[str, Any]]:
        cur = self.conn.execute("SELECT id, created_at, title FROM conversations ORDER BY created_at DESC")
        return [{"id": r[0], "created_at": r[1], "title": r[2]} for r in cur.fetchall()]

    def delete_conversation(self, conv_id: str) -> None:
        self.conn.execute("DELETE FROM turns WHERE conversation_id = ?", (conv_id,))
        self.conn.execute("DELETE FROM conversations WHERE id = ?", (conv_id,))
        self.conn.commit()

    def set_title(self, conv_id: str, title: str) -> None:
        self.conn.execute("UPDATE conversations SET title = ? WHERE id = ?", (title, conv_id))
        self.conn.commit()

    def add_turn(self, conv_id: str, role: str, content: str, gathered_data: dict[str, Any] | None = None) -> None:
        turn_id = str(uuid.uuid4())
        self.conn.execute(
            "INSERT INTO turns (id, conversation_id, role, content, gathered_data, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (turn_id, conv_id, role, content, json.dumps(gathered_data or {}), datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()

    def get_history(self, conv_id: str, limit: int = 20) -> str:
        cur = self.conn.execute(
            "SELECT role, content, gathered_data FROM turns WHERE conversation_id = ? ORDER BY created_at DESC LIMIT ?",
            (conv_id, limit),
        )
        rows = cur.fetchall()
        if not rows:
            return ""
        lines = []
        for role, content, gd_json in reversed(rows):
            label = "User" if role == "user" else "Assistant"
            lines.append(f"[{label}]: {content[:500]}")
            try:
                gd = json.loads(gd_json)
                if gd:
                    lines.append(f"  Gathered data keys: {list(gd.keys())}")
            except json.JSONDecodeError:
                pass
        return "\n".join(lines)

    def close(self) -> None:
        self.conn.close()
