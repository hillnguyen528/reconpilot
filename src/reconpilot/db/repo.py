"""SQLite repo: kết nối (WAL), migration đánh số, helper upsert."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Path | str) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=30000")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> None:
    current = con.execute("PRAGMA user_version").fetchone()[0]
    files = sorted(
        (f for f in resources.files("reconpilot.db").joinpath("migrations").iterdir() if f.name.endswith(".sql")),
        key=lambda f: f.name,
    )
    for f in files:
        num = int(f.name.split("_", 1)[0])
        if num <= current:
            continue
        con.executescript("BEGIN;" + f.read_text(encoding="utf-8") + f";PRAGMA user_version={num};COMMIT;")


class Repo:
    def __init__(self, con: sqlite3.Connection):
        self.con = con

    # ---------- generic ----------
    def q(self, sql: str, *args) -> list[sqlite3.Row]:
        return self.con.execute(sql, args).fetchall()

    def one(self, sql: str, *args):
        return self.con.execute(sql, args).fetchone()

    def x(self, sql: str, *args) -> sqlite3.Cursor:
        return self.con.execute(sql, args)

    # ---------- runs ----------
    def create_run(self, run_id: str, engagement: str, profile: str, scope_sha: str) -> None:
        self.x("INSERT INTO runs VALUES (?,?,?,?,?,?,?)", run_id, engagement, profile, now(), None, "running", scope_sha)

    def finish_run(self, run_id: str, status: str) -> None:
        self.x("UPDATE runs SET status=?, finished_at=? WHERE id=?", status, now(), run_id)

    def stage_status(self, run_id: str, stage: str) -> str | None:
        r = self.one("SELECT status FROM stage_runs WHERE run_id=? AND stage=?", run_id, stage)
        return r["status"] if r else None

    def set_stage(self, run_id: str, stage: str, status: str, error: str | None = None) -> None:
        if status == "running":
            self.x(
                "INSERT INTO stage_runs VALUES (?,?,?,?,NULL,NULL) ON CONFLICT(run_id,stage) DO UPDATE "
                "SET status=excluded.status, started_at=excluded.started_at, finished_at=NULL, error=NULL",
                run_id, stage, status, now(),
            )
        else:
            self.x("UPDATE stage_runs SET status=?, finished_at=?, error=? WHERE run_id=? AND stage=?",
                   status, now(), error, run_id, stage)

    def previous_run(self, run_id: str) -> str | None:
        r = self.one("SELECT id FROM runs WHERE id<? AND status IN ('done','partial') ORDER BY id DESC LIMIT 1", run_id)
        return r["id"] if r else None

    # ---------- assets ----------
    def asset(self, type_: str, value: str, run_id: str, **cols) -> int:
        r = self.one("SELECT id FROM assets WHERE type=? AND value=?", type_, value)
        if r:
            aid = r["id"]
            self.x("UPDATE assets SET last_seen_run=? WHERE id=?", run_id, aid)
        else:
            aid = self.x(
                "INSERT INTO assets(type,value,in_scope,third_party,first_seen_run,last_seen_run) VALUES (?,?,?,?,?,?)",
                type_, value, cols.get("in_scope"), cols.get("third_party", 0), run_id, run_id,
            ).lastrowid
        self.seen(run_id, "asset", str(aid), type_)
        return aid

    def relate(self, src: int, dst: int, kind: str, run_id: str) -> None:
        self.x(
            "INSERT INTO relations VALUES (?,?,?,?) ON CONFLICT(src,dst,kind) DO UPDATE SET last_seen_run=excluded.last_seen_run",
            src, dst, kind, run_id,
        )

    def seen(self, run_id: str, kind: str, key: str, value: str | None = None) -> None:
        self.x("INSERT OR REPLACE INTO seen VALUES (?,?,?,?)", run_id, kind, key, value)

    def set_tech(self, run_id: str, asset_id: int, name: str, version: str | None, source: str, confidence: int) -> None:
        # lịch sử phiên bản nằm trong bảng seen; stage diff ghi version_changed vào changes
        self.x("INSERT OR REPLACE INTO technologies VALUES (?,?,?,?,?)", asset_id, name, version, source, confidence)
        self.seen(run_id, "tech", f"{asset_id}|{name}", version or "")

    # ---------- evidence / findings ----------
    def evidence(self, run_id: str, stage: str, tool: str, path: str, sha: str, line_no: int | None, excerpt: str) -> int:
        return self.x("INSERT INTO evidence(run_id,stage,tool,path,sha256,line_no,excerpt) VALUES (?,?,?,?,?,?,?)",
                      run_id, stage, tool, path, sha, line_no, excerpt[:4000]).lastrowid

    def upsert_finding(self, run_id: str, *, fingerprint: str, asset_id: int | None, source: str, template_id: str,
                       title: str, severity: str, cve: str | None, cvss: float | None, confidence: int,
                       evidence_id: int, matched_at: str, extra: dict) -> int:
        r = self.one("SELECT id, status FROM findings WHERE fingerprint=?", fingerprint)
        if r:
            fid = r["id"]
            # finding đã fixed mà xuất hiện lại -> new; false_positive do người/agent đặt thì giữ nguyên
            status = "new" if r["status"] == "fixed" else r["status"]
            self.x("UPDATE findings SET last_seen_run=?, evidence_id=?, status=?, extra=? WHERE id=?",
                   run_id, evidence_id, status, json.dumps(extra, ensure_ascii=False), fid)
        else:
            fid = self.x(
                "INSERT INTO findings(fingerprint,asset_id,source,template_id,title,severity,cve,cvss,status,confidence,"
                "evidence_id,first_seen_run,last_seen_run,matched_at,extra) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                fingerprint, asset_id, source, template_id, title, severity, cve, cvss, "new", confidence,
                evidence_id, run_id, run_id, matched_at, json.dumps(extra, ensure_ascii=False),
            ).lastrowid
        self.seen(run_id, "finding", str(fid), severity)
        return fid

    def audit(self, run_id: str | None, actor: str, tool: str, argv: list[str], targets_sha: str | None,
              exit_code: int | None, duration_ms: int) -> None:
        self.x("INSERT INTO audit_log(run_id,ts,actor,tool,argv,targets_sha256,exit_code,duration_ms) VALUES (?,?,?,?,?,?,?,?)",
               run_id, now(), actor, tool, json.dumps(argv), targets_sha, exit_code, duration_ms)
