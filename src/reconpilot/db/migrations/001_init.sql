-- 001: schema MVP theo spec
CREATE TABLE runs (
  id TEXT PRIMARY KEY, engagement TEXT, profile TEXT,
  started_at TEXT, finished_at TEXT, status TEXT, scope_sha256 TEXT);

CREATE TABLE stage_runs (
  run_id TEXT, stage TEXT, status TEXT, started_at TEXT, finished_at TEXT,
  error TEXT, PRIMARY KEY (run_id, stage));

CREATE TABLE assets (
  id INTEGER PRIMARY KEY,
  type TEXT CHECK (type IN ('domain','subdomain','ip','service','url')),
  value TEXT NOT NULL,
  in_scope INTEGER, third_party INTEGER DEFAULT 0,
  first_seen_run TEXT, last_seen_run TEXT,
  UNIQUE (type, value));

CREATE TABLE relations (
  src INTEGER REFERENCES assets(id), dst INTEGER REFERENCES assets(id),
  kind TEXT CHECK (kind IN ('resolves_to','cname','has_service','serves','links_to')),
  last_seen_run TEXT, PRIMARY KEY (src, dst, kind));

CREATE TABLE services (
  asset_id INTEGER PRIMARY KEY REFERENCES assets(id),
  ip TEXT, port INTEGER, proto TEXT, name TEXT, product TEXT, version TEXT);

CREATE TABLE web_endpoints (
  asset_id INTEGER PRIMARY KEY REFERENCES assets(id),
  status INTEGER, title TEXT, server TEXT, cdn TEXT, tls_issuer TEXT,
  content_hash TEXT, soft404_hash TEXT, favicon_mmh3 TEXT);

CREATE TABLE technologies (
  asset_id INTEGER, name TEXT, version TEXT, source TEXT, confidence INTEGER,
  PRIMARY KEY (asset_id, name, source));

CREATE TABLE evidence (
  id INTEGER PRIMARY KEY, run_id TEXT, stage TEXT, tool TEXT,
  path TEXT, sha256 TEXT, line_no INTEGER, excerpt TEXT);

CREATE TABLE findings (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT UNIQUE,
  asset_id INTEGER REFERENCES assets(id),
  source TEXT, template_id TEXT, title TEXT,
  severity TEXT, cve TEXT, cvss REAL,
  status TEXT CHECK (status IN ('new','confirmed','likely','unverified','false_positive','fixed')),
  confidence INTEGER, evidence_id INTEGER REFERENCES evidence(id),
  first_seen_run TEXT, last_seen_run TEXT, analyst_note TEXT);

CREATE TABLE changes (
  id INTEGER PRIMARY KEY, run_id TEXT, asset_id INTEGER, finding_id INTEGER,
  kind TEXT, old_value TEXT, new_value TEXT);

CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY, run_id TEXT, ts TEXT, actor TEXT,
  tool TEXT, argv TEXT, targets_sha256 TEXT, exit_code INTEGER, duration_ms INTEGER);

-- Bổ sung cho MVP (không có trong spec gốc nhưng spec cần tới)
ALTER TABLE assets ADD COLUMN wildcard INTEGER DEFAULT 0;
ALTER TABLE findings ADD COLUMN matched_at TEXT;
ALTER TABLE findings ADD COLUMN extra TEXT;          -- JSON: remediation, references, repro...

CREATE TABLE dns_records (
  asset_id INTEGER, rtype TEXT, value TEXT, last_seen_run TEXT,
  PRIMARY KEY (asset_id, rtype, value));

CREATE TABLE urls (
  id INTEGER PRIMARY KEY, url TEXT UNIQUE, source TEXT, web_asset_id INTEGER,
  first_seen_run TEXT, last_seen_run TEXT);

-- quyết định của Scope Controller: host nào bị loại và vì sao
CREATE TABLE scope_decisions (
  run_id TEXT, asset_id INTEGER, allowed INTEGER, third_party INTEGER, reason TEXT,
  PRIMARY KEY (run_id, asset_id));

-- snapshot mỗi run để diff giữa hai run bất kỳ
CREATE TABLE seen (
  run_id TEXT, kind TEXT, key TEXT, value TEXT,
  PRIMARY KEY (run_id, kind, key));

-- targeted scan do agent yêu cầu
CREATE TABLE jobs (
  id TEXT PRIMARY KEY, run_id TEXT, action TEXT, asset_ids TEXT, tags TEXT,
  status TEXT, started_at TEXT, finished_at TEXT, result TEXT);

CREATE INDEX idx_assets_type ON assets(type, in_scope);
CREATE INDEX idx_findings_status ON findings(status, severity);
CREATE INDEX idx_seen_run ON seen(run_id, kind);
