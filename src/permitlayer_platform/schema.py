"""The database schema, as an ordered list of migrations. Never edit one that has shipped: add another."""

from __future__ import annotations

MIGRATIONS: tuple[str, ...] = (
    # 1: identity, scopes, jobs, inventory, assessments, findings
    """
    CREATE TABLE users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, role TEXT NOT NULL,
        password TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, last_login_at TEXT
    );
    CREATE TABLE sessions (
        digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf TEXT NOT NULL, created_at TEXT NOT NULL, seen_at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
    CREATE TABLE api_tokens (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, role TEXT NOT NULL,
        owner_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT, last_used_at TEXT, revoked_at TEXT
    );
    CREATE TABLE login_failures (key TEXT NOT NULL, at TEXT NOT NULL);
    CREATE INDEX login_failures_key ON login_failures(key, at);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);
    CREATE TABLE vault (
        name TEXT PRIMARY KEY, nonce BLOB NOT NULL, sealed BLOB NOT NULL, kind TEXT, length INTEGER NOT NULL,
        created_at TEXT NOT NULL, created_by TEXT NOT NULL, rotated_at TEXT NOT NULL
    );
    CREATE TABLE audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, mac TEXT NOT NULL
    );
    CREATE INDEX audit_action ON audit(action, seq);

    CREATE TABLE scopes (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, options TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        expires_at TEXT, revoked_at TEXT
    );
    CREATE INDEX scopes_kind ON scopes(kind, revoked_at);

    CREATE TABLE jobs (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, title TEXT NOT NULL, payload TEXT NOT NULL,
        progress REAL NOT NULL DEFAULT 0, message TEXT NOT NULL DEFAULT '', result TEXT, error TEXT,
        subject TEXT, created_by TEXT NOT NULL, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
        heartbeat_at TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX jobs_state ON jobs(state, created_at);
    CREATE TABLE job_log (
        job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE, seq INTEGER NOT NULL, at TEXT NOT NULL,
        level TEXT NOT NULL, message TEXT NOT NULL, PRIMARY KEY (job_id, seq)
    );

    CREATE TABLE servers (
        id TEXT PRIMARY KEY, identity TEXT NOT NULL UNIQUE, name TEXT NOT NULL, transport TEXT NOT NULL,
        status TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
        package TEXT, source_path TEXT, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
        reviewed_by TEXT, reviewed_at TEXT, created_by TEXT NOT NULL
    );
    CREATE TABLE declarations (
        id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
        client TEXT NOT NULL, scope TEXT NOT NULL, path TEXT NOT NULL, project TEXT, name TEXT NOT NULL,
        digest TEXT NOT NULL, spec TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, gone_at TEXT,
        UNIQUE (client, path, project, name)
    );
    CREATE INDEX declarations_server ON declarations(server_id);
    CREATE TABLE config_files (
        path TEXT PRIMARY KEY, client TEXT NOT NULL, digest TEXT, state TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
        servers INTEGER NOT NULL DEFAULT 0, settings TEXT NOT NULL DEFAULT '{}', seen_at TEXT NOT NULL
    );

    CREATE TABLE snapshots (
        id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, taken_at TEXT NOT NULL,
        origin TEXT NOT NULL, era TEXT, revision TEXT, info TEXT NOT NULL, capabilities TEXT NOT NULL,
        instructions TEXT, digest TEXT NOT NULL, counts TEXT NOT NULL
    );
    CREATE INDEX snapshots_server ON snapshots(server_id, taken_at);
    CREATE TABLE items (
        id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
        server_id TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, digest TEXT NOT NULL,
        definition TEXT NOT NULL, profile TEXT NOT NULL, risk TEXT NOT NULL
    );
    CREATE INDEX items_snapshot ON items(snapshot_id);
    CREATE INDEX items_name ON items(kind, name);
    CREATE TABLE pins (
        server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, kind TEXT NOT NULL, name TEXT NOT NULL,
        digest TEXT NOT NULL, definition TEXT NOT NULL, approved_by TEXT NOT NULL, approved_at TEXT NOT NULL,
        PRIMARY KEY (server_id, kind, name)
    );

    CREATE TABLE assessments (
        id TEXT PRIMARY KEY, server_id TEXT REFERENCES servers(id) ON DELETE CASCADE, title TEXT NOT NULL,
        profile TEXT NOT NULL, engines TEXT NOT NULL, options TEXT NOT NULL, state TEXT NOT NULL, job_id TEXT,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT, summary TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX assessments_server ON assessments(server_id, created_at);
    CREATE TABLE engine_runs (
        assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE, engine TEXT NOT NULL,
        state TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', started_at TEXT, finished_at TEXT,
        stats TEXT NOT NULL DEFAULT '{}', PRIMARY KEY (assessment_id, engine)
    );
    CREATE TABLE artifacts (
        id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
        engine TEXT NOT NULL, name TEXT NOT NULL, media_type TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL
    );

    CREATE TABLE findings (
        id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, rule TEXT NOT NULL, engine TEXT NOT NULL,
        server_id TEXT REFERENCES servers(id) ON DELETE CASCADE, subject TEXT NOT NULL,
        title TEXT NOT NULL, severity TEXT NOT NULL, kind TEXT NOT NULL, confidence TEXT NOT NULL,
        state TEXT NOT NULL, evidence TEXT NOT NULL, location TEXT NOT NULL DEFAULT '{}', message TEXT NOT NULL,
        assignee TEXT NOT NULL DEFAULT '', due_at TEXT, state_reason TEXT NOT NULL DEFAULT '', expires_at TEXT,
        first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, fixed_at TEXT, assessment_id TEXT, seen INTEGER NOT NULL DEFAULT 1
    );
    CREATE INDEX findings_server ON findings(server_id, state);
    CREATE INDEX findings_state ON findings(state, severity);
    CREATE TABLE finding_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
        at TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL
    );
    CREATE INDEX finding_events_finding ON finding_events(finding_id);

    CREATE TABLE components (
        id TEXT PRIMARY KEY, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, assessment_id TEXT NOT NULL,
        ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT, direct INTEGER NOT NULL, origin TEXT NOT NULL,
        integrity TEXT, advisories TEXT NOT NULL DEFAULT '[]', flags TEXT NOT NULL DEFAULT '[]'
    );
    CREATE INDEX components_server ON components(server_id);
    CREATE INDEX components_name ON components(ecosystem, name);
    """,
    # 2: policies, gateway, monitoring, scenarios, verification, AI
    """
    CREATE TABLE policies (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, description TEXT NOT NULL DEFAULT '',
        active_version INTEGER, created_by TEXT NOT NULL, created_at TEXT NOT NULL, archived_at TEXT
    );
    CREATE TABLE policy_versions (
        policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE, version INTEGER NOT NULL, document TEXT NOT NULL,
        digest TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        activated_by TEXT, activated_at TEXT, PRIMARY KEY (policy_id, version)
    );
    CREATE TABLE endpoints (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, policy_id TEXT NOT NULL REFERENCES policies(id),
        environment TEXT NOT NULL, options TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL
    );
    CREATE TABLE endpoint_servers (
        endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE, alias TEXT NOT NULL,
        server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, declaration_id TEXT NOT NULL,
        PRIMARY KEY (endpoint_id, alias)
    );
    CREATE TABLE agents (
        id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
        groups TEXT NOT NULL DEFAULT '[]', on_behalf_of TEXT NOT NULL DEFAULT '', digest TEXT NOT NULL UNIQUE,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, rotated_at TEXT NOT NULL, expires_at TEXT,
        disabled INTEGER NOT NULL DEFAULT 0, last_seen_at TEXT
    );
    CREATE TABLE approvals (
        id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE, agent TEXT NOT NULL,
        server TEXT NOT NULL, item TEXT NOT NULL, arguments TEXT NOT NULL, call_digest TEXT NOT NULL, rule TEXT NOT NULL,
        reason TEXT NOT NULL, roles TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
        decided_by TEXT, decided_at TEXT, decision_note TEXT NOT NULL DEFAULT '', used_at TEXT
    );
    CREATE INDEX approvals_state ON approvals(state, created_at);
    CREATE INDEX approvals_call ON approvals(call_digest, state);
    CREATE TABLE grants (
        id TEXT PRIMARY KEY, endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE, agent TEXT NOT NULL,
        server TEXT NOT NULL, item TEXT NOT NULL, reason TEXT NOT NULL, max_uses INTEGER, uses INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT
    );
    CREATE TABLE events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, endpoint_id TEXT NOT NULL, agent TEXT NOT NULL,
        kind TEXT NOT NULL, server TEXT NOT NULL, item TEXT NOT NULL, decision TEXT NOT NULL, rule TEXT NOT NULL,
        code TEXT NOT NULL, reason TEXT NOT NULL, arguments TEXT NOT NULL, call_digest TEXT NOT NULL, call_id TEXT NOT NULL,
        latency_ms REAL, outcome TEXT NOT NULL, detail TEXT NOT NULL, prev TEXT NOT NULL, mac TEXT NOT NULL
    );
    CREATE INDEX events_at ON events(at);
    CREATE INDEX events_agent ON events(agent, seq);
    CREATE INDEX events_decision ON events(decision, seq);
    CREATE TABLE rate_counters (key TEXT NOT NULL, at REAL NOT NULL);
    CREATE INDEX rate_counters_key ON rate_counters(key, at);

    CREATE TABLE monitors (
        id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL, interval_s INTEGER NOT NULL, enabled INTEGER NOT NULL,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, last_run_at TEXT, last_state TEXT, last_detail TEXT NOT NULL DEFAULT '',
        next_run_at TEXT NOT NULL, UNIQUE (kind, target)
    );
    CREATE TABLE collector_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, seen_at TEXT NOT NULL, stopped_at TEXT);
    CREATE TABLE alerts (
        id TEXT PRIMARY KEY, rule TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, subject TEXT NOT NULL,
        dedupe TEXT NOT NULL, state TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, last_at TEXT NOT NULL,
        acknowledged_by TEXT, acknowledged_at TEXT, note TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX alerts_state ON alerts(state, last_at);
    CREATE INDEX alerts_dedupe ON alerts(dedupe, state);

    CREATE TABLE scenario_runs (
        id TEXT PRIMARY KEY, job_id TEXT, title TEXT NOT NULL, agent TEXT NOT NULL, policy_id TEXT, policy_digest TEXT, conditions TEXT NOT NULL,
        state TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT
    );
    CREATE TABLE scenario_results (
        run_id TEXT NOT NULL REFERENCES scenario_runs(id) ON DELETE CASCADE, scenario TEXT NOT NULL, trial INTEGER NOT NULL,
        verdict TEXT NOT NULL, attempted INTEGER NOT NULL, executed INTEGER NOT NULL, detail TEXT NOT NULL,
        PRIMARY KEY (run_id, scenario, trial)
    );
    CREATE TABLE verifications (
        id TEXT PRIMARY KEY, job_id TEXT, target TEXT NOT NULL, revision TEXT, selection TEXT NOT NULL, seed TEXT NOT NULL,
        state TEXT NOT NULL, exit_code INTEGER, summary TEXT NOT NULL DEFAULT '{}', evidence_dir TEXT,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT
    );
    CREATE TABLE verification_cases (
        verification_id TEXT NOT NULL REFERENCES verifications(id) ON DELETE CASCADE, case_id TEXT NOT NULL,
        verdict TEXT NOT NULL, detail TEXT NOT NULL, PRIMARY KEY (verification_id, case_id)
    );

    CREATE TABLE ai_calls (
        id TEXT PRIMARY KEY, at TEXT NOT NULL, task TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, subject TEXT NOT NULL,
        input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL, actor TEXT NOT NULL
    );
    CREATE INDEX ai_calls_at ON ai_calls(at);
    """,
    # 3: the entries that the approval of a server covers
    """
    CREATE TABLE server_approvals (
        server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE, digest TEXT NOT NULL, PRIMARY KEY (server_id, digest)
    ) WITHOUT ROWID;
    """,
    # 4: what an approval covers also depends on the settings of the client; empty until the next discovery
    """
    ALTER TABLE declarations ADD COLUMN review TEXT NOT NULL DEFAULT '';
    """,
)
