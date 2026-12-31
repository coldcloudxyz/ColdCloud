-- ColdCloud AI machine core tables.
-- Safe to apply independently; all statements are idempotent.

CREATE TABLE IF NOT EXISTS customer_memory (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  lead_id TEXT NOT NULL,
  memory_type TEXT NOT NULL DEFAULT 'preference',
  memory_text TEXT NOT NULL,
  confidence REAL NOT NULL DEFAULT 0,
  source_message_id TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_customer_memory_lead
  ON customer_memory(workspace_id,lead_id,active,updated_at);

CREATE TABLE IF NOT EXISTS ai_tool_actions (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  lead_id TEXT,
  action_name TEXT NOT NULL,
  arguments_json TEXT NOT NULL DEFAULT '{}',
  permission_status TEXT NOT NULL DEFAULT 'pending',
  execution_status TEXT NOT NULL DEFAULT 'pending',
  result_summary TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_tool_actions_workspace
  ON ai_tool_actions(workspace_id,execution_status,created_at);

CREATE TABLE IF NOT EXISTS ai_evaluations (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  lead_id TEXT,
  provider_message_id TEXT,
  evaluation_type TEXT NOT NULL,
  score REAL,
  passed INTEGER NOT NULL DEFAULT 0,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_evaluations_workspace
  ON ai_evaluations(workspace_id,created_at);
