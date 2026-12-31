-- Complete Business Brain: structured catalog and source review workflow.
CREATE TABLE IF NOT EXISTS business_products (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'product',
  name TEXT NOT NULL,
  sku TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  price_amount TEXT NOT NULL DEFAULT '',
  currency TEXT NOT NULL DEFAULT 'INR',
  pricing_model TEXT NOT NULL DEFAULT 'fixed',
  availability TEXT NOT NULL DEFAULT 'available',
  features_json TEXT NOT NULL DEFAULT '[]',
  restrictions_json TEXT NOT NULL DEFAULT '[]',
  terms TEXT NOT NULL DEFAULT '',
  variants_json TEXT NOT NULL DEFAULT '[]',
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_business_products_workspace ON business_products(workspace_id,active,updated_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_business_products_sku ON business_products(workspace_id,sku) WHERE sku <> '';

CREATE TABLE IF NOT EXISTS business_source_reviews (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'needs_review',
  reviewed_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id,source_id)
);
CREATE INDEX IF NOT EXISTS idx_business_source_reviews_workspace ON business_source_reviews(workspace_id,status);

CREATE TABLE IF NOT EXISTS business_knowledge_chunks (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  chunk_index INTEGER NOT NULL,
  content_text TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(workspace_id,source_id,chunk_index)
);
CREATE INDEX IF NOT EXISTS idx_business_chunks_workspace_source ON business_knowledge_chunks(workspace_id,source_id,chunk_index);


-- Persistent, source-linked customer memory and auditable AI actions/evaluations.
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
CREATE INDEX IF NOT EXISTS idx_customer_memory_lead ON customer_memory(workspace_id,lead_id,active,updated_at);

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
CREATE INDEX IF NOT EXISTS idx_ai_tool_actions_workspace ON ai_tool_actions(workspace_id,execution_status,created_at);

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
CREATE INDEX IF NOT EXISTS idx_ai_evaluations_workspace ON ai_evaluations(workspace_id,created_at);
