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
