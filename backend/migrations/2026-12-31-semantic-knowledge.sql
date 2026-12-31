-- Semantic embeddings for source-linked Business Brain chunks.
CREATE TABLE IF NOT EXISTS business_knowledge_embeddings (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  chunk_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  embedding_model TEXT NOT NULL,
  dimensions INTEGER NOT NULL,
  embedding_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(workspace_id,chunk_id)
);
CREATE INDEX IF NOT EXISTS idx_business_embeddings_workspace ON business_knowledge_embeddings(workspace_id,dimensions);
CREATE INDEX IF NOT EXISTS idx_business_embeddings_source ON business_knowledge_embeddings(workspace_id,source_id);
