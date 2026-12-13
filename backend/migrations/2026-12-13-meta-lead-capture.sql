-- Meta Page connections used by Facebook Lead Ads and Messenger capture.
-- Page access tokens are encrypted by the Worker before storage.
CREATE TABLE IF NOT EXISTS meta_page_connections (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  page_id TEXT NOT NULL,
  page_name TEXT NOT NULL DEFAULT '',
  page_access_token_encrypted TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'connected',
  subscribed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_meta_page_connections_workspace_page
ON meta_page_connections(workspace_id, page_id);
CREATE INDEX IF NOT EXISTS idx_meta_page_connections_page_status
ON meta_page_connections(page_id, status);
-- A Page can route webhooks to only one active workspace.
CREATE UNIQUE INDEX IF NOT EXISTS idx_meta_page_connections_active_page
ON meta_page_connections(page_id) WHERE status='connected';
