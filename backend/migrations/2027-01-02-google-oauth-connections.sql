-- Workspace-scoped Google OAuth credentials. Tokens are encrypted by the Worker before storage.
CREATE TABLE IF NOT EXISTS google_connections (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('google_calendar','google_sheets')),
  google_account_id TEXT NOT NULL,
  email TEXT NOT NULL,
  access_token_encrypted TEXT NOT NULL,
  refresh_token_encrypted TEXT,
  scope TEXT NOT NULL,
  token_expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'connected',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(workspace_id, provider)
);
CREATE INDEX IF NOT EXISTS idx_google_connections_workspace ON google_connections(workspace_id, status);
