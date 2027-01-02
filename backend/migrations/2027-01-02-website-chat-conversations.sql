-- Website Chat conversation persistence and public widget rate limiting.
CREATE TABLE IF NOT EXISTS website_chat_conversations (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  widget_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webchat_conv_workspace
  ON website_chat_conversations(workspace_id, updated_at);

CREATE TABLE IF NOT EXISTS website_chat_messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES website_chat_conversations(id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('user','assistant')),
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webchat_messages_conversation
  ON website_chat_messages(conversation_id, created_at);

CREATE TABLE IF NOT EXISTS website_chat_rate_limits (
  id TEXT PRIMARY KEY,
  widget_id TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webchat_rate_limits
  ON website_chat_rate_limits(widget_id, ip_hash, created_at);
