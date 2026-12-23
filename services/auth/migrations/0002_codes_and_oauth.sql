-- Sign-in codes: opening an emailed link no longer signs in by itself. The page behind it
-- offers to sign in there, or shows a 6-digit code to type on another device.

ALTER TABLE email_tokens ADD COLUMN browser_hash TEXT;     -- browser the link was requested from
ALTER TABLE email_tokens ADD COLUMN requested_from TEXT;   -- the same in words, shown before confirming

CREATE TABLE login_codes (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,  -- one live code per account
  code_mac TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL
);

-- OAuth 2.1 for agents (Model Context Protocol). Tokens are opaque and stored hashed, so
-- disconnecting an agent takes effect at once, and they are worthless as cew_token.

CREATE TABLE oauth_resources (
  resource TEXT PRIMARY KEY,       -- canonical URI of the MCP server
  name TEXT NOT NULL,
  scopes TEXT NOT NULL             -- JSON: scope -> what it allows, in words
);
INSERT INTO oauth_resources (resource, name, scopes) VALUES
  ('https://journey.cedrikewers.com/mcp', 'Journey',
   '{"journey:read":"See your journeys and trips","journey:write":"Add, change and delete journeys and trips"}');

CREATE TABLE oauth_clients (
  client_id TEXT PRIMARY KEY,      -- https URL (metadata document) or an id we issued
  name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,
  refresh_after TEXT,              -- metadata documents only: when to read them again
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE oauth_grants (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  last_used_at TEXT
);
CREATE INDEX idx_oauth_grants_user ON oauth_grants(user_id);

CREATE TABLE oauth_codes (
  code_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT
);

CREATE TABLE oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
  expires_at TEXT NOT NULL,
  used_at TEXT                     -- refresh tokens: when they were exchanged
);
CREATE INDEX idx_oauth_tokens_grant ON oauth_tokens(grant_id);
