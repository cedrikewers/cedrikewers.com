-- Our own apps on phones sign in with OAuth, too. They cannot share the cookies of the website, and a
-- passkey needs a real browser, so they send the user here and come back through an address of their own.

ALTER TABLE oauth_clients ADD COLUMN ours INTEGER NOT NULL DEFAULT 0;  -- only ever set by hand, in here

INSERT INTO oauth_clients (client_id, name, redirect_uris, ours) VALUES
  ('journey-android', 'Journey for Android', '["com.cedrikewers.journey:/signin"]', 1);

-- The same interface the web app uses, apart from the one for agents: neither's tokens work for the other.
INSERT INTO oauth_resources (resource, name, scopes) VALUES
  ('https://journey.cedrikewers.com/api', 'Journey',
   '{"journey:read":"See your journeys, trips and photos","journey:write":"Add, change and delete journeys, trips and photos"}');
