-- name: CreateOAuthClient :exec
INSERT INTO oauth_clients (id, name, redirect_uris) VALUES ($1, $2, $3);

-- name: GetOAuthClient :one
SELECT * FROM oauth_clients WHERE id = $1;

-- name: CreateWorkspaceWithCode :exec
WITH workspace AS (INSERT INTO workspaces DEFAULT VALUES RETURNING id)
INSERT INTO auth_codes (code_hash, client_id, workspace_id, redirect_uri, code_challenge, expires_at)
SELECT @code_hash, @client_id, workspace.id, @redirect_uri, @code_challenge, @expires_at FROM workspace;

-- name: CreateWorkspaceWithKey :exec
WITH workspace AS (INSERT INTO workspaces DEFAULT VALUES RETURNING id)
INSERT INTO tokens (hash, kind, workspace_id) SELECT @hash, 'key', workspace.id FROM workspace;

-- Deleting on read makes a code single-use even under concurrent requests.
-- name: TakeAuthCode :one
DELETE FROM auth_codes WHERE code_hash = $1 RETURNING *;

-- name: GetToken :one
SELECT * FROM tokens WHERE hash = $1;

-- name: CreateTokenPair :exec
INSERT INTO tokens (hash, kind, workspace_id, client_id, grant_id, expires_at) VALUES
    (@access_hash, 'access', @workspace_id, @client_id, @grant_id, @access_expires_at),
    (@refresh_hash, 'refresh', @workspace_id, @client_id, @grant_id, @refresh_expires_at);

-- Locks the workspace a token belongs to, so changes to a grant happen one at a
-- time. Without it, revoking a grant could miss tokens a concurrent refresh is
-- about to add.
-- name: LockTokenWorkspace :execrows
SELECT w.id FROM workspaces w JOIN tokens t ON t.workspace_id = w.id WHERE t.hash = $1 FOR UPDATE OF w;

-- name: RotateToken :execrows
UPDATE tokens SET rotated_at = now() WHERE hash = $1 AND kind = 'refresh' AND rotated_at IS NULL;

-- name: DeleteGrantAccessTokens :exec
DELETE FROM tokens WHERE grant_id = $1 AND kind = 'access';

-- name: DeleteGrant :exec
DELETE FROM tokens WHERE grant_id = $1;

-- name: DeleteToken :exec
DELETE FROM tokens WHERE hash = $1;

-- Written at most once a day, so it reveals little about when a workspace is used.
-- name: TouchWorkspace :exec
UPDATE workspaces SET last_active_at = now() WHERE id = $1 AND last_active_at < now() - interval '1 day';

-- name: DeleteWorkspace :exec
DELETE FROM workspaces WHERE id = $1;

-- Deleting a workspace cascades to its stacks, matches and tokens.
-- name: DeleteIdleWorkspaces :execrows
DELETE FROM workspaces WHERE last_active_at < now() - interval '90 days';

-- name: DeleteExpiredAuthCodes :execrows
DELETE FROM auth_codes WHERE expires_at < now();

-- Used refresh tokens are kept a while so reusing one still revokes its grant.
-- name: DeleteExpiredTokens :execrows
DELETE FROM tokens WHERE expires_at < now() OR rotated_at < now() - interval '7 days';

-- No token or code left means nobody can ever reach the workspace again.
-- name: DeleteUnreachableWorkspaces :execrows
DELETE FROM workspaces w WHERE w.created_at < now() - interval '1 day'
    AND NOT EXISTS (SELECT 1 FROM tokens t WHERE t.workspace_id = w.id)
    AND NOT EXISTS (SELECT 1 FROM auth_codes c WHERE c.workspace_id = w.id);

-- Sign-ins that never finished leave clients behind.
-- name: DeleteAbandonedClients :execrows
DELETE FROM oauth_clients o WHERE o.created_at < now() - interval '1 day'
    AND NOT EXISTS (SELECT 1 FROM tokens t WHERE t.client_id = o.id)
    AND NOT EXISTS (SELECT 1 FROM auth_codes c WHERE c.client_id = o.id);
