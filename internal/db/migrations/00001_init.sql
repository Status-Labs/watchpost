-- +goose Up

-- Advisories from OSV. record is the full OSV record minus free text, kept for
-- version matching and future fields.
CREATE TABLE vulns (
    id text PRIMARY KEY,
    aliases text[] NOT NULL DEFAULT '{}',
    summary text,
    details text,
    severity text,
    cvss_score real,
    published timestamptz,
    modified timestamptz NOT NULL,
    withdrawn timestamptz,
    record jsonb NOT NULL,
    synced_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX vulns_published_idx ON vulns (published);
CREATE INDEX vulns_aliases_idx ON vulns USING gin (aliases);

-- One row per package an advisory affects.
CREATE TABLE vuln_packages (
    vuln_id text NOT NULL REFERENCES vulns (id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (vuln_id, ecosystem, name)
);
CREATE INDEX vuln_packages_package_idx ON vuln_packages (ecosystem, name);

-- CISA's Known Exploited Vulnerabilities catalog, replaced wholesale on each sync.
CREATE TABLE kev (
    cve_id text PRIMARY KEY,
    vendor text NOT NULL,
    product text NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    required_action text NOT NULL,
    date_added timestamptz NOT NULL,
    due_date timestamptz,
    ransomware boolean NOT NULL DEFAULT false
);
CREATE INDEX kev_date_added_idx ON kev (date_added);

-- cursor is "<modified>\t<ecosystem>/<id>" of the last OSV record processed, so a
-- batch can stop partway through records sharing one timestamp.
CREATE TABLE sync_state (
    source text PRIMARY KEY,
    cursor text NOT NULL,
    last_run_at timestamptz NOT NULL,
    last_success_at timestamptz,
    last_error text
);

-- Records that failed to fetch or parse. The cursor moves past them; they're
-- retried a few times, then left for review.
CREATE TABLE sync_failures (
    source text NOT NULL,
    ecosystem text NOT NULL,
    vuln_id text NOT NULL,
    modified text NOT NULL,
    attempts integer NOT NULL DEFAULT 1,
    last_error text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, ecosystem, vuln_id)
);

-- Lets several app instances share one schedule: whoever takes the lease runs
-- the job. A row rather than an advisory lock, which transaction poolers break.
CREATE TABLE job_leases (
    name text PRIMARY KEY,
    started_at timestamptz NOT NULL,
    locked_until timestamptz NOT NULL
);

-- An anonymous workspace: no name, email or account. Reachable only through
-- tokens, which are stored as SHA-256 hashes.
CREATE TABLE workspaces (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_active_at timestamptz NOT NULL DEFAULT now()
);

-- MCP apps registered through Dynamic Client Registration. Public clients only.
CREATE TABLE oauth_clients (
    id text PRIMARY KEY,
    name text NOT NULL,
    redirect_uris text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE auth_codes (
    code_hash text PRIMARY KEY,
    client_id text NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    expires_at timestamptz NOT NULL
);

-- kind is access, refresh or key. A grant groups the tokens from one approval,
-- so a reused refresh token can revoke all of them.
CREATE TABLE tokens (
    hash text PRIMARY KEY,
    kind text NOT NULL,
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    client_id text REFERENCES oauth_clients (id) ON DELETE CASCADE,
    grant_id uuid,
    expires_at timestamptz,
    rotated_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tokens_grant_idx ON tokens (grant_id);
CREATE INDEX tokens_workspace_idx ON tokens (workspace_id);

CREATE TABLE stacks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id uuid NOT NULL REFERENCES workspaces (id) ON DELETE CASCADE,
    name text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX stacks_workspace_name_idx ON stacks (workspace_id, name);

-- Only ecosystem, package name and version: nothing else about the machine.
CREATE TABLE stack_items (
    stack_id uuid NOT NULL REFERENCES stacks (id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    PRIMARY KEY (stack_id, ecosystem, name, version)
);

-- Kept across reports while a package stays affected, so first_seen_at says
-- when it became an alert.
CREATE TABLE matches (
    stack_id uuid NOT NULL REFERENCES stacks (id) ON DELETE CASCADE,
    ecosystem text NOT NULL,
    name text NOT NULL,
    version text NOT NULL,
    vuln_id text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (stack_id, ecosystem, name, version, vuln_id)
);
CREATE INDEX matches_vuln_idx ON matches (vuln_id);

-- +goose Down
DROP TABLE matches, stack_items, stacks, tokens, auth_codes, oauth_clients, workspaces,
    job_leases, sync_failures, sync_state, kev, vuln_packages, vulns;
