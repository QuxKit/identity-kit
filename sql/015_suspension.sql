-- identity-kit: a suspended account. REQUIRED from 0.4.0: sessions, API keys
-- and the provider all read `suspended_at`.
--
-- Until now the only way a host could stop an account was to write
-- `locked_until`, which is the wrong-password backoff: a password reset clears
-- it, a social sign-in never reads it, and an API key resolves straight past
-- it. So "locked by an operator" lasted until the person asked for a reset
-- link. A suspension is its own state: set and lifted only by
-- identity.suspend() / identity.unsuspend(), and read at every place an
-- account can act (src/standing.ts).
--
-- Re-runnable.

ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS suspended_at timestamptz;
-- For the operator who looks later; never shown to the person.
ALTER TABLE identity.users ADD COLUMN IF NOT EXISTS suspended_reason text;

COMMENT ON COLUMN identity.users.suspended_at IS
  'Set by identity.suspend(): the account cannot sign in, hold a session, use an API key or be issued tokens until identity.unsuspend(). Not the login backoff (locked_until).';
