-- identity-kit: wrong-password backoff per (address, client), not per account.
--
--   psql -v ON_ERROR_STOP=1 -f sql/016_login_backoff.sql   (after 001_identity.sql)
--
-- Required by the core from this version: `login` reads and writes it.
--
-- The backoff used to live on the account (`users.locked_until`), and it was
-- checked before the password. So anybody who knew an address could lock its
-- owner out: about fifteen wrong guesses reached the fifteen-minute cap, one
-- more each time it lapsed kept it there, and the owner's right password was
-- answered as if it were wrong (issue #53). A mailbox address is public by
-- nature, so this was a remote lockout of whoever had one.
--
-- Now a run of wrong passwords slows down the client that typed them: the
-- (subject, client) pair, where subject is the address as `login` keys it
-- (email, or email/realm) and client is the caller's network address as the
-- rate limiter buckets it (an IPv6 client by its /64), or '' when the host
-- passes none. The owner on another network is not slowed by a stranger's
-- guesses. Unknown addresses are counted the same way, so the answer after
-- the sixth wrong try says nothing about whether the account exists.
--
-- A run is forgotten a day after its last failure, so an old typo never makes
-- the next one wait fifteen minutes. `users.locked_until` is still honoured as
-- an account-wide lock for hosts that set it themselves; the kit no longer
-- writes it. `users.failed_logins` still counts, for anybody who reads it.
--
-- Re-runnable: every statement is guarded.

CREATE SCHEMA IF NOT EXISTS identity;

CREATE TABLE IF NOT EXISTS identity.login_backoff (
  subject        text        NOT NULL,
  client         text        NOT NULL,
  failures       integer     NOT NULL DEFAULT 0,
  last_failed_at timestamptz NOT NULL,
  locked_until   timestamptz,
  PRIMARY KEY (subject, client)
);

CREATE INDEX IF NOT EXISTS login_backoff_last_failed_idx ON identity.login_backoff (last_failed_at);
