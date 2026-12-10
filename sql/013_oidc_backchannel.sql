-- identity-kit: back-channel logout (OpenID Connect Back-Channel Logout 1.0).
--
--   psql -v ON_ERROR_STOP=1 -f sql/013_oidc_backchannel.sql   (after 012_oidc_refresh.sql)
--
-- The ISSUER's half. Required by `identity-kit/provider` from this release, as
-- 012 is: the issuer records every code exchange in `oidc_client_users`. A host
-- that does not use the provider does not need it, and the core checks for
-- these tables before touching them. An app that RECEIVES logout tokens
-- (identity-kit/oidc's `logout`) needs 014_oidc_logout_receive.sql instead.
--
-- The problem this answers. A consuming app exchanges a code, reads the ID
-- token and mints its OWN session in its own database. Until now nothing told
-- it when the person behind that session changed their password, reset it,
-- signed out everywhere or closed the account at the issuer, so an attacker's
-- session there outlived the response to the compromise by up to the app's own
-- session lifetime.
--
--   oidc_clients.backchannel_logout_uri
--                       where a client wants to be told. Registered by an
--                       operator, like a redirect_uri; null means the client is
--                       never told.
--   oidc_client_users   who has signed in to which client. Without it the
--                       issuer would have to tell EVERY client about every
--                       person, which hands each client the ids of people who
--                       never used it. A row goes when the person is signed out
--                       of that client, and comes back at their next sign-in.
--   oidc_logout_deliveries
--                       the outbox. A row is written in the SAME transaction as
--                       the revocation, so a revocation that commits is one that
--                       will be delivered; the network call happens later, in
--                       `deliverLogouts`, never inside that transaction.
--
-- Additive and re-runnable.

CREATE SCHEMA IF NOT EXISTS identity;

ALTER TABLE identity.oidc_clients ADD COLUMN IF NOT EXISTS backchannel_logout_uri text;

CREATE TABLE IF NOT EXISTS identity.oidc_client_users (
  client_id          text        NOT NULL REFERENCES identity.oidc_clients (client_id) ON DELETE CASCADE,
  user_id            uuid        NOT NULL REFERENCES identity.users (id) ON DELETE CASCADE,
  first_signed_in_at timestamptz NOT NULL,
  last_signed_in_at  timestamptz NOT NULL,
  PRIMARY KEY (client_id, user_id)
);

CREATE INDEX IF NOT EXISTS oidc_client_users_user ON identity.oidc_client_users (user_id);

CREATE TABLE IF NOT EXISTS identity.oidc_logout_deliveries (
  id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id       text        NOT NULL REFERENCES identity.oidc_clients (client_id) ON DELETE CASCADE,
  -- Not a foreign key: a deletion purges the user, and the apps must still be
  -- told about the person who is gone.
  user_id         uuid        NOT NULL,
  -- Why the sessions ended, as on the refresh families: for an incident review.
  reason          text        NOT NULL,
  created_at      timestamptz NOT NULL,
  attempts        integer     NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL,
  delivered_at    timestamptz,
  -- Given up after `attempts` failures. Kept, with the last error, so an
  -- operator can see which app never heard.
  abandoned_at    timestamptz,
  last_error      text
);

-- One pending notice per person per client: a second revocation before the
-- first is delivered says nothing new.
CREATE UNIQUE INDEX IF NOT EXISTS oidc_logout_deliveries_pending
  ON identity.oidc_logout_deliveries (client_id, user_id)
  WHERE delivered_at IS NULL AND abandoned_at IS NULL;

CREATE INDEX IF NOT EXISTS oidc_logout_deliveries_due
  ON identity.oidc_logout_deliveries (next_attempt_at)
  WHERE delivered_at IS NULL AND abandoned_at IS NULL;
