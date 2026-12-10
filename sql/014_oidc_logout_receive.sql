-- identity-kit: receiving back-channel logout (identity-kit/oidc `logout`).
--
--   psql -v ON_ERROR_STOP=1 -f sql/014_oidc_logout_receive.sql   (after 004_oidc.sql)
--
-- The consuming app's half of 013_oidc_backchannel.sql. Needed only by an app
-- that signs in against an issuer AND accepts its logout tokens.
--
--   oidc_logout_jtis    logout tokens already acted on, by issuer and `jti`, so
--                       a captured token cannot be replayed. A row is kept only
--                       as long as the token it records could still verify;
--                       `identity-kit/oidc`'s `sweep` drops the rest.
--
-- Additive and re-runnable.

CREATE SCHEMA IF NOT EXISTS identity;

CREATE TABLE IF NOT EXISTS identity.oidc_logout_jtis (
  issuer     text        NOT NULL,
  jti        text        NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (issuer, jti)
);

CREATE INDEX IF NOT EXISTS oidc_logout_jtis_expiry ON identity.oidc_logout_jtis (expires_at);
