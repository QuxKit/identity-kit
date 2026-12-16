# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Upgrading (login backoff, #53)

- **Apply `sql/016_login_backoff.sql`.** It is required: `login` reads and
  writes `identity.login_backoff`.
- **Pass `meta.ipAddress` to `login`.** The backoff is now per (address,
  client). Without a client address every caller is one client, and a
  stranger can hold an owner out again.

### Security

- **A stranger can no longer lock an owner out (#53).** The wrong-password
  backoff lived on the account and was checked before the password: about
  fifteen wrong guesses reached the fifteen-minute cap, one more each time it
  lapsed kept it there, and the owner's right password was answered as a
  wrong one until they reset it. It is now kept per (address, client network
  address), so it slows the client that typed the wrong passwords. It is
  forgotten a day after the last failure, and an unknown address waits
  exactly like a known one, so the wait no longer says an account exists.
  `users.locked_until` is still honoured as a host-set lock but never
  written; `users.failed_logins` still counts. New
  `identity.clearLoginBackoff(userId)`; `sweepExpired` reports `loginBackoff`.

### Upgrading (December 2026 hardening)

Three things a host has to do, or check, before taking this build:

1. **Apply `sql/015_suspension.sql`.** It is required: sessions, API keys and
   the provider read `users.suspended_at`, and without the column they fail.
2. **Send `Content-Type: application/json`** on every POST to the routes. A
   text body without it is now answered 415 (see Security below). A host
   that parses the body itself (Express `json()`) is unaffected.
3. **`linkOrCreate` has a new outcome, `{ kind: 'unavailable' }`**, and
   `createSession` can throw `account_unavailable`. A social callback that
   handled the named kinds and then assumed `ok` will not compile until it
   handles this one, which is the point: that callback used to sign a
   closing account back in.

If you set `trustProxy: true` on `nodeListener`, the client address is now the
LAST `X-Forwarded-For` entry (the one your proxy wrote). With more than one
proxy of your own in front, pass their number.

### Security

- **Beginning TOTP enrolment no longer switches off a factor that is in use.**
  `beginTotpEnrolment` reset `confirmed_at` on its upsert, so one call on an
  enrolled account (needing only a ten-minute-old session, not the password)
  removed its second factor with no event and no mail. It now refuses
  (`invalid_state`); `removeTotp` is how a factor comes off.
  `confirmTotpEnrolment` refuses a factor already confirmed.
- **A suspended or closing account is stopped at every door**, not only the
  ones that remembered to check (see `identity.suspend` under Added).
- **A text body must say it is JSON.** `routes().handle` parsed any text body.
  A cross-site HTML form could post a login that signed the visitor in as the
  attacker, or, from a sibling subdomain, drive any signed-in POST.
- **`trustProxy` trusted the caller.** `nodeListener` took the first
  `X-Forwarded-For` entry, which is whatever the client sent: a fresh
  rate-limit bucket for every request and a forged address in the security log.
  New export `forwardedClient(header, trustedProxies)`.
- **One address, many accounts.** Every limit was keyed on email + address, so
  each new email was a new bucket: one address could try ten passwords against
  every account, or have the reset mail sent to any number of strangers. A
  second budget per client address now runs in front (`signup_address`,
  `login_address`, `password_reset_address`, `verification_resend_address`,
  `magic_link_address`); IPv6 is counted by /64 (`addressBucket`).
- **Guesses at the current password are metered** (`password_check`, 10 per
  15 minutes per account) in `changePassword`.
- **Single-use means once, under concurrency.** A reset link, a magic link, a
  TOTP code, a recovery code and the five-guess bound on a pending login were
  each read and then written; requests arriving together all succeeded. Each is
  now decided by one statement.
- **Links mailed before a password change die with it**: outstanding reset
  links, magic links and logins waiting on a second factor are ended when the
  password is changed or reset. Unredeemed authorization codes are deleted when
  a person's sessions are all revoked.
- **A passkey's signature is verified before its counter is judged.** The
  counter check ran first, on unsigned bytes: a credential id was enough to
  learn the stored counter and to write a "cloned authenticator" entry into
  the owner's log.
- **A link made on an unproven address ends when the address is proved.**
  `linkOrCreate` creates an account for a provider's unverified address; that
  link used to survive the real owner verifying or resetting.
- **OIDC `redirect_uri` (issue 27).** The token request carries the configured
  `redirectUri`, not one derived from the callback URL the host passes.

### Added

- **`config.sessionLifetime: { idleMs?, absoluteMs? }`.** A host chooses how
  long a session lasts instead of taking 14 days idle and 30 absolute, which
  stay the defaults. The absolute end must be at least the idle window and at
  most 400 days; anything else is `invalid_config` when the instance (or
  `/mfa`, `/passkeys`, `/magic`) is made. `createSession` and `finishLogin` take
  the lifetimes as a new last argument; `sessionLifetimes(config)` works them
  out. Issue #56.
- **`identity.suspend(userId, reason?)` / `identity.unsuspend(userId)`**
  (`sql/015_suspension.sql`, **required**). The only way to stop an account used
  to be `locked_until`, the wrong-password backoff, which a reset link cleared
  and which social sign-in and API keys never read. A suspension ends every
  session and every app's sign-in, and until it is lifted the account cannot
  sign in by any door, hold a session, resolve an API key it owns, or be issued
  tokens by the provider. A password reset does not lift it. Nothing is deleted.
  Events `account_suspended` / `account_unsuspended`; error code
  `account_unavailable` (HTTP 403); `LinkResult` kind `unavailable`.
  `src/standing.ts` is the one rule, and a pending deletion is held to it too.
- Rate-limit rule names `password_check` and the five `*_address` budgets;
  exports `addressBucket`, `addressKey`, `AddressAction`, `forwardedClient`.

### Changed

- Dependencies: jose 6.3.1, @simplewebauthn/server 14.2.0, openid-client 6.9.1,
  @node-rs/argon2 2.2.2, otpauth 9.6.0 (ranges raised to match); Biome 2.6.11
  and @types/node 26.6.12 for development. `pnpm audit` is clean: the eight
  advisories it reported were all under the coverage tool (c8) and are
  overridden in `pnpm-workspace.yaml`.

### Added (earlier, unreleased)

- **Back-channel logout** (OpenID Connect Back-Channel Logout 1.0; issue #47).
  A web app that signs in against the issuer keeps its own session, and until
  now never heard when the person's sessions ended at the issuer.
  - Issuer (`sql/013_oidc_backchannel.sql`, **required with `012`** by
    `identity-kit/provider`): `registerClient({ backchannelLogoutUri })`;
    `ClientRecord.backchannelLogoutUri`; each code exchange records who signed in
    where; every revocation of all of a person's sessions (password change or
    reset, sign out everywhere, email or MFA change, deletion) queues a notice in
    the same transaction for each such client; `issuer.deliverLogouts({ limit,
    timeoutMs, fetch })` sends them as signed `logout+jwt` tokens, retrying with
    backoff and abandoning after twelve tries. Discovery advertises
    `backchannel_logout_supported`. `sweep()` reports `logoutDeliveries`.
    `BACKCHANNEL_LOGOUT_EVENT` is exported.
  - App (`sql/014_oidc_logout_receive.sql`, with `004`): `oidc.verifyLogoutToken`,
    `oidc.logout` (verify, then end every session of the linked account),
    `oidc.sweep()`. New error code `invalid_logout_token` (HTTP 400).
    New revocation reason `issuer_logout`.

- **Refresh tokens for the issuer's phone and desktop apps**
  (`sql/012_oidc_refresh.sql`, **required with `009`** by `identity-kit/provider`).
  Opt-in twice: `createOidcIssuer({ refreshTokens: true | { absoluteTtlMs,
  idleTtlMs, reuseGraceMs } })` and `registerClient({ allowRefresh: true })`,
  first-party clients only. A refresh token is issued at the code exchange when
  the authorization asked for `offline_access`; `token({ grantType:
  'refresh_token', refreshToken })` (or `issuer.refresh()`) rotates it. Every
  refresh retires the presented token; a retired token presented again revokes
  the whole family and its access tokens (`refresh_token_reuse` event), except
  within `reuseGraceMs` (default 10 s, `0` for strict) while the successor is
  unused, when the same successor is returned. Idle expiry 30 days, absolute 90,
  both configurable. Hashed at rest. A token presented under another client's id
  is refused and left alone. `issuer.revoke()` (RFC 7009), `deviceSessions(userId)`,
  `revokeDeviceSession(userId, id)`, `revokeDeviceSessions(userId, { exceptSessionId })`.
  `TokenResult` gains optional `refreshToken` and `sessionId`; `UserClaims` gains
  optional `sessionId`; `ClientRecord` gains `allowRefresh`; `Paths` gains
  `revocation`; `sweep()` reports `refreshFamilies`. `TokenInput.code`,
  `redirectUri` and `codeVerifier` are now optional in the type (still required
  for the code grant) so one route can pass both grants through. Discovery
  advertises `refresh_token`, `offline_access` and `revocation_endpoint` only on
  an issuer created with `refreshTokens`. An issuer created without it, and any
  client without the flag, behave exactly as before.
- The core ends refresh families wherever it ends every session:
  `changePassword`, `resetPassword`, an email change, `requestDeletion` and
  `revokeAllSessions` (which takes an optional sixth `reason`). A no-op on a
  database without the provider's tables. Events: `device_session_revoked`,
  `refresh_token_reuse`.
- **Realms** (`sql/010_realms.sql`, required): separate namespaces of accounts
  in one schema. `IdentityConfig.realm` names an instance's realm and
  `identity.inRealm(name, { appUrl })` binds another. One address can hold one
  account per realm; every lookup by address and every presented token (session,
  reset, verification, deletion cancel, magic link, pending MFA login, passkey
  assertion) is narrowed to the realm, so a credential from another realm is not
  found and is not burned. Rate-limit keys and social links (`oauth_identities`,
  now keyed `(realm, provider, subject)`) are per realm. `OidcOptions.realm`
  passes it to `createOidc`. The default realm is `''`; every existing account is
  in it and nothing changes for a host that never names one. API keys stay
  realm-free (their owner is opaque).
- **Rolling API keys** (`sql/011_apikey_roll.sql`, opt-in with `003`):
  `rollApiKey(id, { overlapMs })` mints a replacement with the same owner, name,
  scopes and environment, shown once, while the old key keeps resolving for the
  overlap (default 24 hours, 0 to 30 days, never past an expiry it already had).
  One replacement per key (unique index; the row is locked for the roll). A
  revoked, expired or already-rolled key is refused with the new
  `invalid_state` error (409 over HTTP). `revokeApiKey` works at any time and
  ends an overlap at once. `revokeAllApiKeys(ownerId)`, `getApiKey(id)` and
  `findApiKey(presented)` (any state, never marks the key used) for operators. `ApiKeySummary` gains `ownerId`, `environment`, `rolledFrom`,
  `replacedBy`, `rolledAt` and `state`; `ROLL_OVERLAPS` for dashboards. Routes:
  `POST /apikeys/:id/roll`; the router now matches `:id` in any segment. Event:
  `api_key_rolled`.

- `IdentityConfig.registration` closes account creation — `'open'` (the default,
  so nothing changes for an existing host), `'closed'`, or a function asked per
  attempt. Honoured on BOTH doors into `identity.users`: `signup`, and the
  new-user branch of `linkOrCreate`. Existing accounts sign in either way —
  closing registration locks the door, it does not evict anyone.
- `identity.linkOrCreate(claims, now?)` on the instance, which passes the
  configured policy for you. Prefer it over the free function in
  `identity-kit/oidc`: an optional argument on the path hosts think of as
  "logging in" is how social sign-in quietly keeps creating accounts after
  signups were closed.
- `SignupInput.invite`, passed through untouched to the `registration` policy.
  This kit has no invite store and never validates one, which is why
  invite-only is a function rather than a mode. `POST /signup` forwards a body
  `invite` field.
- `OidcOptions.registration` — `createOidc(...).complete()` is how a host
  actually does social sign-in, and it calls `linkOrCreate` itself, so a policy
  set only on the identity instance would have closed the password door and
  left this one open. Pass the same value in both places.
- `registration_closed` failure code (HTTP 403), the `LinkResult` variant
  `{ kind: 'registration_closed' }`, and the `registrationPolicy` /
  `assertRegistrationAllowed` helpers.

### Fixed

- `changePassword` writes the new hash, records the event and revokes the other
  sessions in **one transaction**, as `resetPassword` already did: a failure
  part way no longer leaves the password changed and the old sessions alive.
- Revoking all of a person's sessions now also deletes the five-minute OIDC
  access tokens issued without a refresh family (web sign-ins), which until now
  kept answering `userinfo` until they expired.

- **API keys stay within their prefix.** Instances with different prefixes can
  share `identity.api_keys`, and one owner can hold keys of several kinds (a
  workspace's chat keys and its registry tokens). `listApiKeys`, `getApiKey`,
  `revokeApiKey`, `rollApiKey` and `revokeAllApiKeys` now only see keys of the
  instance's own prefix: before, a list showed every kind the owner held and a
  revoke through one instance could revoke another kind's key.

- **An authorization code is bound to its client at redemption** (#45,
  `identity-kit/provider`). `token()` consumed a code by its hash alone and
  never compared the code's client with the client redeeming it, so another
  registered client holding the code, its PKCE verifier and the redirect URI was
  given an ID token whose audience was itself. It is now refused with
  `invalid_grant` (RFC 6749 §4.1.3). The client, the `redirect_uri` and the PKCE
  verifier are also checked **before** the code is consumed: a redemption that
  gets one wrong no longer uses the code up, so its owner can still sign in.
  The code is still single-use under concurrency (the consuming `UPDATE` is
  guarded, and carries the client). A host whose two clients shared one code by
  design was relying on the bug.

### Note for hosts calling `linkOrCreate` directly

Its new fourth argument is optional, so existing calls compile unchanged — and
keep creating accounts whatever `registration` says. Switch to
`identity.linkOrCreate(...)`, or pass `{ registration: config.registration }`.

## [0.2.0] - 2026-08-17

### Fixed

- `signup` stamps `identity.users.created_at` from the injected `clock` instead of
  letting it default to the database's `now()`. The two clocks could disagree, so
  `purgeUnverified` — which derives its cutoff from the injected clock — silently
  deleted nothing and unverified accounts accumulated. A regression test pins the
  stamp and both sides of the window.

### Added

- **Breached-password screening (opt-in)** — `passwordBreached(fetch, { endpoint?,
  strict?, padding?, timeoutMs? })` implements the k-anonymity range API (SHA-1
  computed locally, five hex characters sent, suffixes matched in process) and is
  wired in through `config.breachedPasswords`; `signup`, `resetPassword` and
  `changePassword` then refuse a breached password as `weak_password`. Fails open
  unless `strict`. New `passwordProblemAsync(config, password)`; `passwordProblem`
  is unchanged for the local rules.

- `oidc`: provider flags `allowInsecureRequests` (loopback-only `http://`, for a
  local Keycloak / Dex; anything else is `invalid_config`) and
  `verifyIdTokenSignature` (JWS validation against the provider's JWKS — off by
  default per OIDC Core 3.1.3.7, forced on when `allowInsecureRequests` is set).
  `oidc.begin` / `complete` are now exercised end to end against an in-process
  mock issuer (`test/mock-issuer.ts`, RS256 via `node:crypto`, no new
  dependency), including PKCE / state / nonce mismatches, a wrong signing key,
  a missing nonce claim and the account-takeover refusal.

- **`@quxkit/identity-kit/http`** — `routes({ identity, config, mfa?, apiKeys?,
  magic?, passkeys?, basePath?, csrf? })`: framework-neutral handlers
  (`{ method, path, headers, body, ip }` → `{ status, headers, body }`, `null`
  to fall through) for signup, verify, resend, login, logout, session, csrf,
  password reset request/confirm, password change, MFA begin/confirm/verify/
  remove, API-key create/list/revoke, magic request/consume and passkey
  register/authenticate/list/remove. Session cookies (including rotation) and
  `Authorization: Bearer` handled; `IdentityError` → status codes with the
  limiter key stripped. CSRF double-submit helper (`createCsrf`, `GET /csrf`,
  `csrf: true`). Adapters `nodeListener` (with `trustProxy`, a 413 body cap),
  `expressHandler`, `honoHandler`, typed against local interfaces — no
  framework dependency.

- **`@quxkit/identity-kit/magic`** — passwordless sign-in: `request({ email,
  ipAddress })` (enumeration-safe, rate-limit action `magic_link` 5/hour, one
  live token per user, 15-minute TTL, sha256 at rest, verified accounts only)
  and `consume({ token }, meta)` → session via `finishLogin` (`via:
  'magic_link'`), `mfa_required` when a second factor is wired, or `invalid`;
  event `magic_link_used`; `sweep`. Table `identity.magic_link_tokens`
  (`sql/008_magic.sql`); `SweepReport.magicLinkTokens`. `Mailer.magicLink` /
  `magicLinkUnknownAddress`.

- **`@quxkit/identity-kit/passkeys`** — WebAuthn over `@simplewebauthn/server`
  (a runtime dependency of this subpath; external in the build):
  `registerBegin` (recent-auth `EnrolmentProof`, shared with MFA via the new
  `reauth.ts`) / `registerFinish`, `authenticateBegin` (named user or
  discoverable) / `authenticateFinish` (through `finishLogin`, `via:
  'passkey'`), `list` / `rename` / `remove`, `sweepChallenges`. Tables
  `identity.passkeys` and `identity.webauthn_challenges`
  (`sql/007_passkeys.sql`); challenges are sha256 at rest with a TTL and spent
  on use. Typed errors `invalid_challenge`, `passkey_verification_failed`,
  `passkey_counter_regression`; rate-limit action `passkey_auth` (20/min per
  ip); `SweepReport.webauthnChallenges`. Events `passkey_registered` /
  `passkey_removed`. Tests drive a software authenticator (`test/soft-authenticator.ts`).

- **Security-events log** — `identity.events` (`sql/006_events.sql`,
  **required**): `login_succeeded` / `login_failed` (with a reason),
  `password_changed` / `password_reset`, `session_revoked`, `mfa_enrolled` /
  `mfa_removed`, `api_key_issued` / `api_key_revoked`, `passkey_registered` /
  `passkey_removed`, `magic_link_used`, each with `ip`, `user_agent`, `at`,
  `metadata`. Every existing flow records; `identity.events.list(userId,
  { limit, before })`, `.record`, `.sweep`; free functions `recordEvent`,
  `listEvents`, `sweepEvents`, `deleteEventsFor`; `config.eventRetentionMs`
  (default 90 days) applied by `sweepExpired()` (`SweepReport.events`).
  Optional trailing `meta: SessionMeta` on `changePassword`, `resetPassword`,
  `revokeSession`, `revokeAllSessions`, `confirmTotpEnrolment`, `removeTotp`,
  `revokeApiKey`, and `CreateApiKeyInput.meta`. `finishLogin` takes a
  `LoginMethod` recorded as `metadata.via`. Purges delete the account's events.

- `@quxkit/identity-kit/pg` — `pgExecutor(pool)`, the shipped node-postgres
  adapter (pinned-connection transactions, savepoints for nesting). `pg` is an
  optional peer dependency.
- `examples/password-login` — a runnable end-to-end quickstart.
- Portable CI (`.github/workflows/ci.yml`, Node 20/22, postgres:16 service) and a
  path-independent Gitea workflow; `release.yml` publishes with provenance on a
  `v*` tag; Dependabot; `CODEOWNERS`.
- Biome (`pnpm lint`, `pnpm format`) and c8 coverage (`pnpm test:coverage`) with
  ratcheting thresholds.
- `SECURITY.md`, `CONTRIBUTING.md`, this changelog.
- Test harness: `REQUIRE_DB=1` makes an unreachable database a failure instead
  of a skip; a database-free sanity suite for the harness itself.
- **Rate limiter seam** — `RateLimiter { hit(key, cost?) }` with a Postgres
  token bucket (`createPgRateLimiter`, table `identity.rate_limits`) and a
  memory one (`createMemoryRateLimiter`); applied to signup, login (address +
  IP), reset request, verification resend and MFA verify; `DEFAULT_RATE_LIMITS`;
  `rateLimiter: null` disables. Typed error `rate_limited` with `retryAfterMs`.
- `resendVerification(email)` — a fresh link for an unverified account,
  enumeration-safe.
- **Session rotation** — `rotateSession(token)`; `config.rotateSessions`
  rotates on sliding renewal (`ResolvedSession.rotated`) and on password / MFA
  change of the current session; `ResolvedSession.authenticatedAt`.
- `sweepExpired()` — sessions, reset + verification tokens, pending logins,
  idle rate-limit buckets in one call (`SweepReport`).
- `config.previousPeppers` — a pepper keyring so rotation actually works
  (an old-version hash verifies and is re-peppered on login).
- `totp.previousKeys` — a seal-key keyring; secrets are re-sealed under the
  current `keyVersion` on the next successful verification. Typed error
  `totp_key_version`.
- `apikeys`: `ApiKeySummary.revokedAt`; `revokeApiKey(id, now?)`.
- `sql/005_hardening.sql` — `users.last_failed_at`, `sessions.authenticated_at`,
  `identity.rate_limits`. **Required** by this version.
- New `IdentityError` codes: `rate_limited`, `reauth_required`,
  `invalid_config`, `enrolment_not_started`, `invalid_code`,
  `totp_key_version`, `unknown_provider`, `no_id_token`; README errors table.

### Changed

- `prepublishOnly` runs lint, typecheck, build and test.
- **`beginTotpEnrolment(userId, proof)`** now requires proof of recent
  authentication — `{ password }` or `{ sessionToken }` within
  `config.reauthWindowMs` (default 10 min) — and throws `reauth_required`
  otherwise. This is the one intentional signature change.
- `confirmTotpEnrolment` returns `{ recoveryCodes, rotated? }` (was
  `string[]`) and, with `removeTotp`, takes an optional `keepSessionHash`
  that survives (rotated) instead of everything being revoked.
- `changePassword` returns `PasswordChanged` (`{ rotated? }`; was `void`) and
  takes an optional `now`.
- `revokeApiKey` is a soft revoke (`revoked_at`), the row stays for audit.
- The nine bare `throw new Error` in mfa / apikeys / oidc are `IdentityError`s.

### Fixed

- The failed-login counter is incremented atomically (`failed_logins + 1 …
  RETURNING`); concurrent wrong passwords no longer lose increments, and
  `locked_until` only ever moves later.
- `pepper_version` was swallowed by `verifyPassword`'s catch and reported as
  a wrong password; it now surfaces as documented.
- Signup checks the limiter and the existing address before any hashing; the
  taken-address path burns a dummy verification so timing stays equal.

### Security

- Recovery-code verification checks every unused code (no early break).
- MFA enrolment requires recent authentication (above).
- Session identifiers rotate on privilege change and, opt-in, on renewal.

## [0.1.0]

Initial release: accounts (signup, verification, login with backoff, password
reset, deletion with grace), argon2id + pepper credentials, server-side sessions
with cookie helpers, and the opt-in `mfa`, `apikeys` and `oidc` entry points.
