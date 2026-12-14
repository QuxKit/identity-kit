// identity-kit/oidc — Sign in with Google, Apple, or any OpenID Connect provider.
//
// The protocol is NOT hand-rolled: discovery, PKCE, state, nonce, code exchange
// and ID-token validation are openid-client's, a vetted implementation. What
// identity-kit owns is the one part that is application-specific and a takeover
// vector if wrong — the account-linking policy in oidc-link.ts. Everything here
// is the thin wiring between the two.
//
// The flow, and where the host holds state:
//
//   const { url, state, nonce, codeVerifier } = await oidc.begin('google');
//   // stash state/nonce/codeVerifier in the user's session; redirect to url
//   // ...provider redirects back to your callback...
//   const { outcome } = await oidc.complete('google', req.url, { state, nonce, codeVerifier });
//   if (outcome.kind === 'ok') mintSessionFor(outcome.userId);   // via the identity core
//
// Back-channel logout (sql/014_oidc_logout_receive.sql): an issuer that ends a
// person's sessions POSTs a logout token to the URI it has for this app. The
// route hands it to `logout`, which verifies it and ends every session of the
// local account linked to that person, then answers 200; a refusal is an
// IdentityError (`invalid_logout_token`) to answer 400:
//
//   const form = await req.formData();
//   await oidc.logout('quxcloud', String(form.get('logout_token') ?? ''));
//
// `complete` deliberately does NOT mint a session — the host decides what a new
// vs linked user gets (onboarding, a welcome), and session minting is the
// identity core's job (createSession). OAuth stands in for the password, not for
// the whole login.

import * as jose from 'jose';
import * as oauth from 'openid-client';

import { IdentityError } from './errors.ts';
import { type LinkResult, linkOrCreate, type ProviderClaims } from './oidc-link.ts';
import { revokeAllSessions } from './sessions.ts';
import type { Clock, RegistrationSetting, SqlExecutor } from './types.ts';

export interface OidcProvider {
  /** The issuer URL — `https://accounts.google.com`, `https://appleid.apple.com`. */
  issuer: string;
  clientId: string;
  /** The client secret. For Apple this is the signed JWT client secret the host
   *  generates; identity-kit takes it as an already-formed string. */
  clientSecret?: string;
  redirectUri: string;
  /** Defaults to `openid email profile`. `email` is required — this schema cannot
   *  create a user without one. */
  scopes?: readonly string[];
  /**
   * Permit `http://` for this provider. **Loopback only** — a non-loopback
   * issuer is refused with `invalid_config` — because plain http to a real
   * provider puts the authorization code and the ID token on the wire. It
   * exists for a local Keycloak / Dex in development and for the in-process
   * issuer the tests drive; never set it in production.
   */
  allowInsecureRequests?: boolean;
  /**
   * Verify the ID token's JWS signature against the provider's JWKS.
   *
   * Off by default, and that is the specification's position, not laziness: in
   * the code flow the ID token arrives over a direct TLS connection to the token
   * endpoint, so TLS server authentication already establishes who sent it
   * (OpenID Connect Core 3.1.3.7). Turn it on for non-repudiation. It is forced
   * on when `allowInsecureRequests` is set, because there is then no TLS doing
   * that job.
   */
  verifyIdTokenSignature?: boolean;
}

export interface OidcOptions {
  db: SqlExecutor;
  providers: Record<string, OidcProvider>;
  clock?: Clock;
  /**
   * Whether a social sign-in may CREATE an account, as opposed to signing an
   * existing one in. Pass the same value as `IdentityConfig.registration`;
   * omitted means open.
   *
   * This is the one that matters in practice. `complete()` is how a host
   * actually does social sign-in, so a policy set on the identity instance and
   * not here would close the password door and leave this one open — which is
   * the whole failure this setting exists to prevent.
   */
  registration?: RegistrationSetting;
  /**
   * The realm social sign-in links and creates accounts in (sql/010_realms.sql).
   * Pass the same value as `IdentityConfig.realm`, for the same reason as
   * `registration`: omitted means the default realm, `''`, so a school's
   * "Sign in with Google" would otherwise land in the wrong place.
   */
  realm?: string;
}

export interface BeginResult {
  /** Redirect the browser here. */
  url: string;
  /** Stash these until the callback — they bind this request to its response and
   *  are what make it CSRF- and replay-safe. */
  state: string;
  nonce: string;
  codeVerifier: string;
}

export interface VerifiedClaims {
  subject: string;
  email: string | null;
  emailVerified: boolean;
}

export interface OidcResult {
  outcome: LinkResult;
  claims: VerifiedClaims;
}

/** What a verified logout token said. */
export interface LogoutClaims {
  /** The person at the issuer: the `sub` the ID token carried at sign-in. */
  subject: string;
  /** The issuer's session id, when it sent one. identity-kit's issuer never
   *  does: its logouts are for the whole person. */
  sessionId: string | null;
  jti: string;
}

export interface LogoutResult {
  claims: LogoutClaims;
  /** The local accounts linked to that person here (normally one; none when
   *  they never signed in this way, which is not an error). */
  userIds: string[];
  /** Sessions ended, across them. */
  revoked: number;
}

/** The event a logout token carries (Back-Channel Logout 1.0, 2.4). */
const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
/** A logout token older than this is refused, whatever its `exp` says: it is
 *  sent the moment it is signed. */
const LOGOUT_MAX_AGE_S = 300;
const LOGOUT_CLOCK_TOLERANCE_S = 60;
const LOGOUT_ALGS = ['ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'EdDSA'];
const LOGOUT_TYPES = new Set(['logout+jwt', 'application/logout+jwt', 'jwt']);

export interface Oidc {
  begin(provider: string): Promise<BeginResult>;
  complete(
    provider: string,
    callbackUrl: string,
    checks: { state: string; nonce: string; codeVerifier: string },
  ): Promise<OidcResult>;
  /**
   * Verify a back-channel logout token from `provider` (Back-Channel Logout
   * 1.0, 2.6): signed by a key in its JWKS, `iss` the issuer, `aud` this
   * client, `iat` within five minutes, the logout event present, a `sub`, no
   * `nonce`, and a `jti` not seen before (recorded in sql/014). Throws
   * `invalid_logout_token` otherwise. Does not end any session; `logout` does.
   */
  verifyLogoutToken(provider: string, logoutToken: string): Promise<LogoutClaims>;
  /** Verify it, then end every session of the local account(s) linked to that
   *  person through `provider`, refresh families included. */
  logout(provider: string, logoutToken: string): Promise<LogoutResult>;
  /** Drop remembered logout-token ids that can no longer verify anyway. */
  sweep(): Promise<{ logoutJtis: number }>;
}

export function createOidc(opts: OidcOptions): Oidc {
  const clock: Clock = opts.clock ?? (() => new Date());
  // Discovery is a network round trip; cache the Configuration per provider.
  const configs = new Map<string, Promise<oauth.Configuration>>();

  const providerConfig = (name: string): OidcProvider => {
    const p = opts.providers[name];
    if (!p) throw new IdentityError({ code: 'unknown_provider', provider: name });
    return p;
  };

  const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

  const discover = (name: string): Promise<oauth.Configuration> => {
    let c = configs.get(name);
    if (!c) {
      const p = providerConfig(name);
      const issuerUrl = new URL(p.issuer);
      if (p.allowInsecureRequests && !LOOPBACK.has(issuerUrl.hostname)) {
        throw new IdentityError({
          code: 'invalid_config',
          reason: `oidc: allowInsecureRequests is loopback-only; ${issuerUrl.hostname} is not localhost`,
        });
      }
      const execute: ((config: oauth.Configuration) => void)[] = [];
      if (p.allowInsecureRequests) execute.push(oauth.allowInsecureRequests);
      // No TLS means no TLS-authenticated issuer, so the signature is the only
      // thing left that says who minted the token.
      if (p.verifyIdTokenSignature || p.allowInsecureRequests) execute.push(oauth.enableNonRepudiationChecks);
      c = oauth.discovery(issuerUrl, p.clientId, p.clientSecret, undefined, { execute }).then((config) => {
        // `execute` runs against the discovery request; the token exchange needs
        // the same flags set on the Configuration it later uses.
        for (const apply of execute) apply(config);
        // The token request's redirect_uri is the CONFIGURED one, always (#27).
        // openid-client derives it from the callback URL the host hands to
        // complete(), and a host behind a proxy hands over its bind address
        // (http://0.0.0.0:8080/...): a redirect_uri the issuer never minted a
        // code for, refused with a bare invalid_grant. It is also the wrong
        // way round for a check: what was registered should be what is sent,
        // not whatever the request claimed to be. The library's own answer
        // is this hook; the callback URL is left to carry the code and state.
        config[oauth.customFetch] = (url, options) => {
          if (options.body instanceof URLSearchParams && options.body.get('grant_type') === 'authorization_code') {
            options.body.set('redirect_uri', p.redirectUri);
          }
          return fetch(url, options as RequestInit);
        };
        return config;
      });
      configs.set(name, c);
    }
    return c;
  };

  const keySets = new Map<string, ReturnType<typeof jose.createRemoteJWKSet>>();
  const refuseLogout = (reason: string): never => {
    throw new IdentityError({ code: 'invalid_logout_token', reason });
  };

  async function verifyLogoutToken(name: string, logoutToken: string): Promise<LogoutClaims> {
    const p = providerConfig(name);
    const config = await discover(name);
    const meta = config.serverMetadata();
    if (!meta.jwks_uri) refuseLogout('the issuer publishes no jwks_uri');
    let keys = keySets.get(name);
    if (!keys) {
      keys = jose.createRemoteJWKSet(new URL(meta.jwks_uri as string));
      keySets.set(name, keys);
    }
    if (!logoutToken) refuseLogout('no logout_token');

    let payload: jose.JWTPayload;
    let typ: string | undefined;
    try {
      const verified = await jose.jwtVerify(logoutToken, keys, {
        issuer: meta.issuer,
        audience: p.clientId,
        algorithms: LOGOUT_ALGS,
        requiredClaims: ['iat', 'jti'],
        maxTokenAge: LOGOUT_MAX_AGE_S,
        clockTolerance: LOGOUT_CLOCK_TOLERANCE_S,
        currentDate: clock(),
      });
      payload = verified.payload;
      typ = verified.protectedHeader.typ;
    } catch (e) {
      return refuseLogout(e instanceof Error ? e.message : String(e));
    }
    // An ID token is a JWT signed by the same key for the same audience. What
    // keeps one from being replayed here as a logout is the type, the events
    // claim it never carries, and the nonce it usually does.
    if (typ !== undefined && !LOGOUT_TYPES.has(typ.toLowerCase())) refuseLogout(`typ ${typ}`);
    const events = payload.events;
    if (
      typeof events !== 'object' ||
      events === null ||
      typeof (events as Record<string, unknown>)[BACKCHANNEL_LOGOUT_EVENT] !== 'object'
    ) {
      refuseLogout('no back-channel logout event');
    }
    if ('nonce' in payload) refuseLogout('a logout token carries no nonce');
    if (typeof payload.sub !== 'string' || payload.sub === '') refuseLogout('no sub');
    if (typeof payload.jti !== 'string' || payload.jti === '') refuseLogout('no jti');
    const sid = typeof payload.sid === 'string' ? payload.sid : null;

    // Once only. Kept until the token could no longer verify by age.
    const iat = payload.iat as number;
    const keepUntil = new Date((iat + LOGOUT_MAX_AGE_S + LOGOUT_CLOCK_TOLERANCE_S) * 1000);
    const fresh = await opts.db.query(
      `INSERT INTO identity.oidc_logout_jtis (issuer, jti, expires_at) VALUES ($1, $2, $3)
       ON CONFLICT (issuer, jti) DO NOTHING RETURNING 1`,
      [meta.issuer, payload.jti, keepUntil],
    );
    if (fresh.length === 0) refuseLogout('this logout token was already used');
    return { subject: payload.sub as string, sessionId: sid, jti: payload.jti as string };
  }

  return {
    verifyLogoutToken,

    async logout(name, logoutToken) {
      const claims = await verifyLogoutToken(name, logoutToken);
      const rows = await opts.db.query<{ user_id: string }>(
        `SELECT user_id::text AS user_id FROM identity.oauth_identities
          WHERE realm = $1 AND provider = $2 AND subject = $3`,
        [opts.realm ?? '', name, claims.subject],
      );
      let revoked = 0;
      for (const { user_id } of rows) {
        revoked += await revokeAllSessions(opts.db, user_id, undefined, {}, clock(), 'issuer_logout');
      }
      return { claims, userIds: rows.map((r) => r.user_id), revoked };
    },

    async sweep() {
      const gone = await opts.db.query('DELETE FROM identity.oidc_logout_jtis WHERE expires_at < $1 RETURNING 1', [
        clock(),
      ]);
      return { logoutJtis: gone.length };
    },

    async begin(name) {
      const p = providerConfig(name);
      const config = await discover(name);
      const codeVerifier = oauth.randomPKCECodeVerifier();
      const codeChallenge = await oauth.calculatePKCECodeChallenge(codeVerifier);
      const state = oauth.randomState();
      const nonce = oauth.randomNonce();
      const url = oauth.buildAuthorizationUrl(config, {
        redirect_uri: p.redirectUri,
        scope: (p.scopes ?? ['openid', 'email', 'profile']).join(' '),
        state,
        nonce,
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
      });
      return { url: url.href, state, nonce, codeVerifier };
    },

    async complete(name, callbackUrl, checks) {
      const config = await discover(name);
      // openid-client verifies the state, the nonce, the PKCE binding and the ID
      // token's signature, issuer and audience — the checks that, skipped, are
      // the account-takeover bugs.
      const tokens = await oauth.authorizationCodeGrant(config, new URL(callbackUrl), {
        expectedState: checks.state,
        expectedNonce: checks.nonce,
        pkceCodeVerifier: checks.codeVerifier,
      });
      const idClaims = tokens.claims();
      if (!idClaims) throw new IdentityError({ code: 'no_id_token' });

      const email = typeof idClaims.email === 'string' ? idClaims.email : null;
      // Google sends a boolean; Apple sends the string "true". Coerce both.
      const emailVerified = idClaims.email_verified === true || idClaims.email_verified === 'true';
      const claims: VerifiedClaims = { subject: idClaims.sub, email, emailVerified };

      const providerClaims: ProviderClaims = {
        provider: name,
        subject: claims.subject,
        email: claims.email,
        emailVerified: claims.emailVerified,
      };
      const outcome = await linkOrCreate(opts.db, providerClaims, clock(), {
        registration: opts.registration,
        realm: opts.realm,
      });
      return { outcome, claims };
    },
  };
}

export type { LinkOptions, LinkResult, ProviderClaims } from './oidc-link.ts';
export { linkOrCreate } from './oidc-link.ts';
