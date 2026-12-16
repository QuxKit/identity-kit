// The identity surface, bound to one executor, config and mail transport.
//
// `createIdentity` is a factory, not a singleton: config is an argument and
// never a module global, so two instances (a test and a worker) can hold
// different peppers and different databases in one process. The free functions
// each module exports are still the API; this binds the executor, clock and
// config over them for the common case where an application has one of each.

import { type Accounts, createAccounts } from './accounts.ts';
import { createCredentials } from './credentials.ts';
import { createEvents, type Events } from './events.ts';
import { createMailer } from './mail.ts';
import { type LinkResult, linkOrCreate, type ProviderClaims } from './oidc-link.ts';
import { createPgRateLimiter, type RateLimiter } from './ratelimit.ts';
import { realmOf } from './realm.ts';
import {
  clearedSessionCookie,
  cookieName,
  listSessions,
  resolveSession,
  revokeAllSessions,
  revokeSession,
  rotateSession,
  type SweepReport,
  sessionCookie,
  sessionLifetimes,
  sweepExpired,
  sweepExpiredSessions,
} from './sessions.ts';
import { sha256 } from './tokens.ts';
import type {
  Clock,
  IdentityConfig,
  Logger,
  MailSender,
  ResolvedSession,
  SecondFactor,
  SessionMeta,
  SessionSummary,
  SqlExecutor,
  UserId,
} from './types.ts';

export interface IdentityOptions {
  db: SqlExecutor;
  config: IdentityConfig;
  /** Where transactional mail goes. The library composes every message. */
  mail: MailSender;
  clock?: Clock;
  logger?: Logger;
  /** Wire identity-kit/mfa's hook here to make login require a second factor. */
  secondFactor?: SecondFactor;
  /**
   * The limiter in front of signup, login, reset request and verification
   * resend. Omit for the shipped Postgres token bucket over `db` (needs
   * sql/005_hardening.sql); pass `createMemoryRateLimiter()` for a single
   * process or tests; pass `null` to disable.
   */
  rateLimiter?: RateLimiter | null;
}

export interface Identity extends Accounts {
  // --- sessions ---
  /** Resolve a token. With `config.rotateSessions`, a read that renews the idle
   *  window rotates the token and returns it as `rotated` — set it as the cookie. */
  resolveSession(token: string, now?: Date): Promise<ResolvedSession | null>;
  /** A fresh identifier for a live session; the old token is dead on return. */
  rotateSession(token: string, now?: Date): Promise<{ token: string; tokenHash: string; expiresAt: Date } | null>;
  /** `meta` (ip, user agent) is recorded on the `session_revoked` event. */
  revokeSession(tokenHash: string, meta?: SessionMeta): Promise<void>;
  revokeAllSessions(userId: UserId, exceptTokenHash?: string, meta?: SessionMeta): Promise<number>;
  listSessions(userId: UserId): Promise<SessionSummary[]>;
  sweepExpiredSessions(now?: Date): Promise<number>;
  /** Every sweeper in one call: sessions, reset and verification tokens,
   *  pending logins, idle rate-limit buckets, security events past retention. */
  sweepExpired(now?: Date): Promise<SweepReport>;
  /** The security-events log (`sql/006_events.sql`): `list`, `record`, `sweep`. */
  events: Events;
  // --- oidc ---
  /**
   * Resolve a provider's claims to a local user, creating one if the linking
   * rules and `config.registration` both allow it.
   *
   * This is the supported way to call it. The free function in
   * `identity-kit/oidc` takes the policy as an optional argument, and an
   * optional argument on the one path a host thinks of as "logging in" is how
   * social sign-in quietly keeps creating accounts after signups were closed.
   */
  linkOrCreate(claims: ProviderClaims, now?: Date): Promise<LinkResult>;
  // --- cookies (config-driven; the host may ignore these and set its own) ---
  cookieName(): string;
  sessionCookie(token: string, expiresAt: Date, now?: Date): string;
  clearedSessionCookie(): string;
  // --- realms ---
  /** The realm this instance works in (`config.realm`, `''` by default). */
  readonly realm: string;
  /**
   * The same identity, bound to another realm (sql/010_realms.sql): accounts,
   * sessions, links and limits there, and none of this instance's. Same
   * executor, mail transport, clock and limiter.
   *
   * `appUrl` is the base for that realm's mail links, when it is served from
   * an address of its own — a school on its own domain sends reset links to
   * that domain, never to this instance's.
   *
   * The opt-in modules (`identity-kit/mfa`, `/passkeys`, `/magic`) take a
   * config of their own: give them `{ ...config, realm }` with the same name.
   */
  inRealm(realm: string, overrides?: { appUrl?: string }): Identity;
}

export function createIdentity(opts: IdentityOptions): Identity {
  const { db, config } = opts;
  const realm = realmOf(config);
  const clock: Clock = opts.clock ?? (() => new Date());
  const credentials = createCredentials(config);
  const mailer = createMailer(config, opts.mail);
  const { idleMs } = sessionLifetimes(config);
  const rateLimiter = opts.rateLimiter === undefined ? createPgRateLimiter({ db, clock }) : opts.rateLimiter;
  const accounts = createAccounts({
    db,
    config,
    credentials,
    mailer,
    clock,
    logger: opts.logger,
    secondFactor: opts.secondFactor,
    rateLimiter,
  });

  return {
    ...accounts,
    resolveSession: (token, now) =>
      resolveSession(db, token, now ?? clock(), { rotateOnRenewal: config.rotateSessions === true, realm, idleMs }),
    rotateSession: (token, now) => rotateSession(db, sha256(token), now ?? clock(), { realm }),
    revokeSession: (tokenHash, meta) => revokeSession(db, tokenHash, meta, clock()),
    revokeAllSessions: (userId, except, meta) => revokeAllSessions(db, userId, except, meta, clock()),
    listSessions: (userId) => listSessions(db, userId),
    sweepExpiredSessions: (now) => sweepExpiredSessions(db, now ?? clock()),
    sweepExpired: (now) => sweepExpired(db, now ?? clock(), { eventRetentionMs: config.eventRetentionMs }),
    events: createEvents(db, clock, config.eventRetentionMs),
    linkOrCreate: (claims, now) =>
      linkOrCreate(db, claims, now ?? clock(), { registration: config.registration, realm }),
    cookieName: () => cookieName(config),
    sessionCookie: (token, expiresAt, now) => sessionCookie(config, token, expiresAt, now ?? clock()),
    clearedSessionCookie: () => clearedSessionCookie(config),
    realm,
    inRealm: (name, overrides = {}) =>
      createIdentity({
        ...opts,
        // The limiter is shared, not rebuilt: its keys already carry the realm.
        rateLimiter,
        config: { ...config, realm: name, ...(overrides.appUrl ? { appUrl: overrides.appUrl } : {}) },
      }),
  };
}
