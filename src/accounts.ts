// The account lifecycle. Every step names the mistake it is built to avoid,
// because these are the mistakes that get shipped, not obscure ones.
//
// Ported from a Prisma implementation to raw SQL over the SqlExecutor, so an
// adopter carries no ORM. The security properties are unchanged and are the
// reason to read the comments: enumeration-safety on signup and reset, a timing
// oracle closed on login, tokens burned on any use, backoff that is not a
// denial-of-service against the victim.

import { type Credentials, passwordProblemAsync } from './credentials.ts';
import { IdentityError } from './errors.ts';
import { deleteEventsFor, recordEvent } from './events.ts';
import type { Mailer } from './mail.ts';
import {
  type AddressAction,
  addressBucket,
  addressKey,
  BACKOFF_MEMORY_MS,
  limiterKey,
  type RateLimiter,
} from './ratelimit.ts';
import { realmOf, realmSubject } from './realm.ts';
import { revokeUserRefreshFamilies } from './refresh-families.ts';
import { assertRegistrationAllowed } from './registration.ts';
import { finishLogin } from './session-login.ts';
import { dropOutstandingLinks, revokeAllSessions, rotateSession, sessionLifetimes } from './sessions.ts';
import { expiresIn, issueToken, sha256 } from './tokens.ts';
import type {
  Clock,
  IdentityConfig,
  Logger,
  LoginResult,
  ResetResult,
  SecondFactor,
  SessionMeta,
  SignupInput,
  SqlExecutor,
  UserId,
} from './types.ts';

const VERIFICATION_TTL_S = 24 * 60 * 60;
/** Fifteen minutes, not a day: a reset token is a live credential in a way a
 *  verification token is not. */
const RESET_TTL_S = 15 * 60;
const DELETION_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
const UNVERIFIED_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** After this many consecutive failures FROM ONE CLIENT the wait starts
 *  doubling. Backoff, not a hard lock, and per (address, client), not per
 *  account: a per-account lock checked before the password is a DoS anyone
 *  who knows an address can point at its owner (issue #53, sql/016). */
const BACKOFF_AFTER = 5;
const BACKOFF_CAP_MS = 15 * 60 * 1000;

const normaliseEmail = (email: string) => email.trim().toLowerCase();

export interface AccountsDeps {
  db: SqlExecutor;
  config: IdentityConfig;
  credentials: Credentials;
  mailer: Mailer;
  clock: Clock;
  logger?: Logger;
  /** Optional. When present, a correct password on an account with a confirmed
   *  second factor returns `mfa_required` instead of a session. */
  secondFactor?: SecondFactor;
  /** Asked before signup, login, reset request and verification resend. `null`
   *  disables limiting (createIdentity supplies the Postgres one by default). */
  rateLimiter?: RateLimiter | null;
}

/** What `changePassword` reports. `rotated` is present only when
 *  `config.rotateSessions` is on and a `keepSessionHash` was given: that
 *  session now has a new token the host must set as the cookie. */
export interface PasswordChanged {
  rotated?: { token: string; tokenHash: string; expiresAt: Date };
}

export interface Accounts {
  signup(input: SignupInput): Promise<{ accepted: true }>;
  verifyEmail(token: string, now?: Date): Promise<boolean>;
  login(input: { email: string; password: string }, meta?: SessionMeta, now?: Date): Promise<LoginResult>;
  /** Re-send the verification link to an address whose account is unverified.
   *  Enumeration-safe: accepted either way, mail only to the address itself. */
  resendVerification(email: string, meta?: SessionMeta): Promise<{ accepted: true }>;
  requestPasswordReset(email: string, meta?: SessionMeta): Promise<{ accepted: true }>;
  /** `meta` (ip, user agent) is recorded on the `password_reset` event. */
  resetPassword(token: string, newPassword: string, now?: Date, meta?: SessionMeta): Promise<ResetResult>;
  /** `meta` (ip, user agent) is recorded on the `password_changed` event. */
  changePassword(
    userId: UserId,
    current: string,
    next: string,
    keepSessionHash?: string,
    now?: Date,
    meta?: SessionMeta,
  ): Promise<PasswordChanged>;
  /**
   * Stop an account, whatever credential it holds: every session and every
   * app's sign-in ends now, and until `unsuspend` it cannot sign in by any
   * door, resolve an API key it owns, or be issued tokens by the provider.
   * A password reset does not lift it. Nothing is deleted, so lifting it
   * restores the account as it was (signed out). `reason` is kept for the
   * operator and recorded on the `account_suspended` event; the person is
   * not told. Idempotent: suspending twice keeps the first time and reason.
   */
  suspend(userId: UserId, reason?: string, now?: Date, meta?: SessionMeta): Promise<void>;
  /** Lift a suspension. The person signs in again the usual way. A no-op when not suspended. */
  unsuspend(userId: UserId, now?: Date, meta?: SessionMeta): Promise<void>;
  requestDeletion(userId: UserId, now?: Date): Promise<void>;
  cancelDeletion(token: string, now?: Date): Promise<boolean>;
  purgeUnverified(now?: Date): Promise<number>;
  purgeDeleted(now?: Date): Promise<number>;
  /**
   * End every wrong-password backoff on an account, from every client: for an
   * operator handing somebody a new password, who means to let them in now.
   * A reset link does this itself.
   */
  clearLoginBackoff(userId: UserId): Promise<void>;
}

interface UserRow {
  id: string;
  email: string;
  password_hash: string | null;
  pepper_version: number;
  email_verified_at: Date | null;
  deletion_requested_at: Date | null;
  suspended_at: Date | null;
  failed_logins: number;
  locked_until: Date | null;
}

export function createAccounts(deps: AccountsDeps): Accounts {
  const { db, config, credentials, mailer, clock } = deps;
  const warn = (msg: string) => deps.logger?.warn(msg);
  // Every lookup that starts from what a caller presents is narrowed to this
  // realm (src/realm.ts): an address or a link from another realm is not found.
  const realm = realmOf(config);
  const subject = (email: string) => realmSubject(realm, email);
  const lifetimes = sessionLifetimes(config);

  const findByEmail = async (email: string): Promise<UserRow | null> => {
    const rows = await db.query<UserRow>(
      `SELECT id, email, password_hash, pepper_version, email_verified_at,
              deletion_requested_at, suspended_at, failed_logins, locked_until
         FROM identity.users WHERE realm = $1 AND email = $2`,
      [realm, email],
    );
    return rows[0] ?? null;
  };

  const issueVerification = async (
    exec: SqlExecutor,
    userId: UserId,
    purpose: 'verify_email' | 'cancel_deletion',
    expiresAt: Date,
    newEmail: string | null = null,
  ): Promise<string> => {
    const { plaintext, hash } = issueToken();
    // Issuing a new token deletes any outstanding one of the same purpose, so a
    // forwarded old email cannot be replayed after a fresh link is asked for.
    await exec.query('DELETE FROM identity.email_verification_tokens WHERE user_id = $1 AND purpose = $2', [
      userId,
      purpose,
    ]);
    await exec.query(
      `INSERT INTO identity.email_verification_tokens (token_hash, user_id, purpose, new_email, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [hash, userId, purpose, newEmail, expiresAt],
    );
    return plaintext;
  };

  /**
   * Refuse when the limiter says so. Runs before any database or argon2 work on
   * the paths it guards, so a limited request costs the server nothing.
   */
  const limit = async (key: string): Promise<void> => {
    if (!deps.rateLimiter) return;
    const decision = await deps.rateLimiter.hit(key);
    if (!decision.allowed) throw new IdentityError({ code: 'rate_limited', retryAfterMs: decision.retryAfterMs, key });
  };

  /** The per-address budget, asked before the per-account one so a limited address spends nothing else. */
  const limitAddress = async (action: AddressAction, address: string | null | undefined): Promise<void> => {
    const key = addressKey(action, address);
    if (key) await limit(key);
  };

  /**
   * The moment an address is first PROVED, by its verification link or a
   * reset link: whatever was attached to the account before that was attached
   * by someone who had not proved it. linkOrCreate makes an account, and a
   * session, for a provider's UNVERIFIED address, so a stranger could sign in
   * as victim@corp.example before the victim had an account; when the victim
   * then signed up and verified or reset, that stranger's link was still
   * there, and "already linked" signed them into the now-verified account for
   * good. So, before the address is marked verified, the links and sessions
   * made while it was not are ended. A no-op for an address already verified.
   */
  const dropUnprovenAccess = async (tx: SqlExecutor, userId: UserId, now: Date, linksOnly = false): Promise<void> => {
    const rows = await tx.query<{ unproven: boolean }>(
      'SELECT email_verified_at IS NULL AS unproven FROM identity.users WHERE id = $1 FOR UPDATE',
      [userId],
    );
    if (!rows[0]?.unproven) return;
    const present = await tx.query<{ links: string | null }>(
      `SELECT to_regclass('identity.oauth_identities')::text AS links`,
    );
    if (present[0]?.links != null) await tx.query('DELETE FROM identity.oauth_identities WHERE user_id = $1', [userId]);
    // A reset ends every session and sign-in itself, under its own reason.
    if (linksOnly) return;
    await tx.query('DELETE FROM identity.sessions WHERE user_id = $1', [userId]);
    await revokeUserRefreshFamilies(tx, userId, 'account', now);
  };

  /** The caller's network address as the backoff keys it: an IPv6 client by
   *  its /64, like the rate limiter; '' when the host passed none, which makes
   *  every caller one client and the backoff per address again. */
  const clientOf = (ip: string | null | undefined): string =>
    typeof ip === 'string' && ip.trim().length > 0 ? addressBucket(ip) : '';

  /** When this client may next try this address, if it is waiting. */
  const backoffUntil = async (subj: string, client: string, now: Date): Promise<Date | null> => {
    const rows = await db.query<{ locked_until: Date | null }>(
      'SELECT locked_until FROM identity.login_backoff WHERE subject = $1 AND client = $2',
      [subj, client],
    );
    const until = rows[0]?.locked_until;
    return until && until > now ? until : null;
  };

  // Incremented in place and read back, never read-then-written: two wrong
  // passwords arriving together must both count, or backoff can be held off
  // indefinitely by keeping the requests concurrent. Per (address, client):
  // the run slows the client that typed it, never the owner somewhere else.
  const recordFailure = async (userId: UserId | null, subj: string, client: string, now: Date): Promise<void> => {
    if (userId) {
      // Still counted on the account, for hosts that show it. Never a lock.
      await db.query('UPDATE identity.users SET failed_logins = failed_logins + 1, last_failed_at = $2 WHERE id = $1', [
        userId,
        now,
      ]);
    }
    const rows = await db.query<{ failures: number }>(
      `INSERT INTO identity.login_backoff AS b (subject, client, failures, last_failed_at)
       VALUES ($1, $2, 1, $3)
       ON CONFLICT (subject, client) DO UPDATE
         SET failures = CASE WHEN b.last_failed_at <= $4 THEN 1 ELSE b.failures + 1 END,
             locked_until = CASE WHEN b.last_failed_at <= $4 THEN NULL ELSE b.locked_until END,
             last_failed_at = $3
       RETURNING failures`,
      [subj, client, now, new Date(now.getTime() - BACKOFF_MEMORY_MS)],
    );
    const failures = rows[0]?.failures ?? 0;
    const overshoot = failures - BACKOFF_AFTER;
    if (overshoot < 0) return;
    const lockedUntil = new Date(now.getTime() + Math.min(1000 * 2 ** overshoot, BACKOFF_CAP_MS));
    // Only ever push the lock later, so a slower concurrent failure cannot pull
    // an already-longer lock back in.
    await db.query(
      `UPDATE identity.login_backoff SET locked_until = GREATEST(COALESCE(locked_until, $3), $3)
        WHERE subject = $1 AND client = $2`,
      [subj, client, lockedUntil],
    );
  };

  /** A right password from this client ends this client's run. Another
   *  client's run stands: the owner signing in must not hand a stranger who
   *  was guessing a fresh start. */
  const clearFailures = async (userId: UserId, subj: string, client: string): Promise<void> => {
    await db.query('UPDATE identity.users SET failed_logins = 0 WHERE id = $1', [userId]);
    await db.query('DELETE FROM identity.login_backoff WHERE subject = $1 AND client = $2', [subj, client]);
  };

  return {
    /**
     * Sign up, without telling the caller whether the address was taken. A
     * `409 already registered` turns this into an oracle for who has an account;
     * timing does the same if only one path runs argon2. So argon2 runs once on
     * both paths, an email is sent on both paths, and the return value is
     * identical on both paths.
     *
     * The limiter and the existing-address lookup come BEFORE any hashing, so a
     * limited request costs nothing and the taken-address path never hashes a
     * password it will not store — it burns the same work as a verification
     * against a fixed dummy instead, which is what keeps the timing equal.
     */
    async signup(input) {
      const email = normaliseEmail(input.email);
      // Asked FIRST, and deliberately before the address is looked up: a closed
      // door costs nothing to refuse, and the answer cannot depend on whether
      // the address exists — which is what lets this, the one branch here that
      // throws, leave the enumeration-safety of the rest intact.
      await assertRegistrationAllowed(config.registration, { email, via: 'password', invite: input.invite });

      const problem = await passwordProblemAsync(config, input.password);
      if (problem) throw new IdentityError({ code: 'weak_password', reason: problem });

      await limitAddress('signup_address', input.ipAddress);
      await limit(limiterKey('signup', subject(email), input.ipAddress));

      const existing = await findByEmail(email);
      if (existing) {
        await credentials.verifyAgainstDummy(input.password);
        await mailer.alreadyRegistered(email);
        return { accepted: true };
      }

      const passwordHash = await credentials.hashPassword(input.password);
      const inserted = await db.query<{ id: string }>(
        `INSERT INTO identity.users (email, email_display, name, password_hash, pepper_version, created_at, realm)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
        [email, input.email.trim(), input.name ?? null, passwordHash, config.pepperVersion, clock(), realm],
      );
      // biome-ignore lint/style/noNonNullAssertion: INSERT … RETURNING yields exactly one row
      const userId = inserted[0]!.id;
      const token = await issueVerification(db, userId, 'verify_email', expiresIn(VERIFICATION_TTL_S, clock()));
      await mailer.verifyAddress(email, token);
      return { accepted: true };
    },

    /**
     * Verify an address — and return nothing that authenticates. Making the
     * link a login turns any read access to the mailbox into account takeover
     * with no credential. Consumed in the same transaction that sets
     * email_verified_at, so a crash cannot leave a burned token on an unverified
     * account.
     */
    async verifyEmail(token, now = clock()) {
      const tokenHash = sha256(token);
      return db.transaction(async (tx) => {
        const rows = await tx.query<{ user_id: string; purpose: string; new_email: string | null; expires_at: Date }>(
          `SELECT user_id, purpose, new_email, expires_at FROM identity.email_verification_tokens
            WHERE token_hash = $1 AND user_id IN (SELECT id FROM identity.users WHERE realm = $2)`,
          [tokenHash, realm],
        );
        const row = rows[0];
        if (row?.purpose !== 'verify_email' || row.expires_at <= now) return false;

        await tx.query('DELETE FROM identity.email_verification_tokens WHERE token_hash = $1', [tokenHash]);
        if (row.new_email) {
          await tx.query(
            'UPDATE identity.users SET email = $2, email_display = $3, email_verified_at = $4 WHERE id = $1',
            [row.user_id, normaliseEmail(row.new_email), row.new_email, now],
          );
          // An email change is a change to how the account authenticates.
          await tx.query('DELETE FROM identity.sessions WHERE user_id = $1', [row.user_id]);
          await revokeUserRefreshFamilies(tx, row.user_id, 'email_changed', now);
        } else {
          await dropUnprovenAccess(tx, row.user_id, now);
          await tx.query('UPDATE identity.users SET email_verified_at = $2 WHERE id = $1', [row.user_id, now]);
        }
        return true;
      });
    },

    /**
     * Log in. Closes a timing oracle, session fixation, and lockout-as-DoS.
     *
     * Unknown email: the password is verified against a fixed dummy hash so work
     * and time match. Unverified or deletion-pending accounts get the same
     * generic failure as a wrong password — anything else re-opens enumeration.
     */
    async login(input, meta = {}, now = clock()) {
      const email = normaliseEmail(input.email);
      // Address + IP together: neither a distant attacker locking one victim
      // out, nor one IP spraying many accounts, gets an unmetered budget.
      await limitAddress('login_address', meta.ipAddress);
      await limit(limiterKey('login', subject(email), meta.ipAddress));
      const user = await findByEmail(email);
      const subj = subject(email);
      const client = clientOf(meta.ipAddress);

      // Waiting is decided for this client and this address, before anything
      // about the account: an address nobody has waits exactly as one in use
      // does, so the sixth wrong try says nothing about which it is. A lock a
      // host put on the account itself (`users.locked_until`) still stops
      // everybody; the kit no longer writes one.
      const clientLock = await backoffUntil(subj, client, now);
      const accountLock = user?.locked_until && user.locked_until > now ? user.locked_until : null;
      const until =
        clientLock && accountLock ? (clientLock > accountLock ? clientLock : accountLock) : (clientLock ?? accountLock);
      if (until) {
        // Still burn the work: an instant return while waiting would time it.
        await credentials.verifyAgainstDummy(input.password);
        if (user) {
          await recordEvent(db, {
            userId: user.id,
            kind: 'login_failed',
            meta,
            at: now,
            metadata: { reason: 'backoff' },
          });
        }
        return { kind: 'backoff', retryAfterSeconds: Math.ceil((until.getTime() - now.getTime()) / 1000) };
      }

      if (!user?.password_hash) {
        await credentials.verifyAgainstDummy(input.password);
        await recordFailure(null, subj, client, now);
        return { kind: 'failed' };
      }
      const failed = (reason: string) =>
        recordEvent(db, { userId: user.id, kind: 'login_failed', meta, at: now, metadata: { reason } });

      const ok = await credentials.verifyPassword(user.password_hash, input.password, user.pepper_version);
      if (!ok) {
        await recordFailure(user.id, subj, client, now);
        await failed('bad_password');
        return { kind: 'failed' };
      }

      // After the password check and returning the same generic failure: an
      // unverified or deletion-pending account must not be distinguishable from
      // a wrong password by anyone who does not already know it.
      // A suspended account is one of these too (src/standing.ts): the same
      // generic failure, so the password door says nothing about it either.
      if (!user.email_verified_at || user.deletion_requested_at || user.suspended_at) {
        await clearFailures(user.id, subj, client);
        await failed(user.suspended_at ? 'suspended' : user.deletion_requested_at ? 'deletion_pending' : 'unverified');
        return { kind: 'failed' };
      }

      await clearFailures(user.id, subj, client);

      if (credentials.needsRehash(user.password_hash, user.pepper_version)) {
        // The one moment the plaintext is available.
        const rehashed = await credentials.hashPassword(input.password);
        await db.query('UPDATE identity.users SET password_hash = $2, pepper_version = $3 WHERE id = $1', [
          user.id,
          rehashed,
          config.pepperVersion,
        ]);
      }

      // A confirmed second factor stops here with a pending token, never a
      // session — the intermediate state is the MFA module's single-purpose
      // table, never a half-privileged session (see identity-kit/mfa).
      if (deps.secondFactor) {
        const pending = await deps.secondFactor.pendingFor(user.id, now);
        if (pending) return { kind: 'mfa_required', pendingToken: pending };
      }

      return finishLogin(db, mailer, user.id, user.email, meta, now, deps.logger, 'password', lifetimes);
    },

    /**
     * Ask for a reset link. Same acceptance whether or not the address exists,
     * with an email either way — the unknown-address email is safe because it
     * goes only to the address itself.
     */
    async resendVerification(rawEmail, meta = {}) {
      const email = normaliseEmail(rawEmail);
      await limitAddress('verification_resend_address', meta.ipAddress);
      await limit(limiterKey('verification_resend', subject(email), meta.ipAddress));
      const user = await findByEmail(email);
      // Only an unverified account gets a link, and only at its own address; a
      // verified or unknown address gets nothing and the same acceptance.
      if (user && !user.email_verified_at) {
        const token = await issueVerification(db, user.id, 'verify_email', expiresIn(VERIFICATION_TTL_S, clock()));
        await mailer.verifyAddress(email, token);
      }
      return { accepted: true };
    },

    async requestPasswordReset(rawEmail, meta = {}) {
      const email = normaliseEmail(rawEmail);
      await limitAddress('password_reset_address', meta.ipAddress);
      await limit(limiterKey('password_reset', subject(email), meta.ipAddress));
      const user = await findByEmail(email);
      if (!user) {
        await mailer.resetUnknownAddress(email);
        return { accepted: true };
      }

      const { plaintext, hash } = issueToken();
      await db.transaction(async (tx) => {
        // One live token per user.
        await tx.query('DELETE FROM identity.password_reset_tokens WHERE user_id = $1', [user.id]);
        await tx.query(
          'INSERT INTO identity.password_reset_tokens (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
          [hash, user.id, expiresIn(RESET_TTL_S, clock())],
        );
      });
      await mailer.resetPassword(email, plaintext);
      return { accepted: true };
    },

    /**
     * Complete a reset. The token is burned on *any* use — success or failure —
     * inside the same transaction as the password write, so a link cannot be
     * replayed out of a mail archive, and a crash cannot leave a burned token
     * with the old password. A reset also proves control of the mailbox, so it
     * verifies the address and signs out every session.
     */
    async resetPassword(token, newPassword, now = clock(), meta = {}) {
      const tokenHash = sha256(token);
      const outcome = await db.transaction<
        { kind: 'invalid' } | { kind: 'weak'; message: string } | { kind: 'ok'; email: string }
      >(async (tx) => {
        // Burned first, and burned by the statement that finds it: the
        // alternative "burned only on failures we recognise" grows an exception
        // that leaves the token live, and a SELECT followed by a DELETE let two
        // requests carrying the same link both read it and both set a password.
        // The second DELETE now waits on the first and finds nothing.
        const rows = await tx.query<{ user_id: string; expires_at: Date }>(
          `DELETE FROM identity.password_reset_tokens
            WHERE token_hash = $1 AND user_id IN (SELECT id FROM identity.users WHERE realm = $2)
            RETURNING user_id, expires_at`,
          [tokenHash, realm],
        );
        const row = rows[0];
        if (!row) return { kind: 'invalid' };
        if (row.expires_at <= now) return { kind: 'invalid' };

        const problem = await passwordProblemAsync(config, newPassword);
        if (problem) return { kind: 'weak', message: problem };

        const passwordHash = await credentials.hashPassword(newPassword);
        // A reset proves the address, so it is a first verification too.
        await dropUnprovenAccess(tx, row.user_id, now, true);
        const updated = await tx.query<{ email: string }>(
          `UPDATE identity.users
              SET password_hash = $2, pepper_version = $3, failed_logins = 0,
                  locked_until = NULL, email_verified_at = $4
            WHERE id = $1 RETURNING email`,
          [row.user_id, passwordHash, config.pepperVersion, now],
        );
        // A reset proves the address: every client's backoff on it ends.
        // biome-ignore lint/style/noNonNullAssertion: UPDATE … RETURNING on the row the token named
        await tx.query('DELETE FROM identity.login_backoff WHERE subject = $1', [subject(updated[0]!.email)]);
        await tx.query('DELETE FROM identity.sessions WHERE user_id = $1', [row.user_id]);
        await dropOutstandingLinks(tx, row.user_id);
        // A phone app's refresh token is a session by another name.
        await revokeUserRefreshFamilies(tx, row.user_id, 'password_reset', now, meta);
        // In the transaction: the event and the new password commit together.
        await recordEvent(tx, { userId: row.user_id, kind: 'password_reset', meta, at: now });
        // biome-ignore lint/style/noNonNullAssertion: UPDATE … RETURNING on the row the token named
        return { kind: 'ok', email: updated[0]!.email };
      });

      if (outcome.kind === 'invalid') return { kind: 'invalid' };
      if (outcome.kind === 'weak') return { kind: 'weak_password', message: outcome.message };
      await mailer.passwordChanged(outcome.email).catch((e) => warn(`password-changed mail failed: ${String(e)}`));
      return { kind: 'done' };
    },

    /**
     * Change the password with the current one in hand. Every other session is
     * revoked; the one named by `keepSessionHash` survives — and, with
     * `config.rotateSessions`, is rotated (it just re-proved a credential, so
     * the identifier is renewed and `authenticatedAt` is refreshed).
     */
    async changePassword(userId, current, next, keepSessionHash, now = clock(), meta = {}) {
      const problem = await passwordProblemAsync(config, next);
      if (problem) throw new IdentityError({ code: 'weak_password', reason: problem });

      const rows = await db.query<{ email: string; password_hash: string | null; pepper_version: number }>(
        'SELECT email, password_hash, pepper_version FROM identity.users WHERE id = $1',
        [userId],
      );
      const user = rows[0];
      if (!user?.password_hash) throw new IdentityError({ code: 'no_password' });

      // Metered per account, before the hash is checked: a signed-in session is
      // not proof of the password, and without this a stolen cookie could guess
      // at it as fast as argon2 allows, then change it and sign the owner out.
      await limit(limiterKey('password_check', userId));
      const ok = await credentials.verifyPassword(user.password_hash, current, user.pepper_version);
      if (!ok) throw new IdentityError({ code: 'bad_credentials' });

      const passwordHash = await credentials.hashPassword(next);
      // One transaction, as in resetPassword: a failure after the new hash is
      // written must not leave the password changed and every old session,
      // and every app's sign-in, still alive. The hash is computed first, so
      // the slow part holds no locks.
      const result = await db.transaction<PasswordChanged>(async (tx) => {
        await tx.query('UPDATE identity.users SET password_hash = $2, pepper_version = $3 WHERE id = $1', [
          userId,
          passwordHash,
          config.pepperVersion,
        ]);
        await recordEvent(tx, { userId, kind: 'password_changed', meta, at: now });
        await dropOutstandingLinks(tx, userId);
        await revokeAllSessions(tx, userId, keepSessionHash, undefined, now, 'password_changed');
        const changed: PasswordChanged = {};
        if (keepSessionHash && config.rotateSessions) {
          const rotated = await rotateSession(tx, keepSessionHash, now, { authenticatedAt: now, realm });
          if (rotated) changed.rotated = rotated;
        } else if (keepSessionHash) {
          await tx.query('UPDATE identity.sessions SET authenticated_at = $2 WHERE token_hash = $1', [
            keepSessionHash,
            now,
          ]);
        }
        return changed;
      });
      await mailer.passwordChanged(user.email).catch((e) => warn(`password-changed mail failed: ${String(e)}`));
      return result;
    },

    /**
     * Request deletion. Sessions go immediately and the account can no longer
     * authenticate; the 7-day grace exists because deletion is the one
     * irreversible action and a favourite of an attacker covering their tracks.
     * `purgeDeleted` then hard-deletes, freeing the address for re-registration.
     */
    async suspend(userId, reason, now = clock(), meta = {}) {
      await db.transaction(async (tx) => {
        const rows = await tx.query<{ changed: boolean }>(
          `UPDATE identity.users u
              SET suspended_at = COALESCE(u.suspended_at, $2),
                  suspended_reason = CASE WHEN u.suspended_at IS NULL THEN $3 ELSE u.suspended_reason END
             FROM (SELECT id, suspended_at IS NULL AS changed FROM identity.users WHERE id = $1 AND realm = $4 FOR UPDATE) was
            WHERE u.id = was.id
          RETURNING was.changed`,
          [userId, now, reason ?? null, realm],
        );
        const row = rows[0];
        if (!row) throw new IdentityError({ code: 'not_found', what: `user ${userId}` });
        // Signed out everywhere, in the transaction that suspends: the same
        // reason as a deletion request, so every app is told (back-channel).
        // Repeated on a second call on purpose: it costs nothing and closes
        // anything created around the first.
        await revokeAllSessions(tx, userId, undefined, meta, now, 'account');
        if (row.changed) {
          await recordEvent(tx, {
            userId,
            kind: 'account_suspended',
            meta,
            at: now,
            metadata: { reason: reason ?? null },
          });
        }
      });
    },

    async unsuspend(userId, now = clock(), meta = {}) {
      const rows = await db.query<{ id: string }>(
        `UPDATE identity.users SET suspended_at = NULL, suspended_reason = NULL
          WHERE id = $1 AND realm = $2 AND suspended_at IS NOT NULL RETURNING id`,
        [userId, realm],
      );
      if (rows.length > 0) await recordEvent(db, { userId, kind: 'account_unsuspended', meta, at: now });
    },

    async requestDeletion(userId, now = clock()) {
      const rows = await db.query<{ email: string }>(
        'UPDATE identity.users SET deletion_requested_at = $2 WHERE id = $1 RETURNING email',
        [userId, now],
      );
      const user = rows[0];
      if (!user) throw new IdentityError({ code: 'not_found', what: `user ${userId}` });
      await revokeAllSessions(db, userId, undefined, undefined, undefined, 'account');
      const token = await issueVerification(db, userId, 'cancel_deletion', new Date(now.getTime() + DELETION_GRACE_MS));
      await mailer.deletionRequested(user.email, token);
    },

    async cancelDeletion(token, now = clock()) {
      const tokenHash = sha256(token);
      return db.transaction(async (tx) => {
        const rows = await tx.query<{ user_id: string; purpose: string; expires_at: Date }>(
          `SELECT user_id, purpose, expires_at FROM identity.email_verification_tokens
            WHERE token_hash = $1 AND user_id IN (SELECT id FROM identity.users WHERE realm = $2)`,
          [tokenHash, realm],
        );
        const row = rows[0];
        if (row?.purpose !== 'cancel_deletion' || row.expires_at <= now) return false;
        await tx.query('DELETE FROM identity.email_verification_tokens WHERE token_hash = $1', [tokenHash]);
        await tx.query('UPDATE identity.users SET deletion_requested_at = NULL WHERE id = $1', [row.user_id]);
        return true;
      });
    },

    /** Unverified accounts are purged, or the users table accumulates a
     *  permanent squatting layer over addresses their owners never registered. */
    async purgeUnverified(now = clock()) {
      const rows = await db.query<{ id: string }>(
        'DELETE FROM identity.users WHERE email_verified_at IS NULL AND created_at < $1 RETURNING id',
        [new Date(now.getTime() - UNVERIFIED_TTL_MS)],
      );
      await deleteEventsFor(
        db,
        rows.map((r) => r.id),
      );
      return rows.length;
    },

    /** Hard delete past the grace period. Identity is removed outright; any
     *  financial rows are a billing-side concern that anonymises rather than
     *  deletes, and lives with the ledger. */
    async purgeDeleted(now = clock()) {
      const rows = await db.query<{ id: string }>(
        'DELETE FROM identity.users WHERE deletion_requested_at < $1 RETURNING id',
        [new Date(now.getTime() - DELETION_GRACE_MS)],
      );
      // Events carry no foreign key (see sql/006_events.sql), so the purge
      // takes them along explicitly.
      await deleteEventsFor(
        db,
        rows.map((r) => r.id),
      );
      return rows.length;
    },

    async clearLoginBackoff(userId) {
      const rows = await db.query<{ email: string }>(
        'UPDATE identity.users SET failed_logins = 0, locked_until = NULL WHERE id = $1 AND realm = $2 RETURNING email',
        [userId, realm],
      );
      const email = rows[0]?.email;
      if (email) await db.query('DELETE FROM identity.login_backoff WHERE subject = $1', [subject(email)]);
    },
  };
}
