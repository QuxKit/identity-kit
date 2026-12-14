// Revoking refresh-token families (sql/012_oidc_refresh.sql).
//
// A family is one sign-in on one device, issued by `identity-kit/provider` to a
// client that may hold refresh tokens. Revoking it is one statement: the family
// is marked, and the access tokens issued to it are deleted in the same breath,
// so "revoked" takes effect on the next request and not five minutes later.
//
// This lives outside provider.ts because the CORE revokes too. A password
// change, a reset, an email change, a deletion request and "sign out
// everywhere" all end every session a person has, and a refresh token on a
// phone is a session by another name; leaving it alive would make the phone the
// one device a stolen password still works from. The core must not import the
// provider (and its JOSE dependency) to say so, and must not assume the
// provider's tables exist, so the hook checks for them first.

import { recordEvent } from './events.ts';
import type { SessionMeta, SqlExecutor, UserId } from './types.ts';

/** Why a family ended, kept on the row and on the event for an incident review. */
export type FamilyRevocationReason =
  /** A retired refresh token was presented again: theft, or a client bug. */
  | 'reuse'
  /** The app or the person asked (the revoke endpoint, the devices page). */
  | 'revoked'
  /** Every session was revoked: sign out everywhere, or an email change. */
  | 'signed_out'
  | 'password_changed'
  | 'password_reset'
  | 'email_changed'
  /** The account is closing, or no longer exists. */
  | 'account'
  /** The client lost the right to hold refresh tokens. */
  | 'client'
  /** An issuer this app signs in against sent a back-channel logout for the
   *  person (identity-kit/oidc `logout`). */
  | 'issuer_logout';

export interface RevokedFamily {
  id: string;
  userId: string;
  clientId: string;
}

/** Which families. Exactly one of these names them; `exceptFamilyId` spares the
 *  device a person is holding when they sign out the others. */
export type FamilyTarget = { familyId: string } | { userId: UserId; exceptFamilyId?: string } | { clientId: string };

/**
 * Revoke the live families `target` names, and delete their access tokens, in
 * one statement. Returns the ones this call revoked: a family already revoked
 * is not returned, so the count is of what changed.
 *
 * `now` may be omitted, as it may be on `recordEvent`; the database's clock is
 * used then.
 */
export async function revokeFamilies(
  db: SqlExecutor,
  target: FamilyTarget,
  reason: FamilyRevocationReason,
  now?: Date,
): Promise<RevokedFamily[]> {
  const familyId = 'familyId' in target ? target.familyId : null;
  const userId = 'userId' in target ? target.userId : null;
  const clientId = 'clientId' in target ? target.clientId : null;
  const except = 'userId' in target ? (target.exceptFamilyId ?? null) : null;
  const rows = await db.query<{ id: string; user_id: string; client_id: string }>(
    // The CASE is the guard: a target naming nothing matches nothing, rather
    // than every family in the table.
    `WITH gone AS (
       UPDATE identity.oidc_refresh_families
          SET revoked_at = COALESCE($5::timestamptz, now()), revoked_reason = $4
        WHERE revoked_at IS NULL
          AND CASE
                WHEN $1::uuid IS NOT NULL THEN id = $1::uuid
                WHEN $2::uuid IS NOT NULL THEN user_id = $2::uuid AND ($6::uuid IS NULL OR id <> $6::uuid)
                WHEN $3::text IS NOT NULL THEN client_id = $3::text
                ELSE false
              END
        RETURNING id, user_id, client_id
     ), dead AS (
       DELETE FROM identity.oidc_access_tokens WHERE family_id IN (SELECT id FROM gone)
     )
     SELECT id::text AS id, user_id::text AS user_id, client_id FROM gone`,
    [familyId, userId, clientId, reason, now ?? null, except],
  );
  return rows.map((r) => ({ id: r.id, userId: r.user_id, clientId: r.client_id }));
}

/**
 * The core's hook: every sign-in a user holds at the issuer's clients, ended.
 * Called wherever the core revokes every session. Safe on a database without
 * the provider's tables, where it does nothing. Returns how many refresh
 * families it revoked.
 *
 * Three things, in the caller's transaction when it has one, so a new password
 * and the end of the old sign-ins commit together:
 *
 *   - every refresh family (a phone or desktop app's sign-in), with its access
 *     tokens; one `device_session_revoked` event when any went;
 *   - the access tokens a web sign-in was given for `userinfo`, which belong to
 *     no family and would otherwise answer for their remaining five minutes;
 *   - with sql/013_oidc_backchannel.sql, a back-channel logout notice queued
 *     for every client the person signed in to that has a
 *     `backchannelLogoutUri`, for `deliverLogouts` to send. A consuming app
 *     keeps its own session, and this is the only way it hears.
 */
export async function revokeUserRefreshFamilies(
  db: SqlExecutor,
  userId: UserId,
  reason: FamilyRevocationReason,
  now?: Date,
  meta: SessionMeta = {},
): Promise<number> {
  const present = await db.query<{ families: string | null; logouts: string | null }>(
    `SELECT to_regclass('identity.oidc_refresh_families')::text AS families,
            to_regclass('identity.oidc_logout_deliveries')::text AS logouts`,
  );
  const tables = present[0];
  if (tables?.families == null) return 0;
  const gone = await revokeFamilies(db, { userId }, reason, now);
  if (gone.length > 0) {
    await recordEvent(db, {
      userId,
      kind: 'device_session_revoked',
      meta,
      at: now,
      metadata: { count: gone.length, reason },
    });
  }
  await db.query('DELETE FROM identity.oidc_access_tokens WHERE user_id = $1 AND family_id IS NULL', [userId]);
  // An authorization code not yet redeemed is a sign-in still in flight. Left
  // alone it could be redeemed in the minute AFTER everything was revoked, for
  // a new family that nothing would then end.
  await db.query('DELETE FROM identity.oidc_codes WHERE user_id = $1', [userId]);
  if (tables.logouts != null) await queueLogouts(db, userId, reason, now);
  return gone.length;
}

/**
 * Queue a back-channel logout for each client the person is signed in to, and
 * forget that they are: their next sign-in there records it again. A notice
 * already pending for the same person and client is left as it is.
 */
export async function queueLogouts(
  db: SqlExecutor,
  userId: UserId,
  reason: FamilyRevocationReason,
  now?: Date,
): Promise<number> {
  const rows = await db.query<{ id: string }>(
    `WITH signed_in AS (
       DELETE FROM identity.oidc_client_users WHERE user_id = $1 RETURNING client_id
     )
     INSERT INTO identity.oidc_logout_deliveries (client_id, user_id, reason, created_at, next_attempt_at)
     SELECT s.client_id, $1, $2, COALESCE($3::timestamptz, now()), COALESCE($3::timestamptz, now())
       FROM signed_in s JOIN identity.oidc_clients c ON c.client_id = s.client_id
      WHERE c.backchannel_logout_uri IS NOT NULL AND c.disabled_at IS NULL
     ON CONFLICT (client_id, user_id) WHERE delivered_at IS NULL AND abandoned_at IS NULL DO NOTHING
     RETURNING id::text AS id`,
    [userId, reason, now ?? null],
  );
  return rows.length;
}
