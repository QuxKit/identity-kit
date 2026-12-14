// Whether an account may act at all — the one place that says so.
//
// Two states stop an account whatever credential it presents: it has been
// SUSPENDED by the host (sql/015_suspension.sql), or its owner has asked for
// it to be DELETED and the grace period is running. Each sign-in route used to
// check the second for itself and nothing checked at the points every route
// passes through, so a path that was added later, or that a host wires up
// itself (a social callback calling createSession), went straight past.
//
// These are those points: a session being created, a session or an API key
// being resolved, the provider issuing tokens. `locked_until` is deliberately
// not here: that is the wrong-password backoff, it belongs to the password
// door alone, and a password reset clears it.

import { IdentityError } from './errors.ts';
import type { SqlExecutor, UserId } from './types.ts';

export type Unavailable = 'suspended' | 'deletion_pending';

/** SQL for "this user row may act", for a `users` row under the given alias. */
export const mayAct = (alias: string): string =>
  `${alias}.suspended_at IS NULL AND ${alias}.deletion_requested_at IS NULL`;

/** Why a user row may not act, or null when it may. */
export const unavailable = (row: {
  suspended_at?: Date | null;
  deletion_requested_at?: Date | null;
}): Unavailable | null => (row.suspended_at ? 'suspended' : row.deletion_requested_at ? 'deletion_pending' : null);

/** Why this account may not act, or null when it may. `not_found` when there is no such account. */
export async function standingOf(db: SqlExecutor, userId: UserId): Promise<Unavailable | null> {
  const rows = await db.query<{ suspended_at: Date | null; deletion_requested_at: Date | null }>(
    'SELECT suspended_at, deletion_requested_at FROM identity.users WHERE id = $1',
    [userId],
  );
  const row = rows[0];
  if (!row) throw new IdentityError({ code: 'not_found', what: `user ${userId}` });
  return unavailable(row);
}
