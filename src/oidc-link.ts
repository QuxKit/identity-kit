// The account-linking policy — the one security-critical decision in OIDC, and
// the reason identity-kit owns an OIDC module at all rather than telling you to
// use a library directly.
//
// The classic social-login takeover: an attacker signs in with Google for an
// email they do not control and gets attached to an existing password account
// for that email. The defence is a rule that is easy to state and easy to get
// subtly wrong, so it lives here as one pure function, tested directly against
// crafted claims with no provider in the loop:
//
//   1. Already linked (provider + subject known) -> that user. Always safe.
//   2. Not linked, provider asserts a VERIFIED email that matches a LOCAL account
//      whose email is ALSO verified -> link them. Both sides proved the address.
//   3. Not linked, an email that matches a local account but either side is
//      unverified -> REFUSE (conflict). Linking here is the takeover; creating a
//      duplicate is impossible (unique email). The host asks the user to sign in
//      the existing way first, then link from settings.
//   4. Otherwise -> create a new user, email verified only if the provider
//      verified it. No password — subject to `registration`, because this is
//      the second door into identity.users and the one a host closing signups
//      forgets, social sign-in reading as "logging in".
//
// A provider that returns no email cannot create a user in this schema (email is
// NOT NULL, UNIQUE), so that is its own outcome rather than a swallowed error.
//
// All four rules run inside one realm (src/realm.ts): a link, an address match
// and a new account are all in `options.realm`, so the same Google account can
// be linked once at each of two schools and neither link reaches the other.

import { realmOf } from './realm.ts';
import { registrationPolicy } from './registration.ts';
import { unavailable } from './standing.ts';
import type { RegistrationSetting, SqlExecutor } from './types.ts';

export interface ProviderClaims {
  /** The provider key, e.g. 'google' or 'apple'. */
  provider: string;
  /** The provider's stable identifier for the user — the `sub` claim. Never the
   *  email, which can change and be reassigned. */
  subject: string;
  email: string | null;
  /** Whether the PROVIDER asserts the email is verified. Coerced by the caller
   *  from the `email_verified` claim (Google sends a boolean, Apple a string). */
  emailVerified: boolean;
}

export type LinkResult =
  | { kind: 'ok'; userId: string; isNewUser: boolean }
  /** An existing local account owns this email but the link is not safe to make
   *  automatically. The host should have the user authenticate the existing way
   *  and link from account settings. */
  | { kind: 'conflict'; email: string }
  /** The provider returned no email; this schema cannot create a user without
   *  one. Request the `email` scope. */
  | { kind: 'no_email' }
  /** The identity belongs to an account that may not act: the host suspended
   *  it, or its deletion is pending (src/standing.ts). Nothing is linked. The
   *  provider has just vouched for the person, so the host may say why. */
  | { kind: 'unavailable'; reason: 'suspended' | 'deletion_pending' }
  /** No account exists for this identity and `registration` refused to create
   *  one. Only ever returned for a would-be NEW user: an existing account signs
   *  in through the branches above whatever registration says. */
  | { kind: 'registration_closed'; email: string; reason: string };

export interface LinkOptions {
  /**
   * Whether a NEW account may be created here. Omitted means open, which is
   * what this function did before the option existed.
   *
   * Prefer `identity.linkOrCreate(...)` on the instance, which passes the
   * configured policy for you — an optional argument on a free function is
   * exactly the thing a host forgets, and forgetting it here silently reopens
   * registration through the social door.
   */
  registration?: RegistrationSetting;
  /** The realm to link and create in (sql/010_realms.sql). Omitted means the
   *  default realm, `''`. The instance passes its own. */
  realm?: string;
}

const normalise = (email: string) => email.trim().toLowerCase();

export async function linkOrCreate(
  db: SqlExecutor,
  claims: ProviderClaims,
  now: Date,
  options: LinkOptions = {},
): Promise<LinkResult> {
  const realm = realmOf(options);
  // 1. Already linked — the only path that needs no email reasoning at all.
  // The user's own realm is checked too, not only the link's, so a link row
  // can never carry anyone across.
  const linked = await db.query<{ user_id: string; suspended_at: Date | null; deletion_requested_at: Date | null }>(
    `SELECT o.user_id, u.suspended_at, u.deletion_requested_at
       FROM identity.oauth_identities o JOIN identity.users u ON u.id = o.user_id
      WHERE o.realm = $1 AND o.provider = $2 AND o.subject = $3 AND u.realm = $1`,
    [realm, claims.provider, claims.subject],
  );
  if (linked[0]) {
    // The social door reads the same rule as every other (src/standing.ts). It
    // used to answer `ok` for a suspended or closing account, and a host that
    // went on to make a session had signed that account back in.
    const reason = unavailable(linked[0]);
    if (reason) return { kind: 'unavailable', reason };
    return { kind: 'ok', userId: linked[0].user_id, isNewUser: false };
  }

  if (!claims.email) return { kind: 'no_email' };
  const email = normalise(claims.email);

  const local = await db.query<{
    id: string;
    email_verified_at: Date | null;
    suspended_at: Date | null;
    deletion_requested_at: Date | null;
  }>(
    `SELECT id, email_verified_at, suspended_at, deletion_requested_at
       FROM identity.users WHERE realm = $1 AND email = $2`,
    [realm, email],
  );
  const existing = local[0];

  if (existing) {
    // Said only where rule 2 would have linked: both sides verified the
    // address, so the caller is the account's owner and learns nothing new.
    // Otherwise the answer stays `conflict`, which says no more than before.
    const reason = unavailable(existing);
    if (reason && claims.emailVerified && existing.email_verified_at) return { kind: 'unavailable', reason };
    // 2. Link only when BOTH sides verified the address. Never otherwise.
    if (claims.emailVerified && existing.email_verified_at) {
      await db.query(
        'INSERT INTO identity.oauth_identities (realm, provider, subject, user_id, email) VALUES ($1, $2, $3, $4, $5)',
        [realm, claims.provider, claims.subject, existing.id, email],
      );
      return { kind: 'ok', userId: existing.id, isNewUser: false };
    }
    // 3. Same email, but a link would be unsafe and a duplicate is impossible.
    return { kind: 'conflict', email };
  }

  // 4. New user. Everything above this line is an EXISTING account signing in
  // and is never refused — closing registration locks the door, it does not
  // evict anyone.
  const decision = await registrationPolicy(options.registration)({ email, via: 'oidc' });
  if (!decision.allow) return { kind: 'registration_closed', email, reason: decision.reason };

  // No password; email verified only if the provider verified it.
  const created = await db.transaction(async (tx) => {
    const rows = await tx.query<{ id: string }>(
      `INSERT INTO identity.users (email, email_display, email_verified_at, password_hash, realm)
       VALUES ($1, $2, $3, NULL, $4) RETURNING id`,
      [email, claims.email, claims.emailVerified ? now : null, realm],
    );
    // biome-ignore lint/style/noNonNullAssertion: INSERT … RETURNING yields exactly one row
    const userId = rows[0]!.id;
    await tx.query(
      'INSERT INTO identity.oauth_identities (realm, provider, subject, user_id, email) VALUES ($1, $2, $3, $4, $5)',
      [realm, claims.provider, claims.subject, userId, email],
    );
    return userId;
  });
  return { kind: 'ok', userId: created, isNewUser: true };
}
