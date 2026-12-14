// A suspended account, and the one rule every door reads (src/standing.ts).
//
// The only way a host could stop an account used to be `locked_until`, which
// is the wrong-password backoff: a reset link cleared it, a social sign-in
// never read it, and an API key resolved straight past it. Each sign-in route
// also checked a pending deletion for itself, and the points every route
// passes through (a session being made, a key being resolved) checked nothing.

import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';

import { createApiKeys } from '../src/apikeys.ts';
import { createIdentity, createSession, IdentityError, listEvents, resolveSession } from '../src/index.ts';
import { linkOrCreate } from '../src/oidc-link.ts';
import { type Harness, one, SKIP_REASON, setupDatabase, testConfig, tokenFrom } from './harness.ts';

const harness = await setupDatabase();
after(async () => {
  await harness?.close();
});

describe('suspension', { skip: harness === null ? SKIP_REASON : false }, () => {
  const h = harness as Harness;
  const id = createIdentity({ db: h.db, mail: h.mail, config: testConfig, rateLimiter: null });
  const PASSWORD = 'correct horse battery';

  /** A verified account with a live session; returns its id and that session's token. */
  const account = async (email: string) => {
    h.mail.clear();
    await id.signup({ email, password: PASSWORD });
    await id.verifyEmail(tokenFrom(h.mail.first(email).body));
    const session = await id.login({ email, password: PASSWORD });
    assert.equal(session.kind, 'session');
    const userId = one(await h.db.query<{ id: string }>('SELECT id FROM identity.users WHERE email = $1', [email])).id;
    return { userId, token: session.kind === 'session' ? session.token : '' };
  };
  const unavailable = (reason: string) => (e: unknown) =>
    IdentityError.hasCode(e, 'account_unavailable') && e.failure.reason === reason;

  it('signs the account out everywhere, and no door lets it back in', async () => {
    const { userId, token } = await account('sus-doors@example.com');
    assert.ok(await id.resolveSession(token));

    await id.suspend(userId, 'chargeback fraud');
    assert.equal(await id.resolveSession(token), null, 'the live session ended');

    // The password door: the right password gets the same answer as a wrong one.
    assert.deepEqual(await id.login({ email: 'sus-doors@example.com', password: PASSWORD }), { kind: 'failed' });
    assert.deepEqual(await id.login({ email: 'sus-doors@example.com', password: 'wrong' }), { kind: 'failed' });

    // The point every other door ends at: a host that makes a session itself.
    await assert.rejects(() => createSession(h.db, userId, {}, new Date()), unavailable('suspended'));
    assert.equal(
      Number(
        one(
          await h.db.query<{ n: string }>('SELECT count(*)::text AS n FROM identity.sessions WHERE user_id = $1', [
            userId,
          ]),
        ).n,
      ),
      0,
    );

    // A session row that got in some other way still resolves to nothing.
    await h.db.query(
      `INSERT INTO identity.sessions (token_hash, user_id, expires_at, absolute_expires_at, created_at, last_seen_at, authenticated_at)
       SELECT encode(sha256('planted'::bytea), 'hex'), $1, now() + interval '1 day', now() + interval '30 days', now(), now(), now()`,
      [userId],
    );
    assert.equal(await resolveSession(h.db, 'planted', new Date()), null);
  });

  it('is not lifted by a password reset: the thing an operator lock used to be undone by', async () => {
    const { userId } = await account('sus-reset@example.com');
    await id.suspend(userId);
    h.mail.clear();
    await id.requestPasswordReset('sus-reset@example.com');
    const reset = await id.resetPassword(tokenFrom(h.mail.first('sus-reset@example.com').body), 'a brand new password');
    assert.notEqual(reset.kind, 'invalid');
    assert.deepEqual(await id.login({ email: 'sus-reset@example.com', password: 'a brand new password' }), {
      kind: 'failed',
    });
    const row = one(
      await h.db.query<{ suspended: boolean }>(
        'SELECT suspended_at IS NOT NULL AS suspended FROM identity.users WHERE id = $1',
        [userId],
      ),
    );
    assert.equal(row.suspended, true);

    await id.unsuspend(userId);
    assert.equal(
      (await id.login({ email: 'sus-reset@example.com', password: 'a brand new password' })).kind,
      'session',
    );
  });

  it('stops an API key its owner holds, and only while it lasts; a key owned by something else is untouched', async () => {
    const keys = createApiKeys({ db: h.db, prefix: 'sus' });
    const { userId } = await account('sus-keys@example.com');
    const mine = await keys.createApiKey(userId, { name: 'ci', environment: 'live', scopes: ['read'] });
    const workspace = await keys.createApiKey('workspace-not-a-user', {
      name: 'ws',
      environment: 'live',
      scopes: ['read'],
    });
    assert.equal((await keys.resolveApiKey(mine.key))?.ownerId, userId);

    await id.suspend(userId);
    assert.equal(await keys.resolveApiKey(mine.key), null, 'a suspended owner’s key still resolved');
    assert.equal((await keys.resolveApiKey(workspace.key))?.ownerId, 'workspace-not-a-user');
    // Nothing was revoked: lifting the suspension gives the key back.
    await id.unsuspend(userId);
    assert.equal((await keys.resolveApiKey(mine.key))?.ownerId, userId);

    // A pending deletion is the same rule.
    await id.requestDeletion(userId);
    assert.equal(await keys.resolveApiKey(mine.key), null, 'a closing account’s key still resolved');
  });

  it('is what the social door answers too, for a linked identity and for a would-be link', async () => {
    const { userId } = await account('sus-social@example.com');
    const google = { provider: 'google', subject: 'sus-sub-1', email: 'sus-social@example.com', emailVerified: true };
    assert.deepEqual(await linkOrCreate(h.db, google, new Date()), { kind: 'ok', userId, isNewUser: false });

    await id.suspend(userId);
    assert.deepEqual(await linkOrCreate(h.db, google, new Date()), { kind: 'unavailable', reason: 'suspended' });
    // A second provider that would have been linked by the verified address: not linked.
    const apple = { provider: 'apple', subject: 'sus-sub-2', email: 'sus-social@example.com', emailVerified: true };
    assert.deepEqual(await linkOrCreate(h.db, apple, new Date()), { kind: 'unavailable', reason: 'suspended' });
    const links = await h.db.query('SELECT 1 FROM identity.oauth_identities WHERE provider = $1 AND subject = $2', [
      'apple',
      'sus-sub-2',
    ]);
    assert.equal(links.length, 0);
    // Someone who has NOT proved the address learns no more than they did before.
    assert.deepEqual(await linkOrCreate(h.db, { ...apple, subject: 'sus-sub-3', emailVerified: false }, new Date()), {
      kind: 'conflict',
      email: 'sus-social@example.com',
    });

    await id.unsuspend(userId);
    assert.deepEqual(await linkOrCreate(h.db, google, new Date()), { kind: 'ok', userId, isNewUser: false });
  });

  it('a pending deletion refuses a session at the same point, where it used to be each route’s own check', async () => {
    const { userId } = await account('sus-closing@example.com');
    await id.requestDeletion(userId);
    await assert.rejects(() => createSession(h.db, userId, {}, new Date()), unavailable('deletion_pending'));
    const google = {
      provider: 'google',
      subject: 'closing-sub',
      email: 'sus-closing@example.com',
      emailVerified: true,
    };
    assert.deepEqual(await linkOrCreate(h.db, google, new Date()), { kind: 'unavailable', reason: 'deletion_pending' });
    await assert.rejects(
      () => createSession(h.db, '00000000-0000-4000-8000-000000000000', {}, new Date()),
      (e) => IdentityError.hasCode(e, 'not_found'),
    );
  });

  it('keeps the first time and reason, records both ends, and is a no-op where there is nothing to do', async () => {
    const { userId } = await account('sus-audit@example.com');
    const first = new Date('2026-12-01T10:00:00Z');
    await id.suspend(userId, 'first reason', first, { ipAddress: '203.0.113.9' });
    await id.suspend(userId, 'second reason', new Date('2026-12-02T10:00:00Z'));
    const row = one(
      await h.db.query<{ suspended_at: Date; suspended_reason: string }>(
        'SELECT suspended_at, suspended_reason FROM identity.users WHERE id = $1',
        [userId],
      ),
    );
    assert.equal(row.suspended_at.toISOString(), first.toISOString());
    assert.equal(row.suspended_reason, 'first reason');

    await id.unsuspend(userId);
    await id.unsuspend(userId);
    const kinds = (await listEvents(h.db, userId)).map((e) => e.kind).filter((k) => k.startsWith('account_'));
    assert.deepEqual(kinds.sort(), ['account_suspended', 'account_unsuspended']);

    await assert.rejects(
      () => id.suspend('00000000-0000-4000-8000-000000000000'),
      (e) => IdentityError.hasCode(e, 'not_found'),
    );
  });
});
