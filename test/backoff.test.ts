// The wrong-password backoff (issue #53, sql/016_login_backoff.sql).
//
// It used to live on the account and was checked before the password, so a
// stranger who knew an address could hold its owner out indefinitely, with
// the owner's right password answered as a wrong one. Now it is kept per
// (address, client): what must hold is that a stranger's guesses slow only
// the stranger, that the owner's own run still slows them, that unknown
// addresses wait exactly as known ones do, that a run is forgotten, and that
// a lock a host set on the account still stops everybody.

import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';

import { BACKOFF_MEMORY_MS, createIdentity, sweepExpired } from '../src/index.ts';
import { type Harness, one, SKIP_REASON, setupDatabase, testConfig, tokenFrom } from './harness.ts';

const harness = await setupDatabase();
after(async () => {
  await harness?.close();
});

const T0 = new Date('2026-12-16T12:00:00Z');
const at = (ms: number) => new Date(T0.getTime() + ms);
const MINUTE = 60_000;

describe('wrong-password backoff, per address and client', { skip: harness === null ? SKIP_REASON : false }, () => {
  const h = harness as Harness;
  // No rate limiter: what is under test is the backoff alone.
  const id = createIdentity({ db: h.db, config: testConfig, mail: h.mail, rateLimiter: null });
  const PASSWORD = 'the owner knows this one';
  const stranger = { ipAddress: '203.0.113.7' };
  const owner = { ipAddress: '198.51.100.20' };

  const verified = async (email: string): Promise<string> => {
    h.mail.clear();
    await id.signup({ email, password: PASSWORD });
    await id.verifyEmail(tokenFrom(h.mail.first(email).body));
    h.mail.clear();
    return one(await h.db.query<{ id: string }>('SELECT id FROM identity.users WHERE email = $1', [email])).id;
  };
  const guess = (email: string, meta: { ipAddress?: string }, now: Date, password = 'a wrong guess') =>
    id.login({ email, password }, meta, now);

  it("a stranger's guesses cannot lock the owner out: the owner's right password works at once", async () => {
    await verified('held@example.com');
    // Far past the cap, and again each time it lapses: the old remote lockout.
    for (let i = 0; i < 20; i += 1) await guess('held@example.com', stranger, at(i * 1000));
    assert.equal(
      (await guess('held@example.com', stranger, at(20_000), PASSWORD)).kind,
      'backoff',
      'the stranger waits',
    );

    const r = await guess('held@example.com', owner, at(20_000), PASSWORD);
    assert.equal(r.kind, 'session', 'the owner, elsewhere, is let in');
    // and signing in did not hand the stranger a fresh start
    assert.equal((await guess('held@example.com', stranger, at(21_000))).kind, 'backoff');
  });

  it('the run still slows the client that typed it, the owner included, and ends on its own', async () => {
    await verified('typo@example.com');
    for (let i = 0; i < 5; i += 1) assert.equal((await guess('typo@example.com', owner, T0)).kind, 'failed');
    const waiting = await guess('typo@example.com', owner, T0, PASSWORD);
    assert.equal(waiting.kind, 'backoff', 'after five, even the right password waits, from the client that typed them');
    if (waiting.kind === 'backoff') assert.equal(waiting.retryAfterSeconds, 1);
    assert.equal((await guess('typo@example.com', owner, at(3000), PASSWORD)).kind, 'session', 'and then it works');
  });

  it('an address nobody has waits exactly like one in use, so the wait is no oracle', async () => {
    await verified('real@example.com');
    const answers = async (email: string) => {
      const kinds: string[] = [];
      for (let i = 0; i < 8; i += 1) kinds.push((await guess(email, stranger, T0)).kind);
      return kinds;
    };
    assert.deepEqual(await answers('real@example.com'), await answers('nobody-at-all@example.com'));
    assert.deepEqual((await answers('nobody-else@example.com')).slice(-2), ['backoff', 'backoff']);
  });

  it('a run is forgotten a day after its last failure, so an old typo never makes a new one wait', async () => {
    await verified('old@example.com');
    for (let i = 0; i < 5; i += 1) await guess('old@example.com', owner, T0);
    const later = at(BACKOFF_MEMORY_MS + MINUTE);
    assert.equal((await guess('old@example.com', owner, later)).kind, 'failed');
    assert.equal(
      (await guess('old@example.com', owner, later, PASSWORD)).kind,
      'session',
      'one typo a day later counts as the first, not the sixth',
    );
  });

  it('a lock the host set on the account still stops everybody, right password or not', async () => {
    const userId = await verified('frozen@example.com');
    await h.db.query('UPDATE identity.users SET locked_until = $2 WHERE id = $1', [userId, at(10 * MINUTE)]);
    assert.equal((await guess('frozen@example.com', owner, T0, PASSWORD)).kind, 'backoff');
    assert.equal((await guess('frozen@example.com', owner, at(11 * MINUTE), PASSWORD)).kind, 'session');
  });

  it('a reset link and clearLoginBackoff end every client’s run on the address', async () => {
    const userId = await verified('cleared@example.com');
    for (let i = 0; i < 8; i += 1) {
      await guess('cleared@example.com', owner, T0);
      await guess('cleared@example.com', stranger, T0);
    }
    const runs = async () =>
      (await h.db.query('SELECT 1 FROM identity.login_backoff WHERE subject = $1', ['cleared@example.com'])).length;
    assert.equal(await runs(), 2);

    await id.clearLoginBackoff(userId);
    assert.equal(await runs(), 0);
    assert.equal((await guess('cleared@example.com', owner, T0, PASSWORD)).kind, 'session');

    for (let i = 0; i < 8; i += 1) await guess('cleared@example.com', owner, T0);
    h.mail.clear();
    await id.requestPasswordReset('cleared@example.com');
    const reset = await id.resetPassword(tokenFrom(h.mail.first('cleared@example.com').body), 'a new password for it');
    assert.equal(reset.kind, 'done');
    assert.equal(await runs(), 0, 'a reset proves the address');
  });

  it('a client with no address is one client: the host must pass ipAddress', async () => {
    await verified('anon@example.com');
    for (let i = 0; i < 6; i += 1) await guess('anon@example.com', {}, T0);
    assert.equal((await guess('anon@example.com', {}, T0, PASSWORD)).kind, 'backoff');
    assert.equal((await guess('anon@example.com', owner, T0, PASSWORD)).kind, 'session');
  });

  it('sweepExpired prunes runs a day past their last failure and no longer holding anyone', async () => {
    await guess('swept@example.com', stranger, T0);
    const report = await sweepExpired(h.db, at(BACKOFF_MEMORY_MS + MINUTE));
    assert.ok(report.loginBackoff >= 1);
    assert.equal(
      (await h.db.query('SELECT 1 FROM identity.login_backoff WHERE subject = $1', ['swept@example.com'])).length,
      0,
    );
  });
});
