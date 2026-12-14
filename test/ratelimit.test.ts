// The rate-limit seam and both implementations, then the paths it guards.
// The memory limiter is exercised without a database; the Postgres one against
// the real table, including a burst from concurrent hits (which is the whole
// point of doing it in one statement).

import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';

import {
  addressBucket,
  addressKey,
  createIdentity,
  createMemoryRateLimiter,
  createPgRateLimiter,
  DEFAULT_RATE_LIMITS,
  IdentityError,
  limiterKey,
  type RateLimiter,
} from '../src/index.ts';
import { createMfa } from '../src/mfa.ts';
import { ruleFor, withDefaults } from '../src/ratelimit.ts';
import { type Harness, one, SKIP_REASON, setupDatabase, testConfig, testTotpKey, tokenFrom } from './harness.ts';

const harness = await setupDatabase();
after(async () => {
  await harness?.close();
});

const rules = { default: { limit: 3, windowMs: 3000 } };
/** The same rule for every action — the tests below tighten all the guarded paths at once. */
const every = (limit: number, windowMs = 60_000) => {
  const rule = { limit, windowMs };
  return {
    signup: rule,
    login: rule,
    password_reset: rule,
    verification_resend: rule,
    mfa_verify: rule,
    default: rule,
  };
};

describe('rate limiter (memory)', () => {
  it('limiterKey namespaces by action and joins the parts', () => {
    assert.equal(limiterKey('login', 'a@x.io', '1.2.3.4'), 'login:a@x.io|1.2.3.4');
    assert.equal(limiterKey('signup', 'a@x.io', null, undefined, ''), 'signup:a@x.io');
  });

  it('is a token bucket: burst to the limit, then refills over the window', async () => {
    let t = 1_000_000;
    const rl = createMemoryRateLimiter({ rules, clock: () => new Date(t) });
    for (let i = 0; i < 3; i++) assert.equal((await rl.hit('x:k')).allowed, true);
    const denied = await rl.hit('x:k');
    assert.equal(denied.allowed, false);
    assert.ok(denied.retryAfterMs > 0 && denied.retryAfterMs <= 1000, `retryAfter ${denied.retryAfterMs}`);
    // a denied hit does not consume tokens: exactly one refills after 1s
    t += 1000;
    assert.equal((await rl.hit('x:k')).allowed, true);
    assert.equal((await rl.hit('x:k')).allowed, false);
    // keys are independent, and the action prefix picks the rule
    assert.equal((await rl.hit('x:other')).allowed, true);
    assert.equal(DEFAULT_RATE_LIMITS.login.limit, 10);
  });

  it('counts an IPv6 client by its /64, an IPv4-mapped one as IPv4, and never lets an odd value escape', () => {
    assert.equal(addressBucket('203.0.113.7'), '203.0.113.7');
    // One subscriber, any number of addresses: one bucket.
    assert.equal(addressBucket('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
    assert.equal(addressBucket('2001:DB8:1:2::9'), '2001:db8:1:2::/64');
    assert.equal(addressBucket('[2001:db8:1:2:ffff:ffff:ffff:ffff]'), '2001:db8:1:2::/64');
    assert.equal(addressBucket('2001:db8:0001:0002::9'), '2001:db8:1:2::/64');
    assert.notEqual(addressBucket('2001:db8:1:3::9'), addressBucket('2001:db8:1:2::9'));
    assert.equal(addressBucket('2001:db8::1'), '2001:db8:0:0::/64');
    assert.equal(addressBucket('fe80::1%en0'), 'fe80:0:0:0::/64');
    assert.equal(addressBucket('::ffff:203.0.113.7'), '203.0.113.7');
    // Not an address: used as it came, so it shares a bucket instead of having none.
    assert.equal(addressBucket('garbage:zz'), 'garbage:zz');
    assert.equal(addressBucket('1:2:3:4:5:6:7'), '1:2:3:4:5:6:7');

    assert.equal(addressKey('login_address', '2001:db8:1:2::9'), 'login_address:2001:db8:1:2::/64');
    assert.equal(addressKey('login_address', null), null);
    assert.equal(addressKey('login_address', '  '), null);
    // The rule is picked by what comes before the FIRST colon, IPv6 or not.
    assert.deepEqual(ruleFor(withDefaults(), 'login_address:2001:db8:1:2::/64'), DEFAULT_RATE_LIMITS.login_address);
  });

  it('honours cost, and refuses a cost above capacity outright', async () => {
    const rl = createMemoryRateLimiter({ rules, clock: () => new Date(0) });
    assert.equal((await rl.hit('x:k', 2)).allowed, true);
    assert.equal((await rl.hit('x:k', 2)).allowed, false);
    assert.equal((await rl.hit('x:k', 1)).allowed, true);
    assert.equal((await rl.hit('x:big', 4)).allowed, false);
  });
});

describe('rate limiter (postgres) and the guarded paths', { skip: harness === null ? SKIP_REASON : false }, () => {
  const h = harness as Harness;

  it('pg limiter: same bucket semantics, and an exact count under a concurrent burst', async () => {
    let t = 5_000_000;
    const rl = createPgRateLimiter({
      db: h.db,
      rules: { default: { limit: 5, windowMs: 5000 } },
      clock: () => new Date(t),
    });
    const burst = await Promise.all(Array.from({ length: 12 }, () => rl.hit('burst:k')));
    assert.equal(burst.filter((d) => d.allowed).length, 5, 'exactly the capacity is admitted, no more, no less');
    const denied = burst.find((d) => !d.allowed);
    assert.ok(denied && denied.retryAfterMs > 0);
    t += 2000; // two tokens back
    assert.equal((await rl.hit('burst:k')).allowed, true);
    assert.equal((await rl.hit('burst:k')).allowed, true);
    assert.equal((await rl.hit('burst:k')).allowed, false);
    // the row is what a sweep would prune later
    const rows = await h.db.query<{ tokens: number }>('SELECT tokens FROM identity.rate_limits WHERE key = $1', [
      'burst:k',
    ]);
    assert.equal(rows.length, 1);
  });

  const withLimiter = (rl: RateLimiter | null) =>
    createIdentity({ db: h.db, config: testConfig, mail: h.mail, rateLimiter: rl });

  const isLimited = (e: unknown) =>
    IdentityError.hasCode(e, 'rate_limited') && e.failure.retryAfterMs > 0 && typeof e.failure.key === 'string';

  it('signup: the limiter runs before any hashing or mail; a limited request creates nothing', async () => {
    const rl = createMemoryRateLimiter({ rules: every(2) });
    const id = withLimiter(rl);
    h.mail.clear();
    await id.signup({ email: 'rl-a@example.com', password: 'correct horse battery', ipAddress: '10.0.0.1' });
    await id.signup({ email: 'rl-a@example.com', password: 'correct horse battery', ipAddress: '10.0.0.1' });
    const before = h.mail.sent.length;
    const t0 = Date.now();
    await assert.rejects(
      () => id.signup({ email: 'rl-a@example.com', password: 'correct horse battery', ipAddress: '10.0.0.1' }),
      isLimited,
    );
    assert.ok(Date.now() - t0 < 40, 'a limited signup does not pay for argon2');
    assert.equal(h.mail.sent.length, before, 'and sends no mail');
    // a different key (another IP) is not affected
    await id.signup({ email: 'rl-a@example.com', password: 'correct horse battery', ipAddress: '10.0.0.2' });
  });

  it('login: keyed by address + IP; a limited attempt is refused before the password is checked', async () => {
    const rl = createMemoryRateLimiter({ rules: every(2) });
    const id = withLimiter(rl);
    h.mail.clear();
    await id.signup({ email: 'rl-b@example.com', password: 'correct horse battery' });
    await id.verifyEmail(tokenFrom(h.mail.first('rl-b@example.com').body));
    const meta = { ipAddress: '10.0.0.9' };
    await id.login({ email: 'rl-b@example.com', password: 'wrong' }, meta);
    await id.login({ email: 'rl-b@example.com', password: 'wrong' }, meta);
    await assert.rejects(
      () => id.login({ email: 'rl-b@example.com', password: 'correct horse battery' }, meta),
      isLimited,
    );
    const failed = one(
      await h.db.query<{ failed_logins: number }>('SELECT failed_logins FROM identity.users WHERE email = $1', [
        'rl-b@example.com',
      ]),
    ).failed_logins;
    assert.equal(failed, 2, 'the refused attempt was not counted as a failure either');
    // same address from elsewhere still works: the victim is not locked out remotely
    const other = await id.login(
      { email: 'rl-b@example.com', password: 'correct horse battery' },
      { ipAddress: '10.0.0.10' },
    );
    assert.equal(other.kind, 'session');
  });

  it('one address is metered across every account it names: no spraying, no mailing strangers', async () => {
    // Per-account budgets alone give every new email a new bucket, so one
    // address could try passwords against, or send the reset mail to, any
    // number of accounts. The _address budgets are one bucket per client.
    const tight = { limit: 3, windowMs: 60_000 };
    const rl = createMemoryRateLimiter({
      rules: {
        login_address: tight,
        password_reset_address: tight,
        signup_address: tight,
        verification_resend_address: tight,
      },
    });
    const id = withLimiter(rl);
    const meta = { ipAddress: '2001:db8:aa:bb::1' };
    for (const n of [1, 2, 3]) await id.login({ email: `spray-${n}@example.com`, password: 'Winter2026!' }, meta);
    // A fourth account, and a different address in the same /64.
    await assert.rejects(
      () =>
        id.login({ email: 'spray-4@example.com', password: 'Winter2026!' }, { ipAddress: '2001:db8:aa:bb:ffff::2' }),
      (e) =>
        isLimited(e) &&
        IdentityError.hasCode(e, 'rate_limited') &&
        e.failure.key === 'login_address:2001:db8:aa:bb::/64',
    );
    // Another network is not affected, and neither is a caller who passes no address.
    assert.equal(
      (await id.login({ email: 'spray-4@example.com', password: 'x' }, { ipAddress: '2001:db8:aa:cc::1' })).kind,
      'failed',
    );
    assert.equal((await id.login({ email: 'spray-4@example.com', password: 'x' })).kind, 'failed');

    h.mail.clear();
    for (const n of [1, 2, 3])
      await id.requestPasswordReset(`stranger-${n}@example.com`, { ipAddress: '198.51.100.4' });
    const sent = h.mail.sent.length;
    await assert.rejects(
      () => id.requestPasswordReset('stranger-4@example.com', { ipAddress: '198.51.100.4' }),
      isLimited,
    );
    assert.equal(h.mail.sent.length, sent, 'the limited request mailed nobody');

    for (const n of [1, 2, 3]) await id.resendVerification(`resend-${n}@example.com`, { ipAddress: '198.51.100.5' });
    await assert.rejects(() => id.resendVerification('resend-4@example.com', { ipAddress: '198.51.100.5' }), isLimited);

    for (const n of [1, 2, 3]) {
      await id.signup({ email: `many-${n}@example.com`, password: 'correct horse battery', ipAddress: '198.51.100.6' });
    }
    await assert.rejects(
      () => id.signup({ email: 'many-4@example.com', password: 'correct horse battery', ipAddress: '198.51.100.6' }),
      isLimited,
    );
  });

  it('changePassword meters guesses at the current password, per account', async () => {
    const rl = createMemoryRateLimiter({ rules: { password_check: { limit: 3, windowMs: 60_000 } } });
    const id = withLimiter(rl);
    h.mail.clear();
    await id.signup({ email: 'rl-guess@example.com', password: 'correct horse battery' });
    await id.verifyEmail(tokenFrom(h.mail.first('rl-guess@example.com').body));
    const session = await id.login({ email: 'rl-guess@example.com', password: 'correct horse battery' });
    assert.equal(session.kind, 'session');
    const userId = one(
      await h.db.query<{ id: string }>('SELECT id FROM identity.users WHERE email = $1', ['rl-guess@example.com']),
    ).id;
    const guess = (current: string) => id.changePassword(userId, current, 'another long passphrase');
    for (const wrong of ['guess one', 'guess two', 'guess three']) {
      await assert.rejects(
        () => guess(wrong),
        (e) => IdentityError.hasCode(e, 'bad_credentials'),
      );
    }
    // The fourth is refused before the hash is looked at: even the right one.
    await assert.rejects(() => guess('correct horse battery'), isLimited);
    const still = await id.login({ email: 'rl-guess@example.com', password: 'correct horse battery' });
    assert.equal(still.kind, 'session', 'the password was not changed by a limited attempt');
  });

  it('password reset request and verification resend are limited per address', async () => {
    const rl = createMemoryRateLimiter({ rules: every(1) });
    const id = withLimiter(rl);
    await id.requestPasswordReset('rl-c@example.com');
    await assert.rejects(() => id.requestPasswordReset('rl-c@example.com'), isLimited);
    await id.resendVerification('rl-c@example.com');
    await assert.rejects(() => id.resendVerification('rl-c@example.com'), isLimited);
  });

  it('resendVerification: a fresh link for an unverified account, nothing for verified or unknown, same acceptance', async () => {
    const id = withLimiter(null);
    h.mail.clear();
    await id.signup({ email: 'rl-d@example.com', password: 'correct horse battery' });
    const first = tokenFrom(h.mail.first('rl-d@example.com').body);
    h.mail.clear();
    assert.deepEqual(await id.resendVerification('rl-d@example.com'), { accepted: true });
    const second = tokenFrom(h.mail.first('rl-d@example.com').body);
    assert.notEqual(second, first);
    assert.equal(await id.verifyEmail(first), false, 'the superseded link is dead');
    assert.equal(await id.verifyEmail(second), true);
    h.mail.clear();
    assert.deepEqual(await id.resendVerification('rl-d@example.com'), { accepted: true });
    assert.deepEqual(await id.resendVerification('nobody-rl@example.com'), { accepted: true });
    assert.equal(h.mail.sent.length, 0, 'verified and unknown addresses get no mail');
  });

  it('mfa verify: a per-user ceiling across pending tokens', async () => {
    const rl = createMemoryRateLimiter({ rules: every(2) });
    const mfa = createMfa({
      db: h.db,
      config: testConfig,
      mail: h.mail,
      totp: { key: testTotpKey, keyVersion: 1, issuer: 'test' },
      rateLimiter: rl,
    });
    const id = createIdentity({
      db: h.db,
      config: testConfig,
      mail: h.mail,
      secondFactor: mfa.secondFactor,
      rateLimiter: null,
    });
    h.mail.clear();
    await id.signup({ email: 'rl-e@example.com', password: 'correct horse battery' });
    await id.verifyEmail(tokenFrom(h.mail.first('rl-e@example.com').body));
    const login = await id.login({ email: 'rl-e@example.com', password: 'correct horse battery' });
    assert.equal(login.kind, 'session', 'not enrolled yet');
    const userId = one(
      await h.db.query<{ id: string }>('SELECT id FROM identity.users WHERE email = $1', ['rl-e@example.com']),
    ).id;
    const pending = await mfa.issuePendingLogin(userId);
    assert.equal((await mfa.verifyTotp(pending, '000000')).kind, 'failed');
    assert.equal((await mfa.verifyRecoveryCode(pending, 'NOPE')).kind, 'failed');
    await assert.rejects(() => mfa.verifyTotp(pending, '000000'), isLimited);
  });
});
