// Back-channel logout (sql/013, sql/014), both halves, against a real Postgres.
//
// The issuer is identity-kit's own, served on loopback so the client half
// discovers it and fetches its keys exactly as a consuming app would. The
// consuming app's account is a separate row linked to the issuer's person
// through oauth_identities, as linkOrCreate would leave it.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';

import * as jose from 'jose';

import { IdentityError } from '../src/errors.ts';
import { createIdentity, type Identity } from '../src/instance.ts';
import { createOidc, type Oidc } from '../src/oidc.ts';
import { BACKCHANNEL_LOGOUT_EVENT, createOidcIssuer, type OidcIssuer } from '../src/provider.ts';
import { createSession, resolveSession } from '../src/sessions.ts';
import type { SqlExecutor } from '../src/types.ts';
import { MailCollector, one, SKIP_REASON, setupDatabase, testConfig } from './harness.ts';

const harness = await setupDatabase();
const skip = harness === null ? SKIP_REASON : false;
const db = harness?.db as SqlExecutor;

const PASSWORD = 'correct horse battery staple';
const verifier = () => randomBytes(32).toString('base64url');
const challengeFor = (v: string) => createHash('sha256').update(v).digest('base64url');

let server: Server;
let ISSUER = '';
let issuer: OidcIssuer;
let identity: Identity;
let oidc: Oidc;

/** What the clients' logout endpoints were sent, and what they answer. */
const received: { url: string; body: string; contentType: string | undefined }[] = [];
let answer = 200;

before(async () => {
  if (!harness) return;
  // One loopback server: the issuer's discovery and JWKS, and the apps'
  // back-channel endpoints.
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', async () => {
      if (req.url === '/.well-known/openid-configuration') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(issuer.discovery()));
      } else if (req.url === '/oidc/jwks') {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(await issuer.jwks()));
      } else if (req.url?.startsWith('/app/')) {
        received.push({ url: req.url, body, contentType: req.headers['content-type'] });
        if (answer === 302) res.setHeader('location', 'https://elsewhere.test/');
        res.statusCode = answer;
        res.end();
      } else {
        res.statusCode = 404;
        res.end();
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  ISSUER = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  issuer = createOidcIssuer({ db, issuer: ISSUER });
  identity = createIdentity({ db, config: testConfig, mail: new MailCollector() });
  oidc = createOidc({
    db,
    providers: {
      qux: {
        issuer: ISSUER,
        clientId: 'chat',
        clientSecret: 'chat-secret',
        redirectUri: 'https://chat.test/cb',
        allowInsecureRequests: true,
      },
    },
  });
  await issuer.registerClient({
    clientId: 'chat',
    name: 'Chat',
    secret: 'chat-secret',
    redirectUris: ['https://chat.test/cb'],
    firstParty: true,
    backchannelLogoutUri: `${ISSUER}/app/chat/logout`,
  });
  await issuer.registerClient({
    clientId: 'perks',
    name: 'Perks',
    secret: 'perks-secret',
    redirectUris: ['https://perks.test/cb'],
    firstParty: true,
    backchannelLogoutUri: `${ISSUER}/app/perks/logout`,
  });
  await issuer.registerClient({
    clientId: 'quiet',
    name: 'An app that is never told',
    secret: 'quiet-secret',
    redirectUris: ['https://quiet.test/cb'],
    firstParty: true,
  });
});

after(async () => {
  await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
  await harness?.close();
});

async function person(email: string): Promise<string> {
  await identity.signup({ email, password: PASSWORD });
  return one(await db.query<{ id: string }>('SELECT id::text AS id FROM identity.users WHERE email = $1', [email])).id;
}

const SECRETS: Record<string, string> = { chat: 'chat-secret', perks: 'perks-secret', quiet: 'quiet-secret' };
const CALLBACKS: Record<string, string> = {
  chat: 'https://chat.test/cb',
  perks: 'https://perks.test/cb',
  quiet: 'https://quiet.test/cb',
};

/** A full sign-in at `clientId`: authorize, then the code exchange. */
async function signIn(userId: string, clientId: string) {
  const v = verifier();
  const { code } = await issuer.authorize({
    clientId,
    redirectUri: CALLBACKS[clientId] as string,
    userId,
    codeChallenge: challengeFor(v),
    nonce: 'n',
  });
  return issuer.token({
    grantType: 'authorization_code',
    clientId,
    clientSecret: SECRETS[clientId],
    code,
    redirectUri: CALLBACKS[clientId],
    codeVerifier: v,
  });
}

const pending = (userId: string) =>
  db.query<{ client_id: string; reason: string; attempts: number }>(
    `SELECT client_id, reason, attempts FROM identity.oidc_logout_deliveries
      WHERE user_id = $1 AND delivered_at IS NULL AND abandoned_at IS NULL ORDER BY client_id`,
    [userId],
  );

/** The issuer's signing key, to forge tokens the client must refuse. */
async function issuerKey(): Promise<{ kid: string; key: Awaited<ReturnType<typeof jose.importJWK>> }> {
  await issuer.jwks();
  const row = one(
    await db.query<{ kid: string; private_jwk: jose.JWK }>(
      'SELECT kid, private_jwk FROM identity.oidc_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1',
    ),
  );
  return { kid: row.kid, key: await jose.importJWK(row.private_jwk, 'ES256') };
}

async function forge(
  claims: Record<string, unknown>,
  opts: { typ?: string; aud?: string; iat?: number; sub?: string | null } = {},
): Promise<string> {
  const { kid, key } = await issuerKey();
  const iat = opts.iat ?? Math.floor(Date.now() / 1000);
  let jwt = new jose.SignJWT(claims)
    .setProtectedHeader({ alg: 'ES256', kid, typ: opts.typ ?? 'logout+jwt' })
    .setIssuer(ISSUER)
    .setAudience(opts.aud ?? 'chat')
    .setIssuedAt(iat)
    .setJti(randomBytes(8).toString('hex'));
  if (opts.sub !== null) jwt = jwt.setSubject(opts.sub ?? 'someone');
  return jwt.sign(key);
}

describe('registering a back-channel logout URI', { skip }, () => {
  it('is kept on the client, and held to the redirect_uri rules', async () => {
    const chat = (await issuer.clients()).find((c) => c.clientId === 'chat');
    assert.equal(chat?.backchannelLogoutUri, `${ISSUER}/app/chat/logout`);
    assert.equal((await issuer.clients()).find((c) => c.clientId === 'quiet')?.backchannelLogoutUri, null);
    for (const bad of ['http://chat.test/logout', 'https://chat.test/logout#frag', 'not a url']) {
      await assert.rejects(
        () =>
          issuer.registerClient({
            clientId: 'bad',
            name: 'Bad',
            redirectUris: ['https://bad.test/cb'],
            firstParty: true,
            backchannelLogoutUri: bad,
          }),
        /backchannel_logout_uri/,
      );
    }
  });

  it('is advertised in discovery', () => {
    const doc = issuer.discovery();
    assert.equal(doc.backchannel_logout_supported, true);
    assert.equal(doc.backchannel_logout_session_supported, false);
  });
});

describe('a password change at the issuer', { skip }, () => {
  it('queues one notice per app the person signed in to that takes notices, and forgets the sign-ins', async () => {
    const ada = await person('ada.bcl@example.test');
    const bob = await person('bob.bcl@example.test');
    await signIn(ada, 'chat');
    await signIn(ada, 'chat'); // twice is still one sign-in to tell
    await signIn(ada, 'perks');
    await signIn(ada, 'quiet');
    await signIn(bob, 'perks');

    await identity.changePassword(ada, PASSWORD, 'a brand new passphrase');

    assert.deepEqual(
      (await pending(ada)).map((r) => [r.client_id, r.reason]),
      [
        ['chat', 'password_changed'],
        ['perks', 'password_changed'],
      ],
    );
    // Bob changed nothing, and an app that never signed Ada in hears nothing.
    assert.deepEqual(await pending(bob), []);
    assert.deepEqual(
      await db.query('SELECT client_id FROM identity.oidc_client_users WHERE user_id = $1', [ada]),
      [],
      'she is signed in nowhere now',
    );
    assert.equal((await db.query('SELECT 1 FROM identity.oidc_client_users WHERE user_id = $1', [bob])).length, 1);
  });

  it('a second revocation before delivery adds nothing; a later sign-in is owed a new notice', async () => {
    const cy = await person('cy.bcl@example.test');
    await signIn(cy, 'chat');
    await identity.revokeAllSessions(cy);
    await signIn(cy, 'chat');
    await identity.revokeAllSessions(cy);
    assert.equal((await pending(cy)).length, 1, 'one pending notice per person per app');
  });

  it('ends the five-minute access token a web sign-in was given', async () => {
    const di = await person('di.bcl@example.test');
    const issued = await signIn(di, 'quiet');
    assert.equal((await issuer.userinfo(issued.accessToken)).sub, di);
    await identity.changePassword(di, PASSWORD, 'another new passphrase');
    await assert.rejects(() => issuer.userinfo(issued.accessToken), /unknown or expired access token/);
  });

  it('a reset and a deletion queue notices too', async () => {
    const ed = await person('ed.bcl@example.test');
    await signIn(ed, 'perks');
    await identity.requestDeletion(ed);
    assert.deepEqual(
      (await pending(ed)).map((r) => r.reason),
      ['account'],
    );
  });
});

describe('changePassword is one transaction', { skip }, () => {
  it('leaves the old password and every session in place when revoking fails', async () => {
    const fay = await person('fay.bcl@example.test');
    const session = await createSession(db, fay, {}, new Date());
    // An executor whose transactions fail at the moment sessions are revoked.
    const failing: SqlExecutor = {
      query: (sql, params) => db.query(sql, params),
      transaction: (fn) =>
        db.transaction((tx) =>
          fn({
            query: (sql, params) => {
              if (/DELETE FROM identity\.sessions/.test(sql)) throw new Error('the database went away');
              return tx.query(sql, params);
            },
            transaction: (inner) => tx.transaction(inner),
          }),
        ),
    };
    const hash = async () =>
      one(await db.query<{ h: string }>('SELECT password_hash AS h FROM identity.users WHERE id = $1', [fay])).h;
    const before = await hash();
    const broken = createIdentity({ db: failing, config: testConfig, mail: new MailCollector() });
    await assert.rejects(() => broken.changePassword(fay, PASSWORD, 'never committed passphrase'), /went away/);
    assert.ok(await resolveSession(db, session.token, new Date()), 'the session is still there');
    assert.equal(await hash(), before, 'the old password is still the password');
  });
});

describe('delivering the notices', { skip }, () => {
  before(async () => {
    // Start from nothing pending, so each test counts only its own.
    await db.query('DELETE FROM identity.oidc_logout_deliveries');
    received.length = 0;
    answer = 200;
  });

  it('POSTs a signed logout token the client can verify, once', async () => {
    const gil = await person('gil.bcl@example.test');
    await signIn(gil, 'chat');
    await identity.changePassword(gil, PASSWORD, 'gils new passphrase');

    const report = await issuer.deliverLogouts();
    assert.deepEqual(report, { delivered: 1, retrying: 0, abandoned: 0 });
    const sent = one(received);
    assert.equal(sent.url, '/app/chat/logout');
    assert.equal(sent.contentType, 'application/x-www-form-urlencoded');
    const token = new URLSearchParams(sent.body).get('logout_token') as string;

    const header = jose.decodeProtectedHeader(token);
    assert.equal(header.typ, 'logout+jwt');
    const { payload } = await jose.jwtVerify(token, jose.createLocalJWKSet(await issuer.jwks()), {
      issuer: ISSUER,
      audience: 'chat',
    });
    assert.equal(payload.sub, gil);
    assert.deepEqual(payload.events, { [BACKCHANNEL_LOGOUT_EVENT]: {} });
    assert.equal(typeof payload.jti, 'string');
    assert.equal('nonce' in payload, false);

    assert.deepEqual(await issuer.deliverLogouts(), { delivered: 0, retrying: 0, abandoned: 0 });
    assert.equal(received.length, 1, 'not sent twice');
  });

  it('retries a failure with a growing wait, treats a redirect as a failure, and gives up after twelve', async () => {
    received.length = 0;
    const hal = await person('hal.bcl@example.test');
    await signIn(hal, 'perks');
    await identity.changePassword(hal, PASSWORD, 'hals new passphrase');

    let now = new Date();
    const timed = createOidcIssuer({ db, issuer: ISSUER, clock: () => now });
    answer = 500;
    assert.deepEqual(await timed.deliverLogouts(), { delivered: 0, retrying: 1, abandoned: 0 });
    const row = async () =>
      one(
        await db.query<{
          attempts: number;
          next_attempt_at: Date;
          last_error: string | null;
          abandoned_at: Date | null;
        }>(
          'SELECT attempts, next_attempt_at, last_error, abandoned_at FROM identity.oidc_logout_deliveries WHERE user_id = $1',
          [hal],
        ),
      );
    let r = await row();
    assert.equal(r.attempts, 1);
    assert.equal(r.last_error, 'HTTP 500');
    assert.equal(r.next_attempt_at.getTime() - now.getTime(), 30_000);
    // Not due yet: nothing is sent.
    assert.deepEqual(await timed.deliverLogouts(), { delivered: 0, retrying: 0, abandoned: 0 });

    answer = 302;
    now = new Date(now.getTime() + 30_000);
    await timed.deliverLogouts();
    r = await row();
    assert.equal(r.attempts, 2);
    assert.equal(r.last_error, 'HTTP 302');
    assert.equal(r.next_attempt_at.getTime() - now.getTime(), 60_000);

    answer = 500;
    for (let i = 0; i < 10; i++) {
      now = new Date(now.getTime() + 60 * 60_000);
      await timed.deliverLogouts();
    }
    r = await row();
    assert.equal(r.attempts, 12);
    assert.ok(r.abandoned_at, 'given up after the twelfth');
    now = new Date(now.getTime() + 60 * 60_000);
    assert.deepEqual(await timed.deliverLogouts(), { delivered: 0, retrying: 0, abandoned: 0 });
    answer = 200;
  });

  it('closes notices for a client that no longer takes them', async () => {
    const ivy = await person('ivy.bcl@example.test');
    await issuer.registerClient({
      clientId: 'gone',
      name: 'Gone',
      secret: 'gone-secret',
      redirectUris: ['https://gone.test/cb'],
      firstParty: true,
      backchannelLogoutUri: `${ISSUER}/app/gone/logout`,
    });
    SECRETS.gone = 'gone-secret';
    CALLBACKS.gone = 'https://gone.test/cb';
    await signIn(ivy, 'gone');
    await identity.changePassword(ivy, PASSWORD, 'ivys new passphrase');
    await issuer.registerClient({
      clientId: 'gone',
      name: 'Gone',
      secret: 'gone-secret',
      redirectUris: ['https://gone.test/cb'],
      firstParty: true,
    });
    assert.deepEqual(await issuer.deliverLogouts(), { delivered: 0, retrying: 0, abandoned: 1 });
  });

  it('sweep drops what was delivered a week ago', async () => {
    const later = createOidcIssuer({ db, issuer: ISSUER, clock: () => new Date(Date.now() + 8 * 24 * 3600_000) });
    const swept = await later.sweep();
    assert.ok(swept.logoutDeliveries >= 1);
  });
});

describe('the consuming app receiving a logout token', { skip }, () => {
  let appUser = '';
  let other = '';
  let subject = '';

  before(async () => {
    subject = await person('jo.bcl@example.test');
    // The app's own account for Jo, linked to her at the issuer, and somebody
    // else's account that must be left alone.
    appUser = await person('jo.app@example.test');
    other = await person('kim.app@example.test');
    await db.query(
      `INSERT INTO identity.oauth_identities (realm, provider, subject, user_id, email) VALUES ('', 'qux', $1, $2, $3)`,
      [subject, appUser, 'jo.app@example.test'],
    );
  });

  async function tokenFromIssuer(): Promise<string> {
    received.length = 0;
    await db.query('DELETE FROM identity.oidc_logout_deliveries');
    await signIn(subject, 'chat');
    await identity.revokeAllSessions(subject);
    await issuer.deliverLogouts();
    return new URLSearchParams(one(received).body).get('logout_token') as string;
  }

  it('verifies the issuer’s token and ends every session of the linked account, once', async () => {
    const mine = await createSession(db, appUser, {}, new Date());
    const mine2 = await createSession(db, appUser, {}, new Date());
    const theirs = await createSession(db, other, {}, new Date());
    const token = await tokenFromIssuer();

    const result = await oidc.logout('qux', token);
    assert.equal(result.claims.subject, subject);
    assert.deepEqual(result.userIds, [appUser]);
    assert.equal(result.revoked, 2);
    assert.equal(await resolveSession(db, mine.token, new Date()), null);
    assert.equal(await resolveSession(db, mine2.token, new Date()), null);
    assert.ok(await resolveSession(db, theirs.token, new Date()), 'somebody else is untouched');

    // The same token again is a replay.
    await assert.rejects(
      () => oidc.logout('qux', token),
      (e: unknown) => IdentityError.is(e) && e.code === 'invalid_logout_token' && /already used/.test(e.message),
    );
  });

  it('refuses what is not a logout token for this app', async () => {
    const events = { events: { [BACKCHANNEL_LOGOUT_EVENT]: {} } };
    const cases: [string, Promise<string>][] = [
      ['another audience', forge(events, { aud: 'perks' })],
      ['no event (an ID token)', forge({ email: 'x@example.test' }, { typ: 'JWT' })],
      ['a nonce', forge({ ...events, nonce: 'n' })],
      ['no sub', forge(events, { sub: null })],
      ['too old', forge(events, { iat: Math.floor(Date.now() / 1000) - 3600 })],
      ['the wrong type', forge(events, { typ: 'at+jwt' })],
    ];
    for (const [what, made] of cases) {
      const token = await made;
      await assert.rejects(
        () => oidc.verifyLogoutToken('qux', token),
        (e: unknown) => IdentityError.is(e) && e.code === 'invalid_logout_token',
        what,
      );
    }
    // Signed by somebody else entirely.
    const { privateKey } = await jose.generateKeyPair('ES256');
    const stranger = await new jose.SignJWT(events)
      .setProtectedHeader({ alg: 'ES256', kid: 'nope', typ: 'logout+jwt' })
      .setIssuer(ISSUER)
      .setAudience('chat')
      .setSubject(subject)
      .setIssuedAt()
      .setJti('x')
      .sign(privateKey);
    await assert.rejects(() => oidc.verifyLogoutToken('qux', stranger), /logout token refused/);
    await assert.rejects(() => oidc.verifyLogoutToken('qux', ''), /no logout_token/);
  });

  it('a person the app has never seen is not an error', async () => {
    const token = await forge({ events: { [BACKCHANNEL_LOGOUT_EVENT]: {} } }, { sub: 'never-signed-in-here' });
    const result = await oidc.logout('qux', token);
    assert.deepEqual(result.userIds, []);
    assert.equal(result.revoked, 0);
  });

  it('sweep forgets token ids that could no longer verify', async () => {
    const later = createOidc({
      db,
      providers: {},
      clock: () => new Date(Date.now() + 3600_000),
    });
    assert.ok((await later.sweep()).logoutJtis >= 1);
  });
});
