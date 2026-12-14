// Typed failures.
//
// Same rule as the rest of the family: errors are a discriminated union, never a
// message string. A caller deciding what to show — "your current password is
// wrong" vs "that link has expired" — must not make the decision by matching
// prose that changes the first time someone improves the wording.
//
// Note what is NOT an error here: an email already being registered. That is
// never surfaced to the caller, by design — a `409 already registered` turns
// signup into an oracle for who has an account. Enumeration-safety is a property
// of the return types, so the failure that would break it has no code to throw.

export type IdentityFailure =
  | { code: 'weak_password'; reason: string }
  | { code: 'bad_credentials' }
  | { code: 'no_password' }
  /** A stored hash was made with a pepper version this process does not hold.
   *  Rotation needs the old key present; surfaced rather than failed as a wrong
   *  password so the operational cause is legible. */
  | { code: 'pepper_version'; stored: number; current: number }
  | { code: 'not_found'; what: string }
  /** The record exists but cannot do this now: rolling a revoked, expired or
   *  already-rolled API key. The reason says which, for the person who asked. */
  | { code: 'invalid_state'; what: string; reason: string }
  /** The rate limiter refused this hit. `retryAfterMs` is when a retry could
   *  succeed; `key` is the limiter key (never log it raw — it can carry an email). */
  | { code: 'rate_limited'; retryAfterMs: number; key: string }
  /** The action needs a fresh credential proof — a password, or a session that
   *  authenticated within `reauthWindowMs` — and did not get one. */
  | { code: 'reauth_required' }
  /** The account exists and the credential may be right, but it may not act:
   *  the host suspended it, or its deletion is pending. Thrown where a session
   *  is created. The password door answers a generic failure instead, so this
   *  is only ever seen by someone who has already proved a credential. */
  | { code: 'account_unavailable'; reason: 'suspended' | 'deletion_pending' }
  /** A construction-time misconfiguration (a malformed key, a bad prefix). */
  | { code: 'invalid_config'; reason: string }
  /** Registration is closed, or the `registration` policy refused this attempt.
   *  Not an oracle: the answer cannot depend on whether the address exists,
   *  which is what lets signup throw it and stay enumeration-safe. */
  | { code: 'registration_closed'; reason: string }
  /** confirmTotpEnrolment before beginTotpEnrolment. */
  | { code: 'enrolment_not_started' }
  /** The TOTP code did not verify at enrolment. */
  | { code: 'invalid_code' }
  /** A TOTP secret was sealed under a key version this process does not hold. */
  | { code: 'totp_key_version'; stored: number; held: number[] }
  /** oidc: no provider registered under that name. */
  | { code: 'unknown_provider'; provider: string }
  /** oidc: the token response carried no ID token. */
  | { code: 'no_id_token' }
  /** oidc: a back-channel logout token was refused (signature, issuer,
   *  audience, age, claims, or a `jti` already seen). The reason says which, for
   *  the operator; the issuer is answered with a 400 either way. */
  | { code: 'invalid_logout_token'; reason: string }
  /** provider: the request cannot be served as asked — an unregistered
   *  redirect_uri, missing PKCE, a client that is not first-party. Named for
   *  OAuth's own `invalid_request`, so a route can answer in the spec's terms. */
  | { code: 'invalid_request'; reason: string }
  /** provider: the authorization code is unknown, already spent, expired, or
   *  does not match the redirect_uri or PKCE verifier it was minted with. All
   *  one code on purpose: telling a caller WHICH is telling an attacker which. */
  | { code: 'invalid_grant'; reason: string }
  /** provider: the client failed authentication at the token endpoint. */
  | { code: 'invalid_client'; reason: string }
  /** passkeys: the challenge in the response is unknown, spent, expired, for
   *  another purpose, or was issued to another user. */
  | { code: 'invalid_challenge'; reason: 'unknown' | 'expired' | 'purpose' | 'user' }
  /** passkeys: the authenticator response did not verify (origin, rp id,
   *  signature, user verification, or an already-registered credential). */
  | { code: 'passkey_verification_failed'; reason: string }
  /** passkeys: the signature counter went backwards — a cloned authenticator,
   *  or a replayed assertion. The credential is left in place for the host to
   *  decide; the login is refused. */
  | { code: 'passkey_counter_regression'; credentialId: string; stored: number; presented: number };

export type IdentityErrorCode = IdentityFailure['code'];

function describe(failure: IdentityFailure): string {
  switch (failure.code) {
    case 'weak_password':
      return failure.reason;
    // The reason IS the message for these: they are answers to an operator
    // wiring up a client, not to a person who mistyped a password.
    case 'invalid_request':
    case 'invalid_grant':
    case 'invalid_client':
      return failure.reason;
    case 'bad_credentials':
      return 'The current password is incorrect.';
    case 'no_password':
      return 'This account has no password set.';
    case 'pepper_version':
      return (
        `password hash was made with pepper version ${failure.stored}, this process holds ` +
        `version ${failure.current}. Rotation needs the old key present.`
      );
    case 'not_found':
      return `no ${failure.what}`;
    case 'invalid_state':
      return failure.reason;
    case 'rate_limited':
      return `rate limited; retry in ${failure.retryAfterMs} ms`;
    case 'reauth_required':
      return 'This action requires recent authentication.';
    case 'invalid_config':
      return failure.reason;
    case 'account_unavailable':
      return failure.reason === 'suspended'
        ? 'This account has been suspended.'
        : 'This account is scheduled for deletion.';
    // Written by the host for the person who tried, so the reason IS the message.
    case 'registration_closed':
      return failure.reason;
    case 'enrolment_not_started':
      return 'TOTP enrolment has not been started for this user.';
    case 'invalid_code':
      return 'That code is not valid.';
    case 'totp_key_version':
      return (
        `TOTP secret was sealed under key version ${failure.stored}; this process holds ` +
        `[${failure.held.join(', ')}]. Add the old key to totp.previousKeys.`
      );
    case 'unknown_provider':
      return `oidc: unknown provider ${failure.provider}`;
    case 'no_id_token':
      return 'oidc: the token response carried no ID token';
    case 'invalid_logout_token':
      return `oidc: logout token refused: ${failure.reason}`;
    case 'invalid_challenge':
      return `passkeys: challenge ${failure.reason}`;
    case 'passkey_verification_failed':
      return `passkeys: ${failure.reason}`;
    case 'passkey_counter_regression':
      return (
        `passkeys: credential ${failure.credentialId} presented counter ${failure.presented} <= stored ` +
        `${failure.stored}; possible cloned authenticator`
      );
  }
}

/** The one error class. Carries the union; the message is derived from it. */
export class IdentityError extends Error {
  readonly failure: IdentityFailure;
  readonly code: IdentityErrorCode;

  constructor(failure: IdentityFailure) {
    super(describe(failure));
    this.name = 'IdentityError';
    this.failure = failure;
    this.code = failure.code;
  }

  /** Narrow without instanceof, which fails across duplicated module copies. */
  static is(error: unknown): error is IdentityError {
    return error instanceof Error && error.name === 'IdentityError' && 'failure' in error;
  }

  static hasCode<C extends IdentityErrorCode>(
    error: unknown,
    code: C,
  ): error is IdentityError & { failure: Extract<IdentityFailure, { code: C }> } {
    return IdentityError.is(error) && error.code === code;
  }
}
