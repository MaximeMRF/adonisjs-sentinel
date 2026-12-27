# Changelog

The versions follow [Semantic Versioning](https://semver.org). During `0.x`, a
minor version may contain breaking changes.

## Unreleased

**Upgrading from 0.2:** nothing to change, unless a duration of your config is above 24.8
days (see Breaking). The challenge is off by default.

### Breaking

- New members in exported types: `ipMismatch` in `SentinelDetections`, `'challenge'` in
  `SentinelRoute` and `fingerprint.challenge` in `SentinelConfig` (the config returned by
  `defineConfig()`, not the one you write). Code that lists every case must handle them.
- `fingerprint.maxAgeMs` + 2 x `fingerprint.clockSkewMs` above 24.8 days is now an error
  at boot and on `reload()`. The defaults are 11 minutes in total.
- Every `windowDuration`, `deviceWindowDuration` and `blockDuration` above 24.8 days
  (`'30 days'`) is now an error too, whatever the store: the counters go to memory when
  Redis is down.

### Added

- Signed challenge (opt-in, `fingerprint.challenge.enabled`): the server dates and signs
  a ticket that the browser client puts in its token, so tokens can no longer be prepared
  ahead. Needs the route `middleware.sentinel('challenge')` and the `challengeUrl` option
  of `createSentinel`. It has its own `mode`, to start in `count`. New reasons:
  `E_FP_CHALLENGE_MISSING`, `E_FP_CHALLENGE_INVALID`, `E_FP_CHALLENGE_EXPIRED`.
- `ipMismatch` rule (`medium`, never blocks): the challenge was given to another IP.

### Fixed

- A browser token already used can no longer be accepted once more after `reload()`
  switches the browser check from `count` to `block`.
- With the memory store, a browser token could be used again and again when
  `fingerprint.maxAgeMs` + 2 x `clockSkewMs` exceeded 24.8 days: the timer that forgets
  used tokens overflowed. Such a config is now refused.
- With the memory store, a `windowDuration` above 24.8 days turned its limit off, for the
  same reason. It is now refused.
- The browser client no longer changes `error.stack` for the whole page: it was not a
  string anymore once a token was built, which can break error reporters. Rebuild your
  frontend to get the fix.

### Tests

- Oversized values (200 KB and 1 MB) in the form fields, the headers and the browser
  token must be handled in less than 100 ms.

## 0.2.0-beta.1 (2026-12-27)

**Upgrading from 0.1:** nothing to change if your config is valid. The new options are
off by default, and `config/sentinel.ts` is not rewritten: copy the ones you want from
the README. If your config has a `skip` that compares a header with an env variable,
check that it refuses a missing variable, or every request is skipped and nothing is
protected (see "Skipping requests"). Rebuild your
frontend to get the fix of the browser client.

### Breaking

- The config is checked more strictly, at boot and on `reload()`. These are now errors:
  an unknown option (`maxAttempsPerIp`), a `mode` other than `'block'` or `'count'`
  (`'Block'` used to block nothing, silently), a limit that is not an integer of 1 or
  more (or `false`), a value of the wrong type, an empty field name, an unknown rule in
  `ignoreRules`, an unknown `limiterStore`. An option set to `undefined` gets its default.
- `Sentinel#weight()` is now async (`await sentinel.weight(ctx, rule)`), for
  `weights.custom`.
- New members in exported types: `aiAgent` in `SentinelDetections` and
  `leakedPasswords` in `SentinelRule`. Code that lists every case of these types
  (a `switch` checked for exhaustiveness, a `Record<SentinelRule, ...>`) must
  handle them.

### Added

- Leaked passwords (opt-in, `leakedPasswords.enabled`): refused on signup with
  `E_LEAKED_PASSWORD`, and `sentinel.leakedPasswords.isLeaked()` for the login and
  password change. Uses Pwned Passwords (only 5 characters of the SHA-1 are sent),
  your own mirror (`baseUrl`) or your own source (`check`).
- `weights.custom`: the app gives its own weight to a login or signup attempt (unusual
  country...).
- `login.maxAccountsPerIp` (experimental, off by default): different accounts with a
  failed login from one IP, against credential stuffing (a new account at every
  attempt). In `'block'` mode, logins on new accounts may wait up to 5 seconds for
  each other. Read its limits in the README before you turn it on.
  `sentinel:reset-limits --ip` clears it.
- Claude in Chrome recognized in the browser check: `aiAgent` rule (`medium`, never
  blocks) and `ctx.sentinel.fingerprint.agents`. Tokens of 0.1 clients still accepted.
- `sentinel.reload()`: change the config without a restart. `config/sentinel.ts` may
  export a `configProvider` (config server, database...), read again on each call;
  an invalid config keeps the previous one. `sentinel.config` was already
  `readonly` in the types: assigning it now throws at runtime too.
  Thanks [@DavideCarvalho](https://github.com/DavideCarvalho) (#1).

### Fixed

- A browser without `navigator.mediaDevices` is no longer refused by the browser
  check (`E_FP_TOKEN_INVALID`). The client sent its device counts under other
  names, and the server rejected the whole token: in `'block'` mode, these real
  people could not log in or sign up. It happens outside a secure context (plain
  HTTP on an IP, not `localhost`) or when the media APIs are turned off.

- `sentinel:reset-limits --ip` also clears the failed signups counter.
- The account and the email are read everywhere the client can write them (query
  string and body, nested and `"user.email"` key). With `accountField: 'user.email'`,
  or a controller reading `request.body()`, a bot could show Sentinel another account
  than the one it attacked, and was only limited per IP.
- An account sent as a JSON number (a phone number...) is counted like its text: it was
  only limited per IP.
- Logging in as `Jane@x.com` no longer wipes the failures counted on `jane@x.com`, two
  accounts for a database that is case sensitive.
- Disposable domains written with Unicode lookalikes (`ⓜailinator.com`) are recognized.
- An IP that the proxy sends with a port (`203.0.113.7:5001`) is counted without it: each
  connection was a new IP, so no limit held.
- An IP that keeps retrying while its failed signups are blocked no longer fills the
  signups counter, which blocked it longer.
- The `skip` example of the README and of the generated config skipped every request
  when its env variable was missing.
- A form that does not use the field of the config (`login.accountField`,
  `signup.emailField`, `leakedPasswords.passwordField`) is logged once
  (`field_missing`): the check that reads it did nothing, without a word.
- `node ace configure` run again no longer puts `SENTINEL_MODE` back to `count`.
- `beacon()` warns in the browser console when the route refuses it.

### Security

- A signup with a huge email (100 KB of dots) froze the server for several seconds,
  without an account and before any counter, in both modes. The `notDisposable()` rule
  was concerned too when it runs without `email()` before it.
- The `warn` line of a failing limiter store no longer holds the error, whose command or
  SQL contains the keys of the counters (IP, hashed account).
- A refused HTML form no longer flashes `passwordConfirmation` to the session
  ([GHSA-h54q-g25f-9hg7](https://github.com/MaximeMRF/adonisjs-sentinel/security/advisories/GHSA-h54q-g25f-9hg7),
  low, reported by [@Kevinjohn](https://github.com/Kevinjohn)). Only
  `password_confirmation` was excluded: after a refused signup, the confirmation
  stayed in the session until the next request. The custom password field of
  `leakedPasswords.passwordField` and its confirmations are excluded too, and so is
  any top-level field named after a password (`new_password`, `pwd`...).

## 0.1.0-beta.1 (2026-12-16)

First public version.

- `middleware.sentinel('login' | 'signup')`: failed logins and successful
  signups limited before the controller runs, per IP, per account and IP, and
  optionally per account and per device. Failed signups limited per IP
  (email enumeration). Weighted attempts.
- Disposable emails rejected on signup, and the `notDisposable()` VineJS rule.
  The list is bundled: no network call.
- Browser check (opt-in), built on FPScanner 1.0.8: rules run on the server,
  single use tokens, limited per IP before they are read,
  `ignoreRules` for the rules that must not block. Client for fetch, Inertia 3, classic HTML forms (`installForms`) and, with `headers()`, any HTTP client.
- Beacon route (experimental): one verdict per page load, rate limited per IP.
- `count` mode by default, `block` globally or per rule, `skip` hook. The
  generated config keeps the browser check in `count` until you remove the line.
- Structured logs with hashed accounts, optional evidence of the matched rules.
- Memory fallback when the limiter store fails.
- `sentinel:reset-limits` command.
- Options checked when the app boots: weights, fingerprint key and durations.
