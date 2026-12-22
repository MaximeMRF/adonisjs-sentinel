# Changelog

The versions follow [Semantic Versioning](https://semver.org). During `0.x`, a
minor version may contain breaking changes.

## Unreleased

### Breaking

- `login.maxAccountsPerIp` is on by default (5), also for an existing config that
  does not set it. If your login counters are in `'block'` mode and many users share
  one IP (school, company, mobile network), real logins may be refused after the
  update, even with the right password: 5 failed logins on 5 different accounts are
  enough. Raise it, or set it to `false`.
- The config is checked more strictly, at boot and on `reload()`: a `mode` other than
  `'block'` or `'count'`, a limit that is not an integer of 1 or more (or `false`) and
  an unknown `limiterStore` are errors. `'Block'` used to block nothing, silently.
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
  country...). `Sentinel#weight()` is now async.
- `login.maxAccountsPerIp` (default 5): different accounts with a failed login from
  one IP, against credential stuffing (a new account at every attempt). An account
  counts once per window, a successful login takes it off, and an IP over the limit
  is only refused for new accounts. `sentinel:reset-limits --ip` clears it.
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

### Security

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
