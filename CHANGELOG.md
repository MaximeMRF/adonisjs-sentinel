# Changelog

The versions follow [Semantic Versioning](https://semver.org). During `0.x`, a
minor version may contain breaking changes.

## Unreleased

- Leaked passwords (opt-in, `leakedPasswords.enabled`): refused on signup with
  `E_LEAKED_PASSWORD`, and `sentinel.leakedPasswords.isLeaked()` for the login and
  password change. Uses Pwned Passwords (only 5 characters of the SHA-1 are sent),
  your own mirror (`baseUrl`) or your own source (`check`).
- `weights.custom`: the app gives its own weight to a login or signup attempt (unusual
  country...). `Sentinel#weight()` is now async.
- `passwordConfirmation` and `leakedPasswords.passwordField` are never flashed to the
  session when Sentinel refuses a form.
- Claude in Chrome recognized in the browser check: `aiAgent` rule (`medium`, never
  blocks) and `ctx.sentinel.fingerprint.agents`. Tokens of 0.1 clients still accepted.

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
