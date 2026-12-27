# @maximemrf/adonisjs-sentinel

**Stop password guessing, fake accounts and bots on your AdonisJS app. One middleware per route, no external service.**

```ts
router.post('/login', [SessionController, 'store']).use(middleware.sentinel('login'))
router.post('/signup', [NewAccountController, 'store']).use(middleware.sentinel('signup'))
```

Your controllers do not change, and there is no API key, no captcha and, by default, no data sent to a third party. The only network call is the opt-in check of [leaked passwords](#leaked-passwords-opt-in).

| What hits your app                                       | What Sentinel does                                                                                       |
| -------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| A script tries passwords on a login                      | Refused after 5 failures (in `block`), before the password is hashed: your CPU stays free for your users |
| A bot drives a browser (Puppeteer, Playwright, Selenium) | Detected on the server by the [browser check](#browser-client-opt-in) (opt-in)                           |
| Signups with throwaway emails                            | Rejected, thanks to a bundled list of ~10,000 domains                                                    |
| Signups with a password known from data breaches         | Refused, with [Pwned Passwords](#leaked-passwords-opt-in) (opt-in)                                       |
| One machine creates accounts in bulk                     | Signups limited per IP                                                                                   |
| A bot looks for registered emails                        | Failed signups limited per IP                                                                            |

**Bots run out of attempts first.** A rate limiter counts requests, it does not know who sends them. With the browser check on, Sentinel does: once login is in `block`, a human gets 5 tries, a detected bot gets one. See [weights](#weights).

**Safe to try in production.** Sentinel starts in `count` mode: it blocks nobody and logs what it would have blocked. Look at your real traffic, then [switch to `block`](#going-from-count-to-block) when you are ready.

```
[Sentinel] COUNT login E_TOO_MANY_ATTEMPTS (would have blocked)
```

**Made for real users too.** A successful login costs nothing, an attacker on another IP cannot lock someone out of their account, and if Redis goes down, Sentinel [counts in memory](#failure-modes) instead of answering a `500`.

Sentinel raises the cost of an attack, it does not make one impossible: see [what it does not stop](#what-sentinel-does-not-stop).

## Installation

Requires Node.js 24 or later, AdonisJS 7 and `@adonisjs/limiter` 3.1 or later.

Sentinel stores its counters with [@adonisjs/limiter](https://docs.adonisjs.com/guides/security/rate-limiting). Pick Redis when you have it, or the database:

```sh
node ace add @adonisjs/redis # Redis store only, before the limiter
node ace add @adonisjs/limiter
node ace migration:run # database store only: creates the rate_limits table
node ace add @maximemrf/adonisjs-sentinel
```

Without the migration, the database store fails on every request and Sentinel [counts in memory](#failure-modes). The `memory` store keeps its counters in one process: they are lost on restart and not shared between replicas or cluster workers. Use it for development and tests only.

This publishes `config/sentinel.ts`, registers the provider, the `sentinel:reset-limits` command and the `sentinel` named middleware. It also adds `SENTINEL_MODE=count` to `.env`: Sentinel only logs until you set `block`.

## Usage

```ts
// start/routes.ts
router.post('/login', [AccessTokensController, 'store']).use(middleware.sentinel('login'))
router.post('/signup', [NewAccountController, 'store']).use(middleware.sentinel('signup'))

// Any other sensitive route: browser token check (when fingerprint is enabled)
router.post('/forgot-password', [PasswordsController, 'store']).use(middleware.sentinel())
```

That's it. No change in your controllers or views. **Your login field is not `email`?** Set `login.accountField` (`'username'`, `'user.email'`...), or failed logins are only counted per IP. Same for the signup: set `signup.emailField`, or disposable emails are not detected, and `leakedPasswords.passwordField` if you turn that check on. The argument is type checked: `middleware.sentinel('logn')` does not compile.

**Try it:** fail 6 logins with the same email. The 6th one logs `[Sentinel] COUNT login E_TOO_MANY_ATTEMPTS (would have blocked)`. With `SENTINEL_MODE=block` in `.env` and a restart, it is refused instead: a `429` for an API, a redirect back with the error for an HTML form. In the tests of your app, keep `SENTINEL_MODE=count` (`.env.test`), or a suite that logs in often gets blocked. No line in the logs? Your controller probably redirects without flashing an error: see `isSuccessful` in [Login](#login).

### Login

Points are reserved before the controller runs (except for `maxAccountsPerIp`). Successful logins give them back, so only failures count:

| Counter                             | Option                       | Default                                                      |
| ----------------------------------- | ---------------------------- | ------------------------------------------------------------ |
| Failed logins per IP                | `maxAttemptsPerIp`           | 50 per 15 min, then blocked 15 min                           |
| Failed logins per account, per IP   | `maxAttemptsPerAccountAndIp` | 5 per 15 min, then blocked 15 min                            |
| Failed logins per account, every IP | `maxAttemptsPerAccount`      | Off (`false`)                                                |
| Different accounts failing, per IP  | `maxAccountsPerIp`           | Off (`false`), [experimental](#accounts-per-ip-experimental) |
| Failed logins per device            | `maxAttemptsPerDevice`       | Off (`false`), browser client only                           |

The IP counter covers every account together, so it stays high: behind a mobile CGNAT, an office NAT or a VPN, hundreds of users share one IPv4, and their failures would block a good password (the points are reserved before the controller checks it). It slows down one IP trying many accounts. An attempt refused by another counter checks no password, so it costs the IP nothing: an app retrying an old password for Jane does not end up blocking her whole office. IPv6 is counted per `/64`, one subscriber.

**The points of the logins in progress count too.** More than 50 logins at the very same moment behind one IP (a whole school at 8:00) can reach `maxAttemptsPerIp` without a single failure, and the IP is then blocked like after 50 failures. If that can happen to you, raise it.

The account counter is scoped to the IP: someone typing wrong passwords for `jane@example.com` from another IP blocks themselves, not Jane. People sharing her IP (same office, same CGNAT) can still block her there, until the block expires.

The overall account counter (`maxAttemptsPerAccount`) slows down attacks spread over many IPs, but it is off by default: reaching it blocks the owner too, from every IP, and a login of the owner does not reset it. Anyone with enough IPs could then keep an account locked. Turn it on with a high value (`maxAttemptsPerAccount: 50`) only if you accept that trade-off.

An account is the text of the field, trimmed and in lower case. A successful login resets its counter for that IP. Typed with capitals (`Jane@x.com`), it only gives its own point back, and the earlier failures stay until the window ends: in some databases, `Jane@x.com` and `jane@x.com` are two accounts. There, the owner of `jane@x.com` can still reset the counter they share, and only the counter per IP limits the attempts on `Jane@x.com`: store emails in lower case. When your app finds one account under several spellings, each one has its own counter, and only the counter per IP limits them together. It happens with `normalizeEmail()` (`j.doe@gmail.com` is `jdoe@gmail.com`), and with MySQL, which ignores accents by default (`jané` is `jane`): a login validator that only accepts ASCII emails, or a `_bin` collation on the column, closes the second case.

`false` turns a counter off. Already rate limiting your login yourself? `login: { rateLimit: false }` keeps only the device counter of the browser client, when `maxAttemptsPerDevice` is set.

IPv6 addresses are counted per `/64`: a single host usually gets a whole `/64` and could change address at every attempt otherwise.

A login is successful when the response status is below 400 and no error was flashed to the session. This covers APIs (wrong password = 400/401) and session forms (wrong password = redirect back with a flashed `E_INVALID_CREDENTIALS`). If your controller catches the error itself and redirects without flashing it, tell Sentinel how to recognize a success:

```ts
// the controller, once the password is verified
const user = await User.verifyCredentials(email, password)
await ctx.auth.use('web').login(user)
ctx.loginSucceeded = true
```

```ts
// config/sentinel.ts
login: {
  isSuccessful: (ctx) => ctx.loginSucceeded === true,
}

declare module '@adonisjs/core/http' {
  interface HttpContext {
    loginSucceeded?: boolean
  }
}
```

Do not test `ctx.auth.use('web').user` instead: with `silent_auth`, it is also set for a visitor who was already logged in. They could then try passwords on other accounts, every failure counted as a success. For the same reason, put `middleware.guest()` before Sentinel when you use it: its redirect of a logged in visitor would count as a successful login.

#### Accounts per IP (experimental)

`maxAccountsPerIp` limits the different accounts failing from one IP: a person gets 1 or 2 accounts wrong, a credential stuffing bot tries a new one at every attempt. It is off by default, and may change in a later version. Leave it off unless your logs show many different accounts failing from one IP:

```ts
login: { maxAccountsPerIp: 5 }, // per 15 min, then blocked 15 min
```

An account counts once per window however many times it fails, a successful login takes it off, and the weight of a suspicious request does not apply. In `block`, a parallel burst does not get past it: at most 5 new accounts are checked at once per IP, minus the failures already counted, and the others wait for their turn. After 5 seconds of waiting, the login gets a `429` that can be retried right away.

**Once an IP reaches that limit, only the accounts that already failed there can still log in. Everyone else behind the IP is refused, even with the right password**, until the block ends. One person failing on 5 made-up emails is enough to do it to an office, a school or a mobile CGNAT.

Know its other limits before you turn it on in `block`:

- **Many people logging in at once.** A waiting login holds its point of `maxAttemptsPerIp`, so the logins in progress pile up, and [reach that limit](#login) much sooner than without this option: 200 good logins in 3 seconds are enough.
- **Slow logins.** Each one keeps the others waiting. With a password API that does not answer and `isLeaked()` at login, most logins of a busy shared IP are refused.
- **Errors of your app.** A login ending in a `500` counts as a failed account: 5 of them block the IP.
- **Load on the store.** A login sends about 3 times more commands to Redis, and more while it waits.
- **Rare overshoot.** The places expire after 60 seconds: a burst at that very moment can check twice as many accounts. An attacker who owns accounts on your app can also gain a few tries, by failing on them at the end of a window and logging in during the next one.

### Signup

Disposable emails get a `422`, and an IP can create 10 accounts per hour (then blocked 1 hour): not fewer, an IPv4 is often shared by many people. Only successful signups count: a validation error gives the point back, like a failed login does (same success check, `signup.isSuccessful` to override it). As for the login, signups in progress hold their point: more than 10 at the same moment behind one IP can block it.

Failed signups have their own counter: 30 per IP and per hour (`maxFailedSignupsPerIp`), then the IP is blocked 1 hour. A signup form often tells whether an email already has an account ("The email has already been taken"): without this counter, a bot could test emails one after the other for free. 30 leaves room for the typos of a whole office. A neutral message in your app ("check your inbox") is the real fix, the counter keeps it from running at scale. With the browser client, `maxSignupsPerDevice` (with `deviceWindowDuration`) also limits signups per device. Off by default, like `maxAttemptsPerDevice`: the device id (`fsid`) is computed from browser signals, so devices of the same model share it and a third party could block them all, while a bot can change its own at will.

`blockDisposableEmails: false` lets disposable emails through, but each one costs 3 signups (`weights.disposableEmail`). You can also use the VineJS rule in your validators:

```ts
email: vine.string().email().notDisposable()
```

The rule always refuses, also in `count` mode: it belongs to your validator, not to the middleware.

Subdomains of listed domains are caught (`x.mailinator.com`). Add domains of your own with `sentinel.disposableEmails.add('example.com')` (`import sentinel from '@maximemrf/adonisjs-sentinel/services/main'`).

### Leaked passwords (opt-in)

Attackers try the passwords of past data breaches first. Sentinel can refuse them on signup, with [Pwned Passwords](https://haveibeenpwned.com/Passwords) (free, no API key):

```ts
// config/sentinel.ts
leakedPasswords: {
  enabled: true,
},
```

> **This calls an external service.** Once enabled, each signup within your limits waits for the API before your controller runs: often 100 to 400 ms, 1.5 s at most (`timeoutMs`). Without an answer, the password is accepted and only your logs tell. Logins do not wait, unless you call `isLeaked()` yourself.

In `block`, a signup with a leaked password gets a `422` ("This password appeared in a data breach. Please choose another one") and counts as a failed signup. In `count`, it goes through and is logged.

On login and password change, ask in your controller. **On login, only once the password is verified**: told after a failed login, it would help an attacker.

```ts
import sentinel from '@maximemrf/adonisjs-sentinel/services/main'

const user = await User.verifyCredentials(email, password)
await auth.use('web').login(user)

if (await sentinel.leakedPasswords.isLeaked(password)) {
  // let them in, then ask for a new password or a second factor
}
```

`isLeaked()` only answers: it blocks nothing and does not log the leaked passwords it finds, whatever the mode (only the `warn` line of an API that does not answer), and always says `false` while the option is off. `count()` gives the number of appearances, or `null` without an answer.

- **What leaves your server:** the first 5 characters of the SHA-1 of the password, shared by about 2,000 leaked passwords. The comparison runs in your app. The hash is never stored nor logged.
- **When the API is down or slow** (`timeoutMs`, 1.5 s), the password is let through, with a `warn` line at most once a minute. A signup waits for the answer. Be careful when lowering the timeout: an app with few signups opens a new connection each time, which can take several hundred milliseconds, and leaked passwords would slip through. If you see the `warn` line often, raise it.
- **Signups over a limit** are not checked: a flood does not turn into calls to the API.
- **`blockFrom`** is the number of appearances from which a password is refused. Keep it at 1 if you can: half of the list was seen 3 times or less, and some of these are easy to guess.

To keep everything on your network, point `baseUrl` to a mirror that answers `/range/<5 characters>` the same way, or give your own `check`. With [easypwned](https://github.com/easybill/easypwned), which only says yes or no, and wrongly says yes for about 1% of the passwords (it uses a bloom filter):

```ts
leakedPasswords: {
  enabled: true,
  // Gets the full SHA-1, unsalted: never log it nor send it to a third party
  check: async (sha1, signal) => {
    const response = await fetch('http://127.0.0.1:3342/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hash: sha1 }),
      signal,
    })
    if (!response.ok) throw new Error('easypwned failed')
    const { secure } = (await response.json()) as { secure: boolean }
    return secure ? 0 : 1 // how many times it was seen
  },
},
```

## Configuration

Every option is optional. The defaults:

```ts
import { defineConfig } from '@maximemrf/adonisjs-sentinel'

export default defineConfig({
  mode: 'count', // the default, logs only. 'block' enforces
  limiterStore: undefined, // a store of config/limiter.ts, the default one if unset
  login: {
    accountField: 'email',
    rateLimit: true, // false keeps only the device counter, if set
    maxAttemptsPerIp: 50, // false turns a counter off
    maxAttemptsPerAccountAndIp: 5,
    maxAttemptsPerAccount: false, // off: it would let a third party lock the owner out
    maxAccountsPerIp: false, // e.g. 5, experimental: different accounts failing from one IP
    maxAttemptsPerDevice: false, // e.g. 10, with the browser client
    windowDuration: '15 mins',
    blockDuration: '15 mins',
  },
  signup: {
    emailField: 'email',
    blockDisposableEmails: true,
    maxSignupsPerIp: 10,
    maxFailedSignupsPerIp: 30,
    windowDuration: '1 hour',
    maxSignupsPerDevice: false, // e.g. 3, with the browser client
    deviceWindowDuration: '24 hours',
    blockDuration: '1 hour',
  },
  fingerprint: {
    enabled: false,
    encryptionKey: '',
    headerName: 'x-fp-token',
    maxAgeMs: 60_000,
    clockSkewMs: 300_000, // browser clocks are often wrong: tolerated both ways
    ignoreRules: [], // rules that never block, e.g. ['hasCDP']
    maxTokensPerIp: 30, // per minute, see Bigger apps
    windowDuration: '1 min',
    blockDuration: '1 min',
    challenge: {
      enabled: false, // needs a route, see Signed challenge
      // mode: 'count', // defaults to the mode of fingerprint
      maxAgeMs: 120_000,
      maxPerIp: 120, // per minute, see Bigger apps
    },
  },
  beacon: {
    maxPerIp: 30, // per minute, see Bigger apps
    windowDuration: '1 min',
    blockDuration: '10 mins',
  },
  leakedPasswords: {
    enabled: false, // calls an external API
    passwordField: 'password',
    blockFrom: 1, // appearances in breaches
    timeoutMs: 1500, // then let through
    baseUrl: 'https://api.pwnedpasswords.com', // or your mirror
    check: undefined, // (sha1, signal) => count, replaces the API
  },
  logging: {
    enabled: true,
    account: 'hash', // or 'plain', or false
    // hashKey: env.get('SENTINEL_LOG_KEY'), // defaults to APP_KEY
    evidence: false, // true: signal values of every matched rule
  },
  weights: {
    failedBrowserCheck: 1,
    automatedBrowser: 5,
    disposableEmail: 3,
    custom: undefined, // (ctx) => points, your own signals
  },
})
```

Durations are read like in `@adonisjs/limiter`: seconds, or an expression such as `'15 mins'`, `'1 hour'` or `'1h'`. They are checked when the app boots: a typo such as `'30 minz'` stops the boot instead of failing the first request on that route. So do an unknown option, a wrong mode and an invalid limit. The longest duration is 24.8 days (`'30 days'` is refused): the memory store, also used when Redis is down, cannot count longer.

### Reloading the config without a restart

`config/sentinel.ts` may export a `configProvider` instead of a plain config, so the values can come from a config server, a database or any source resolved at boot. An option left `undefined` gets its default, and the default `mode` is `count`: make sure your source has it.

```ts
// config/sentinel.ts
import { configProvider } from '@adonisjs/core'
import { defineConfig } from '@maximemrf/adonisjs-sentinel'
import config from '#services/my_config' // your source

export default configProvider.create(async () => {
  return defineConfig({ mode: config.get('sentinel.mode') /* ... */ })
})
```

Then call `sentinel.reload()` when your source changes (a control plane, a signal...):

```ts
import sentinel from '@maximemrf/adonisjs-sentinel/services/main'

// For example, with a config server's change event:
// config.onChange('sentinel.*', () => sentinel.reload())
await sentinel.reload()
```

`reload()` re-resolves the `configProvider`, validates it with `defineConfig`, runs the production check and swaps `config` atomically: the same `Sentinel`, limiter manager and logger keep serving, and the previous config stays if the new one is invalid. The log hash key is recomputed too. `reload(nextConfig)` also accepts a config directly. When `config/sentinel.ts` exports a plain config, `reload()` applies that file's config again, as it was at boot: it undoes a previous `reload(nextConfig)`.

A few things to know:

- **Sentinel does not watch your source.** Your app calls `reload()`: on a change event, a webhook, or a timer (`setInterval(() => sentinel.reload(), 30_000)`).
- **A config, not a patch.** `reload({ mode: 'block' })` puts every other option back to its default. Pass the whole config, or let `reload()` ask the `configProvider`.
- **Boot needs the source.** The `configProvider` runs at boot: if your config server is down, the app does not start. Catch the error in the provider and return a fallback config if that is not what you want.
- **One process, one config.** With several instances (pods, PM2 cluster), each one must call `reload()`, for example on a Redis pub/sub message. Until they all have, they may apply different limits.
- **A failure is thrown and logged** (`warn`, event `reload_failed`), and the previous config stays. The log only names an error of your source (`ECONNREFUSED`...), whose message could hold a token: catch what `reload()` throws to get it whole. In a timer or an event listener, call it as above, or catch the error: an `await` that nobody catches stops the process. A source that does not answer within 10 seconds is a failure.
- **Going from `block` to `count` is logged** (`warn`, event `reload_relaxed`): a source that lost its `mode` would otherwise turn the protection off without a word.
- Calls run one after the other, so the last call wins.

### Behind a proxy or a load balancer

Every limit is keyed on `request.ip()`. Behind nginx, Cloudflare or a cloud load balancer, configure [`trustProxy`](https://docs.adonisjs.com/guides/basics/request#trusting-proxy-servers) in `config/app.ts`, or every visitor shares the IP of the proxy and gets blocked together.

The opposite mistake is worse: `trustProxy: true` (or `() => true`) trusts the `X-Forwarded-For` sent by anyone. An attacker then changes IP at every request and no per-IP counter holds, and can get someone else's IP blocked. Trust the addresses of your proxies only. An IP sent with a port (`203.0.113.7:5001`, as some load balancers do) is counted without it:

```ts
// config/app.ts
export const http = defineConfig({
  trustProxy: '10.0.0.0/8', // the network of your load balancer
})
```

### Bigger apps

The limits per IP suit a small or medium app. Behind one IPv4 there may be an office, a school or a mobile CGNAT: with more traffic, raise the limits before switching to `block`, according to the `COUNT` lines of your logs.

| Option                           | Default   | Counts, per IP (IPv6 per `/64`)                                       |
| -------------------------------- | --------- | --------------------------------------------------------------------- |
| `fingerprint.maxTokensPerIp`     | 30/min    | Browser tokens on every protected route but the beacon, successes too |
| `fingerprint.challenge.maxPerIp` | 120/min   | Challenges, one per token the client builds                           |
| `beacon.maxPerIp`                | 30/min    | Beacons, one per page load                                            |
| `login.maxAttemptsPerIp`         | 50/15 min | Failed logins                                                         |
| `signup.maxSignupsPerIp`         | 10/hour   | Successful signups                                                    |
| `signup.maxFailedSignupsPerIp`   | 30/hour   | Failed signups                                                        |

`maxTokensPerIp` counts every request, so watch it first: reaching it in `block` rejects everyone behind that IP for `blockDuration`. It stops forged tokens from filling the limiter store, where each token read leaves a nonce for 11 minutes: 10 times the limit is 10 times the nonces an IP can leave. Raise it further if you protect many routes with `middleware.sentinel()`.

## Skipping requests

`skip` leaves a request alone: no browser check, no counter, no log. For your monitoring, the end-to-end tests of your app, or a known NAT:

```ts
skip: (ctx) => {
  const secret = env.get('MONITORING_SECRET')
  return (
    (!!secret && ctx.request.header('x-monitoring') === secret) ||
    ctx.request.ip() === '198.51.100.10' // the office, behind a configured trustProxy
  )
},
```

Declare `MONITORING_SECRET` in `start/env.ts`, and keep the check on `secret`: without it, a missing variable equals a missing header, and every request is skipped.

It is asked once per request, may be async, and `ctx.sentinel.skipped` tells it went through. **It opens the route to whatever it accepts**: only trust what a client cannot forge. A `User-Agent` or a header without a secret is sent by any bot, and `ctx.request.ip()` comes from `X-Forwarded-For` when `trustProxy` trusts every hop. If the hook throws, the error is not caught: the request fails instead of going through unprotected.

## Count mode

```ts
mode: 'block', // global, once the COUNT lines are clean
signup: { mode: 'count' }, // per rule, to keep one rule observed
```

In `count` mode, matches are logged (`[Sentinel] COUNT login E_TOO_MANY_ATTEMPTS (would have blocked)`) and the request goes on. Counters are kept per mode: switching from `count` to `block` starts from zero instead of blocking every IP that was only observed.

### Going from `count` to `block`

1. Run in `count` for one to two weeks, with `logging.evidence: true` if the browser client is on.
2. Read what would have been blocked ([LogQL examples](#logging)): for each rule, are these real users? Check their accounts, the IPs (a NAT, an office) and the matched detections.
3. Fix the false positives: raise a limit, set a counter to `false`, add a detection rule to `fingerprint.ignoreRules`, or `skip` a request you can identify safely.
4. Switch one rule at a time, login and signup first, the browser check last: `login: { mode: 'block' }`.
5. Once every rule is in `block` without complaints, set `SENTINEL_MODE=block` and remove the overrides, `fingerprint.mode: 'count'` of the generated config included. To go back, set `count` again and restart.

### The `limit:exceeded` event

`@adonisjs/limiter` (3.1+) emits `limit:exceeded` when a counter rejects a request, Sentinel's included. In `count` mode, the event is flagged `dryRun: true`: the request went through, so an alert or a metric must not count it as a block.

```ts
// start/events.ts
import emitter from '@adonisjs/core/services/emitter'
import logger from '@adonisjs/core/services/logger'

emitter.on('limit:exceeded', ({ key, dryRun }) => {
  // Sentinel keys start with sentinel:<mode>:<rule>, like sentinel:block:login:ip:…
  if (!dryRun) {
    logger.warn({ key }, 'a real 429')
  }
})
```

A replayed browser token is not a rate limit and emits nothing: it is reported as `E_FP_TOKEN_REPLAYED`.

## Weights

When the login or signup counters are in `block` and a rule such as the browser check is in `count`, a request let through by that rule is not free: it costs more points on the counters. A human keeps their 5 login attempts, a detected bot gets one.

| Weight               | Default | When                                                           |
| -------------------- | ------- | -------------------------------------------------------------- |
| (normal attempt)     | 1       |                                                                |
| `failedBrowserCheck` | 1       | Browser token or challenge missing, invalid, expired, replayed |
| `automatedBrowser`   | 5       | Automated browser detected                                     |
| `disposableEmail`    | 3       | Disposable email let through (`blockDisposableEmails: false`)  |
| `custom`             | Unset   | Your own function                                              |

```ts
fingerprint: { enabled: true, encryptionKey: env.get('SENTINEL_FINGERPRINT_KEY'), mode: 'count' },
weights: { automatedBrowser: 10 },
```

`failedBrowserCheck` stays at 1 by default: a real visitor can lose the token (a script blocker, a browser that cannot build it), and at 3 a single typo would lock them out for the whole block duration. Raise it once your logs show that your users always send a token.

When the counters are in `count` too, for instance with a global `mode: 'count'`, every attempt costs 1: nothing is blocked, so a weight would only inflate the `would have blocked` lines.

`weights.custom` adds your own signals, for instance the country given by your CDN:

```ts
weights: {
  // A mostly French app behind Cloudflare: an attempt from elsewhere costs 2
  custom: (ctx) => (ctx.request.header('cf-ipcountry') === 'FR' ? 1 : 2),
},
```

It returns the points the attempt costs, an integer of 1 or more, and may be async. If it throws or returns anything else, its weight is ignored and a `warn` line is logged, at most once a minute, with the name of the error but not its message. Like the other weights, it only applies (and is only called) while the login or signup counters are in `block`.

- **Keep weights small.** With the default of 5 attempts per account and IP, a cost of 2 leaves 2 attempts and 5 leaves one. The counter per IP is shared by everyone behind it: at 50, a single failure blocks the whole IP.
- **Keep it fast.** It runs on every attempt, even those that end in a `429`, and Sentinel sets no timeout: cache your lookups.
- **Do not reveal which accounts exist.** The client sees how many attempts it gets. If you look the account up (new device...), return the same weight for an unknown account as for a suspicious known one.
- **`ctx.sentinel.fingerprint` can be missing**, when the browser check is off or the token is absent or invalid. Read it with `?.`, or the hook throws for the most suspicious clients and its weight is ignored.
- **Only trust what a client cannot forge**, like for `skip`: `cf-ipcountry` is sent by anyone who can reach your server without going through Cloudflare.

The highest matching weight applies, capped at the limit of each counter: the first attempt on a fresh counter always goes through, but people sharing an IP also share its counter. A successful login gives back exactly what it took. Weights rely on the weighted consumption of `@adonisjs/limiter` ([adonisjs/limiter#16](https://github.com/adonisjs/limiter/pull/16)).

## Risk signals in your code

What Sentinel found is available on the context, in both modes:

```ts
ctx.sentinel?.matches // [{ rule, code, reason, message, mode, details }]
ctx.sentinel?.fingerprint // { fsid, time, nonce, signals, agents, detections: { hasCDP: { detected, severity }... } }

if (ctx.sentinel?.matches.some((match) => match.mode === 'count')) {
  // observed but let through: ask for email verification, add a captcha...
}
```

## Errors

Errors answer like the ones of `@adonisjs/auth`: JSON for API requests, a flashed `error` and a redirect back for HTML forms. The input is flashed too, without the top-level fields named after a password (`password`, `new_password`, `pwd`...) nor `leakedPasswords.passwordField`. If your form names it otherwise (`secret`) or nests it (`user.password`), set `passwordField`, even with the check off.

The client only gets a generic message. Which counter was reached (IP, account, device), why the browser check failed and which detection rules matched stay on the server, in the [logs](#logging) and in `ctx.sentinel.matches`: an attacker cannot learn what to rotate or fix.

| Error (server side)   | Sent to the client                                                                        | Status | When                                                                      |
| --------------------- | ----------------------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------- |
| `E_TOO_MANY_ATTEMPTS` | `E_TOO_MANY_ATTEMPTS`, "Too many attempts. Please try again later"                        | 429    | Login, signup or browser token limit reached, with a `Retry-After` header |
| `E_DISPOSABLE_EMAIL`  | `E_DISPOSABLE_EMAIL`, "This email address cannot be used"                                 | 422    | Signup with a disposable email                                            |
| `E_LEAKED_PASSWORD`   | `E_LEAKED_PASSWORD`, "This password appeared in a data breach. Please choose another one" | 422    | Signup with a leaked password (opt-in)                                    |
| `E_BOT_DETECTED`      | `E_REQUEST_BLOCKED`, "Request blocked"                                                    | 403    | Missing, invalid, expired or replayed browser token, or automated browser |

```json
{
  "errors": [
    {
      "code": "E_TOO_MANY_ATTEMPTS",
      "message": "Too many attempts. Please try again later",
      "retryAfter": 900
    }
  ]
}
```

In your code, the errors keep their detail: `error.message` (`Too many login attempts for this account`), `error.reason` for `E_BOT_DETECTED` (`E_FP_TOKEN_MISSING`...). The client messages can be translated with `@adonisjs/i18n` (`errors.E_TOO_MANY_ATTEMPTS`, `errors.E_DISPOSABLE_EMAIL`, `errors.E_LEAKED_PASSWORD`, `errors.E_REQUEST_BLOCKED`).

## Logging

Every decision is logged with the pino logger of AdonisJS (`ctx.logger`, so with the `request_id` when enabled), as JSON lines ready for Loki, Datadog or ELK:

| Level   | Event     | When                                                       |
| ------- | --------- | ---------------------------------------------------------- |
| `warn`  | `match`   | A request was blocked                                      |
| `info`  | `match`   | A rule matched in `count` mode (`would have blocked`)      |
| `debug` | `attempt` | Every login or signup attempt, with its outcome and weight |

Misconfigurations and outages have their own `warn` events: `store_unavailable`, `field_missing`, `custom_weight_ignored`, `leaked_passwords_unavailable`, `reload_failed` and `reload_relaxed`.

```json
{
  "level": 40,
  "request_id": "c1a0...",
  "sentinel": {
    "event": "match",
    "rule": "login",
    "code": "E_TOO_MANY_ATTEMPTS",
    "mode": "block",
    "action": "blocked",
    "description": "Too many login attempts for this account",
    "limit": "accountAndIp",
    "retryAfter": 900,
    "account": "d648b243a3e817eaa3309e00e183483f",
    "method": "POST",
    "path": "/login",
    "route": "/login",
    "ip": "203.0.113.7",
    "ipIdentity": "203.0.113.7",
    "userAgent": "Mozilla/5.0 ..."
  },
  "msg": "[Sentinel] BLOCK login E_TOO_MANY_ATTEMPTS"
}
```

Browser check matches add `reason`, `fsid` and `detections` (the rules that matched). Every field sits under `sentinel`, so Loki's `json` parser gives flat labels. Keep them as parsed labels at query time: `ip`, `fsid` or `account` as stream labels would explode the cardinality of Loki.

```logql
# Blocks per rule and reason
sum by (sentinel_rule, sentinel_reason) (count_over_time({app="api"} | json | sentinel_event="match" | sentinel_action="blocked" [5m]))

# What count mode would block, before you switch to block
{app="api"} | json | sentinel_action="observed"

# Devices blocked most often (a naive bot keeps its fsid across IPs)
topk(10, sum by (sentinel_fsid) (count_over_time({app="api"} | json | sentinel_action="blocked" | sentinel_fsid!="" [1h])))
```

Accounts are never logged in clear by default: `account` is a HMAC-SHA256 of the normalized email keyed with your `APP_KEY`, the same for every request of an account, so you can follow an attack without storing emails. The key is `logging.hashKey` when set, else the `appKey` of `config/app.ts` (AdonisJS v6), else the `APP_KEY` environment variable (AdonisJS v7, where the key moved to `config/encryption.ts`). Without any key, Sentinel warns at boot: a plain SHA-256 of an email can be reversed with a list of emails. The IP address, the `User-Agent` and the device id (`fsid`) are logged as they are: they can be personal data, set the retention of your logs accordingly. `ctx.sentinel` holds the email in clear and the raw browser signals: do not log it whole. `logging.account: 'plain'` logs the email, `false` leaves it out, `logging.enabled: false` turns the logs off.

To tell a false positive from a bot, `logging.evidence: true` adds the signal values each matched rule decided on, for every severity:

```json
"evidence": {
  "hasCDP": { "severity": "high", "cdp": true, "note": "also true when DevTools is open" },
  "hasHighCPUCount": { "severity": "medium", "cpuCount": 96 },
  "userAgentMismatch": { "severity": "high", "token": "Mozilla/5.0 …", "header": "python-requests/2.32" },
  "hasUTCTimezone": { "severity": "medium", "timezone": "UTC" }
}
```

Requests that only match `low` or `medium` rules are then logged too, as `info` with the event `flagged` (`[Sentinel] FLAGGED fingerprint hasUTCTimezone`): they are never enforced, but they are the first place to look for false positives. These values describe the device, so only those of the matched rules are logged, never the whole fingerprint, and the option is off by default.

## Failure modes

When the limiter store fails (Redis or the database down, a timeout), Sentinel counts in memory until it answers again, like the `insuranceLimiter` of rate-limiter-flexible. Login and signup stay protected, in `block` mode too, instead of answering a `500` or letting everyone through. A `warn` line is logged at most once a minute (event `store_unavailable`): `[Sentinel] the limiter store failed (ECONNREFUSED), counting in memory until it answers again`. The store is tried again on every request.

During the outage:

- the counters are kept per process: behind 3 replicas, a client gets 3 budgets;
- they start from zero when the outage begins. When Redis is back, it may also run the commands that waited: an IP shared by many people can then stay blocked until its block ends (`sentinel:reset-limits` frees it);
- a browser token could be replayed once per process.

Updates made after the response (points given back on success) never turn into a `500`: a failure is logged. The beacon goes on without its rate limit if even the memory fails. `sentinel:reset-limits` asks the store itself and fails when it is down (with a Redis that never stops reconnecting, as below, stop it with Ctrl+C): it runs in its own process, which cannot reach the memory of the server. With the `memory` store, there is nothing to fall back to.

### Redis: two settings to change

The `config/redis.ts` generated by `@adonisjs/redis` has no command timeout, and stops reconnecting after 10 tries. A Redis that is frozen (connected but silent) would then keep logins waiting, and after an outage of a few seconds Sentinel would keep counting in memory until you restart the app. Change both:

```ts
// config/redis.ts
main: {
  // ...
  commandTimeout: 500, // ms: a silent Redis counts as down
  retryStrategy: (times) => Math.min(times * 50, 2000), // never gives up
},
```

A login runs several commands: while Redis does not answer, it takes a few seconds instead of hanging.

## Unblocking someone

```sh
node ace sentinel:reset-limits --ip 203.0.113.7
node ace sentinel:reset-limits --account jane@example.com --ip 203.0.113.7 # the account, for that IP
node ace sentinel:reset-limits --account jane@example.com # only with login.maxAttemptsPerAccount
node ace sentinel:reset-limits --fsid 8f3c… # a device, the fsid of the logs
```

**An account blocked from that IP stays blocked with `--ip` alone** (the most common block: 5 wrong passwords on one account). Pass `--account` too: the command cannot list the accounts, their keys are hashed.

Only the counters of Sentinel are deleted, never the other limits of your store. By default, an account is only counted per IP: `--account` then needs `--ip`, and fails alone. The command says how many counters it cleared, and warns when it found none. With the `memory` store, the counters live in the server process: the command cannot reach them, restart the server instead.

## Browser client (opt-in)

Enable the fingerprint, with a key of your own (the key of the examples is refused in production):

```ts
fingerprint: {
  enabled: true,
  mode: 'count', // already in the generated config, remove it to enforce
  encryptionKey: env.get('SENTINEL_FINGERPRINT_KEY'), // openssl rand -hex 32
}
```

The generated `config/sentinel.ts` keeps the browser check in `count`: **it blocks no bot, even with `SENTINEL_MODE=block`**, until you remove that line. Without the line, it follows the global mode.

The client needs the same value: expose it to the frontend build, with Vite as `VITE_SENTINEL_FINGERPRINT_KEY`.

> **No token, no access.** With the check in `block`, a request to a protected route without a token gets a `403`. Classic HTML forms (hypermedia starter kit) need [`installForms`](#html-forms). Clients that are not browsers (mobile apps, API consumers) cannot send one: keep `mode: 'count'` for them.

Then send the token from your frontend:

```ts
import { createSentinel } from '@maximemrf/adonisjs-sentinel/client'

const sentinel = createSentinel({ key: import.meta.env.VITE_SENTINEL_FINGERPRINT_KEY })

// drop-in fetch. Without this header, a refusal is a redirect that fetch follows
await sentinel.fetch('/login', { method: 'POST', body, headers: { accept: 'application/json' } })

// or any other HTTP client (axios, ky, Tuyau...)
await axios.post('/login', data, { headers: await sentinel.headers() })
```

Call `headers()` for every request: each token is accepted once. Only send it to your own app, not to a third-party API.

When the token cannot be built within 3 seconds (`timeoutMs` option of `createSentinel`), `headers()` returns `{}` and the request is sent without it: the form never hangs, and the server answers as for any missing token.

Chrome may print warnings about the Summarizer API in the console: they come from a signal of FPScanner and are harmless.

#### HTML forms

A plain `<form method="POST">` cannot send a header. `installForms` adds the token in a hidden field when the form is submitted, then lets it go as usual:

```ts
sentinel.installForms('form[data-sentinel]')
```

```edge
@form({ route: 'session.store', method: 'POST', 'data-sentinel': 'true' })
```

The argument is any CSS selector (`'form[action="/login"]'` works too). Only `POST` forms to your own origin get a token, and forms your app already submits itself (`preventDefault()`) are left alone.

Select only the forms of routes protected by `middleware.sentinel()`. The middleware removes the field before your controller and validators run, and from the input flashed to the session. On another route, a validation error would flash the token (~2.5 KB), which can overflow a session kept in a cookie (4 KB). Without JavaScript, the form is sent without a token. Do not protect the pages themselves: a `GET` navigation cannot carry a token.

#### Signed challenge

The date and the random id of a token come from the browser, and the key is public: a script can prepare thousands of tokens ahead, without ever talking to your server. With the challenge, the server gives them, signed. The visitor sees nothing and has nothing to solve.

```ts
// config/sentinel.ts
fingerprint: {
  // ...
  challenge: { enabled: true, mode: 'count' },
}
```

```ts
// start/routes.ts
router.get('/_sentinel/challenge', () => {}).use(middleware.sentinel('challenge'))
```

```ts
// in the browser entrypoint
createSentinel({
  key: import.meta.env.VITE_SENTINEL_FINGERPRINT_KEY,
  challengeUrl: '/_sentinel/challenge',
})
```

The client asks for a challenge before each token: one more round trip when a form is sent, nothing to change in your forms, in `installForms` nor in `installInertia`. The server then checks that the challenge is its own, that it is less than 2 minutes old (`maxAgeMs`, on the clock of the server: the one of the browser no longer matters) and that it was never used.

**Start with `mode: 'count'`, even when `fingerprint` is in `block`.** Browsers still running your previous bundle send no challenge. They are logged with the reason `E_FP_CHALLENGE_MISSING` and go through the checks above as before. Once these lines are gone, remove the `mode`: it then follows the one of `fingerprint`. A challenge in `block` stops nothing while `fingerprint` itself is in `count`, since a script can send no token at all.

- **When the route fails** (down, `429`, no answer just before `timeoutMs`), the client sends its token without a challenge and prints a warning in the console. In `count` the login goes on, in `block` it is refused.
- **The route is limited per IP** (IPv6 per /64): 120 challenges per minute (`maxPerIp`), with the `windowDuration` and `blockDuration` of `fingerprint`. It cannot be below `maxTokensPerIp`: the app does not boot, since each token needs its challenge.
- **With Inertia, use `only`.** By default, `installInertia` builds a token, so asks for a challenge, for every request that changes something, even on routes Sentinel does not protect. An app that saves drafts often would use up the challenges of an office: [pick the protected routes](#inertia) instead.
- **Only the client of Sentinel can call it**: a request without the `x-sentinel-challenge` header gets a `400` and is not counted, so another site cannot use up the challenges of your visitors. If your API is on another origin, allow this header in `config/cors.ts`, next to `x-fp-token`.
- **A change of IP** between the challenge and the token is reported as `ipMismatch` (`medium`, never blocks): it happens to real people, from wifi to 4G or from IPv6 to IPv4.
- **It is signed with your `APP_KEY`**: the app does not boot without one. A challenge is not stored when it is given (only the counter per IP is), and all the servers of your app must share the key and have their clocks in sync (5 seconds are tolerated).
- **Long uploads.** The challenge is read once the whole body arrived: if a signup form sends big files on a slow connection, raise `maxAgeMs`. After a change of `maxAgeMs`, a challenge already used may be accepted one more time.
- **Do not put the route behind a cache**, a CDN or a service worker. The answer is sent with `Cache-Control: no-store`: a cache that ignores it would give the same challenge to several visitors, and only the first one would get in. `mode: 'count'` does not protect from this: the others are refused by `fingerprint` as `E_FP_TOKEN_REPLAYED`. Look for this reason in the logs once the challenge is on.

A script can still ask for one challenge per attempt and attach a stolen fingerprint to it. It then has to go through your server each time, where it is seen and limited: the challenge raises the cost of an attack, it does not prove a human. The beacon asks for no challenge, as it never blocks.

#### Beacon: a verdict for every visitor (experimental)

> Experimental: the beacon may change or go away in a 0.x release. It collects a device fingerprint on every page: check what the GDPR and ePrivacy rules require from you (information, consent) before turning it on.

The token only reaches the routes you protect, and a browser cannot add a header to the first load of a page. To get a verdict for every visitor that runs JavaScript, homepage included, post one token per page load to a beacon route:

```ts
// start/routes.ts
router.post('/_sentinel', () => {}).use(middleware.sentinel('beacon'))
```

```ts
// in the browser entrypoint
sentinel.beacon('/_sentinel')
```

The beacon needs `fingerprint.enabled: true`: without it, the route answers `204` and logs nothing. The browser check never blocks the beacon, whatever the mode (an error would be flashed to the session of a real visitor): it answers `204` and logs one `info` line, `[Sentinel] BEACON clean`, `flagged hasUTCTimezone`, `bot hasWebdriver hasCDP` or `invalid E_FP_TOKEN_MISSING`, with the page, the `fsid`, the matched rules and their [evidence](#logging) when enabled. The client sends the `XSRF-TOKEN` cookie of AdonisJS as `X-XSRF-TOKEN`. Shield accepts it only with `csrf.enableXsrfCookie: true` in `config/shield.ts`: the Inertia starter kits set it, the hypermedia one does not, and the beacon is then refused with a redirect (the browser console shows a warning). Page views without a beacon come from clients that do not run JavaScript, most scripts and crawlers.

The route is public, so it is rate limited per IP (IPv6 per /64): 30 beacons per minute by default, for one per page load. Above the limit, `count` mode logs `[Sentinel] COUNT beacon E_TOO_MANY_ATTEMPTS (would have blocked)` instead of the verdict line, without reading the token, and `block` mode answers a bare `429` with `Retry-After` before reading the token: no decryption, no nonce written, nothing flashed. The rule has its own `mode`, so the beacon can stay in `count` while login is in `block`:

```ts
beacon: {
  mode: 'count', // the global mode otherwise
  maxPerIp: 30, // false turns the limit off
  windowDuration: '1 min',
  blockDuration: '10 mins',
},
```

A rate limit at your proxy (nginx `limit_req`, Envoy `local_ratelimit`) is cheaper still, since the request never reaches Node, but Sentinel does not see it: keep both if the route gets flooded.

Use the beacon for observation only, like count mode: its verdicts are indicative, not proof. `clean` does not mean human, because a stealth browser can hide these signals and the payload can be forged, since the key ships in the browser. Do not grant access or trust based on a beacon verdict.

#### Inertia

Inertia v3 sends its requests with its own client. Register Sentinel on its `http` client, in the browser entrypoint only (`app.tsx`, not `ssr.tsx`):

```tsx
// inertia/app.tsx
import { http } from '@inertiajs/react' // re-exported from @inertiajs/core
import { createSentinel } from '@maximemrf/adonisjs-sentinel/client'

createSentinel({ key: import.meta.env.VITE_SENTINEL_FINGERPRINT_KEY }).installInertia(http)
```

Every Inertia request to your own origin but `GET` and `HEAD` then carries a fresh token: `useForm().post()`, `<Form>`, `router.post()`... Your forms stay as they are. Building a token collects live signals, so pages and links do not get one. Neither do the calls of `useHttp` to another site. To pick the requests yourself, for instance when your API is on another subdomain (`only` replaces the default filter):

```ts
sentinel.installInertia(http, {
  only: ({ url }) => ['/login', '/sign-up'].includes(new URL(url, location.href).pathname),
})
```

Once enabled, every request to a protected route without a valid token gets a `403`. Each token is accepted once (its nonce is kept in the limiter store) and expires after 60 seconds: the client builds a new one for every request. The age is read from the browser clock, so 5 minutes of error are tolerated both ways (`clockSkewMs`): a wrong clock must not lock a real user out, and the nonce, not the age, stops replays. `maxAgeMs` + 2 x `clockSkewMs` cannot exceed 24.8 days, the longest time the memory store can remember a used token.

The client collects the signals of [FPScanner](https://github.com/antoinevastel/fpscanner) once per page (a Worker, an iframe, WebGL, codecs... up to a few seconds, started by `createSentinel`), and only sends raw signals: the server runs the 21 rules of FPScanner and computes the `fsid`. On top of them, Sentinel compares the user agent of the token with the `User-Agent` header (a token generated in a browser and sent by a script is caught), flags payloads with most signals blanked, reports the AI agents it recognizes (`aiAgent`), and the [challenges](#signed-challenge) used from another IP (`ipMismatch`).

Only `high` rules block (webdriver, CDP, Playwright, Selenium, context mismatches...). `low` and `medium` ones (SwiftShader, UTC timezone, 800x600 screen, more than 70 CPU threads, AI agent...) are only reported in `ctx.sentinel.fingerprint.detections` for your own scoring.

A rule that blocks real users of your app can be ignored with `fingerprint.ignoreRules`, for instance `['hasCDP']` when your users keep DevTools open or let an AI agent read the console, which both count as CDP. `hasCDP` then stops blocking bots driven over CDP too, unless another rule catches them. The rule is still reported in `detections` and in the [evidence](#logging), it just never blocks.

On the server, the `reason` of the error and of the match tells what failed: `E_FP_TOKEN_MISSING`, `E_FP_TOKEN_INVALID`, `E_FP_TOKEN_EXPIRED`, `E_FP_TOKEN_REPLAYED`, `E_FP_CHALLENGE_MISSING`, `E_FP_CHALLENGE_INVALID`, `E_FP_CHALLENGE_EXPIRED` or `E_BOT_DETECTED` (the rules that matched are in `ctx.sentinel.matches[].details.detections`). The client only gets `E_REQUEST_BLOCKED`. The token is compressed (~2.5 KB) to fit in a header behind nginx.

> The key ships to the browser: it is obfuscation, not a secret. It stops scripts that replay raw requests or tokens and naive headless browsers. Someone reading your bundle can still build tokens with clean signals, one per request: the browser check raises the cost of an attack, it does not prove a human. Keep the server side limits on.

## What Sentinel does not stop

- **Attacks spread over many IPs.** Credential stuffing over residential proxies (one attempt per account, one IP per attempt) gets through any limit per IP or per account. Telling bots apart takes the [browser client](#browser-client-opt-in).
- **A bot built against Sentinel.** The browser check runs on signals sent by the browser: someone who reads your bundle can forge clean ones. The counter per device (off by default) follows a naive bot across IPs and accounts, not one that changes its fingerprint.
- **AI agents in a real browser.** The ones built on Playwright or Puppeteer are caught like any automated browser. An agent that drives a real browser through an extension looks like a human. Only Claude in Chrome is recognized, by the element its extension adds to the page (checked on version 1.0.117, an update can break it). It is reported as `aiAgent`, a rule that never blocks, as the agent may act for a real user. The element can show up a few seconds after the page load, so an early token can miss it. Another rule can still block the agent: once Claude in Chrome reads the console of the page, `hasCDP` matches, even after a reload of the tab. Clicking, typing and reading the page did not trigger it in our test. The others are not detected yet.

Without the browser client, Sentinel is rate limiting you could build yourself with [`@adonisjs/limiter`](https://docs.adonisjs.com/guides/security/rate-limiting). It saves you the details: parallel bursts cannot slip through, IPv6 is counted per `/64`, and an account is not locked from another IP (with the default counters).

## Roadmap

Ideas for the next versions, in no fixed order and without dates. Tell us [what you need](https://github.com/MaximeMRF/adonisjs-sentinel/issues):

- **AI agents in a real browser:** recognize more of them, by the way they click and type.
- **Trusted devices:** let the owner of an account log in from a known browser while the account is under attack.

## Security

To report a vulnerability, see [SECURITY.md](https://github.com/MaximeMRF/adonisjs-sentinel/blob/main/SECURITY.md).

## Credits

- Browser signals and detection rules forked from [FPScanner](https://github.com/antoinevastel/fpscanner) by Antoine Vastel (MIT), see `src/fpscanner/README.md` for the changes.
- Disposable domains by [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) (CC0). The bundled copy is updated with the releases of the package.

## License

MIT
