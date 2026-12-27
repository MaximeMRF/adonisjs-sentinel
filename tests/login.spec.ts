import { test } from '@japa/runner'
import type { HttpContext } from '@adonisjs/core/http'
import { E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import type { Sentinel } from '../src/sentinel.js'
import type { SentinelConfigInput } from '../src/types.js'
import {
  KEY,
  createContext,
  createSentinel,
  fakeSession,
  fingerprintToken,
  run,
  protect,
} from './helpers.js'

function login(
  sentinel: Sentinel,
  options: { ip?: string; email?: unknown; status?: number; headers?: Record<string, string> } = {}
) {
  const ctx = createContext({
    ip: options.ip,
    body: { email: options.email ?? 'jane@example.com', password: 'x' },
    headers: options.headers,
  })
  return {
    ctx,
    run: () =>
      run(protect(sentinel, 'login'), ctx, (c) => c.response.status(options.status ?? 400)),
  }
}

async function fail(sentinel: Sentinel, times: number, options: Parameters<typeof login>[1] = {}) {
  for (let i = 0; i < times; i++) {
    await login(sentinel, { status: 400, ...options })
      .run()
      .catch((error) => {
        if (!(error instanceof E_TOO_MANY_ATTEMPTS)) throw error
      })
  }
}

function setup(config: SentinelConfigInput = {}) {
  return createSentinel({
    // The accounts counter has its own group: off here, so the IP counter
    // can be reached with many accounts
    login: { maxAttemptsPerIp: 10, maxAttemptsPerAccountAndIp: 5, maxAccountsPerIp: false },
    ...config,
  })
}

test.group('Login', () => {
  test('blocks an IP after 10 failed logins, before the controller', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 10; i++) {
      await login(sentinel, { email: `user${i}@example.com` }).run()
    }

    const { ctx, run: next } = login(sentinel, { email: 'other@example.com' })
    const error = await next().catch((e) => e)

    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(error.status, 429)
    assert.isAbove(error.retryAfter, 0)
    assert.deepInclude(ctx.sentinel!.matches[0], { rule: 'login', mode: 'block' })
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'ip' })
  })

  test('blocks an account after 5 failed logins from the same IP', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerIp: 100 } })
    await fail(sentinel, 5)

    const { ctx, run: next } = login(sentinel, { email: ' JANE@example.com ' })
    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(error.message, 'Too many login attempts for this account')
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'accountAndIp' })
  })

  test('attempts refused on an account do not use up the budget of the IP', async ({ assert }) => {
    const sentinel = setup()
    // A phone retrying an old password: 5 real failures, then refused
    await fail(sentinel, 30)

    const { ctx, run: refused } = login(sentinel, { status: 200 })
    assert.instanceOf(await refused().catch((e) => e), E_TOO_MANY_ATTEMPTS)
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'accountAndIp' })

    // A colleague behind the same IP. The 5 real failures still count
    for (let i = 0; i < 5; i++) {
      assert.isTrue(await login(sentinel, { email: `user${i}@example.com` }).run())
    }
    const { ctx: last, run: next } = login(sentinel, { email: 'bob@example.com' })
    assert.instanceOf(await next().catch((e) => e), E_TOO_MANY_ATTEMPTS)
    assert.deepInclude(last.sentinel!.matches[0].details!, { limit: 'ip' })
  })

  test('a third party cannot lock the owner out from another IP', async ({ assert }) => {
    const sentinel = setup()
    await fail(sentinel, 8, { ip: '198.51.100.66' })

    assert.isTrue(await login(sentinel, { ip: '192.0.2.10', status: 200 }).run())
  })

  test('by default, an attack spread over many IPs does not lock the owner out', async ({
    assert,
  }) => {
    const sentinel = setup()
    for (let i = 0; i < 60; i++) {
      await login(sentinel, { ip: `198.51.100.${i}` }).run()
    }

    assert.isTrue(await login(sentinel, { ip: '192.0.2.10', status: 200 }).run())
  })

  test('blocks an account attacked from many IPs at the overall limit', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerAccount: 6 } })
    for (let i = 0; i < 6; i++) {
      await login(sentinel, { ip: `198.51.100.${i}` }).run()
    }

    const { ctx, run: next } = login(sentinel, { ip: '198.51.100.99' })
    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'account' })
  })

  test('a success of the owner does not wipe a distributed attack', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerAccount: 6 } })
    for (let i = 0; i < 5; i++) {
      await login(sentinel, { ip: `198.51.100.${i}` }).run()
    }
    await login(sentinel, { ip: '192.0.2.10', status: 200 }).run()
    await login(sentinel, { ip: '198.51.100.50' }).run()

    const error = await login(sentinel, { ip: '198.51.100.51' })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('false turns a counter off', async ({ assert }) => {
    const sentinel = setup({
      login: { maxAttemptsPerIp: false, maxAttemptsPerAccountAndIp: false },
    })
    await fail(sentinel, 12)

    assert.isTrue(await login(sentinel).run())
  })

  test('rateLimit: false keeps only the device counter', async ({ assert }) => {
    const sentinel = setup({
      login: { rateLimit: false, maxAttemptsPerDevice: 2 },
      // Requests without a token go through, with no IP or account counter
      fingerprint: { enabled: true, encryptionKey: KEY, mode: 'count' },
    })
    for (let i = 0; i < 60; i++) {
      await login(sentinel).run()
    }

    for (let i = 0; i < 2; i++) {
      await login(sentinel, { headers: { 'x-fp-token': await fingerprintToken() } }).run()
    }
    const error = await login(sentinel, { headers: { 'x-fp-token': await fingerprintToken() } })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(error.message, 'Too many login attempts from this device')
  })

  test('successful API logins give the points back', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 20; i++) {
      assert.isTrue(await login(sentinel, { status: 200 }).run())
    }
  })

  test('a success resets the account counter', async ({ assert }) => {
    const sentinel = setup()
    await fail(sentinel, 4)
    await login(sentinel, { status: 200 }).run()
    await fail(sentinel, 4)

    assert.isTrue(await login(sentinel, { status: 200 }).run())
  })

  test('session forms: a redirect without flashed error is a success', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 8; i++) {
      const { ctx, run: next } = login(sentinel, { status: 302 })
      fakeSession(ctx)
      assert.isTrue(await next())
    }
  })

  test('session forms: a redirect back with a flashed error is a failure', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 5; i++) {
      const { ctx, run: next } = login(sentinel, { status: 302 })
      fakeSession(ctx, { errorsBag: { E_INVALID_CREDENTIALS: 'Invalid user credentials' } })
      await next()
    }

    const error = await login(sentinel, { status: 302 })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('login.isSuccessful overrides the default check', async ({ assert }) => {
    const sentinel = setup({
      login: { isSuccessful: (ctx) => ctx.response.getHeader('location') === '/dashboard' },
    })
    for (let i = 0; i < 5; i++) {
      await run(
        protect(sentinel, 'login'),
        createContext({ body: { email: 'jane@example.com' } }),
        (ctx) => ctx.response.redirect('/login')
      )
    }

    const error = await login(sentinel, { status: 302 })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('ignores an email that is not a string', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 6; i++) {
      assert.isTrue(await login(sentinel, { email: { $ne: null } }).run())
    }
  })

  test('count mode lets the request through and records the match', async ({ assert }) => {
    const sentinel = setup({ mode: 'count' })
    await fail(sentinel, 5)

    const { ctx, run: next } = login(sentinel)
    assert.isTrue(await next())
    assert.deepInclude(ctx.sentinel!.matches[0], {
      rule: 'login',
      code: 'E_TOO_MANY_ATTEMPTS',
      mode: 'count',
    })
  })

  test('counters of count mode do not block once switched to block', async ({ assert }) => {
    const sentinel = setup({ mode: 'count' })
    await fail(sentinel, 6)

    ;(sentinel.config as any).mode = 'block'
    assert.isTrue(await login(sentinel).run())
  })

  test('the longest durations allowed still limit and block', async ({ assert }) => {
    const longest = 2_147_483
    for (const durations of [{ windowDuration: longest }, { blockDuration: longest }]) {
      const sentinel = createSentinel({
        mode: 'block',
        login: { maxAttemptsPerIp: 1, ...durations },
      })
      const attempt = async (email: string) => {
        const ctx = createContext({ body: { email, password: 'x' } })
        const result = await run(protect(sentinel, 'login'), ctx, (c) =>
          c.response.status(400)
        ).catch((error) => error.status)
        // Above the limit, the timer of the store fires after 1 ms
        await new Promise((resolve) => setTimeout(resolve, 10))
        return result
      }
      assert.isTrue(await attempt('a@example.com'))
      assert.equal(await attempt('b@example.com'), 429)
      assert.equal(await attempt('c@example.com'), 429)
    }
  })

  test('emits limit:exceeded of @adonisjs/limiter, flagged dryRun in count mode', async ({
    assert,
  }) => {
    for (const mode of ['block', 'count'] as const) {
      const events: any[] = []
      const emitter = { emit: (name: string, data: unknown) => events.push({ name, data }) }
      const sentinel = createSentinel(
        { mode, login: { maxAttemptsPerIp: 10, maxAttemptsPerAccountAndIp: 5 } },
        undefined,
        emitter
      )
      await fail(sentinel, 5)
      assert.lengthOf(events, 0, mode)

      await fail(sentinel, 1)
      assert.lengthOf(events, 1, mode)
      assert.equal(events[0].name, 'limit:exceeded')
      assert.equal(events[0].data.dryRun, mode === 'count')
      assert.match(events[0].data.key, new RegExp(`^sentinel:${mode}:login:`))
    }
  })

  test('limits failed logins per device when fingerprint is enabled', async ({ assert }) => {
    const sentinel = setup({
      login: { maxAttemptsPerDevice: 3 },
      fingerprint: { enabled: true, encryptionKey: KEY },
    })
    // Same browser behind rotating IPs and accounts: same fsid
    const headers = async () => ({ 'x-fp-token': await fingerprintToken() })
    for (let i = 0; i < 3; i++) {
      await login(sentinel, {
        ip: `192.0.2.${i}`,
        email: `u${i}@example.com`,
        headers: await headers(),
      }).run()
    }

    const error = await login(sentinel, {
      ip: '192.0.2.50',
      email: 'u9@example.com',
      headers: await headers(),
    })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(error.message, 'Too many login attempts from this device')
  })

  test('keys the account by its SHA-256, whatever its length', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerAccount: 2 } })
    const email = `${'a'.repeat(900_000)}@example.com`
    const attempt = (ip: string) => login(sentinel, { ip, email }).run()
    await attempt('192.0.2.1')
    await attempt('192.0.2.2')

    const key = sentinel.limiterKey('login', 'block', 'account', sentinel.keyPart(email))
    assert.isBelow(key.length, 100)
    assert.equal(await sentinel.limiter(sentinel.loginLimits('account')!).remaining(key), 0)
    assert.instanceOf(await attempt('192.0.2.3').catch((e) => e), E_TOO_MANY_ATTEMPTS)
  })

  test('reads the account from a custom field', async ({ assert }) => {
    const sentinel = setup({ login: { accountField: 'username', maxAttemptsPerAccount: 2 } })
    const attempt = (ip: string) =>
      run(protect(sentinel, 'login'), createContext({ ip, body: { username: 'Jane' } }), (ctx) =>
        ctx.response.status(400)
      )
    await attempt('192.0.2.1')
    await attempt('192.0.2.2')

    const error = await attempt('192.0.2.3').catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })
})

test.group('Login | Account sent twice', () => {
  /** Bad passwords on `victim`, hidden behind a new account every time. */
  async function reached(sentinel: Sentinel, request: (i: number) => HttpContext) {
    let checked = 0
    for (let i = 0; i < 20; i++) {
      await run(protect(sentinel, 'login'), request(i), (ctx) => {
        checked++
        ctx.response.status(400)
      }).catch(() => {})
    }
    return checked
  }

  test('a literal "user.email" key does not hide the nested field', async ({ assert }) => {
    const sentinel = createSentinel({ login: { accountField: 'user.email' } })
    const checked = await reached(sentinel, (i) =>
      createContext({ body: { 'user.email': `r${i}@x.com`, 'user': { email: 'victim@x.com' } } })
    )
    assert.equal(checked, 5)
  })

  test('the query string does not hide the body', async ({ assert }) => {
    const checked = await reached(createSentinel(), (i) => {
      const ctx = createContext({ body: { email: 'victim@x.com' } })
      ctx.request.updateQs({ email: `r${i}@x.com` })
      return ctx
    })
    assert.equal(checked, 5)
  })

  test('a number and its text are the same account', async ({ assert }) => {
    const phone = await reached(createSentinel(), (i) =>
      createContext({ body: { email: i % 2 ? 33612345678 : '33612345678' } })
    )
    assert.equal(phone, 5)

    const spellings = ['jane@x.com', 'JANE@x.com', ' Jane@x.com ']
    const jane = await reached(createSentinel(), (i) =>
      createContext({ body: { email: spellings[i % spellings.length] } })
    )
    assert.equal(jane, 5)
  })

  test('a lookalike account does not wipe the failures of the victim', async ({ assert }) => {
    for (const lookalike of ['Jane@x.com', 'jané@x.com']) {
      const sentinel = createSentinel()
      let checked = 0
      for (let i = 0; i < 20; i++) {
        const isMine = i % 4 === 3
        await login(sentinel, {
          email: isMine ? lookalike : 'jane@x.com',
          status: isMine ? 200 : 400,
        })
          .run()
          .then(() => !isMine && checked++)
          .catch(() => {})
      }
      assert.isAtMost(checked, 5)
    }
  })

  test('a huge account does not freeze the server', async ({ assert }) => {
    const start = performance.now()
    await login(createSentinel(), { email: `a${'\u0301\u0316'.repeat(200_000)}` }).run()
    // 30 seconds with a Unicode normalization
    assert.isBelow(performance.now() - start, 1000)
  })

  test('a blocked account sent with random ones costs the IP', async ({ assert }) => {
    const sentinel = createSentinel({ login: { maxAttemptsPerIp: 10 } })
    let last: any
    for (let i = 0; i < 12; i++) {
      const ctx = createContext({ body: { email: 'victim@x.com' } })
      ctx.request.updateQs({ email: `r${i}@x.com` })
      last = await run(protect(sentinel, 'login'), ctx, (c) => c.response.status(400)).catch(
        (e) => e
      )
    }
    assert.equal(last.message, 'Too many login attempts from this IP address')
  })

  test('a login on another account does not wipe the failures of the victim', async ({
    assert,
  }) => {
    const sentinel = createSentinel()
    for (let i = 0; i < 4; i++) {
      await login(sentinel, { email: 'victim@x.com' }).run()
    }
    const ctx = createContext({ body: { email: 'mine@x.com' } })
    ctx.request.updateQs({ email: 'victim@x.com' })
    await run(protect(sentinel, 'login'), ctx)

    await login(sentinel, { email: 'victim@x.com' }).run()
    const error = await login(sentinel, { email: 'victim@x.com' })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('a form without the account field is logged once', async ({ assert }) => {
    const sentinel = createSentinel()
    const warnings: any[] = []
    ;(sentinel as any).logger = { warn: (fields: any) => warnings.push(fields.sentinel) }
    await run(protect(sentinel, 'login'), createContext())
    assert.lengthOf(warnings, 0)
    await run(protect(sentinel, 'login'), createContext({ body: { email: null, password: 'x' } }))
    assert.lengthOf(warnings, 0)
    for (let i = 0; i < 3; i++) {
      await run(protect(sentinel, 'login'), createContext({ body: { username: 'jane' } }))
    }
    assert.deepEqual(warnings, [
      { event: 'field_missing', option: 'login.accountField', field: 'email' },
    ])
  })
})

test.group('Login | IP identity', () => {
  test('counts an IPv4-mapped address and its IPv4 together', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerIp: 4 } })
    for (let i = 0; i < 2; i++) {
      await login(sentinel, { ip: '198.51.100.7', email: `a${i}@example.com` }).run()
      await login(sentinel, { ip: '::ffff:198.51.100.7', email: `b${i}@example.com` }).run()
    }

    const error = await login(sentinel, { ip: '198.51.100.7', email: 'c@example.com' })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('counts an IP sent with a port without it', ({ assert }) => {
    const sentinel = setup()
    assert.equal(sentinel.ipIdentity('203.0.113.7:5001'), '203.0.113.7')
    assert.equal(sentinel.ipIdentity('[2001:db8::1]:5001'), '2001:db8:0:0::/64')
    assert.equal(sentinel.ipIdentity('[2001:db8::1]'), '2001:db8:0:0::/64')
    assert.equal(sentinel.ipIdentity('[::ffff:203.0.113.7]:5001'), '203.0.113.7')
    assert.equal(sentinel.ipIdentity('2001:db8::1'), '2001:db8:0:0::/64')
    assert.equal(sentinel.ipIdentity('2001:db8::1:34084'), '2001:db8:0:0::/64')
    assert.equal(sentinel.ipIdentity('2001:db8:1:2:3:4:5:6:443'), '2001:db8:1:2::/64')
    assert.equal(sentinel.ipIdentity('::ffff:203.0.113.7:5001'), '203.0.113.7')
    assert.equal(sentinel.ipIdentity('unknown'), 'unknown')
  })

  test('counts IPv6 addresses per /64', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerIp: 3 } })
    for (const [i, ip] of [
      '2001:db8:1:2::1',
      '2001:db8:1:2:aaaa::9',
      '2001:0db8:0001:0002:ffff:ffff:ffff:ffff',
    ].entries()) {
      await login(sentinel, { ip, email: `u${i}@example.com` }).run()
    }

    const error = await login(sentinel, { ip: '2001:db8:1:2::1234', email: 'v@example.com' })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)

    assert.isTrue(await login(sentinel, { ip: '2001:db8:1:3::1', email: 'w@example.com' }).run())
  })

  test('ipIdentity', ({ assert }) => {
    const sentinel = setup()
    assert.equal(sentinel.ipIdentity('203.0.113.7'), '203.0.113.7')
    assert.equal(sentinel.ipIdentity('::ffff:203.0.113.7'), '203.0.113.7')
    assert.equal(sentinel.ipIdentity('::1'), '0:0:0:0::/64')
    assert.equal(sentinel.ipIdentity('2001:DB8::1'), '2001:db8:0:0::/64')
    assert.equal(sentinel.ipIdentity('fe80::1%eth0'), 'fe80:0:0:0::/64')
    assert.equal(sentinel.ipIdentity('64:ff9b::203.0.113.7'), '64:ff9b:0:0::/64')
  })
})

test.group('Login | Accounts per IP', () => {
  const tooMany = (error: unknown) =>
    error instanceof E_TOO_MANY_ATTEMPTS ? error.message : 'let through'

  function setupAccounts(config: SentinelConfigInput['login'] = {}, mode?: 'block' | 'count') {
    return createSentinel({
      ...(mode ? { mode } : {}),
      login: {
        maxAttemptsPerIp: 100,
        maxAttemptsPerAccountAndIp: 100,
        maxAccountsPerIp: 3,
        ...config,
      },
    })
  }

  test('a refused new account leaves no key in the store', async ({ assert }) => {
    const sentinel = setupAccounts()
    for (let i = 0; i < 3; i++) {
      await login(sentinel, { email: `user${i}@example.com` }).run()
    }
    await assert.rejects(() => login(sentinel, { email: 'new@example.com' }).run())
    const options = sentinel.loginLimits('accountAndIp')!
    const key = ['account-ip', sentinel.keyPart('new@example.com'), '203.0.113.7']
    const limiter = sentinel.limiter(options) as any
    assert.isNull(await limiter.get(sentinel.limiterKey('login', 'block', ...key)))
  })

  test('blocks an IP after failed logins on 3 different accounts, before the controller', async ({
    assert,
  }) => {
    const sentinel = setupAccounts()
    for (let i = 0; i < 3; i++) {
      await login(sentinel, { email: `user${i}@example.com` }).run()
    }

    let controllerRan = false
    const ctx = createContext({ body: { email: 'user3@example.com', password: 'x' } })
    const error = await run(protect(sentinel, 'login'), ctx, () => {
      controllerRan = true
    }).catch((e) => e)

    assert.equal(tooMany(error), 'Too many accounts tried from this IP address')
    assert.isFalse(controllerRan)
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'accountsPerIp' })
  })

  test('an account failing again is only counted once', async ({ assert }) => {
    const sentinel = setupAccounts()
    // Jane gets her password wrong 10 times: still 1 account
    await fail(sentinel, 10, { email: 'jane@example.com' })
    await fail(sentinel, 1, { email: 'john@example.com' })

    const error = await login(sentinel, { email: 'paul@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })

  test('an account already counted is not refused by this counter', async ({ assert }) => {
    // Behind an office NAT: a bot used up the counter, Jane retries her own account
    const sentinel = setupAccounts()
    for (const email of ['jane@example.com', 'bot1@example.com', 'bot2@example.com']) {
      await fail(sentinel, 1, { email })
    }
    assert.equal(
      tooMany(
        await login(sentinel, { email: 'bot3@example.com' })
          .run()
          .catch((e) => e)
      ),
      'Too many accounts tried from this IP address'
    )

    const error = await login(sentinel, { email: 'jane@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })

  test('successful logins do not count', async ({ assert }) => {
    const sentinel = setupAccounts()
    for (let i = 0; i < 10; i++) {
      await login(sentinel, { email: `user${i}@example.com`, status: 302 }).run()
    }
    await fail(sentinel, 1, { email: 'a@example.com' })
    await fail(sentinel, 1, { email: 'b@example.com' })

    const error = await login(sentinel, { email: 'c@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })

  test('a typo then a successful login takes the account off', async ({ assert }) => {
    // Office NAT: colleagues mistype their password, then get it right
    const sentinel = setupAccounts()
    for (let i = 0; i < 5; i++) {
      await fail(sentinel, 1, { email: `colleague${i}@example.com` })
      await login(sentinel, { email: `colleague${i}@example.com`, status: 302 }).run()
    }

    const next = await login(sentinel, { email: 'newcomer@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(next), 'let through')

    // Each success gave back one point, never more: 3 new accounts block again
    await fail(sentinel, 1, { email: 'bot1@example.com' })
    await fail(sentinel, 1, { email: 'bot2@example.com' })
    const blocked = await login(sentinel, { email: 'bot3@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(blocked), 'Too many accounts tried from this IP address')
  })

  test('other IPs are not affected', async ({ assert }) => {
    const sentinel = setupAccounts()
    for (let i = 0; i < 3; i++) {
      await fail(sentinel, 1, { email: `user${i}@example.com`, ip: '203.0.113.1' })
    }

    const error = await login(sentinel, { email: 'user9@example.com', ip: '203.0.113.2' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })

  test('the weight of a suspicious request does not count more accounts', async ({ assert }) => {
    const sentinel = createSentinel({
      login: { maxAttemptsPerIp: 100, maxAttemptsPerAccountAndIp: 100, maxAccountsPerIp: 3 },
      weights: { custom: () => 5 },
    })
    await fail(sentinel, 1, { email: 'a@example.com' })
    await fail(sentinel, 1, { email: 'b@example.com' })

    const error = await login(sentinel, { email: 'c@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })

  test('count mode logs the match and lets the request through', async ({ assert }) => {
    const sentinel = setupAccounts({}, 'count')
    for (let i = 0; i < 3; i++) {
      await login(sentinel, { email: `user${i}@example.com` }).run()
    }

    const { ctx, run: next } = login(sentinel, { email: 'user3@example.com' })
    await next()
    assert.deepInclude(ctx.sentinel!.matches[0], { rule: 'login', mode: 'count' })
    assert.deepInclude(ctx.sentinel!.matches[0].details!, { limit: 'accountsPerIp' })
  })

  /**
   * Logins in flight at the same time: every controller waits for the others.
   */
  async function together(sentinel: Sentinel, emails: string[], status: number) {
    const results = await Promise.all(
      emails.map((email) => {
        const ctx = createContext({ body: { email, password: 'x' } })
        return protect(sentinel, 'login')
          .handle(ctx, async () => {
            await new Promise((resolve) => setTimeout(resolve, 20))
            ctx.response.status(status)
          })
          .then(
            () => 'let through',
            (error) => tooMany(error)
          )
      })
    )
    return results.filter((result) => result === 'let through').length
  }
  const users = (count: number, name = 'user') =>
    Array.from({ length: count }, (_, i) => `${name}${i}@example.com`)
  const pointsLeft = (sentinel: Sentinel) =>
    sentinel
      .limiter(sentinel.loginLimits('accountsPerIp')!)
      .remaining(sentinel.limiterKey('login', 'block', 'accounts-ip', '203.0.113.7'))

  test('successful logins at the same time are never refused nor counted', async ({ assert }) => {
    const sentinel = setupAccounts()
    assert.equal(await together(sentinel, users(30), 302), 30)
    assert.equal(await pointsLeft(sentinel), 3)
    assert.equal(await together(sentinel, ['next@example.com'], 302), 1)
  })

  test('parallel failures on one account count it once', async ({ assert }) => {
    const sentinel = setupAccounts()
    await together(sentinel, Array(5).fill('jane@example.com'), 400)
    assert.equal(await pointsLeft(sentinel), 2)
  })

  test('a parallel burst tries no more accounts than the limit', async ({ assert }) => {
    const sentinel = setupAccounts()
    assert.equal(await together(sentinel, users(50), 400), 3)
    assert.equal(await together(sentinel, ['next@example.com'], 302), 0)
  })

  test('failures already counted leave fewer slots to a burst', async ({ assert }) => {
    const sentinel = setupAccounts()
    await fail(sentinel, 1, { email: 'first@example.com' })
    assert.equal(await together(sentinel, users(20), 400), 2)
  })

  test('waiting too long is refused without blocking the IP', async ({ assert }) => {
    const sentinel = setupAccounts()
    sentinel.slotTimeoutMs = 0
    // 3 slots: the others do not wait
    assert.equal(await together(sentinel, users(10), 302), 3)
    assert.equal(await pointsLeft(sentinel), 3)
    assert.equal(await together(sentinel, ['next@example.com'], 302), 1)
  })

  test('a slot is freed when the login throws', async ({ assert }) => {
    const sentinel = setupAccounts()
    sentinel.slotTimeoutMs = 0
    for (const email of users(5)) {
      const ctx = createContext({ body: { email, password: 'x' } })
      await assert.rejects(
        () =>
          protect(sentinel, 'login').handle(ctx, async () => {
            throw new Error('controller bug')
          }),
        /controller bug/
      )
    }
    assert.equal(await together(sentinel, ['next@example.com'], 302), 1)
  })

  test('an attacker cannot empty the counter with an account of their own', async ({ assert }) => {
    const sentinel = setupAccounts()
    await fail(sentinel, 1, { email: 'victim0@example.com' })
    await fail(sentinel, 1, { email: 'victim1@example.com' })
    await fail(sentinel, 1, { email: 'mine@example.com' })
    // Parallel successes only take their own account off, once
    await together(sentinel, Array(10).fill('mine@example.com'), 302)
    assert.equal(await pointsLeft(sentinel), 1)
  })

  test('in count mode, a success over the limit gives its point back', async ({ assert }) => {
    const sentinel = setupAccounts({}, 'count')
    await fail(sentinel, 1, { email: 'a@example.com' })
    await fail(sentinel, 1, { email: 'b@example.com' })
    await fail(sentinel, 1, { email: 'c@example.com' })
    await login(sentinel, { email: 'd@example.com', status: 302 }).run()
    await login(sentinel, { email: 'a@example.com', status: 302 }).run()
    const left = await sentinel
      .limiter(sentinel.loginLimits('accountsPerIp')!)
      .remaining(sentinel.limiterKey('login', 'count', 'accounts-ip', '203.0.113.7'))
    assert.equal(left, 1)
  })

  test('false turns the counter off', async ({ assert }) => {
    const sentinel = setupAccounts({ maxAccountsPerIp: false })
    for (let i = 0; i < 10; i++) {
      await fail(sentinel, 1, { email: `user${i}@example.com` })
    }

    const error = await login(sentinel, { email: 'last@example.com' })
      .run()
      .catch((e) => e)
    assert.equal(tooMany(error), 'let through')
  })
})
