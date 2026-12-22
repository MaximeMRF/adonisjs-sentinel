import { test } from '@japa/runner'
import { E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import type { Sentinel } from '../src/sentinel.js'
import type { SentinelConfig, SentinelConfigInput } from '../src/types.js'
import { KEY, createContext, createSentinel, fingerprintToken, run, protect } from './helpers.js'

/**
 * Browser check in count mode: suspicious requests go through, but cost more.
 */
function setup(config: SentinelConfigInput = {}) {
  return createSentinel({
    ...config,
    login: { maxAttemptsPerAccountAndIp: 5, ...config.login },
    fingerprint: { enabled: true, encryptionKey: KEY, mode: 'count' },
  })
}

function login(sentinel: Sentinel, headers: Record<string, string> = {}, status = 400) {
  const ctx = createContext({ body: { email: 'jane@example.com' }, headers })
  return run(protect(sentinel, 'login'), ctx, (c) => c.response.status(status))
}

const bot = async () => ({
  'x-fp-token': await fingerprintToken({ signals: (s) => (s.automation.webdriver = true) }),
})

test.group('Weights', () => {
  test('a regular browser keeps its 5 attempts', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 5; i++) {
      assert.isTrue(await login(sentinel, { 'x-fp-token': await fingerprintToken() }))
    }
    const error = await login(sentinel, { 'x-fp-token': await fingerprintToken() }).catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('a missing browser token costs what the config says', async ({ assert }) => {
    const sentinel = setup({ weights: { failedBrowserCheck: 3 } })
    assert.isTrue(await login(sentinel))

    const error = await login(sentinel).catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('an automated browser costs 5 points, capped to keep one attempt', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerAccountAndIp: 3 } })
    assert.isTrue(await login(sentinel, await bot()))

    const error = await login(sentinel, await bot()).catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('a successful login gives the weighted points back', async ({ assert }) => {
    const sentinel = setup({ login: { maxAttemptsPerIp: 10 }, weights: { failedBrowserCheck: 3 } })
    for (let i = 0; i < 10; i++) {
      assert.isTrue(await login(sentinel, {}, 200))
    }
  })

  test('by default a missing token keeps the 5 attempts', async ({ assert }) => {
    const sentinel = setup()
    for (let i = 0; i < 5; i++) {
      assert.isTrue(await login(sentinel))
    }
  })

  test('rules in block mode do not weigh: they reject the request', async ({ assert }) => {
    const sentinel = createSentinel({ fingerprint: { enabled: true, encryptionKey: KEY } })
    const ctx = createContext({ body: { email: 'jane@example.com' } })
    await run(protect(sentinel, 'login'), ctx).catch(() => {})

    assert.equal(await sentinel.weight(ctx, 'login'), 1)
  })

  test('a disposable email let through costs 3 signups', async ({ assert }) => {
    const sentinel = createSentinel({
      signup: { blockDisposableEmails: false, maxSignupsPerIp: 4 },
    })
    const signup = (email: string) =>
      run(protect(sentinel, 'signup'), createContext({ body: { email } }))

    assert.isTrue(await signup('bot@yopmail.com'))
    assert.isTrue(await signup('jane@gmail.com'))
    const error = await signup('john@gmail.com').catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('counters in count mode are not weighed', async ({ assert }) => {
    const sentinel = createSentinel({
      mode: 'count',
      login: { maxAttemptsPerAccountAndIp: 5 },
      fingerprint: { enabled: true, encryptionKey: KEY },
      weights: { failedBrowserCheck: 3, automatedBrowser: 5 },
    })
    const attempt = async () => {
      const ctx = createContext({ body: { email: 'jane@example.com' } })
      await run(protect(sentinel, 'login'), ctx, (c) => c.response.status(400))
      return { ctx, codes: ctx.sentinel!.matches.map((match) => match.code) }
    }

    for (let i = 0; i < 5; i++) {
      const { ctx, codes } = await attempt()
      assert.equal(ctx.sentinel!.matches[0].reason, 'E_FP_TOKEN_MISSING')
      assert.equal(await sentinel.weight(ctx, 'login'), 1)
      assert.notInclude(codes, 'E_TOO_MANY_ATTEMPTS')
    }
    const { codes } = await attempt()
    assert.include(codes, 'E_TOO_MANY_ATTEMPTS')
  })

  test('a disposable email is not weighed when signups are in count mode', async ({ assert }) => {
    const sentinel = createSentinel({
      mode: 'count',
      signup: { blockDisposableEmails: false, maxSignupsPerIp: 4 },
    })
    const signup = async () => {
      const ctx = createContext({ body: { email: 'bot@yopmail.com' } })
      await run(protect(sentinel, 'signup'), ctx)
      return ctx.sentinel!.matches.map((match) => match.code)
    }

    for (let i = 0; i < 4; i++) {
      assert.notInclude(await signup(), 'E_TOO_MANY_ATTEMPTS')
    }
    assert.include(await signup(), 'E_TOO_MANY_ATTEMPTS')
  })

  test('the match tells a missing token from a bot', async ({ assert }) => {
    const sentinel = setup({ weights: { failedBrowserCheck: 3 } })
    const missing = createContext({ body: { email: 'jane@example.com' } })
    await run(protect(sentinel, 'login'), missing)
    const automated = createContext({ body: { email: 'john@example.com' }, headers: await bot() })
    await run(protect(sentinel, 'login'), automated)

    assert.equal(missing.sentinel!.matches[0].reason, 'E_FP_TOKEN_MISSING')
    assert.equal(await sentinel.weight(missing, 'login'), 3)
    assert.equal(automated.sentinel!.matches[0].reason, 'E_BOT_DETECTED')
    assert.equal(await sentinel.weight(automated, 'login'), 5)
  })
})

test.group('Weights | custom', () => {
  function custom(
    hook: NonNullable<SentinelConfig['weights']['custom']>,
    config: SentinelConfigInput = {}
  ) {
    const sentinel = createSentinel({
      ...config,
      login: { maxAttemptsPerAccountAndIp: 6, ...config.login },
      weights: { custom: hook, ...config.weights },
    })
    const warnings: any[] = []
    ;(sentinel as any).logger = { warn: (...line: any[]) => warnings.push(line) }
    return { sentinel, warnings }
  }

  /** Failed logins let through before the first 429. */
  async function budget(sentinel: Sentinel, headers?: () => Promise<Record<string, string>>) {
    for (let attempts = 0; attempts < 20; attempts++) {
      const result = await login(sentinel, await headers?.()).catch((e) => e)
      if (result instanceof E_TOO_MANY_ATTEMPTS) return attempts
      if (result !== true) throw result
    }
    return Infinity
  }

  test('the app sets the cost of an attempt, sync or async', async ({ assert }) => {
    assert.equal(await budget(custom(() => 1).sentinel), 6)
    assert.equal(await budget(custom(() => 2).sentinel), 3)
    assert.equal(await budget(custom(async () => 3).sentinel), 2)
  })

  test('capped: the client keeps one attempt', async ({ assert }) => {
    assert.equal(await budget(custom(() => 1_000_000).sentinel), 1)
  })

  test('the highest weight wins, whichever it is', async ({ assert }) => {
    const fingerprint = { enabled: true, encryptionKey: KEY, mode: 'count' } as const
    const weights = { automatedBrowser: 3 }
    assert.equal(await budget(custom(() => 2, { fingerprint, weights }).sentinel, bot), 2)
    assert.equal(await budget(custom(() => 6, { fingerprint, weights }).sentinel, bot), 1)
  })

  test('the hook sees the browser check', async ({ assert }) => {
    const { sentinel } = custom(
      (ctx) => (ctx.sentinel!.fingerprint?.detections.hasWebdriver.detected ? 6 : 1),
      {
        fingerprint: { enabled: true, encryptionKey: KEY, mode: 'count' },
        weights: { automatedBrowser: 1 },
      }
    )
    assert.equal(await budget(sentinel, bot), 1)
  })

  test('an error or a bad value is ignored, with one warning', async ({ assert }) => {
    const hooks: (() => any)[] = [
      () => {
        throw new Error('boom')
      },
      () => Promise.reject(new Error('boom')),
      ...[0, -3, 1.5, Number.NaN, Infinity, '4', undefined, Symbol('x')].map((v) => () => v),
    ]
    for (const hook of hooks) {
      const { sentinel, warnings } = custom(hook)
      assert.equal(await budget(sentinel), 6)
      assert.lengthOf(warnings, 1)
    }
  })

  test('a returned string is not written in the logs', async ({ assert }) => {
    const { sentinel, warnings } = custom((() => 'jane@example.com') as any)
    await budget(sentinel)
    assert.notInclude(JSON.stringify(warnings), 'jane')
  })

  test('the error of the hook is not written in the logs', async ({ assert }) => {
    const { sentinel, warnings } = custom(() => {
      throw Object.assign(new TypeError('Bearer s3cret'), { token: 's3cret' })
    })
    await budget(sentinel)
    assert.lengthOf(warnings, 1)
    assert.deepEqual(warnings[0][0], {
      sentinel: { event: 'custom_weight_ignored', reason: 'TypeError' },
    })
    assert.notInclude(warnings[0][1], 's3cret')
  })

  test('a successful login gives back what it took', async ({ assert }) => {
    let cost = 1
    const { sentinel } = custom(() => cost++, {
      login: { maxAttemptsPerIp: 8, maxAttemptsPerAccountAndIp: 5 },
    })
    for (let i = 0; i < 10; i++) {
      assert.isTrue(await login(sentinel, {}, 200))
    }
  })

  test('not called in count mode', async ({ assert }) => {
    let calls = 0
    const { sentinel } = custom(() => ++calls, { mode: 'count' })
    assert.isTrue(await login(sentinel))
    assert.equal(calls, 0)
  })

  test('applies to signups', async ({ assert }) => {
    const { sentinel } = custom(() => 2, { signup: { maxSignupsPerIp: 4 } })
    const signup = () =>
      run(protect(sentinel, 'signup'), createContext({ body: { email: 'jane@gmail.com' } }))
    assert.isTrue(await signup())
    assert.isTrue(await signup())
    assert.instanceOf(await signup().catch((e) => e), E_TOO_MANY_ATTEMPTS)
  })
})
