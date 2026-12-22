import { test } from '@japa/runner'
import { E_DISPOSABLE_EMAIL, E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import type { Sentinel } from '../src/sentinel.js'
import {
  KEY,
  createContext,
  createSentinel,
  fakeSession,
  fingerprintToken,
  run,
  protect,
} from './helpers.js'

function signup(
  sentinel: Sentinel,
  email: unknown,
  ip?: string,
  options: { status?: number; headers?: Record<string, string> } = {}
) {
  const ctx = createContext({ ip, body: { email }, headers: options.headers })
  return {
    ctx,
    run: () =>
      run(protect(sentinel, 'signup'), ctx, (c) => c.response.status(options.status ?? 200)),
  }
}

test.group('Signup', () => {
  test('rejects disposable emails with a 422', async ({ assert }) => {
    const sentinel = createSentinel()
    const { ctx, run: next } = signup(sentinel, 'hacker@yopmail.com')

    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_DISPOSABLE_EMAIL)
    assert.equal(error.status, 422)
    assert.deepInclude(ctx.sentinel!.matches[0], { rule: 'signup', code: 'E_DISPOSABLE_EMAIL' })
    assert.deepEqual(ctx.sentinel!.matches[0].details, { domain: 'yopmail.com' })
  })

  test('lets regular emails through', async ({ assert }) => {
    const sentinel = createSentinel()
    assert.isTrue(await signup(sentinel, 'jane@gmail.com').run())
  })

  test('the disposable check can be turned off', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { blockDisposableEmails: false } })
    assert.isTrue(await signup(sentinel, 'hacker@yopmail.com').run())
  })

  test('limits signups per IP', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 3 } })
    for (let i = 0; i < 3; i++) {
      assert.isTrue(await signup(sentinel, `user${i}@gmail.com`).run())
    }

    const error = await signup(sentinel, 'user4@gmail.com')
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.isTrue(await signup(sentinel, 'user4@gmail.com', '198.51.100.1').run())
  })

  test('count mode records the disposable email and goes on', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { mode: 'count' } })
    const { ctx, run: next } = signup(sentinel, 'hacker@yopmail.com')

    assert.isTrue(await next())
    assert.equal(ctx.sentinel!.matches[0].mode, 'count')
  })

  test('reads the email from a custom field', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { emailField: 'contact' } })
    const ctx = createContext({ body: { contact: 'hacker@yopmail.com' } })

    const error = await run(protect(sentinel, 'signup'), ctx).catch((e) => e)
    assert.instanceOf(error, E_DISPOSABLE_EMAIL)
  })

  test('failed signups give their points back', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 2 } })
    for (let i = 0; i < 5; i++) {
      assert.isTrue(await signup(sentinel, `user${i}@gmail.com`, undefined, { status: 422 }).run())
    }

    assert.isTrue(await signup(sentinel, 'jane@gmail.com').run())
    assert.isTrue(await signup(sentinel, 'john@gmail.com').run())
    const error = await signup(sentinel, 'jim@gmail.com')
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('limits failed signups per IP: email enumeration', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxFailedSignupsPerIp: 3 } })
    for (let i = 0; i < 3; i++) {
      const { ctx, run: next } = signup(sentinel, `taken${i}@gmail.com`, undefined, {
        status: 302,
      })
      fakeSession(ctx, { errorsBag: { email: 'The email has already been taken' } })
      assert.isTrue(await next())
    }

    const { ctx, run: next } = signup(sentinel, 'jane@gmail.com')
    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.deepInclude(ctx.sentinel!.matches[0].details, { limit: 'failedIp' })
    assert.isTrue(await signup(sentinel, 'jane@gmail.com', '198.51.100.1').run())
  })

  test('30 failed signups per IP by default', async ({ assert }) => {
    const sentinel = createSentinel()
    for (let i = 0; i < 30; i++) {
      assert.isTrue(await signup(sentinel, `u${i}@gmail.com`, undefined, { status: 422 }).run())
    }
    const error = await signup(sentinel, 'u30@gmail.com', undefined, { status: 422 })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('created accounts give their failure point back', async ({ assert }) => {
    const sentinel = createSentinel({
      signup: { maxSignupsPerIp: 10, maxFailedSignupsPerIp: 2 },
    })
    for (let i = 0; i < 5; i++) {
      assert.isTrue(await signup(sentinel, `user${i}@gmail.com`).run())
    }
    assert.isTrue(await signup(sentinel, 'a@gmail.com', undefined, { status: 422 }).run())
    assert.isTrue(await signup(sentinel, 'b@gmail.com', undefined, { status: 422 }).run())

    const error = await signup(sentinel, 'c@gmail.com')
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('maxFailedSignupsPerIp: false turns the failure counter off', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxFailedSignupsPerIp: false } })
    for (let i = 0; i < 40; i++) {
      assert.isTrue(await signup(sentinel, `u${i}@gmail.com`, undefined, { status: 422 }).run())
    }
  })

  test('session forms: a redirect back with flashed errors is a failure', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 1 } })
    for (let i = 0; i < 3; i++) {
      const { ctx, run: next } = signup(sentinel, `user${i}@gmail.com`, undefined, { status: 302 })
      fakeSession(ctx, { errorsBag: { email: 'The email has already been taken' } })
      assert.isTrue(await next())
    }
  })

  test('signup.isSuccessful overrides the default check', async ({ assert }) => {
    const sentinel = createSentinel({
      signup: { maxSignupsPerIp: 1, isSuccessful: (ctx) => ctx.response.getStatus() === 201 },
    })
    assert.isTrue(await signup(sentinel, 'a@gmail.com', undefined, { status: 200 }).run())
    assert.isTrue(await signup(sentinel, 'b@gmail.com', undefined, { status: 201 }).run())

    const error = await signup(sentinel, 'c@gmail.com')
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
  })

  test('blocks an IP for 1 hour by default', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 1 } })
    await signup(sentinel, 'a@gmail.com').run()

    const error = await signup(sentinel, 'b@gmail.com')
      .run()
      .catch((e) => e)
    assert.isAbove(error.retryAfter, 0)
    assert.isAtMost(error.retryAfter, 3600)
  })

  test('maxSignupsPerIp: false turns the IP counter off', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: false } })
    for (let i = 0; i < 10; i++) {
      assert.isTrue(await signup(sentinel, `user${i}@gmail.com`).run())
    }
  })

  test('limits signups per device when fingerprint is enabled', async ({ assert }) => {
    const sentinel = createSentinel({
      signup: { maxSignupsPerDevice: 2 },
      fingerprint: { enabled: true, encryptionKey: KEY },
    })
    // Same browser behind rotating IPs: same fsid
    const headers = async () => ({ 'x-fp-token': await fingerprintToken() })
    for (let i = 0; i < 2; i++) {
      assert.isTrue(
        await signup(sentinel, `u${i}@gmail.com`, `192.0.2.${i}`, {
          headers: await headers(),
        }).run()
      )
    }

    const error = await signup(sentinel, 'u9@gmail.com', '192.0.2.50', {
      headers: await headers(),
    })
      .run()
      .catch((e) => e)
    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(error.message, 'Too many signups from this device')
  })
})

test.group('Signup | Retries and hidden fields', () => {
  test('retries refused by the failed counter do not fill the signups one', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 5, maxFailedSignupsPerIp: 2 } })
    for (let i = 0; i < 2; i++) {
      await signup(sentinel, `a${i}@gmail.com`, undefined, { status: 422 }).run()
    }
    for (let i = 0; i < 10; i++) {
      const error = await signup(sentinel, `b${i}@gmail.com`)
        .run()
        .catch((e) => e)
      assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
      assert.equal(error.message, 'Too many failed signups from this IP address')
    }
  })

  test('a disposable email cannot hide behind a literal key or the query string', async ({
    assert,
  }) => {
    const sentinel = createSentinel({ signup: { emailField: 'user.email' } })
    const nested = createContext({
      body: { 'user.email': 'a@gmail.com', 'user': { email: 'a@yopmail.com' } },
    })
    assert.instanceOf(
      await run(protect(sentinel, 'signup'), nested).catch((e) => e),
      E_DISPOSABLE_EMAIL
    )

    const query = createContext({ body: { email: 'a@yopmail.com' } })
    query.request.updateQs({ email: 'a@gmail.com' })
    assert.instanceOf(
      await run(protect(createSentinel(), 'signup'), query).catch((e) => e),
      E_DISPOSABLE_EMAIL
    )
  })

  test('a form without the fields of the config is logged once per field', async ({ assert }) => {
    const sentinel = createSentinel({ leakedPasswords: { enabled: true, check: () => 0 } })
    const warnings: any[] = []
    ;(sentinel as any).logger = { warn: (fields: any) => warnings.push(fields.sentinel.option) }
    for (let i = 0; i < 3; i++) {
      const body = { mail: 'a@mailinator.com', pass: 'x' }
      await run(protect(sentinel, 'signup'), createContext({ body }))
    }
    assert.deepEqual(warnings, ['signup.emailField', 'leakedPasswords.passwordField'])
  })
})
