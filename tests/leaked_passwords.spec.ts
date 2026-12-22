import { createHash } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from '@japa/runner/core'
import { test } from '@japa/runner'
import type { Logger } from '@adonisjs/core/logger'
import { defineConfig } from '../src/define_config.js'
import { E_DISPOSABLE_EMAIL, E_LEAKED_PASSWORD, E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import { LeakedPasswords } from '../src/services/leaked_passwords.js'
import type { SentinelConfig, SentinelConfigInput } from '../src/types.js'
import { captureLogs, createContext, createSentinel, fakeSession, protect, run } from './helpers.js'

type Options = Partial<SentinelConfig['leakedPasswords']>

const LEAKED = 'azerty123'
const sha1 = (value: string) => createHash('sha1').update(value).digest('hex').toUpperCase()
const line = (value: string, count: number) => `${sha1(value).slice(5)}:${count}`
const OTHER = `${'0'.repeat(35)}:4`

/**
 * Local Pwned Passwords API.
 */
async function api(t: TestContext, handler: RequestListener) {
  const server = createServer(handler)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  t.cleanup(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

function service(options: Options) {
  const warnings: { fields: any; message: string }[] = []
  const logger = {
    warn: (fields: any, message: string) => warnings.push({ fields, message }),
  } as unknown as Logger
  const config = defineConfig({ leakedPasswords: { enabled: true, ...options } })
  return { leaked: new LeakedPasswords(config.leakedPasswords, logger), warnings }
}

test.group('Leaked passwords | service', () => {
  test('sends 5 characters of the hash and compares the rest', async (t) => {
    const requests: { url?: string; padding: unknown }[] = []
    const baseUrl = await api(t, (req, res) => {
      requests.push({ url: req.url, padding: req.headers['add-padding'] })
      res.end([OTHER, line(LEAKED, 1100251)].join('\r\n'))
    })
    const { leaked } = service({ baseUrl: `${baseUrl}/` })

    t.assert.equal(await leaked.count(LEAKED), 1100251)
    t.assert.equal(await leaked.count('unknown password'), 0)
    t.assert.deepEqual(requests[0], { url: `/range/${sha1(LEAKED).slice(0, 5)}`, padding: 'true' })
  })

  test('a padding line is not a leak, a lowercase mirror works', async (t) => {
    const baseUrl = await api(t, (_, res) =>
      res.end([line('padded', 0), line(LEAKED, 2).toLowerCase()].join('\n'))
    )
    const { leaked } = service({ baseUrl })

    t.assert.isFalse(await leaked.isLeaked('padded'))
    t.assert.isTrue(await leaked.isLeaked(LEAKED))
  })

  test('blockFrom sets the number of appearances', async ({ assert }) => {
    const { leaked } = service({ blockFrom: 10, check: (hash) => (hash === sha1('a') ? 10 : 9) })
    assert.isTrue(await leaked.isLeaked('a'))
    assert.isFalse(await leaked.isLeaked('b'))
  })

  test('off, or without a password, nothing is asked', async ({ assert }) => {
    let calls = 0
    const check = () => ++calls
    const off = service({ enabled: false, check }).leaked
    const on = service({ check }).leaked

    assert.isFalse(await off.isLeaked(LEAKED))
    for (const value of [undefined, null, '', 12, ['a'], { a: 1 }]) {
      assert.isNull(await on.count(value))
    }
    assert.equal(calls, 0)
  })

  test('a broken API lets passwords through, with one warning', async (t) => {
    const answers: RequestListener[] = [
      (_, res) => res.writeHead(503).end('down'),
      (_, res) => res.end('<html>login to the wifi</html>'),
      (_, res) => res.end(''),
      (req) => req.socket.destroy(),
    ]
    for (const answer of answers) {
      const { leaked, warnings } = service({ baseUrl: await api(t, answer) })
      t.assert.isNull(await leaked.count(LEAKED))
      t.assert.isFalse(await leaked.isLeaked(LEAKED))
      t.assert.lengthOf(warnings, 1)
    }
  })

  test('a slow API or body does not hold the request', async (t) => {
    const silent = await api(t, () => {})
    const stuck = await api(t, (_, res) => void res.write(`${OTHER}\n`))
    for (const options of [
      { baseUrl: silent },
      { baseUrl: stuck },
      { check: () => new Promise<number>(() => {}) },
    ]) {
      const { leaked, warnings } = service({ ...options, timeoutMs: 50 })
      const start = Date.now()
      t.assert.isNull(await leaked.count(LEAKED))
      t.assert.isBelow(Date.now() - start, 1000)
      t.assert.equal(warnings[0].fields.sentinel.reason, 'TimeoutError')
    }
  })

  test('a check that throws at once leaves no timer rejecting behind', async ({ assert }) => {
    const unhandled: unknown[] = []
    const listener = (error: unknown) => unhandled.push(error)
    process.on('unhandledRejection', listener)
    try {
      const { leaked } = service({
        timeoutMs: 20,
        check: () => {
          throw new Error('boom')
        },
      })
      assert.isNull(await leaked.count(LEAKED))
      await new Promise((resolve) => setTimeout(resolve, 80))
    } finally {
      process.off('unhandledRejection', listener)
    }
    assert.lengthOf(unhandled, 0)
  })

  test('a failing check never throws nor logs the hash', async ({ assert }) => {
    for (const check of [
      (hash: string) => {
        throw Object.assign(new Error(`GET /${hash}`), { config: { url: hash } })
      },
      async (hash: string) => Promise.reject(new Error(hash)),
      () => Number.NaN,
      () => -1,
      () => true as unknown as number,
    ]) {
      const { leaked, warnings } = service({ check })
      assert.isNull(await leaked.count(LEAKED))
      assert.lengthOf(warnings, 1)
      assert.notInclude(JSON.stringify(warnings), sha1(LEAKED))
    }
  })
})

function setup(leakedPasswords: Options = {}, config: SentinelConfigInput = {}) {
  let calls = 0
  const sentinel = createSentinel({
    ...config,
    leakedPasswords: {
      enabled: true,
      check: (hash) => {
        calls++
        return hash === sha1(LEAKED) ? 7 : 0
      },
      ...leakedPasswords,
    },
  })
  const signup = (body: Record<string, unknown>, status = 200) => {
    const ctx = createContext({ body: { email: 'jane@gmail.com', ...body } })
    const logs = captureLogs(ctx)
    return {
      ctx,
      logs,
      run: () => run(protect(sentinel, 'signup'), ctx, (c) => c.response.status(status)),
    }
  }
  return { sentinel, signup, calls: () => calls }
}

test.group('Leaked passwords | signup', () => {
  test('off by default', async ({ assert }) => {
    assert.isFalse(createSentinel().config.leakedPasswords.enabled)
  })

  test('refuses a leaked password before the controller', async ({ assert }) => {
    const { signup } = setup()
    const { ctx, logs, run: next } = signup({ password: LEAKED })

    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_LEAKED_PASSWORD)
    assert.equal(error.status, 422)
    assert.deepInclude(ctx.sentinel!.matches[0], {
      rule: 'leakedPasswords',
      code: 'E_LEAKED_PASSWORD',
      mode: 'block',
    })
    // Neither the hash nor the count, which can tell the password
    for (const secret of [LEAKED, sha1(LEAKED)]) {
      assert.notInclude(JSON.stringify([logs, ctx.sentinel!.matches]), secret)
    }
    assert.isUndefined(ctx.sentinel!.matches[0].details)
    assert.notProperty(logs[0].fields.sentinel, 'count')

    assert.isTrue(await signup({ password: 'unknown password' }).run())
  })

  test('count mode lets it through, matched', async ({ assert }) => {
    const { signup } = setup({ mode: 'count' })
    const { ctx, run: next } = signup({ password: LEAKED })

    assert.isTrue(await next())
    assert.deepInclude(ctx.sentinel!.matches[0], { code: 'E_LEAKED_PASSWORD', mode: 'count' })
  })

  test('a refusal counts as a failed signup, not as a created account', async ({ assert }) => {
    const { signup } = setup({}, { signup: { maxSignupsPerIp: 1, maxFailedSignupsPerIp: 3 } })
    for (let i = 0; i < 2; i++) {
      assert.instanceOf(
        await signup({ password: LEAKED })
          .run()
          .catch((e) => e),
        E_LEAKED_PASSWORD
      )
    }
    assert.isTrue(await signup({ password: 'fine' }).run())
  })

  test('refusals use up the failed signups of the IP', async ({ assert }) => {
    const { signup } = setup({}, { signup: { maxFailedSignupsPerIp: 2 } })
    const refused = () =>
      signup({ password: LEAKED })
        .run()
        .catch((e) => e)
    assert.instanceOf(await refused(), E_LEAKED_PASSWORD)
    assert.instanceOf(await refused(), E_LEAKED_PASSWORD)
    assert.instanceOf(await refused(), E_TOO_MANY_ATTEMPTS)
  })

  test('signups over a limit do not call the source, in both modes', async ({ assert }) => {
    for (const mode of ['block', 'count'] as const) {
      const { signup, calls } = setup({}, { mode, signup: { maxFailedSignupsPerIp: 2 } })
      for (let i = 0; i < 6; i++) {
        await signup({ password: 'fine' }, 422)
          .run()
          .catch((error) => assert.instanceOf(error, E_TOO_MANY_ATTEMPTS))
      }
      assert.equal(calls(), 2, mode)
    }
  })

  test('reads a custom field, and never flashes it', async ({ assert }) => {
    const { signup } = setup({ passwordField: 'secret' })
    const { ctx, run: next } = signup({ secret: LEAKED })
    const error = await next().catch((e) => e)
    assert.instanceOf(error, E_LEAKED_PASSWORD)

    const session = fakeSession(ctx)
    let hidden: string[] = []
    session.flashExcept = ((keys: string[]) => (hidden = keys)) as any
    await error.handle(error, ctx)
    assert.includeMembers(hidden, [
      'password',
      'passwordConfirmation',
      'secret',
      'secretConfirmation',
    ])
    assert.equal(
      session.flashed.error,
      'This password appeared in a data breach. Please choose another one'
    )
  })

  test('no Sentinel error flashes the password field, nested or not', async ({ assert }) => {
    const hiddenBy = async (passwordField: string, body: Record<string, unknown>) => {
      const { ctx, run: next } = setup({ passwordField }).signup(body)
      const error = await next().catch((e) => e)
      const session = fakeSession(ctx)
      let hidden: string[] = []
      session.flashExcept = ((keys: string[]) => (hidden = keys)) as any
      await error.handle(error, ctx)
      return { error, hidden }
    }

    const disposable = await hiddenBy('secret', { email: 'a@yopmail.com', secret: 'x' })
    assert.instanceOf(disposable.error, E_DISPOSABLE_EMAIL)
    assert.includeMembers(disposable.hidden, ['secret', 'secretConfirmation'])

    // flashExcept only knows top-level keys
    const nested = await hiddenBy('user.password', { user: { password: LEAKED } })
    assert.instanceOf(nested.error, E_LEAKED_PASSWORD)
    assert.include(nested.hidden, 'user')
  })

  test('the login never asks by itself', async ({ assert }) => {
    const { sentinel, calls } = setup()
    const ctx = createContext({ body: { email: 'jane@gmail.com', password: LEAKED } })
    assert.isTrue(await run(protect(sentinel, 'login'), ctx))
    assert.equal(calls(), 0)
  })
})

test.group('Leaked passwords | config', () => {
  test('bad options stop the boot', ({ assert }) => {
    const define = (leakedPasswords: Options) => () => defineConfig({ leakedPasswords })
    assert.throws(define({ blockFrom: 0 }), /leakedPasswords\.blockFrom/)
    assert.throws(define({ timeoutMs: 1.5 }), /leakedPasswords\.timeoutMs/)
    for (const baseUrl of ['', 'api.pwnedpasswords.com', 'ftp://x.test', 'https://a:b@x.test']) {
      assert.throws(define({ baseUrl }), /leakedPasswords\.baseUrl/)
    }
    assert.throws(define({ baseUrl: 'https://x.test/?key=1' }), /leakedPasswords\.baseUrl/)
    assert.throws(define({ timeoutMs: 60_001 }), /leakedPasswords\.timeoutMs/)
    assert.throws(define({ passwordField: '' }), /leakedPasswords\.passwordField/)
    assert.throws(define({ passwordField: null as any }), /leakedPasswords\.passwordField/)
    assert.throws(define({ check: 'x' as any }), /leakedPasswords\.check/)
    assert.doesNotThrow(define({ baseUrl: 'http://mirror.internal:8080/hibp' }))
  })
})
