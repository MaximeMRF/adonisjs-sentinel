import { test } from '@japa/runner'
import { SessionMiddlewareFactory } from '@adonisjs/session/factories'
import { E_DISPOSABLE_EMAIL, E_LEAKED_PASSWORD, E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import type { Sentinel } from '../src/sentinel.js'
import type { SentinelConfigInput, SentinelRoute } from '../src/types.js'
import { createContext, createSentinel, protect, run } from './helpers.js'

/**
 * A real AdonisJS session (memory store), not a mock of `flashExcept`:
 * these tests check what the next request actually reads (GHSA-h54q-g25f-9hg7).
 */
const SECRET = 'correct horse battery staple'

/**
 * Sends `body` to a route protected by Sentinel, behind the session
 * middleware, lets the Sentinel error render itself like the exception
 * handler would, then follows the redirect with the session cookie.
 * Returns the error and the flash messages of the redirected request.
 */
async function rejectedThenFollowed(
  route: SentinelRoute,
  body: Record<string, unknown>,
  config: SentinelConfigInput = {},
  options: { sentinel?: Sentinel; status?: number } = {}
) {
  const sentinel = options.sentinel ?? createSentinel(config)
  const session = await new SessionMiddlewareFactory().create()

  const ctx = createContext({ body, headers: { accept: 'text/html', referer: '/signup' } })
  // What the bodyparser does: the session flashes the original body
  ctx.request.setInitialBody(body)
  let error: any
  await session.handle(ctx, async () => {
    error = await run(protect(sentinel, route), ctx, (c) =>
      c.response.status(options.status ?? 200)
    ).catch((e) => e)
    if (error instanceof Error) {
      await (error as any).handle(error, ctx)
    }
  })

  const cookies = ([] as string[])
    .concat((ctx.response.getHeader('set-cookie') as string[] | string | undefined) ?? [])
    .map((cookie) => cookie.split(';')[0])
    .join('; ')

  const next = createContext({ headers: { accept: 'text/html', cookie: cookies } })
  let all: Record<string, any> = {}
  await session.handle(next, async () => {
    all = (next as any).session.flashMessages.all()
  })
  return { error, status: ctx.response.getStatus(), flashed: all, all }
}

const FORM = {
  _csrf: 'csrf-token',
  fullName: 'Jane Doe',
  email: 'jane@yopmail.com',
  password: SECRET,
  passwordConfirmation: SECRET,
  password_confirmation: SECRET,
}

test.group('Session flash of rejected HTML forms', () => {
  test('a rejected signup keeps the email, never a password field', async ({ assert }) => {
    const { error, status, flashed, all } = await rejectedThenFollowed('signup', FORM)

    assert.instanceOf(error, E_DISPOSABLE_EMAIL)
    assert.equal(status, 302)
    assert.equal(flashed.email, 'jane@yopmail.com')
    assert.equal(flashed.fullName, 'Jane Doe')
    for (const field of ['password', 'passwordConfirmation', 'password_confirmation', '_csrf']) {
      assert.notProperty(flashed, field)
    }
    assert.notInclude(JSON.stringify(all), SECRET)
  })

  test('a custom password field and its confirmation are never flashed', async ({ assert }) => {
    const { error, flashed, all } = await rejectedThenFollowed(
      'signup',
      {
        email: 'jane@yopmail.com',
        secret: SECRET,
        secretConfirmation: SECRET,
        secret_confirmation: SECRET,
      },
      { leakedPasswords: { enabled: true, passwordField: 'secret', check: () => 0 } }
    )

    assert.instanceOf(error, E_DISPOSABLE_EMAIL)
    assert.equal(flashed.email, 'jane@yopmail.com')
    assert.notInclude(JSON.stringify(all), SECRET)
  })

  test('fields named after a password are never flashed', async ({ assert }) => {
    const { flashed, all } = await rejectedThenFollowed('signup', {
      email: 'jane@yopmail.com',
      passport: 'X123',
      repeat_password: SECRET,
      newPassword: SECRET,
      pwd: SECRET,
    })

    assert.equal(flashed.email, 'jane@yopmail.com')
    assert.equal(flashed.passport, 'X123')
    assert.notInclude(JSON.stringify(all), SECRET)
  })

  test('a signup rejected over a limit does not flash a password', async ({ assert }) => {
    const sentinel = createSentinel({ signup: { maxSignupsPerIp: 1 } })
    let last: Awaited<ReturnType<typeof rejectedThenFollowed>> | undefined
    for (let i = 0; i < 4; i++) {
      const body = { ...FORM, email: `jane${i}@gmail.com` }
      last = await rejectedThenFollowed('signup', body, {}, { sentinel })
    }

    assert.instanceOf(last!.error, E_TOO_MANY_ATTEMPTS)
    assert.equal(last!.flashed.email, 'jane3@gmail.com')
    assert.notInclude(JSON.stringify(last!.all), SECRET)
  })

  test('a blocked login keeps the email, never the password', async ({ assert }) => {
    const sentinel = createSentinel()
    const body = { _csrf: 'csrf-token', email: 'jane@gmail.com', password: SECRET }
    let last: Awaited<ReturnType<typeof rejectedThenFollowed>> | undefined
    for (let i = 0; i < 6; i++) {
      last = await rejectedThenFollowed('login', body, {}, { sentinel, status: 400 })
    }
    const { error, flashed, all } = last!

    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS)
    assert.equal(flashed.email, 'jane@gmail.com')
    assert.notProperty(flashed, 'password')
    assert.notInclude(JSON.stringify(all), SECRET)
  })

  test('a leaked password rejection does not flash it back', async ({ assert }) => {
    const { error, flashed, all } = await rejectedThenFollowed(
      'signup',
      {
        ...FORM,
        email: 'jane@gmail.com',
      },
      {
        leakedPasswords: { enabled: true, check: () => 7 },
      }
    )

    assert.instanceOf(error, E_LEAKED_PASSWORD)
    assert.equal(flashed.email, 'jane@gmail.com')
    assert.notInclude(JSON.stringify(all), SECRET)
  })

  test('thousands of password fields do not freeze the server', async ({ assert }) => {
    const flood = Object.fromEntries(Array.from({ length: 60_000 }, (_, i) => [`pwd${i}`, 'x']))
    const start = performance.now()
    const { error, flashed } = await rejectedThenFollowed('signup', { ...FORM, ...flood })

    assert.instanceOf(error, E_DISPOSABLE_EMAIL)
    // Several seconds when every field is compared with every hidden name
    assert.isBelow(performance.now() - start, 500)
    assert.isUndefined(flashed.input?.pwd0)
    assert.notInclude(JSON.stringify(flashed), SECRET)
  })
})
