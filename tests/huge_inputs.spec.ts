import { deflateRawSync } from 'node:zlib'
import { test } from '@japa/runner'
import type { HttpContext } from '@adonisjs/core/http'
import type { SentinelRoute } from '../src/types.js'
import {
  KEY,
  USER_AGENT,
  browserSignals,
  createContext,
  createSentinel,
  fingerprintToken,
  protect,
  run,
} from './helpers.js'

/**
 * Every value a client controls, sent far too big: none may keep the event
 * loop busy, or one request freezes the whole server. On 0.1, an email made of
 * 100,000 dots blocked Node for 21 seconds, even in `count` mode.
 */
const MAX_MS = 100
const SIZE = 1_000_000

const HUGE: Record<string, string> = {
  'letters': 'a'.repeat(SIZE),
  'dots': '.'.repeat(SIZE),
  'at signs': '@'.repeat(SIZE),
  'spaces': ' '.repeat(SIZE),
  'spaces, then a letter': `${' '.repeat(SIZE)}a`,
  'colons': ':'.repeat(SIZE),
  'digits': '1'.repeat(SIZE),
  'an email with a long domain': `a@${'b.'.repeat(SIZE / 2)}com`,
  'an email with a long name': `${'a'.repeat(SIZE)}@example.com`,
  'unicode': 'é🙂'.repeat(SIZE / 3),
  'a unicode domain': `a@${'é.'.repeat(SIZE / 2)}com`,
  'combining marks': `a@${'e\u0301'.repeat(SIZE / 2)}.com`,
}

function sentinelWithEverything() {
  return createSentinel({
    mode: 'count',
    fingerprint: {
      enabled: true,
      encryptionKey: KEY,
      maxTokensPerIp: false,
      challenge: { enabled: true, maxPerIp: false },
    },
    beacon: { maxPerIp: false },
    login: { maxAttemptsPerAccount: 1000, maxAccountsPerIp: 1000, maxAttemptsPerDevice: 1000 },
    signup: { maxSignupsPerDevice: 1000 },
    leakedPasswords: { enabled: true, check: () => 0 },
    logging: { evidence: true },
  })
}

/**
 * Best of 3: a pause of the garbage collector or a busy CI machine is not a
 * slow input, which is slow every time.
 */
async function fastest(attempt: () => Promise<unknown>): Promise<number> {
  let best = Number.POSITIVE_INFINITY
  for (let i = 0; i < 3 && best > MAX_MS; i++) {
    const start = performance.now()
    await attempt()
    best = Math.min(best, performance.now() - start)
  }
  return best
}

test.group('Huge inputs', () => {
  const sentinel = sentinelWithEverything()
  const send = (route: SentinelRoute | undefined, create: () => HttpContext) =>
    fastest(() => run(protect(sentinel, route), create()).catch(() => {}))

  for (const [name, value] of Object.entries(HUGE)) {
    test(`body fields: ${name}`, async ({ assert }) => {
      const body = { email: value, password: value, page: `/${value}` }
      for (const route of ['login', 'signup', 'beacon'] as const) {
        assert.isBelow(await send(route, () => createContext({ body })), MAX_MS, route)
      }
    })

    test(`headers: ${name}`, async ({ assert }) => {
      for (const header of ['x-fp-token', 'user-agent', 'x-forwarded-for', 'accept']) {
        const headers = { [header]: value }
        assert.isBelow(await send('login', () => createContext({ headers })), MAX_MS, header)
      }
      for (const prefix of ['z.', 'j.']) {
        const headers = { 'x-fp-token': prefix + value }
        assert.isBelow(await send('login', () => createContext({ headers })), MAX_MS, prefix)
      }
    })

    test(`inside the token: ${name}`, async ({ assert }) => {
      const forged = [
        await fingerprintToken({ challenge: value }),
        await fingerprintToken({ challenge: `v1.${value}.${value}` }),
        await fingerprintToken({ nonce: value }),
        await fingerprintToken({ agents: [value] }),
        await fingerprintToken({ signals: (s) => (s.browser.userAgent = value) }),
        await fingerprintToken({ signals: (s) => (s.graphics.webGL.renderer = value) }),
        await fingerprintToken({
          signals: (s) => (s.locale.internationalization.timezone = value),
        }),
      ]
      for (const [i, token] of forged.entries()) {
        const headers = { 'x-fp-token': token, 'user-agent': USER_AGENT }
        const ms = await send('login', () => createContext({ headers }))
        assert.isBelow(ms, MAX_MS, `token ${i}`)
      }
    })
  }

  test('a token just under the size limit', async ({ assert }) => {
    // 200 KB of JSON is read in full: the slowest payload that gets this far
    const payload = {
      time: Date.now(),
      nonce: 'a'.repeat(32),
      agents: [],
      signals: browserSignals((s) => (s.browser.userAgent = '.'.repeat(200_000))),
    }
    const data = deflateRawSync(Buffer.from(JSON.stringify(payload)))
    const bytes = data.map((byte, i) => byte ^ KEY.charCodeAt(i % KEY.length))
    const headers = { 'x-fp-token': `z.${Buffer.from(bytes).toString('base64')}` }
    assert.isBelow(await send('login', () => createContext({ headers })), MAX_MS)
  })

  test('thousands of fields, deep nesting, long lists', async ({ assert }) => {
    let nested: Record<string, unknown> = { email: 'jane@example.com' }
    for (let i = 0; i < 5000; i++) nested = { user: nested }
    const bodies = [
      Object.fromEntries(Array.from({ length: 50_000 }, (_, i) => [`field${i}`, 'x'])),
      Object.fromEntries(Array.from({ length: 50_000 }, (_, i) => [`password${i}`, 'x'])),
      { email: Array.from({ length: 50_000 }, () => 'jane@yopmail.com') },
      { email: nested, password: nested },
    ]
    for (const [i, body] of bodies.entries()) {
      for (const route of ['login', 'signup', 'beacon'] as const) {
        const ms = await send(route, () => createContext({ body }))
        assert.isBelow(ms, MAX_MS, `body ${i} on ${route}`)
      }
    }
  })
})
