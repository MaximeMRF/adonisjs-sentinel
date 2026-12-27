import { test } from '@japa/runner'
import { SentinelException } from '../src/errors.js'
import type { Sentinel } from '../src/sentinel.js'
import type { SentinelRoute } from '../src/types.js'
import {
  KEY,
  USER_AGENT,
  createContext,
  createSentinel,
  fingerprintToken,
  protect,
  run,
  type TokenInput,
} from './helpers.js'

/**
 * What a client writes in its forms, headers and token, sent far too big: none may keep the event
 * loop busy, or one request freezes the whole server. On 0.1, an email made of
 * 100,000 dots blocked Node for 21 seconds, even in `count` mode.
 */
const MAX_MS = 100
const SIZE = 1_000_000
/**
 * Node.js refuses more than 16 KB of headers. Not 1 MB: under c8, reading the
 * 1 MB `X-Forwarded-For` takes over 100 ms on the CI, though it is linear.
 */
const HEADER_SIZE = 200_000
/** In characters, up to 3 bytes each: the token stays under 256 KB. */
const INNER_SIZE = 60_000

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
 * slow input, which is slow every time. Only a refusal of Sentinel is an
 * expected error: a crash would stop before the slow part.
 */
async function send(
  sentinel: Sentinel,
  route: SentinelRoute | undefined,
  options: Parameters<typeof createContext>[0]
) {
  let ms = Number.POSITIVE_INFINITY
  let ctx = createContext(options)
  for (let i = 0; i < 3 && ms > MAX_MS; i++) {
    ctx = createContext(options)
    const start = performance.now()
    try {
      await run(protect(sentinel, route), ctx)
    } catch (error) {
      if (!(error instanceof SentinelException)) throw error
    }
    ms = Math.min(ms, performance.now() - start)
  }
  return { ms, ctx, reasons: ctx.sentinel?.matches.map((match) => match.reason) ?? [] }
}

test.group('Huge inputs', () => {
  const sentinel = sentinelWithEverything()

  for (const [name, value] of Object.entries(HUGE)) {
    test(`body fields: ${name}`, async ({ assert }) => {
      const body = { email: value, password: value, page: `/${value}` }
      for (const route of ['login', 'signup', 'beacon'] as const) {
        const { ms } = await send(sentinel, route, { body })
        assert.isBelow(ms, MAX_MS, route)
      }
    })

    test(`headers: ${name}`, async ({ assert }) => {
      // Both ends are kept: the last character is what makes some inputs slow
      const half = HEADER_SIZE / 2
      const long = value.slice(0, half) + value.slice(-half)
      for (const header of ['x-fp-token', 'user-agent', 'x-forwarded-for', 'accept']) {
        const headers = { [header]: long }
        const { ms } = await send(sentinel, 'login', { headers, trustProxy: true })
        assert.isBelow(ms, MAX_MS, header)
      }
      for (const prefix of ['z.', 'j.']) {
        const headers = { 'x-fp-token': prefix + long }
        const { ms, reasons } = await send(sentinel, 'login', { headers })
        assert.isBelow(ms, MAX_MS, prefix)
        assert.deepEqual(reasons, ['E_FP_TOKEN_INVALID'])
      }
    })

    test(`inside the token: ${name}`, async ({ assert }) => {
      // Above 256 KB, a token is refused before it is read: 1 MB would only
      // test that limit. Short enough here to get to the checks behind it
      const inner = value.slice(0, INNER_SIZE)
      const signal = value.slice(0, 4096)
      const invalid = 'E_FP_TOKEN_INVALID'
      const noChallenge = 'E_FP_CHALLENGE_MISSING'
      const forged: [string, TokenInput, string][] = [
        ['too big', { nonce: `${value}${value}` }, invalid],
        ['challenge', { challenge: inner }, 'E_FP_CHALLENGE_INVALID'],
        ['signed part', { challenge: `v1.${inner}.${inner}` }, 'E_FP_CHALLENGE_INVALID'],
        ['nonce', { nonce: inner }, invalid],
        ['agents', { agents: [inner] }, invalid],
        ['user agent', { signals: (s) => (s.browser.userAgent = inner) }, invalid],
        // As long as a signal can be: the detection rules read these ones
        ['longest user agent', { signals: (s) => (s.browser.userAgent = signal) }, noChallenge],
        ['longest renderer', { signals: (s) => (s.graphics.webGL.renderer = signal) }, noChallenge],
        ['timezone', { signals: (s) => (s.locale.internationalization.timezone = inner) }, invalid],
      ]
      for (const [field, input, reason] of forged) {
        const token = await fingerprintToken(input)
        const headers = { 'x-fp-token': token, 'user-agent': USER_AGENT }
        const { ms, reasons } = await send(sentinel, 'login', { headers })
        assert.isBelow(ms, MAX_MS, field)
        assert.equal(reasons[0], reason, field)
      }
    })
  }

  test('X-Forwarded-For is read behind a trusted proxy', async ({ assert }) => {
    // The header tests above would test nothing otherwise
    const headers = { 'x-forwarded-for': '198.51.100.1' }
    assert.equal(createContext({ headers, trustProxy: true }).request.ip(), '198.51.100.1')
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
        const { ms } = await send(sentinel, route, { body })
        assert.isBelow(ms, MAX_MS, `body ${i} on ${route}`)
      }
    }
  })
})
