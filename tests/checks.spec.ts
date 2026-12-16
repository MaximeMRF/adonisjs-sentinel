import { deflateRawSync } from 'node:zlib'
import { test } from '@japa/runner'
import { E_BOT_DETECTED } from '../src/errors.js'
import type { SentinelConfigInput } from '../src/types.js'
import {
  KEY,
  USER_AGENT,
  browserSignals,
  createContext,
  createSentinel,
  fingerprintToken,
  run,
  protect,
  type TokenInput,
} from './helpers.js'

function withFingerprint(config: SentinelConfigInput = {}) {
  return createSentinel({
    ...config,
    fingerprint: { enabled: true, encryptionKey: KEY, ...config.fingerprint },
  })
}

/**
 * `error` is the thrown error, or true when the request went through.
 */
async function check(sentinel: ReturnType<typeof createSentinel>, ctx = createContext()) {
  const error = await run(protect(sentinel), ctx).catch((e) => e)
  return { ctx, error }
}

/**
 * Token of an arbitrary payload, as a forger would build it.
 */
function forge(payload: unknown) {
  const data = deflateRawSync(Buffer.from(JSON.stringify(payload)))
  return `z.${Buffer.from(data.map((byte, i) => byte ^ KEY.charCodeAt(i % KEY.length))).toString('base64')}`
}

/**
 * Rules that matched, in count mode.
 */
async function detectionsOf(input: TokenInput, headers: Record<string, string> = {}) {
  const ctx = createContext({
    headers: { 'x-fp-token': await fingerprintToken(input), ...headers },
  })
  const { error } = await check(withFingerprint({ mode: 'count' }), ctx)
  return { error, ctx, blocking: ctx.sentinel!.matches[0]?.details?.detections ?? [] }
}

test.group('Browser fingerprint', () => {
  test('is not required by default', async ({ assert }) => {
    const { error } = await check(createSentinel())
    assert.isTrue(error)
  })

  test('accepts the token of a regular browser and exposes the fingerprint', async ({ assert }) => {
    const ctx = createContext({
      headers: { 'x-fp-token': await fingerprintToken(), 'user-agent': USER_AGENT },
    })
    const { error } = await check(withFingerprint(), ctx)

    assert.isTrue(error)
    const fingerprint = ctx.sentinel!.fingerprint!
    assert.match(fingerprint.fsid, /^FS1_0{21}_/)
    assert.isFalse(Object.values(fingerprint.detections).some((rule) => rule.detected))
    assert.lengthOf(ctx.sentinel!.matches, 0)
  })

  test('computes the same fsid for the same browser', async ({ assert }) => {
    const fsid = async () => {
      const ctx = createContext({ headers: { 'x-fp-token': await fingerprintToken() } })
      await check(withFingerprint(), ctx)
      return ctx.sentinel!.fingerprint!.fsid
    }
    const first = await fsid()
    assert.equal(await fsid(), first)

    const ctx = createContext({
      headers: {
        'x-fp-token': await fingerprintToken({
          signals: (s) => (s.graphics.canvas.canvasFingerprint = 'another'),
        }),
      },
    })
    await check(withFingerprint(), ctx)
    assert.notEqual(ctx.sentinel!.fingerprint!.fsid, first)
  })

  test('rejects missing, invalid, expired and bot tokens', async ({ assert }) => {
    const cases: [Record<string, string>, string][] = [
      [{}, 'E_FP_TOKEN_MISSING'],
      [{ 'x-fp-token': 'not-a-token' }, 'E_FP_TOKEN_INVALID'],
      [{ 'x-fp-token': await fingerprintToken({}, 'another-key') }, 'E_FP_TOKEN_INVALID'],
      [{ 'x-fp-token': await fingerprintToken({ nonce: 'short' }) }, 'E_FP_TOKEN_INVALID'],
      [
        { 'x-fp-token': await fingerprintToken({ time: Date.now() - 10 * 60_000 }) },
        'E_FP_TOKEN_EXPIRED',
      ],
      [
        { 'x-fp-token': await fingerprintToken({ time: Date.now() + 10 * 60_000 }) },
        'E_FP_TOKEN_EXPIRED',
      ],
      [
        {
          'x-fp-token': await fingerprintToken({
            signals: (s) => (s.automation.webdriver = true),
          }),
        },
        'E_BOT_DETECTED',
      ],
    ]

    for (const [headers, reason] of cases) {
      const { error } = await check(withFingerprint(), createContext({ headers }))
      assert.instanceOf(error, E_BOT_DETECTED, reason)
      assert.equal(error.reason, reason)
      assert.equal(error.status, 403)
    }
  })

  test('rejects payloads with the wrong shape', async ({ assert }) => {
    const valid = { time: Date.now(), nonce: 'a'.repeat(32), agents: [], signals: browserSignals() }
    const withoutLanguages = browserSignals() as any
    delete withoutLanguages.locale.languages
    const nestedObject = browserSignals((s) => ((s.device as any).memory = { a: { b: 1 } }))

    const payloads = [
      // Verdict of the old clients, without signals: forged in one line
      { time: Date.now(), nonce: valid.nonce, fsid: 'fs_1', fastBotDetection: false },
      { ...valid, nonce: undefined },
      { ...valid, agents: 'none' },
      { ...valid, agents: ['a'.repeat(65)] },
      { ...valid, agents: Array.from({ length: 17 }, () => 'claude') },
      { ...valid, signals: withoutLanguages },
      { ...valid, signals: nestedObject },
      {
        ...valid,
        signals: browserSignals((s) => ((s.browser as any).userAgent = 'x'.repeat(5000))),
      },
    ]

    for (const payload of payloads) {
      const { error } = await check(
        withFingerprint(),
        createContext({ headers: { 'x-fp-token': forge(payload) } })
      )
      assert.equal(error.reason, 'E_FP_TOKEN_INVALID', JSON.stringify(payload).slice(0, 120))
    }

    // Control: the forger itself works
    const { error } = await check(
      withFingerprint(),
      createContext({ headers: { 'x-fp-token': forge(valid) } })
    )
    assert.isTrue(error)
  })

  test('refuses decompression bombs', async ({ assert }) => {
    const bomb = deflateRawSync(Buffer.alloc(10 * 1024 * 1024, 0x20))
    const token = `z.${Buffer.from(bomb.map((byte, i) => byte ^ KEY.charCodeAt(i % KEY.length))).toString('base64')}`
    const { error } = await check(
      withFingerprint(),
      createContext({ headers: { 'x-fp-token': token } })
    )
    assert.equal(error.reason, 'E_FP_TOKEN_INVALID')
  })

  test('accepts each token once', async ({ assert }) => {
    const sentinel = withFingerprint()
    const token = await fingerprintToken()

    const first = await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))
    const replay = await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))
    const fresh = await check(
      sentinel,
      createContext({ headers: { 'x-fp-token': await fingerprintToken() } })
    )

    assert.isTrue(first.error)
    assert.instanceOf(replay.error, E_BOT_DETECTED)
    assert.equal(replay.error.reason, 'E_FP_TOKEN_REPLAYED')
    assert.isTrue(fresh.error)
  })

  test('a replayed token does not emit limit:exceeded', async ({ assert }) => {
    const events: unknown[] = []
    const sentinel = createSentinel(
      { fingerprint: { enabled: true, encryptionKey: KEY } },
      undefined,
      { emit: (_name: string, data: unknown) => events.push(data) }
    )
    const token = await fingerprintToken()

    await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))
    const replay = await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))

    assert.equal(replay.error.reason, 'E_FP_TOKEN_REPLAYED')
    assert.lengthOf(events, 0)
  })

  test('tolerates a browser clock a few minutes off, both ways', async ({ assert }) => {
    const sentinel = withFingerprint()
    for (const offset of [4 * 60_000, -4 * 60_000]) {
      const token = await fingerprintToken({ time: Date.now() + offset })
      const first = await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))
      const replay = await check(sentinel, createContext({ headers: { 'x-fp-token': token } }))

      assert.isTrue(first.error, `clock ${offset / 60_000} min`)
      assert.equal(replay.error.reason, 'E_FP_TOKEN_REPLAYED', 'the nonce still stops replays')
    }
  })

  test('runs the rules of FPScanner on the server', async ({ assert }) => {
    const cases: [TokenInput['signals'], string][] = [
      [(s) => (s.automation.webdriver = true), 'hasWebdriver'],
      [(s) => (s.automation.cdp = true), 'hasCDP'],
      [(s) => (s.automation.playwright = true), 'hasPlaywright'],
      [(s) => (s.contexts.webWorker.webdriver = true), 'hasWebdriverWorker'],
      [(s) => (s.contexts.iframe.platform = 'Win32'), 'hasMismatchPlatformIframe'],
      [(s) => (s.device.platform = 'MacIntel'), 'hasPlatformMismatch'],
      [
        // Firefox reports 37: a "Firefox" with the eval of V8
        (s) =>
          (s.browser.userAgent =
            'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'),
        'hasInconsistentEtsl',
      ],
    ]

    for (const [signals, rule] of cases) {
      const { error, blocking } = await detectionsOf({ signals })
      assert.isTrue(error)
      assert.include(blocking, rule, rule)
    }
  })

  test('reports low and medium rules without blocking', async ({ assert }) => {
    const ctx = createContext({
      headers: {
        'x-fp-token': await fingerprintToken({
          signals: (s) => (s.locale.internationalization.timezone = 'UTC'),
        }),
      },
    })
    const { error } = await check(withFingerprint(), ctx)

    assert.isTrue(error)
    assert.deepEqual(ctx.sentinel!.fingerprint!.detections.hasUTCTimezone, {
      detected: true,
      severity: 'medium',
    })
  })

  test('an 800x600 window, many CPU threads: reported, not blocked', async ({ assert }) => {
    const cases: [TokenInput['signals'], string][] = [
      [
        (s) => {
          s.device.screenResolution.innerWidth = 800
          s.device.screenResolution.innerHeight = 600
        },
        'headlessChromeScreenResolution',
      ],
      [(s) => (s.device.cpuCount = 128), 'hasHighCPUCount'],
    ]

    for (const [signals, rule] of cases) {
      const { ctx, blocking } = await detectionsOf({ signals })
      const detections = ctx.sentinel!.fingerprint!.detections
      assert.deepEqual(blocking, [], rule)
      assert.deepEqual(
        detections[rule as keyof typeof detections],
        { detected: true, severity: 'medium' },
        rule
      )
    }
  })

  test('ignoreRules: reported, never blocking, other rules still block', async ({ assert }) => {
    const ignoring = async (signals: TokenInput['signals']) => {
      const ctx = createContext({ headers: { 'x-fp-token': await fingerprintToken({ signals }) } })
      const sentinel = withFingerprint({
        mode: 'block',
        fingerprint: { ignoreRules: ['hasCDP'] },
      })
      return check(sentinel, ctx)
    }

    const cdp = await ignoring((s) => (s.automation.cdp = true))
    assert.isTrue(cdp.error)
    assert.lengthOf(cdp.ctx.sentinel!.matches, 0)
    assert.isTrue(cdp.ctx.sentinel!.fingerprint!.detections.hasCDP.detected)

    const both = await ignoring((s) => {
      s.automation.cdp = true
      s.automation.webdriver = true
    })
    assert.equal(both.error.reason, 'E_BOT_DETECTED')
    assert.deepEqual(both.ctx.sentinel!.matches[0].details!.detections, ['hasWebdriver'])
  })

  test('tokens are limited per IP before they are read', async ({ assert }) => {
    for (const route of ['login', 'signup', undefined] as const) {
      for (const mode of ['block', 'count'] as const) {
        const sentinel = withFingerprint({ mode, fingerprint: { maxTokensPerIp: 3 } })
        const send = async (ip?: string) => {
          const ctx = createContext({
            ip,
            headers: { 'user-agent': USER_AGENT, 'x-fp-token': await fingerprintToken() },
          })
          const error = await run(protect(sentinel, route), ctx).catch((e) => e)
          return { ctx, error }
        }
        const label = `${route} ${mode}`
        for (let i = 0; i < 3; i++) {
          const { error, ctx } = await send()
          assert.isTrue(error, label)
          assert.exists(ctx.sentinel!.fingerprint, label)
        }

        const { error, ctx } = await send()
        assert.notExists(ctx.sentinel!.fingerprint, label)
        const [match] = ctx.sentinel!.matches
        assert.equal(match.code, 'E_TOO_MANY_ATTEMPTS', label)
        assert.equal(match.rule, 'fingerprint', label)
        assert.equal(match.details!.limit, 'tokensPerIp', label)
        if (mode === 'block') {
          assert.equal(error.status, 429, label)
        } else {
          assert.isTrue(error, label)
        }

        const other = await send('198.51.100.9')
        assert.exists(other.ctx.sentinel!.fingerprint, label)
      }
    }
  })

  test('maxTokensPerIp: false turns the limit off, no token costs nothing', async ({ assert }) => {
    const off = withFingerprint({ fingerprint: { maxTokensPerIp: false } })
    const limited = withFingerprint({ fingerprint: { maxTokensPerIp: 1 } })
    for (let i = 0; i < 40; i++) {
      const ctx = createContext({ headers: { 'x-fp-token': await fingerprintToken() } })
      const { error } = await check(off, ctx)
      assert.isTrue(error)
      const missing = await check(limited)
      assert.equal(missing.error.reason, 'E_FP_TOKEN_MISSING')
    }
  })

  test('ignores a verdict sent by the browser', async ({ assert }) => {
    const { error, ctx, blocking } = await detectionsOf({
      signals: (s) => (s.automation.webdriver = true),
      fastBotDetection: false,
    } as TokenInput)

    assert.isTrue(error)
    assert.notProperty(ctx.sentinel!.fingerprint!, 'fastBotDetection')
    assert.deepEqual(blocking, ['hasWebdriver'])
  })

  test('compares the user agent of the token with the request', async ({ assert }) => {
    const same = await detectionsOf({}, { 'user-agent': USER_AGENT })
    assert.deepEqual(same.blocking, [])

    // Token generated in a browser, then sent by a script
    const other = await detectionsOf({}, { 'user-agent': 'python-requests/2.32' })
    assert.deepEqual(other.blocking, ['userAgentMismatch'])
  })

  test('flags blanked signals', async ({ assert }) => {
    const { ctx, blocking } = await detectionsOf({
      signals: (s) => {
        const blank = (group: Record<string, unknown>) => {
          for (const key of Object.keys(group)) group[key] = 'ERROR'
        }
        s.device = 'ERROR' as any
        s.browser = 'ERROR' as any
        s.graphics = 'ERROR' as any
        blank(s.codecs as any)
      },
    })

    assert.deepEqual(blocking, [])
    assert.isTrue(ctx.sentinel!.fingerprint!.detections.incompleteSignals.detected)
  })

  test('reports AI agents, never blocks them', async ({ assert }) => {
    const { error, blocking, ctx } = await detectionsOf({ agents: ['claude'] })
    assert.isTrue(error)
    assert.deepEqual(blocking, [])
    assert.deepEqual(ctx.sentinel!.fingerprint!.detections.aiAgent, {
      detected: true,
      severity: 'medium',
    })
    assert.deepEqual(ctx.sentinel!.fingerprint!.agents, ['claude'])
  })

  test('accepts the tokens of 0.1 clients, without agents', async ({ assert }) => {
    const { error, ctx } = await detectionsOf({ agents: undefined })
    assert.isTrue(error)
    assert.deepEqual(ctx.sentinel!.fingerprint!.agents, [])
    assert.isFalse(ctx.sentinel!.fingerprint!.detections.aiAgent.detected)
  })

  test('reads a custom header', async ({ assert }) => {
    const ctx = createContext({ headers: { 'x-sentinel': await fingerprintToken() } })
    const { error } = await check(
      withFingerprint({ fingerprint: { headerName: 'x-sentinel' } }),
      ctx
    )
    assert.isTrue(error)
  })
})

test.group('Shared checks', () => {
  test('run once when several Sentinel middleware protect a route', async ({ assert }) => {
    const sentinel = withFingerprint({ mode: 'count' })
    const ctx = createContext({ body: { email: 'jane@example.com' } })

    await protect(sentinel).handle(ctx, async () => {
      await protect(sentinel, 'login').handle(ctx, async () => {})
    })

    assert.lengthOf(
      ctx.sentinel!.matches.filter((match) => match.rule === 'fingerprint'),
      1
    )
  })
})
