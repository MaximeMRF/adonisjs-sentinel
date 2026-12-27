import { test } from '@japa/runner'
import { deriveChallengeKey, issueChallenge, verifyChallenge } from '../src/challenge.js'
import { defineConfig } from '../src/define_config.js'
import { Sentinel } from '../src/sentinel.js'
import type { SentinelConfigInput, SentinelMode } from '../src/types.js'
import {
  APP_KEY,
  KEY,
  USER_AGENT,
  captureLogs,
  createContext,
  createSentinel,
  fingerprintToken,
  protect,
  run,
  type TokenInput,
} from './helpers.js'

const signingKey = deriveChallengeKey(APP_KEY)
const IP = '203.0.113.7'
const DAY = 86_400_000

type ChallengeInput = NonNullable<SentinelConfigInput['fingerprint']>['challenge']

function withChallenge(challenge: ChallengeInput = {}, config: SentinelConfigInput = {}) {
  return createSentinel({
    ...config,
    fingerprint: {
      enabled: true,
      encryptionKey: KEY,
      // Never above the limit of the challenges
      ...(typeof challenge.maxPerIp === 'number' && { maxTokensPerIp: challenge.maxPerIp }),
      ...config.fingerprint,
      challenge: { enabled: true, ...challenge },
    },
  })
}

/** Asks the challenge route, as the client does. */
async function ask(
  sentinel: Sentinel,
  ip = IP,
  headers: Record<string, string> = { 'x-sentinel-challenge': '1' }
) {
  const ctx = createContext({ ip, headers })
  const logs = captureLogs(ctx)
  const reached = await run(protect(sentinel, 'challenge'), ctx)
  const body = ctx.response.getBody() as { challenge: string; nonce: string } | undefined
  return { ctx, logs, reached, body: body! }
}

/** Only what the client reads: `{ challenge, nonce }`. */
async function challengeOf(sentinel: Sentinel, ip = IP) {
  const { body } = await ask(sentinel, ip)
  return body
}

async function statusOf(sentinel: Sentinel, ip = IP) {
  const { ctx } = await ask(sentinel, ip)
  return ctx.response.getStatus()
}

/** `true` when the token went through, else the reason of the refusal. */
async function outcome(sentinel: Sentinel, input: TokenInput, ip = IP): Promise<string | true> {
  const { error } = await send(sentinel, input, ip)
  return error === true ? true : error.reason
}

/** Sends a token to a protected route. `error` is true when it went through. */
async function send(sentinel: Sentinel, input: TokenInput, ip = IP) {
  const ctx = createContext({
    ip,
    headers: { 'user-agent': USER_AGENT, 'x-fp-token': await fingerprintToken(input) },
  })
  const logs = captureLogs(ctx)
  const error = await run(protect(sentinel), ctx).catch((e) => e)
  return { ctx, logs, error, reasons: ctx.sentinel!.matches.map((match) => match.reason) }
}

test.group('Challenge | signature', () => {
  test('a challenge is valid for its lifetime, for its IP', ({ assert }) => {
    const { challenge, id } = issueChallenge(signingKey, IP, 1000)
    const verify = (now: number, ip = IP) =>
      verifyChallenge(signingKey, challenge, { ip, maxAgeMs: 60_000, now })

    assert.deepEqual(verify(1000), { valid: true, id, ipMatches: true })
    assert.deepEqual(verify(61_000), { valid: true, id, ipMatches: true })
    assert.deepEqual(verify(61_001), { valid: false, failure: 'expired', ageMs: 60_001 })
    assert.deepEqual(verify(1000, '198.51.100.1'), { valid: true, id, ipMatches: false })
  })

  test('tolerates a small drift between servers, not a date in the future', ({ assert }) => {
    const { challenge } = issueChallenge(signingKey, IP, 10_000)
    const verify = (now: number) =>
      verifyChallenge(signingKey, challenge, { ip: IP, maxAgeMs: 60_000, now })

    assert.isTrue(verify(5000).valid)
    assert.deepEqual(verify(4999), { valid: false, failure: 'expired', ageMs: -5001 })
  })

  test('a change of any character is refused', ({ assert }) => {
    const { challenge } = issueChallenge(signingKey, IP)
    for (let i = 0; i < challenge.length; i++) {
      const other = challenge[i] === 'A' ? 'B' : 'A'
      const forged = challenge.slice(0, i) + other + challenge.slice(i + 1)
      assert.deepEqual(verifyChallenge(signingKey, forged, { ip: IP, maxAgeMs: 60_000 }), {
        valid: false,
        failure: 'invalid',
      })
    }
  })

  test('refuses other keys, stray characters and other shapes', ({ assert }) => {
    const { challenge } = issueChallenge(signingKey, IP)
    const [version, content, signature] = challenge.split('.')
    const foreign = issueChallenge(deriveChallengeKey('another-app-key'), IP).challenge
    const forged = [
      foreign,
      '',
      '.',
      'v1.',
      'v1..',
      `${challenge}=`,
      `${challenge} `,
      `${challenge}.`,
      `${version}.${content}`,
      `${version}.${content}.`,
      `v2.${content}.${signature}`,
      `${version}.${content}.${signature}.${signature}`,
      `v1.${'a'.repeat(100_000)}.${signature}`,
      'é🙂'.repeat(50),
    ]
    for (const value of forged) {
      assert.deepEqual(
        verifyChallenge(signingKey, value, { ip: IP, maxAgeMs: 60_000 }),
        { valid: false, failure: 'invalid' },
        value.slice(0, 40)
      )
    }
  })

  test('does not carry the IP address', ({ assert }) => {
    const { challenge } = issueChallenge(signingKey, IP)
    const content = Buffer.from(challenge.split('.')[1], 'base64url').toString()

    assert.notInclude(content, IP)
    // Salted: two challenges of one visitor cannot be linked by it
    const other = issueChallenge(signingKey, IP).challenge
    assert.notEqual(
      JSON.parse(content).ip,
      JSON.parse(Buffer.from(other.split('.')[1], 'base64url').toString()).ip
    )
  })
})

test.group('Challenge | route', () => {
  test('gives a challenge that no cache keeps, without the controller', async ({ assert }) => {
    const { ctx, reached, body, logs } = await ask(withChallenge())

    assert.isFalse(reached)
    assert.equal(ctx.response.getStatus(), 200)
    assert.equal(ctx.response.getHeader('Cache-Control'), 'no-store')
    assert.match(body.challenge, /^v1\./)
    assert.match(body.nonce, /^[0-9a-f]{32}$/)
    // It travels in a header next to ~2.5 KB of signals
    assert.isBelow(body.challenge.length, 200)
    assert.lengthOf(logs, 0)
  })

  test('a silent 204 while challenges or the browser check are off', async ({ assert }) => {
    for (const sentinel of [
      withChallenge({ enabled: false }),
      createSentinel({ fingerprint: { enabled: false, challenge: { enabled: true } } }),
    ]) {
      const { ctx, body } = await ask(sentinel)
      assert.equal(ctx.response.getStatus(), 204)
      assert.notExists(body)
    }
  })

  test('block: a bare 429 above the limit, other IPs are not affected', async ({ assert }) => {
    const sentinel = withChallenge({ maxPerIp: 2 })
    await ask(sentinel)
    await ask(sentinel)
    const { ctx, body, logs } = await ask(sentinel)

    assert.equal(ctx.response.getStatus(), 429)
    assert.isAbove(Number(ctx.response.getHeader('Retry-After')), 0)
    assert.notExists(body)
    assert.equal(logs[0].message, '[Sentinel] BLOCK fingerprint E_TOO_MANY_ATTEMPTS')
    assert.equal(logs[0].fields.sentinel.limit, 'challengesPerIp')
    assert.equal(await statusOf(sentinel, '198.51.100.1'), 200)
  })

  test('count: logged above the limit, the challenge is still given', async ({ assert }) => {
    // The mode of the challenge, not the one of the browser check
    const sentinel = withChallenge({ mode: 'count', maxPerIp: 1 })
    const consumed: { dryRun?: boolean }[] = []
    const original = sentinel.limiter.bind(sentinel)
    sentinel.limiter = (options, fallback) => {
      const limiter = original(options, fallback)
      const consume = limiter.consume.bind(limiter)
      limiter.consume = (key: any, ...rest: any[]) => {
        consumed.push(rest[1])
        return (consume as any)(key, ...rest)
      }
      return limiter
    }
    await ask(sentinel)
    const { ctx, body, logs } = await ask(sentinel)

    assert.equal(ctx.response.getStatus(), 200)
    assert.exists(body.challenge)
    assert.equal(logs[0].level, 'info')
    assert.equal(logs[0].fields.sentinel.mode, 'count')
    // The listeners of `limit:exceeded` must not take it for a block
    assert.isNotEmpty(consumed)
    assert.isTrue(consumed.every((options) => options.dryRun === true))
  })

  test('a request another site could send is refused and not counted', async ({ assert }) => {
    const sentinel = withChallenge({ maxPerIp: 1 })
    for (let i = 0; i < 5; i++) {
      const { ctx, body, logs } = await ask(sentinel, IP, { 'sec-fetch-site': 'cross-site' })
      assert.equal(ctx.response.getStatus(), 400)
      assert.notExists(body)
      assert.lengthOf(logs, 0)
    }
    assert.equal(await statusOf(sentinel), 200)
  })

  test('a login takes one point from each counter', async ({ assert }) => {
    const sentinel = withChallenge()
    assert.isTrue(await outcome(sentinel, await challengeOf(sentinel)))

    const left = (name: string, limits: any) =>
      sentinel.limiter(limits).remaining(sentinel.limiterKey('fingerprint', 'block', name, IP))
    assert.equal(await left('challenge-ip', sentinel.challengeLimits()), 119)
    assert.equal(await left('ip', sentinel.tokenLimits()), 29)
  })

  test('skipped requests get a challenge and are not counted', async ({ assert }) => {
    const sentinel = withChallenge({ maxPerIp: 1 }, { skip: () => true })
    await ask(sentinel)
    const { body } = await ask(sentinel)
    assert.exists(body.challenge)
  })

  test('the limit can be turned off', async ({ assert }) => {
    const sentinel = withChallenge({ maxPerIp: false })
    for (let i = 0; i < 130; i++) {
      assert.equal(await statusOf(sentinel), 200)
    }
  })

  test('still answers when even the memory counters fail', async ({ assert }) => {
    const sentinel = withChallenge()
    const warnings: any[] = []
    ;(sentinel as any).logger = { warn: (fields: any) => warnings.push(fields.sentinel) }
    sentinel.consume = async () => {
      throw new Error('store down')
    }
    const { challenge } = await challengeOf(sentinel)
    assert.exists(challenge)
    assert.containSubset(warnings, [{ event: 'store_unavailable', reason: 'store down' }])
  })
})

test.group('Challenge | protected routes', () => {
  test('a token with its challenge goes through', async ({ assert }) => {
    const sentinel = withChallenge()
    const { ctx, error } = await send(sentinel, await challengeOf(sentinel))

    assert.isTrue(error)
    assert.lengthOf(ctx.sentinel!.matches, 0)
    assert.isFalse(ctx.sentinel!.fingerprint!.detections.ipMismatch.detected)
  })

  test('block: missing, forged and expired challenges are refused', async ({ assert }) => {
    const sentinel = withChallenge()
    const old = issueChallenge(signingKey, IP, Date.now() - 121_000)
    const foreign = issueChallenge(deriveChallengeKey('another-app-key'), IP)
    const cases: [TokenInput, string][] = [
      [{}, 'E_FP_CHALLENGE_MISSING'],
      [{ challenge: foreign.challenge, nonce: foreign.id }, 'E_FP_CHALLENGE_INVALID'],
      [{ challenge: 'x'.repeat(10_000) }, 'E_FP_CHALLENGE_INVALID'],
      [{ challenge: { toString: 'x' } as any }, 'E_FP_CHALLENGE_INVALID'],
      [{ challenge: null as any }, 'E_FP_CHALLENGE_INVALID'],
      [{ challenge: old.challenge, nonce: old.id }, 'E_FP_CHALLENGE_EXPIRED'],
    ]
    for (const [input, reason] of cases) {
      const { error, ctx } = await send(sentinel, input)
      assert.equal(error.reason, reason)
      assert.equal(error.status, 403)
      // The client does not learn which check failed
      const response = createContext({ headers: { accept: 'application/json' } })
      await error.handle(error, response)
      assert.notInclude(JSON.stringify(response.response.getBody()), 'CHALLENGE')
      assert.notExists(ctx.sentinel!.fingerprint)
    }
  })

  test('a refused challenge writes no nonce in the store', async ({ assert }) => {
    const sentinel = withChallenge()
    let claims = 0
    const original = (sentinel as any).claimNonce.bind(sentinel)
    ;(sentinel as any).claimNonce = (...args: unknown[]) => {
      claims++
      return original(...args)
    }

    await send(sentinel, {})
    await send(sentinel, { challenge: 'v1.a.b' })
    assert.equal(claims, 0)
    await send(sentinel, await challengeOf(sentinel))
    assert.equal(claims, 1)
  })

  test('one challenge, one token', async ({ assert }) => {
    const sentinel = withChallenge()
    const { body } = await ask(sentinel)

    assert.isTrue(await outcome(sentinel, body))
    assert.equal(await outcome(sentinel, body), 'E_FP_TOKEN_REPLAYED')
    // Another nonce does not bring a used challenge back
    const { error } = await send(sentinel, { challenge: body.challenge })
    assert.equal(error.reason, 'E_FP_CHALLENGE_INVALID')
  })

  test('parallel requests with one challenge: a single one goes through', async ({ assert }) => {
    const sentinel = withChallenge()
    const { body } = await ask(sentinel)
    const results = await Promise.all(Array.from({ length: 10 }, () => send(sentinel, body)))

    assert.lengthOf(
      results.filter(({ error }) => error === true),
      1
    )
  })

  test('another IP is reported, never blocked', async ({ assert }) => {
    const sentinel = withChallenge()
    const moved = await send(sentinel, await challengeOf(sentinel), '198.51.100.1')
    assert.isTrue(moved.error)
    assert.deepEqual(moved.ctx.sentinel!.fingerprint!.detections.ipMismatch, {
      detected: true,
      severity: 'medium',
    })

    // The same /64 is the same visitor, and so is an IPv4 seen as IPv6
    const v6 = await ask(sentinel, '2001:db8::1')
    const { ctx } = await send(sentinel, v6.body, '2001:db8::2')
    assert.isFalse(ctx.sentinel!.fingerprint!.detections.ipMismatch.detected)
    const mapped = await send(sentinel, await challengeOf(sentinel), `::ffff:${IP}`)
    assert.isFalse(mapped.ctx.sentinel!.fingerprint!.detections.ipMismatch.detected)
  })

  test('ipMismatch is in the evidence', async ({ assert }) => {
    const sentinel = withChallenge({}, { logging: { evidence: true } })
    const { logs } = await send(sentinel, await challengeOf(sentinel), '198.51.100.1')
    assert.equal(logs[0].message, '[Sentinel] FLAGGED fingerprint ipMismatch')
  })

  test('the clock of the browser does not matter anymore', async ({ assert }) => {
    const sentinel = withChallenge()
    for (const time of [Date.now() - DAY, Date.now() + DAY]) {
      assert.isTrue(await outcome(sentinel, { ...(await challengeOf(sentinel)), time }))
    }
  })

  test('bots are still detected', async ({ assert }) => {
    const sentinel = withChallenge()
    const { error } = await send(sentinel, {
      ...(await challengeOf(sentinel)),
      signals: (s) => (s.automation.webdriver = true),
    })
    assert.equal(error.reason, 'E_BOT_DETECTED')
  })

  test('count next to a browser check in block: the clients of 0.2 get in', async ({ assert }) => {
    const sentinel = withChallenge({ mode: 'count' })
    const { error, ctx, logs } = await send(sentinel, {})

    assert.isTrue(error)
    assert.containSubset(ctx.sentinel!.matches, [
      { rule: 'fingerprint', reason: 'E_FP_CHALLENGE_MISSING', mode: 'count' },
    ])
    assert.equal(
      logs[0].message,
      '[Sentinel] COUNT fingerprint E_BOT_DETECTED E_FP_CHALLENGE_MISSING (would have blocked)'
    )
    assert.exists(ctx.sentinel!.fingerprint)
  })

  test('count: without a valid challenge, the checks of 0.2 still apply', async ({ assert }) => {
    const sentinel = withChallenge({ mode: 'count' })
    const stale = await send(sentinel, { time: Date.now() - DAY })
    assert.equal(stale.error.reason, 'E_FP_TOKEN_EXPIRED')

    const nonce = 'a'.repeat(32)
    assert.isTrue(await outcome(sentinel, { nonce }))
    assert.equal(await outcome(sentinel, { nonce }), 'E_FP_TOKEN_REPLAYED')
  })

  test('count: a token is not accepted again once its challenge expired', async ({
    assert,
    cleanup,
  }) => {
    const sentinel = withChallenge({ mode: 'count' })
    const token = { ...(await challengeOf(sentinel)), time: Date.now() }
    assert.isTrue(await outcome(sentinel, token))

    // 3 minutes later: the challenge is dead, the age of the token still passes
    const now = Date.now
    cleanup(() => {
      Date.now = now
    })
    Date.now = () => now() + 180_000
    const { error, reasons } = await send(sentinel, token)
    assert.deepEqual(reasons, ['E_FP_CHALLENGE_EXPIRED', 'E_FP_TOKEN_REPLAYED'])
    assert.equal(error.reason, 'E_FP_TOKEN_REPLAYED')
  })

  test('a nonce is kept as long as its token could be accepted', async ({ assert }) => {
    const durationWith = async (maxAgeMs: number) => {
      const sentinel = withChallenge(
        { maxAgeMs, maxPerIp: false },
        {
          fingerprint: { maxTokensPerIp: false },
        }
      )
      const body = await challengeOf(sentinel)
      const durations: unknown[] = []
      const original = sentinel.limiter.bind(sentinel)
      sentinel.limiter = (options, fallback) => {
        durations.push(options.duration)
        return original(options, fallback)
      }
      assert.isTrue(await outcome(sentinel, body))
      return durations
    }
    // The window of the token itself (count mode), or a longer challenge
    assert.deepEqual(await durationWith(120_000), [660])
    assert.deepEqual(await durationWith(1_800_000), [1805])
  })

  test('a used token is remembered with the longest ages allowed', async ({ assert }) => {
    const longest = { maxAgeMs: 2_147_483_000, clockSkewMs: 0 }
    const plain = createSentinel({
      fingerprint: { enabled: true, encryptionKey: KEY, ...longest },
    })
    const challenged = withChallenge({ maxAgeMs: 2_147_478_000 })
    for (const [sentinel, token] of [
      [plain, { nonce: 'a'.repeat(32) }],
      [challenged, await challengeOf(challenged)],
    ] as [Sentinel, TokenInput][]) {
      assert.isTrue(await outcome(sentinel, token))
      // Above the limit, the timer of the store fires after 1 ms
      await new Promise((resolve) => setTimeout(resolve, 20))
      assert.equal(await outcome(sentinel, token), 'E_FP_TOKEN_REPLAYED')
    }
  })

  test('the mode follows the browser check, then the global one', ({ assert }) => {
    const mode = (challenge?: SentinelMode, fingerprint?: SentinelMode, global?: SentinelMode) =>
      withChallenge({ mode: challenge }, { mode: global, fingerprint: { mode: fingerprint } })
        .challengeMode

    assert.equal(mode('block', 'count', 'count'), 'block')
    assert.equal(mode(undefined, 'block', 'count'), 'block')
    assert.equal(mode(undefined, undefined, 'block'), 'block')
    assert.equal(mode(), 'count')
  })

  test('a failed challenge in count costs failedBrowserCheck', async ({ assert }) => {
    const sentinel = withChallenge({ mode: 'count' }, { weights: { failedBrowserCheck: 3 } })
    const missing = await send(sentinel, {})
    assert.equal(await sentinel.weight(missing.ctx, 'login'), 3)
    const valid = await send(sentinel, await challengeOf(sentinel))
    assert.equal(await sentinel.weight(valid.ctx, 'login'), 1)
  })

  test('off by default: a challenge sent anyway is ignored', async ({ assert }) => {
    const sentinel = createSentinel({ fingerprint: { enabled: true, encryptionKey: KEY } })
    assert.isFalse(sentinel.challengeEnabled)
    assert.isTrue(await outcome(sentinel, {}))
    assert.isTrue(await outcome(sentinel, { challenge: 'whatever' }))
  })

  test('the beacon needs no challenge', async ({ assert }) => {
    const ctx = createContext({
      body: { page: '/' },
      headers: { 'user-agent': USER_AGENT, 'x-fp-token': await fingerprintToken() },
    })
    const logs = captureLogs(ctx)
    await run(protect(withChallenge(), 'beacon'), ctx)
    assert.equal(logs[0].message, '[Sentinel] BEACON clean')
  })
})

test.group('Challenge | config', () => {
  const build = (config: SentinelConfigInput, appKey?: string) => {
    const base = createSentinel() as any
    return new Sentinel(defineConfig(config), base.limiterManager, base.logger, undefined, {
      appKey,
    })
  }
  const fingerprint = { enabled: true, encryptionKey: KEY, challenge: { enabled: true } }

  test('needs the APP_KEY, at boot and on reload', async ({ assert }) => {
    assert.throws(() => build({ fingerprint }), /needs the APP_KEY/)
    // Not used: not needed
    build({ fingerprint: { ...fingerprint, enabled: false } })

    const sentinel = build({})
    await assert.rejects(() => sentinel.reload({ fingerprint }), /needs the APP_KEY/)
    assert.isFalse(sentinel.challengeEnabled)
  })

  test('a used challenge stays used when reload() starts blocking', async ({ assert }) => {
    const sentinel = build({ mode: 'count', fingerprint }, APP_KEY)
    ;(sentinel as any).logger = { warn: () => {} }
    const body = await challengeOf(sentinel)
    assert.isTrue(await outcome(sentinel, body))
    await sentinel.reload({ mode: 'block', fingerprint })
    assert.equal(await outcome(sentinel, body), 'E_FP_TOKEN_REPLAYED')
  })

  test('reload turns the challenge on, and warns when it stops blocking', async ({ assert }) => {
    const sentinel = build({ mode: 'block' }, APP_KEY)
    const warnings: any[] = []
    ;(sentinel as any).logger = { warn: (fields: any) => warnings.push(fields.sentinel) }

    await sentinel.reload({ mode: 'block', fingerprint })
    assert.equal(await outcome(sentinel, {}), 'E_FP_CHALLENGE_MISSING')
    assert.lengthOf(warnings, 0)

    await sentinel.reload({
      mode: 'block',
      fingerprint: { ...fingerprint, challenge: { enabled: true, mode: 'count' } },
    })
    assert.deepEqual(warnings, [{ event: 'reload_relaxed', rules: ['fingerprint.challenge'] }])

    // It also follows the mode of the browser check
    await sentinel.reload({ mode: 'block', fingerprint })
    await sentinel.reload({ mode: 'block', fingerprint: { ...fingerprint, mode: 'count' } })
    assert.deepEqual(warnings[1].rules, ['fingerprint', 'fingerprint.challenge'])
  })
})
