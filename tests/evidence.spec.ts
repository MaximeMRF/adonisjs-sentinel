import { test } from '@japa/runner'
import { collectEvidence } from '../src/evidence.js'
import { detectBot } from '../src/fingerprint.js'
import type { Sentinel } from '../src/sentinel.js'
import {
  KEY,
  USER_AGENT,
  browserSignals,
  captureLogs,
  createContext,
  createSentinel,
  fingerprintToken,
  protect,
  run,
} from './helpers.js'

async function attempt(sentinel: Sentinel, token: string, userAgent = USER_AGENT) {
  const ctx = createContext({
    body: { email: 'jane@example.com' },
    headers: { 'user-agent': userAgent, 'x-fp-token': token },
  })
  const logs = captureLogs(ctx)
  await run(protect(sentinel, 'login'), ctx, (c) => c.response.status(400)).catch(() => {})
  const of = (event: string) => logs.filter((l) => l.fields.sentinel.event === event)
  return { matches: of('match'), flagged: of('flagged') }
}

const withEvidence = (mode: 'block' | 'count' = 'block') =>
  createSentinel({
    mode,
    fingerprint: { enabled: true, encryptionKey: KEY },
    logging: { evidence: true },
  })

test.group('Evidence', () => {
  test('off by default: a bot match only names the rules', async ({ assert }) => {
    const sentinel = createSentinel({ fingerprint: { enabled: true, encryptionKey: KEY } })
    const token = await fingerprintToken({ signals: (s) => (s.automation.webdriver = true) })
    const { matches, flagged } = await attempt(sentinel, token)

    assert.include(matches[0].fields.sentinel.detections, 'hasWebdriver')
    assert.notProperty(matches[0].fields.sentinel, 'evidence')
    assert.lengthOf(flagged, 0)
  })

  test('a bot match carries the values of every rule that matched', async ({ assert }) => {
    const sentinel = withEvidence()
    const token = await fingerprintToken({
      signals: (s) => {
        s.automation.webdriver = true
        s.device.cpuCount = 96
        s.locale.internationalization.timezone = 'UTC'
      },
    })
    const { matches } = await attempt(sentinel, token)

    assert.containSubset(matches[0].fields.sentinel.evidence, {
      hasWebdriver: { severity: 'high', webdriver: true },
      hasHighCPUCount: { severity: 'medium', cpuCount: 96 },
      // medium rules too, although they do not block
      hasUTCTimezone: { severity: 'medium', timezone: 'UTC' },
    })
  })

  test('a user agent mismatch shows both user agents', async ({ assert }) => {
    const sentinel = withEvidence('count')
    const token = await fingerprintToken()
    const { matches } = await attempt(sentinel, token, 'python-requests/2.32')

    assert.deepEqual(matches[0].fields.sentinel.evidence.userAgentMismatch, {
      severity: 'high',
      token: USER_AGENT,
      header: 'python-requests/2.32',
    })
  })

  test('only low / medium rules: logged as flagged, nothing enforced', async ({ assert }) => {
    const sentinel = withEvidence()
    const token = await fingerprintToken({
      signals: (s) => (s.locale.internationalization.timezone = 'UTC'),
    })
    const { matches, flagged } = await attempt(sentinel, token)

    assert.lengthOf(matches, 0)
    assert.equal(flagged[0].level, 'info')
    assert.equal(flagged[0].message, '[Sentinel] FLAGGED fingerprint hasUTCTimezone')
    assert.deepEqual(flagged[0].fields.sentinel.evidence, {
      hasUTCTimezone: { severity: 'medium', timezone: 'UTC' },
    })
  })

  test('a clean browser logs no evidence', async ({ assert }) => {
    const { matches, flagged } = await attempt(withEvidence(), await fingerprintToken())

    assert.lengthOf(matches, 0)
    assert.lengthOf(flagged, 0)
  })

  test('long values are cut', async ({ assert }) => {
    const sentinel = withEvidence('count')
    const token = await fingerprintToken({
      signals: (s) => {
        // Same renderer in the Worker, or hasMismatchWebGLInWorker (high) matches too
        s.graphics.webGL.renderer = `SwiftShader ${'x'.repeat(1000)}`
        s.contexts.webWorker.renderer = s.graphics.webGL.renderer
      },
    })
    const { flagged } = await attempt(sentinel, token)

    const renderer = flagged[0].fields.sentinel.evidence.hasSwiftshaderRenderer.renderer
    assert.isBelow(renderer.length, 300)
    assert.isTrue(renderer.endsWith('…'))
  })

  test('every rule has evidence', ({ assert }) => {
    const payload = {
      time: Date.now(),
      nonce: 'n'.repeat(32),
      agents: ['claude'],
      signals: browserSignals(),
    }
    const { detections } = detectBot(payload, USER_AGENT)
    const allDetected = Object.fromEntries(
      Object.entries(detections).map(([rule, result]) => [rule, { ...result, detected: true }])
    ) as typeof detections

    const evidence = collectEvidence(payload, allDetected, USER_AGENT)
    assert.lengthOf(Object.keys(evidence), 25)
    for (const [rule, values] of Object.entries(evidence)) {
      assert.isAbove(Object.keys(values).length, 1, `${rule} has no values`)
    }
  })
})

test('a forged object in a list is cut too', ({ assert }) => {
  const payload = {
    time: Date.now(),
    nonce: 'a'.repeat(32),
    agents: [],
    signals: browserSignals((s) => {
      s.locale.languages.languages = [{ [`k${'x'.repeat(9000)}`]: 'y'.repeat(200_000) }] as any
    }),
  }
  const detections = {
    hasMismatchLanguages: { detected: true, severity: 'low' },
  } as any
  assert.isBelow(JSON.stringify(collectEvidence(payload, detections)).length, 1000)
})
