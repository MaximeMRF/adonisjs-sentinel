import { test } from '@japa/runner'
import type { Sentinel } from '../src/sentinel.js'
import {
  KEY,
  USER_AGENT,
  type LogEntry,
  captureLogs,
  createContext,
  createSentinel,
  fingerprintToken,
  run,
  protect,
} from './helpers.js'

async function attempt(
  sentinel: Sentinel,
  options: { headers?: Record<string, string>; status?: number; email?: string } = {}
) {
  const ctx = createContext({
    body: { email: options.email ?? 'Jane@Example.com' },
    headers: { 'user-agent': USER_AGENT, ...options.headers },
  })
  const logs = captureLogs(ctx)
  const error = await run(protect(sentinel, 'login'), ctx, (c) =>
    c.response.status(options.status ?? 400)
  ).catch((e) => e)
  return { ctx, logs, error }
}

const matches = (logs: LogEntry[]) => logs.filter((l) => l.fields.sentinel.event === 'match')

test.group('Logging', () => {
  test('a block is a warn with structured fields', async ({ assert }) => {
    const sentinel = createSentinel({ login: { maxAttemptsPerAccountAndIp: 1 } })
    await attempt(sentinel)
    const { logs } = await attempt(sentinel)

    const [entry] = matches(logs)
    assert.equal(entry.level, 'warn')
    assert.equal(entry.message, '[Sentinel] BLOCK login E_TOO_MANY_ATTEMPTS')
    assert.containSubset(entry.fields.sentinel, {
      event: 'match',
      rule: 'login',
      code: 'E_TOO_MANY_ATTEMPTS',
      mode: 'block',
      action: 'blocked',
      limit: 'accountAndIp',
      description: 'Too many login attempts for this account',
      ip: '203.0.113.7',
      ipIdentity: '203.0.113.7',
      userAgent: USER_AGENT,
    })
    assert.isAbove(entry.fields.sentinel.retryAfter, 0)
  })

  test('the User-Agent is cut in the logs', async ({ assert }) => {
    const sentinel = createSentinel({ login: { maxAttemptsPerAccountAndIp: 1 } })
    const headers = { 'user-agent': 'U'.repeat(7000) }
    await attempt(sentinel, { headers })
    const { logs } = await attempt(sentinel, { headers })

    assert.lengthOf(matches(logs)[0].fields.sentinel.userAgent, 256)
  })

  test('the account is hashed by default, never logged in clear', async ({ assert }) => {
    const sentinel = createSentinel({ login: { maxAttemptsPerAccountAndIp: 1 } }, 'app-key')
    await attempt(sentinel)
    const { logs } = await attempt(sentinel, { email: ' jane@example.com ' })

    const account = matches(logs)[0].fields.sentinel.account
    assert.match(account, /^[0-9a-f]{32}$/)
    // Same account, same value: an attack can be followed across requests
    assert.equal(account, sentinel.logAccount('JANE@example.com'))
    assert.notEqual(account, createSentinel({}, 'other-key').logAccount('jane@example.com'))
    assert.notInclude(JSON.stringify(logs), 'jane@example.com')
  })

  test('logging.account: plain or false', async ({ assert }) => {
    assert.equal(
      createSentinel({ logging: { account: 'plain' } }).logAccount(' Jane@Example.com'),
      'jane@example.com'
    )
    assert.isUndefined(createSentinel({ logging: { account: false } }).logAccount('jane@x.com'))
  })

  test('count mode is an info, marked as would have blocked', async ({ assert }) => {
    const sentinel = createSentinel({ mode: 'count', login: { maxAttemptsPerAccountAndIp: 1 } })
    await attempt(sentinel)
    const { logs, error } = await attempt(sentinel)

    // Let through: the controller ran
    assert.isTrue(error)
    const [entry] = matches(logs)
    assert.equal(entry.level, 'info')
    assert.equal(entry.message, '[Sentinel] COUNT login E_TOO_MANY_ATTEMPTS (would have blocked)')
    assert.equal(entry.fields.sentinel.action, 'observed')
  })

  test('browser check failures log their reason', async ({ assert }) => {
    const sentinel = createSentinel({ fingerprint: { enabled: true, encryptionKey: KEY } })
    const { logs } = await attempt(sentinel)

    const [entry] = matches(logs)
    assert.equal(entry.message, '[Sentinel] BLOCK fingerprint E_BOT_DETECTED E_FP_TOKEN_MISSING')
    assert.equal(entry.fields.sentinel.reason, 'E_FP_TOKEN_MISSING')
  })

  test('detected bots log the rules, the fsid and the agents', async ({ assert }) => {
    const sentinel = createSentinel({ fingerprint: { enabled: true, encryptionKey: KEY } })
    const token = await fingerprintToken({
      agents: ['claude'],
      signals: (s) => (s.automation.webdriver = true),
    })
    const { logs } = await attempt(sentinel, { headers: { 'x-fp-token': token } })

    const fields = matches(logs)[0].fields.sentinel
    assert.equal(fields.reason, 'E_BOT_DETECTED')
    assert.include(fields.detections, 'hasWebdriver')
    assert.deepEqual(fields.agents, ['claude'])
    assert.match(fields.fsid, /^FS1_/)
  })

  test('every attempt is a debug with its weight and outcome', async ({ assert }) => {
    const sentinel = createSentinel()
    const { logs } = await attempt(sentinel, { status: 200 })

    const [entry] = logs.filter((l) => l.fields.sentinel.event === 'attempt')
    assert.equal(entry.level, 'debug')
    assert.equal(entry.message, '[Sentinel] login attempt succeeded')
    assert.containSubset(entry.fields.sentinel, {
      rule: 'login',
      success: true,
      weight: 1,
      counters: ['ip', 'accountAndIp'],
    })
  })

  test('logging.enabled: false logs nothing', async ({ assert }) => {
    const sentinel = createSentinel({
      logging: { enabled: false },
      login: { maxAttemptsPerAccountAndIp: 1 },
    })
    await attempt(sentinel)
    const { logs } = await attempt(sentinel)

    assert.lengthOf(logs, 0)
  })
})
