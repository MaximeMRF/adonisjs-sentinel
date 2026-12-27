import { createHmac } from 'node:crypto'
import { test } from '@japa/runner'
import { configProvider } from '@adonisjs/core'
import { IgnitorFactory } from '@adonisjs/core/factories'
import { LoggerFactory } from '@adonisjs/core/factories/logger'
import { defineConfig as defineHttpConfig } from '@adonisjs/core/http'
import { defineConfig as defineLimiterConfig, stores } from '@adonisjs/limiter'
import SentinelResetLimits from '../commands/sentinel_reset_limits.js'
import { deriveChallengeKey, verifyChallenge } from '../src/challenge.js'
import { DEFAULT_FINGERPRINT_KEY, defineConfig } from '../src/define_config.js'
import { Sentinel } from '../src/sentinel.js'
import type { SentinelConfigInput } from '../src/types.js'

const silentLogger = new LoggerFactory().merge({ enabled: false }).create()

async function createApp(
  baseUrl: URL,
  sentinelConfig?: SentinelConfigInput | object,
  /** `appKey` of config/app.ts, as in a v6 app */
  appKey?: unknown
) {
  // withCoreConfig first: merge() replaces whole sections, so `app` set here wins
  const ignitor = new IgnitorFactory()
    .withCoreConfig()
    .merge({
      rcFileContents: {
        providers: [
          () => import('@adonisjs/limiter/limiter_provider'),
          () => import('../providers/sentinel_provider.js'),
        ],
      },
      config: {
        limiter: defineLimiterConfig({
          default: 'memory',
          stores: { memory: stores.memory({}) },
        }),
        ...(sentinelConfig ? { sentinel: sentinelConfig } : {}),
        ...(appKey !== undefined
          ? { app: { appUrl: 'http://localhost:3333', http: defineHttpConfig({}), appKey } }
          : {}),
      },
    })
    .withCoreProviders()
    .create(baseUrl)

  const app = ignitor.createApp('web')
  await app.init()
  await app.boot()
  return app
}

function hmac(key: string, account: string) {
  return createHmac('sha256', key).update(account).digest('hex').slice(0, 32)
}

/**
 * Sets APP_KEY for one test, as the env loader of an app does.
 */
function withAppKey(cleanup: (fn: () => void) => void, value: string | undefined) {
  const previous = process.env.APP_KEY
  if (value === undefined) delete process.env.APP_KEY
  else process.env.APP_KEY = value
  cleanup(() => {
    if (previous === undefined) delete process.env.APP_KEY
    else process.env.APP_KEY = previous
  })
}

test.group('Provider', () => {
  test('registers Sentinel, with the defaults when config/sentinel.ts is missing', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')

    assert.instanceOf(sentinel, Sentinel)
    assert.strictEqual(sentinel, await app.container.make(Sentinel))
    assert.equal(sentinel.config.login.maxAttemptsPerAccountAndIp, 5)
  })

  test('the app does not boot with the sandbox key in production', async ({
    assert,
    fs,
    cleanup,
  }) => {
    const nodeEnv = process.env.NODE_ENV
    process.env.NODE_ENV = 'production'
    cleanup(() => {
      process.env.NODE_ENV = nodeEnv
    })

    await assert.rejects(
      () =>
        createApp(fs.baseUrl, {
          fingerprint: { enabled: true, encryptionKey: DEFAULT_FINGERPRINT_KEY },
        }),
      /public sandbox key/
    )
  })

  test('challenges are signed with the APP_KEY, not with logging.hashKey', async ({
    assert,
    fs,
    cleanup,
  }) => {
    const config: SentinelConfigInput = {
      logging: { hashKey: 'a-key-for-the-logs' },
      fingerprint: { enabled: true, encryptionKey: 'key', challenge: { enabled: true } },
    }
    const signedWith = async (key: string, app: Awaited<ReturnType<typeof createApp>>) => {
      const sentinel = await app.container.make('sentinel')
      const { challenge } = sentinel.issueChallenge('203.0.113.7')
      return verifyChallenge(deriveChallengeKey(key), challenge, {
        ip: '203.0.113.7',
        maxAgeMs: 60_000,
      }).valid
    }

    withAppKey(cleanup, 'key-of-the-env')
    assert.isTrue(await signedWith('key-of-the-env', await createApp(fs.baseUrl, config)))
    const v6 = await createApp(fs.baseUrl, config, { release: () => 'key-of-config-app' })
    assert.isTrue(await signedWith('key-of-config-app', v6))
  })

  test('the app does not boot with challenges and no APP_KEY', async ({ assert, fs, cleanup }) => {
    withAppKey(cleanup, undefined)
    await assert.rejects(
      () =>
        createApp(fs.baseUrl, {
          logging: { hashKey: 'a-key-for-the-logs' },
          fingerprint: { enabled: true, encryptionKey: 'key', challenge: { enabled: true } },
        }),
      /needs the APP_KEY/
    )
  })

  test('sentinel:reset-limits --ip clears the challenge counter', async ({ assert, fs }) => {
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')
    const limiter = sentinel.limiter(sentinel.challengeLimits()!)
    const key = sentinel.limiterKey('fingerprint', 'block', 'challenge-ip', '203.0.113.7')
    await limiter.consume(key)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--ip', '203.0.113.7'])
    await command.exec()
    command.assertSucceeded()
    assert.equal(await limiter.remaining(key), 120)
  })

  test('sentinel:reset-limits unblocks an IP without touching other keys', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')
    const options = sentinel.loginLimits('ip')!
    const limiter = sentinel.limiter(options)

    const blocked = sentinel.limiterKey('login', 'block', 'ip', '203.0.113.7')
    const observed = sentinel.limiterKey('login', 'count', 'ip', '203.0.113.7')
    const ipv6 = sentinel.limiterKey('login', 'block', 'ip', sentinel.ipIdentity('2001:db8::1'))
    await limiter.consume(blocked)
    await limiter.consume(observed)
    await limiter.consume(ipv6)
    await limiter.consume('app:other-limit')

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--ip', '::ffff:203.0.113.7'])
    await command.exec()
    command.assertSucceeded()

    assert.equal(await limiter.remaining(blocked), options.requests)
    assert.equal(await limiter.remaining(observed), options.requests)
    assert.equal(await limiter.remaining('app:other-limit'), options.requests - 1)

    const v6 = await ace.create(SentinelResetLimits, ['--ip', '2001:db8::ffff'])
    await v6.exec()
    assert.equal(await limiter.remaining(ipv6), options.requests)
  })

  test('sentinel:reset-limits --account --ip also clears the account counter of that IP', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl, { login: { maxAttemptsPerAccount: 50 } })
    const sentinel = await app.container.make('sentinel')
    const perIp = sentinel.limiter(sentinel.loginLimits('accountAndIp')!)
    const overall = sentinel.limiter(sentinel.loginLimits('account')!)
    const ipKey = sentinel.limiterKey(
      'login',
      'block',
      'account-ip',
      sentinel.keyPart('jane@example.com'),
      '203.0.113.7'
    )
    const accountKey = sentinel.limiterKey(
      'login',
      'block',
      'account',
      sentinel.keyPart('jane@example.com')
    )
    await perIp.consume(ipKey)
    await overall.consume(accountKey)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, [
      '--account',
      ' Jane@example.com ',
      '--ip',
      '203.0.113.7',
    ])
    await command.exec()
    command.assertSucceeded()

    assert.equal(await perIp.remaining(ipKey), 5)
    assert.equal(await overall.remaining(accountKey), 50)
  })

  test('sentinel:reset-limits clears the accounts per IP counter and its markers', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl, { login: { maxAccountsPerIp: 5 } })
    const sentinel = await app.container.make('sentinel')
    const accounts = sentinel.limiter(sentinel.loginLimits('accountsPerIp')!)
    const markers = sentinel.limiter({
      requests: 1,
      duration: sentinel.config.login.windowDuration,
    })
    const accountsKey = sentinel.limiterKey('login', 'block', 'accounts-ip', '203.0.113.7')
    const markerKey = sentinel.limiterKey(
      'login',
      'block',
      'account-seen',
      '203.0.113.7',
      sentinel.keyPart('jane@example.com')
    )
    await accounts.consume(accountsKey)
    await markers.consume(markerKey)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const byIp = await ace.create(SentinelResetLimits, ['--ip', '203.0.113.7'])
    await byIp.exec()
    byIp.assertSucceeded()
    byIp.assertLogMatches(/stays blocked: add --account/)
    assert.equal(await accounts.remaining(accountsKey), 5)
    assert.equal(await markers.remaining(markerKey), 0)

    const withAccount = await ace.create(SentinelResetLimits, [
      '--ip',
      '203.0.113.7',
      '--account',
      'jane@example.com',
    ])
    await withAccount.exec()
    withAccount.assertSucceeded()
    assert.equal(await markers.remaining(markerKey), 1)
  })

  test('sentinel:reset-limits --account alone fails when accounts are only counted per IP', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')
    const perIp = sentinel.limiter(sentinel.loginLimits('accountAndIp')!)
    const key = sentinel.limiterKey(
      'login',
      'block',
      'account-ip',
      sentinel.keyPart('jane@example.com'),
      '203.0.113.7'
    )
    await perIp.consume(key)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--account', 'jane@example.com'])
    await command.exec()

    command.assertFailed()
    command.assertLogMatches(/pass the IP too/)
    assert.equal(await perIp.remaining(key), 4)
  })

  test('sentinel:reset-limits --account alone clears the overall account counter', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl, { login: { maxAttemptsPerAccount: 50 } })
    const sentinel = await app.container.make('sentinel')
    const overall = sentinel.limiter(sentinel.loginLimits('account')!)
    const key = sentinel.limiterKey(
      'login',
      'block',
      'account',
      sentinel.keyPart('jane@example.com')
    )
    await overall.consume(key)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--account', 'jane@example.com'])
    await command.exec()

    command.assertSucceeded()
    command.assertLogMatches(/1 Sentinel counter\(s\) cleared/)
    assert.equal(await overall.remaining(key), 50)
  })

  test('sentinel:reset-limits --fsid clears the device counters of login and signup', async ({
    assert,
    fs,
  }) => {
    const app = await createApp(fs.baseUrl, {
      login: { maxAttemptsPerDevice: 20 },
      signup: { maxSignupsPerDevice: 3 },
    })
    const sentinel = await app.container.make('sentinel')
    const login = sentinel.limiter(sentinel.loginLimits('device')!)
    const signup = sentinel.limiter(sentinel.signupLimits('device')!)
    const loginKey = sentinel.limiterKey('login', 'block', 'device', sentinel.keyPart('fsid-123'))
    const signupKey = sentinel.limiterKey('signup', 'count', 'device', sentinel.keyPart('fsid-123'))
    await login.consume(loginKey)
    await signup.consume(signupKey)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--fsid', 'fsid-123'])
    await command.exec()

    command.assertSucceeded()
    assert.equal(await login.remaining(loginKey), 20)
    assert.equal(await signup.remaining(signupKey), 3)
  })

  test('sentinel:reset-limits warns instead of announcing a success', async ({ fs }) => {
    const app = await createApp(fs.baseUrl)
    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')

    const command = await ace.create(SentinelResetLimits, ['--ip', '198.51.100.1'])
    await command.exec()

    command.assertLogMatches(/memory store lives in the process of the server/)
    command.assertLogMatches(/No Sentinel counter found for 198\.51\.100\.1/)
  })

  test('sentinel:reset-limits requires an IP, an account or a device', async ({ fs }) => {
    const app = await createApp(fs.baseUrl)
    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')

    const command = await ace.create(SentinelResetLimits, [])
    await command.exec()
    command.assertFailed()
  })

  test('hashes the accounts with APP_KEY in a v7 app (no app.appKey)', async ({
    assert,
    fs,
    cleanup,
  }) => {
    withAppKey(cleanup, 'v7-app-key-from-the-env-file')
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')

    assert.equal(
      sentinel.logAccount(' Jane@Example.com '),
      hmac('v7-app-key-from-the-env-file', 'jane@example.com')
    )
  })

  test('uses the appKey of config/app.ts in a v6 app', async ({ assert, fs, cleanup }) => {
    withAppKey(cleanup, undefined)
    const appKey = { release: () => 'v6-secret-app-key' }
    const app = await createApp(fs.baseUrl, undefined, appKey)
    const sentinel = await app.container.make('sentinel')

    assert.equal(
      sentinel.logAccount('jane@example.com'),
      hmac('v6-secret-app-key', 'jane@example.com')
    )
  })

  test('logging.hashKey wins over app.appKey and APP_KEY', async ({ assert, fs, cleanup }) => {
    withAppKey(cleanup, 'env-key')
    const app = await createApp(
      fs.baseUrl,
      { logging: { hashKey: 'dedicated-log-key' } },
      'app-key'
    )
    const sentinel = await app.container.make('sentinel')

    assert.equal(
      sentinel.logAccount('jane@example.com'),
      hmac('dedicated-log-key', 'jane@example.com')
    )
  })

  test('resolves config/sentinel.ts as a config provider and reload() re-reads it', async ({
    assert,
    fs,
  }) => {
    let current: SentinelConfigInput = { mode: 'count' }
    const app = await createApp(
      fs.baseUrl,
      configProvider.create(async () => current)
    )
    const sentinel = await app.container.make(Sentinel)
    assert.equal(sentinel.config.mode, 'count')

    current = { mode: 'block' }
    const next = await sentinel.reload()

    assert.equal(next.mode, 'block')
    assert.equal(sentinel.config.mode, 'block')
    // The same instance: the limiter and logger are not rebuilt
    assert.strictEqual(await app.container.make(Sentinel), sentinel)
  })

  test('reload keeps the previous config when the new one is invalid', async ({ assert }) => {
    const sentinel = new Sentinel(
      defineConfig({ mode: 'count' }),
      { use: () => ({}) as never },
      silentLogger
    )
    assert.equal(sentinel.config.mode, 'count')

    await assert.rejects(
      () => sentinel.reload({ mode: 'block', login: { windowDuration: 'invalid' } }),
      /invalid duration/
    )
    assert.equal(sentinel.config.mode, 'count')
  })

  test('reload without a config needs the config source', async ({ assert }) => {
    const sentinel = new Sentinel(defineConfig({}), { use: () => ({}) as never }, silentLogger)
    await assert.rejects(() => sentinel.reload(), /config\/sentinel\.ts as a config provider/)
  })

  test('reload re-runs the production check and keeps the previous config', async ({
    assert,
    fs,
    cleanup,
  }) => {
    const nodeEnv = process.env.NODE_ENV
    process.env.NODE_ENV = 'production'
    cleanup(() => {
      process.env.NODE_ENV = nodeEnv
    })

    let current: SentinelConfigInput = { mode: 'count' }
    const app = await createApp(
      fs.baseUrl,
      configProvider.create(async () => current)
    )
    const sentinel = await app.container.make(Sentinel)

    current = {
      mode: 'block',
      fingerprint: { enabled: true, encryptionKey: DEFAULT_FINGERPRINT_KEY },
    }
    await assert.rejects(() => sentinel.reload(), /public sandbox key/)
    assert.equal(sentinel.config.mode, 'count')
    // An explicit config goes through the same production check.
    await assert.rejects(
      () =>
        sentinel.reload({
          mode: 'block',
          fingerprint: { enabled: true, encryptionKey: DEFAULT_FINGERPRINT_KEY },
        }),
      /public sandbox key/
    )
    assert.equal(sentinel.config.mode, 'count')
  })

  test('reload recomputes the log key from logging.hashKey', async ({ assert, fs }) => {
    let current: SentinelConfigInput = { logging: { hashKey: 'key-a' } }
    const app = await createApp(
      fs.baseUrl,
      configProvider.create(async () => current)
    )
    const sentinel = await app.container.make(Sentinel)
    const before = sentinel.logAccount('jane@example.com')

    current = { logging: { hashKey: 'key-b' } }
    await sentinel.reload()

    assert.notEqual(sentinel.logAccount('jane@example.com'), before)
  })

  test('reload rebuilds the leaked password checker with the new options', async ({ assert }) => {
    const sentinel = new Sentinel(defineConfig({}), { use: () => ({}) as never }, silentLogger)
    const before = sentinel.leakedPasswords
    assert.isNull(await before.count('hunter2'))

    await sentinel.reload({ leakedPasswords: { enabled: true, blockFrom: 3 } })

    assert.notStrictEqual(sentinel.leakedPasswords, before)
    const options = (sentinel.leakedPasswords as any).config
    assert.isTrue(options.enabled)
    assert.equal(options.blockFrom, 3)
  })

  test('the config can only change through reload', async ({ assert }) => {
    const sentinel = new Sentinel(
      defineConfig({ mode: 'count' }),
      { use: () => ({}) as never },
      silentLogger
    )
    assert.throws(() => {
      ;(sentinel as any).config = defineConfig({ mode: 'block' })
    }, TypeError)
    assert.equal(sentinel.config.mode, 'count')
  })

  test('concurrent reloads apply in call order', async ({ assert }) => {
    const answers: Array<(input: SentinelConfigInput) => void> = []
    const sentinel = new Sentinel(
      defineConfig({ mode: 'count' }),
      { use: () => ({}) as never },
      silentLogger,
      undefined,
      { source: () => new Promise<SentinelConfigInput>((resolve) => answers.push(resolve)) }
    )
    const tick = () => new Promise((resolve) => setImmediate(resolve))

    const first = sentinel.reload()
    const second = sentinel.reload()
    await tick()
    // Only the first call has asked the source: the second waits for it
    assert.lengthOf(answers, 1)
    answers.shift()!({ mode: 'block' })
    const applied = await first
    assert.equal(applied.mode, 'block')
    await tick()
    answers.shift()!({ mode: 'count' })
    await second

    assert.equal(sentinel.config.mode, 'count')
  })

  test('a failed reload does not stop the next one', async ({ assert }) => {
    const sentinel = new Sentinel(defineConfig({}), { use: () => ({}) as never }, silentLogger)
    await assert.rejects(() => sentinel.reload({ login: { windowDuration: 'invalid' } }))
    await sentinel.reload({ mode: 'block' })
    assert.equal(sentinel.config.mode, 'block')
  })

  test('a failed reload is logged, even when nobody catches it', async ({ assert }) => {
    const warnings: any[] = []
    const logger = { warn: (fields: any) => warnings.push(fields) }
    const sentinel = new Sentinel(
      defineConfig({}),
      { use: () => ({}) as never },
      logger as never,
      undefined,
      { source: () => Promise.reject(new Error('config server down')) }
    )
    await assert.rejects(() => sentinel.reload(), /config server down/)
    await new Promise((resolve) => setImmediate(resolve))

    assert.lengthOf(warnings, 1)
    assert.equal(warnings[0].sentinel.event, 'reload_failed')
  })

  test('the log of a failed reload never holds the error of the source', async ({ assert }) => {
    const lines: unknown[][] = []
    const logger = { warn: (...line: unknown[]) => lines.push(line) }
    const failure = Object.assign(new Error('GET https://config.test?token=s3cret failed'), {
      code: 'ECONNREFUSED',
      config: { headers: { authorization: 'Bearer s3cret' } },
    })
    const sentinel = new Sentinel(
      defineConfig({}),
      { use: () => ({}) as never },
      logger as never,
      undefined,
      { source: () => Promise.reject(failure) }
    )
    // The caller gets the error whole
    assert.strictEqual(await sentinel.reload().catch((error) => error), failure)
    await assert.rejects(() => sentinel.reload({ mode: 'Block' as any }))
    await new Promise((resolve) => setImmediate(resolve))

    assert.deepEqual(
      lines.map(([fields]) => fields),
      [
        { sentinel: { event: 'reload_failed', reason: 'ECONNREFUSED' } },
        {
          sentinel: {
            event: 'reload_failed',
            reason: `mode must be 'block' or 'count', not "Block" (string)`,
          },
        },
      ]
    )
    assert.notInclude(lines.flat().map(String).join(), 's3cret')
  })

  test('a reload from block to count is logged', async ({ assert }) => {
    const warnings: any[] = []
    const logger = { warn: (fields: any) => warnings.push(fields.sentinel) }
    const sentinel = new Sentinel(
      defineConfig({
        mode: 'block',
        signup: { mode: 'count' },
        fingerprint: { enabled: true, encryptionKey: 'key' },
      }),
      { use: () => ({}) as never },
      logger as never
    )
    const fingerprint = { enabled: true, encryptionKey: 'key' }
    await sentinel.reload({ mode: 'block', signup: { mode: 'count' }, fingerprint })
    assert.lengthOf(warnings, 0)

    await sentinel.reload({ mode: undefined, login: { mode: 'block' } })
    assert.deepEqual(warnings, [{ event: 'reload_relaxed', rules: ['fingerprint', 'beacon'] }])
  })

  test('a config provider that returns nothing is refused, not replaced by the defaults', async ({
    assert,
    fs,
  }) => {
    let config: SentinelConfigInput | undefined = { mode: 'block' }
    const app = await createApp(
      fs.baseUrl,
      configProvider.create(async () => config as any)
    )
    const sentinel = await app.container.make('sentinel')
    config = undefined
    await assert.rejects(() => sentinel.reload(), /returned no config/)
    assert.equal(sentinel.config.mode, 'block')
  })

  test('sentinel:reset-limits refuses an invalid IP', async ({ assert, fs }) => {
    const app = await createApp(fs.baseUrl)
    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--ip', 'jane@example.com'])
    await command.exec()
    command.assertFailed()
    command.assertLogMatches(/is not an IP address/)
    assert.equal(command.exitCode, 1)
  })

  test('a source that never answers does not block the next reloads', async ({ assert }) => {
    const sentinel = new Sentinel(
      defineConfig({}),
      { use: () => ({}) as never },
      silentLogger,
      undefined,
      { source: () => new Promise<never>(() => {}), reloadTimeoutMs: 20 }
    )
    const stuck = assert.rejects(() => sentinel.reload(), /did not answer within 20 ms/)
    await sentinel.reload({ mode: 'block' })
    await stuck
    assert.equal(sentinel.config.mode, 'block')
  })

  test('an unknown limiter store is refused, at boot and on reload', async ({ assert, fs }) => {
    await assert.rejects(
      () => createApp(fs.baseUrl, { limiterStore: 'nope' }),
      /limiterStore "nope" is not a store/
    )

    const app = await createApp(fs.baseUrl, { limiterStore: 'memory' })
    const sentinel = await app.container.make(Sentinel)
    await assert.rejects(() => sentinel.reload({ limiterStore: 'nope' }), /is not a store/)
    assert.equal(sentinel.config.limiterStore, 'memory')
  })

  test('reload() with a plain config file applies the file again', async ({ assert, fs }) => {
    const app = await createApp(fs.baseUrl, { mode: 'count' })
    const sentinel = await app.container.make(Sentinel)
    await sentinel.reload({ mode: 'block' })
    await sentinel.reload()
    assert.equal(sentinel.config.mode, 'count')
  })

  test('the leaked passwords warning stays once a minute across reloads', async ({ assert }) => {
    const warnings: any[] = []
    const logger = { warn: (fields: any) => warnings.push(fields) }
    const config: SentinelConfigInput = {
      leakedPasswords: { enabled: true, check: () => Promise.reject(new Error('down')) },
    }
    const sentinel = new Sentinel(
      defineConfig(config),
      { use: () => ({}) as never },
      logger as never
    )
    await sentinel.leakedPasswords.isLeaked('hunter2')
    await sentinel.reload(config)
    await sentinel.leakedPasswords.isLeaked('hunter2')
    assert.lengthOf(warnings, 1)
  })

  test('sentinel:reset-limits --ip clears the failed signups', async ({ assert, fs }) => {
    const app = await createApp(fs.baseUrl)
    const sentinel = await app.container.make('sentinel')
    const failed = sentinel.limiter(sentinel.signupLimits('failedIp')!)
    const key = sentinel.limiterKey('signup', 'block', 'failed-ip', '203.0.113.7')
    await failed.consume(key)

    const ace = await app.container.make('ace')
    ace.ui.switchMode('raw')
    const command = await ace.create(SentinelResetLimits, ['--ip', '203.0.113.7'])
    await command.exec()
    command.assertSucceeded()
    assert.equal(await failed.remaining(key), 30)
  })
})
