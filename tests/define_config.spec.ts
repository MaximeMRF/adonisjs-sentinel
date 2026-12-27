import { test } from '@japa/runner'
import {
  DEFAULT_FINGERPRINT_KEY,
  assertProductionReady,
  defineConfig,
} from '../src/define_config.js'

test.group('defineConfig', () => {
  test('works without any option, browser fingerprint off', ({ assert }) => {
    const config = defineConfig()

    assert.equal(config.mode, 'count')
    assert.isFalse(config.fingerprint.enabled)
    assert.isTrue(config.signup.blockDisposableEmails)
    assert.equal(config.login.accountField, 'email')
    assert.equal(config.login.maxAttemptsPerAccountAndIp, 5)
    assert.isFalse(config.login.maxAttemptsPerAccount)
    assert.isFalse(config.login.maxAccountsPerIp)
    assert.isTrue(config.login.rateLimit)
    assert.equal(config.signup.blockDuration, '1 hour')
    assert.deepEqual(config.weights, {
      failedBrowserCheck: 1,
      automatedBrowser: 5,
      disposableEmail: 3,
    })
  })

  test('refuses an unknown mode, global or per rule', ({ assert }) => {
    assert.throws(() => defineConfig({ mode: 'Block' as any }), /mode must be 'block' or 'count'/)
    for (const rule of ['login', 'signup', 'fingerprint', 'beacon', 'leakedPasswords'] as const) {
      assert.throws(() => defineConfig({ [rule]: { mode: 'on' } }), new RegExp(`${rule}\\.mode`))
    }
  })

  test('refuses a limit that is not an integer of 1 or more, or false', ({ assert }) => {
    for (const limit of [0, -1, 1.5, Number.NaN, 'five', true]) {
      assert.throws(
        () => defineConfig({ login: { maxAccountsPerIp: limit as any } }),
        /login\.maxAccountsPerIp must be an integer/
      )
    }
    assert.throws(() => defineConfig({ beacon: { maxPerIp: 0 } }), /beacon\.maxPerIp/)
    assert.isFalse(defineConfig({ login: { maxAttemptsPerIp: false } }).login.maxAttemptsPerIp)
  })

  test('refuses an unknown option and lists the known ones', ({ assert }) => {
    const config = { login: { maxAttempsPerIp: 3 } } as any
    assert.throws(
      () => defineConfig(config),
      /unknown option login\.maxAttempsPerIp\. Known options: .*maxAttemptsPerIp/
    )
    assert.throws(() => defineConfig({ signUp: {} } as any), /unknown option signUp/)
  })

  test('accepts every documented option, and its own result', ({ assert }) => {
    const config = defineConfig({
      mode: 'block',
      limiterStore: 'redis',
      skip: () => false,
      login: { mode: 'count', isSuccessful: () => true },
      signup: { mode: 'count', isSuccessful: () => true },
      fingerprint: { mode: 'count', challenge: { enabled: true, mode: 'block' } },
      beacon: { mode: 'count' },
      leakedPasswords: { mode: 'count', check: () => 0 },
      logging: { hashKey: 'key' },
      weights: { custom: () => 1 },
    })
    assert.deepEqual(defineConfig(config), config)
  })

  test('refuses durations the memory store cannot count', ({ assert }) => {
    const options = [
      ['login', 'windowDuration'],
      ['login', 'blockDuration'],
      ['signup', 'windowDuration'],
      ['signup', 'deviceWindowDuration'],
      ['signup', 'blockDuration'],
      ['fingerprint', 'windowDuration'],
      ['fingerprint', 'blockDuration'],
      ['beacon', 'windowDuration'],
      ['beacon', 'blockDuration'],
    ]
    for (const [section, option] of options) {
      const config = (value: string | number) => ({ [section]: { [option]: value } })
      for (const value of ['30 days', 2_147_484]) {
        assert.throws(
          () => defineConfig(config(value)),
          new RegExp(`${section}\\.${option}: .* is too long`)
        )
      }
      defineConfig(config('24 days'))
      defineConfig(config(2_147_483))
    }
  })

  test('refuses fewer challenges than tokens, once challenges are on', ({ assert }) => {
    const config = (enabled: boolean, maxPerIp?: number | false) => ({
      fingerprint: {
        enabled: true,
        encryptionKey: 'key',
        maxTokensPerIp: 500,
        challenge: { enabled, maxPerIp },
      },
    })
    assert.throws(
      () => defineConfig(config(true)),
      /challenge\.maxPerIp \(120\) must not be below fingerprint\.maxTokensPerIp \(500\)/
    )
    defineConfig(config(true, 500))
    defineConfig(config(true, false))
    // An app of 0.2 with its own limit still boots
    defineConfig(config(false))
  })

  test('an undefined option gets its default', ({ assert }) => {
    const config = defineConfig({
      mode: undefined,
      login: { rateLimit: undefined, accountField: undefined, maxAttemptsPerIp: undefined },
      fingerprint: { challenge: { maxAgeMs: undefined } },
    })
    assert.deepEqual(config, defineConfig())
  })

  test('refuses values that would turn a check off without a word', ({ assert }) => {
    const wrong: [any, RegExp][] = [
      [{ mode: null }, /mode must be/],
      [{ login: { rateLimit: null } }, /login\.rateLimit must be true or false/],
      [{ fingerprint: { enabled: 'false' } }, /fingerprint\.enabled/],
      [{ login: { accountField: '' } }, /login\.accountField/],
      [{ signup: { emailField: null } }, /signup\.emailField/],
      [{ fingerprint: { maxAgeMs: Number.NaN } }, /fingerprint\.maxAgeMs/],
      [{ fingerprint: { challenge: true } }, /fingerprint\.challenge must be an object/],
      [{ fingerprint: { challenge: null } }, /fingerprint\.challenge must be an object/],
      [
        { fingerprint: { challenge: { enable: true } } },
        /unknown option fingerprint\.challenge\.enable\b/,
      ],
      [
        { fingerprint: { challenge: { enabled: 'yes' } } },
        /challenge\.enabled must be true or false/,
      ],
      [{ fingerprint: { challenge: { mode: 'Block' } } }, /challenge\.mode must be/],
      [{ fingerprint: { challenge: { maxAgeMs: 120 } } }, /challenge\.maxAgeMs .* from 1000/],
      [{ fingerprint: { challenge: { maxAgeMs: 2_147_478_001 } } }, /to 2147478000 \(24\.8 days\)/],
      [{ fingerprint: { maxAgeMs: 2_147_483_001, clockSkewMs: 0 } }, /must not exceed 2147483000/],
      // The skew counts twice
      [{ fingerprint: { maxAgeMs: 0, clockSkewMs: 1_073_741_501 } }, /2 x fingerprint\.clockSkew/],
      [{ fingerprint: { challenge: { maxPerIp: 0 } } }, /challenge\.maxPerIp must be an integer/],
      [{ skip: true }, /skip must be a function/],
      [{ login: { maxAttemptsPerIp: '20' } }, /maxAttemptsPerIp .* not "20" \(string\)/],
      [{ leakedPasswords: true }, /leakedPasswords must be an object/],
      [{ login: null }, /login must be an object/],
      [[], /the config must be an object/],
      [{ fingerprint: { ignoreRules: null } }, /ignoreRules must be a list/],
      [{ fingerprint: { ignoreRules: ['hasCPD'] } }, /not "hasCPD".*Known rules: .*hasCDP/],
      [{ fingerprint: { encryptionKey: 12345 } }, /encryptionKey must be a string/],
      [{ logging: { account: 'none' } }, /logging\.account must be/],
      [{ login: { isSuccessful: 'x' } }, /login\.isSuccessful must be a function/],
    ]
    for (const [config, message] of wrong) {
      assert.throws(() => defineConfig(config), message)
    }
  })

  test('merges partial sections with the defaults', ({ assert }) => {
    const config = defineConfig({ login: { maxAttemptsPerIp: 80 } })

    assert.equal(config.login.maxAttemptsPerIp, 80)
    assert.equal(config.login.maxAttemptsPerAccountAndIp, 5)
    assert.equal(config.login.windowDuration, '15 mins')
  })

  test('does not share sections between configs', ({ assert }) => {
    defineConfig().login.maxAttemptsPerIp = 1
    defineConfig().fingerprint.challenge.enabled = true
    assert.isFalse(defineConfig().fingerprint.challenge.enabled)
    assert.equal(defineConfig().login.maxAttemptsPerIp, 50)
  })

  test('weights are integers of 1 or more', ({ assert }) => {
    assert.equal(defineConfig({ weights: { automatedBrowser: 2 } }).weights.automatedBrowser, 2)
    assert.throws(() => defineConfig({ weights: { automatedBrowser: 0 } }), /integer of 1 or more/)
    assert.throws(
      () => defineConfig({ weights: { failedBrowserCheck: 1.5 } }),
      /weights.failedBrowserCheck/
    )
  })

  test('weights.custom is a function', ({ assert }) => {
    const custom = () => 2
    assert.equal(defineConfig({ weights: { custom } }).weights.custom, custom)
    assert.throws(() => defineConfig({ weights: { custom: 2 as any } }), /weights\.custom/)
  })

  test('durations are parsed at boot, not on the first request', ({ assert }) => {
    const config = defineConfig({
      login: { windowDuration: '1h', blockDuration: 90 },
      signup: { deviceWindowDuration: '2 days' },
    })
    assert.equal(config.login.windowDuration, '1h')
    assert.equal(config.login.blockDuration, 90)

    assert.throws(
      () => defineConfig({ signup: { blockDuration: '30 minz' } }),
      /signup\.blockDuration: invalid duration "30 minz"/
    )
    assert.throws(
      () => defineConfig({ signup: { deviceWindowDuration: '1 jour' } }),
      /signup\.deviceWindowDuration/
    )
    assert.throws(() => defineConfig({ login: { windowDuration: '' } }), /login\.windowDuration/)
    assert.throws(
      () => defineConfig({ fingerprint: { windowDuration: 'soon' } }),
      /fingerprint\.windowDuration/
    )
    assert.throws(() => defineConfig({ beacon: { blockDuration: -5 } }), /beacon\.blockDuration/)
  })

  test('requires a key when fingerprint is enabled', ({ assert }) => {
    assert.throws(
      () => defineConfig({ fingerprint: { enabled: true } }),
      /encryptionKey is required.+openssl rand -hex 32.+SENTINEL_FINGERPRINT_KEY/
    )
  })

  test('refuses the sandbox key in production', ({ assert }) => {
    const sandbox = defineConfig({
      fingerprint: { enabled: true, encryptionKey: DEFAULT_FINGERPRINT_KEY },
    })
    assert.throws(() => assertProductionReady(sandbox), /public sandbox key/)

    const own = defineConfig({ fingerprint: { enabled: true, encryptionKey: 'my-own-key' } })
    assert.doesNotThrow(() => assertProductionReady(own))

    const disabled = defineConfig({ fingerprint: { encryptionKey: DEFAULT_FINGERPRINT_KEY } })
    assert.doesNotThrow(() => assertProductionReady(disabled))
  })
})
