import { test } from '@japa/runner'
import { LoggerFactory } from '@adonisjs/core/factories/logger'
import { Limiter, stores } from '@adonisjs/limiter'
import type { LimiterConsumptionOptions } from '@adonisjs/limiter/types'
import { defineConfig } from '../src/define_config.js'
import { E_TOO_MANY_ATTEMPTS } from '../src/errors.js'
import { Sentinel } from '../src/sentinel.js'
import type { SentinelConfigInput } from '../src/types.js'
import { createContext, protect, run } from './helpers.js'

/**
 * A "redis" store that can go down: a memory store underneath, whose
 * operations throw a connection error while `down` is true.
 */
function flakyStore() {
  const state = { down: false, calls: 0 }
  const factory = stores.memory({})
  const cache = new Map<string, any>()
  const manager = {
    use(options: LimiterConsumptionOptions) {
      // One store per config, like the cache of LimiterManager
      const id = JSON.stringify(options)
      if (!cache.has(id)) cache.set(id, factory(options))
      const store = cache.get(id)
      return new Limiter(
        new Proxy(store, {
          get(target, property) {
            if (property === 'name') return 'redis'
            const value = Reflect.get(target, property)
            if (typeof value !== 'function') return value
            return (...args: unknown[]) => {
              state.calls++
              if (state.down)
                return Promise.reject(new Error('connect ECONNREFUSED 127.0.0.1:6379'))
              return value.apply(target, args)
            }
          },
        })
      )
    },
  }
  return { state, manager }
}

function setup(config: SentinelConfigInput = {}) {
  const { state, manager } = flakyStore()
  const logger = new LoggerFactory().merge({ enabled: false }).create()
  const warnings: string[] = []
  logger.warn = ((_fields: unknown, message: string) => {
    warnings.push(message)
  }) as any
  const sentinel = new Sentinel(
    defineConfig({ mode: 'block', login: { maxAttemptsPerIp: 3 }, ...config }),
    manager as any,
    logger
  )
  return { sentinel, state, warnings }
}

function login(sentinel: Sentinel, status = 400) {
  const ctx = createContext({ body: { email: 'jane@example.com', password: 'x' } })
  return run(protect(sentinel, 'login'), ctx, (c) => c.response.status(status))
}

test.group('Store failure', () => {
  test('the store down: still rate limited, in memory, with one warning', async ({ assert }) => {
    const { sentinel, state, warnings } = setup()
    state.down = true

    for (let i = 0; i < 3; i++) {
      assert.isTrue(await login(sentinel))
    }
    const error = await login(sentinel).catch((e) => e)

    assert.instanceOf(error, E_TOO_MANY_ATTEMPTS, 'a 429, not a 500 nor a free pass')
    assert.lengthOf(warnings, 1, 'one warning per minute, not one per request')
    assert.match(warnings[0], /counting in memory/)
  })

  test('a successful login gives its points back during an outage', async ({ assert }) => {
    const { sentinel, state } = setup()
    state.down = true

    for (let i = 0; i < 5; i++) {
      assert.isTrue(await login(sentinel, 200))
    }
  })

  test('moves back to the store as soon as it answers', async ({ assert }) => {
    const { sentinel, state } = setup()
    state.down = true
    await login(sentinel)

    state.down = false
    const before = state.calls
    await login(sentinel)
    assert.isAbove(state.calls, before)

    // The memory budget is gone with the outage, the store starts its own
    for (let i = 0; i < 2; i++) {
      assert.isTrue(await login(sentinel))
    }
    assert.instanceOf(await login(sentinel).catch((e) => e), E_TOO_MANY_ATTEMPTS)
  })

  test('a rejection of the store is not retried in memory', async ({ assert }) => {
    const { sentinel, warnings } = setup()
    for (let i = 0; i < 3; i++) {
      await login(sentinel)
    }
    assert.instanceOf(await login(sentinel).catch((e) => e), E_TOO_MANY_ATTEMPTS)
    assert.lengthOf(warnings, 0)
  })

  test('a failure after the response is logged, not thrown', async ({ assert }) => {
    const { sentinel, warnings } = setup()
    await sentinel.afterResponse(() => Promise.reject(new Error('both stores failed')))
    assert.lengthOf(warnings, 1)
  })

  test('reset-limits asks the store itself, without the memory fallback', async ({ assert }) => {
    const { sentinel, state } = setup()
    state.down = true
    const options = sentinel.loginLimits('ip')!

    await assert.rejects(() => sentinel.limiter(options, false).delete('k'), /ECONNREFUSED/)
    assert.isFalse(await sentinel.limiter(options).delete('k'))
  })
})

test('the warning of a failing store does not hold the keys', ({ assert }) => {
  const { sentinel } = setup()
  const lines: any[] = []
  ;(sentinel as any).logger = { warn: (...line: any[]) => lines.push(line) }
  sentinel.warnStoreFailure(
    Object.assign(
      new Error("select * from `rate_limits` where `key` = 'sentinel:block:login:ip:203.0.113.7'"),
      { code: 'SQLITE_ERROR', command: { args: ['sentinel:block:login:ip:203.0.113.7'] } }
    )
  )
  assert.equal(lines[0][0].sentinel.reason, 'SQLITE_ERROR')
  assert.include(lines[0][0].sentinel.detail, 'rate_limits')
  assert.notInclude(JSON.stringify(lines), '203.0.113.7')
})
