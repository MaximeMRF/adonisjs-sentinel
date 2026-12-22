import { test } from '@japa/runner'
import type { FileSystem } from '@japa/file-system'
import { AppFactory } from '@adonisjs/core/factories/app'
import ConfigureCommand from '@adonisjs/core/commands/configure'
import { configure } from '../configure.js'

const KERNEL = `import router from '@adonisjs/core/services/router'
import server from '@adonisjs/core/services/server'

server.use([])
router.use([])

export const middleware = router.named({
  auth: () => import('#middleware/auth_middleware'),
})
`

const ENV = `import { Env } from '@adonisjs/core/env'

export default await Env.create(new URL('../', import.meta.url), {
  NODE_ENV: Env.schema.enum(['development', 'production', 'test'] as const),
})
`

async function runConfigure(fs: FileSystem, options: { limiter?: boolean; env?: string } = {}) {
  await fs.create('tsconfig.json', JSON.stringify({ compilerOptions: { module: 'NodeNext' } }))
  await fs.create('start/kernel.ts', KERNEL)
  await fs.create('start/env.ts', ENV)
  await fs.create('.env', options.env ?? '')
  if (options.limiter !== false) {
    await fs.create('config/limiter.ts', 'export default {}')
  }

  const app = new AppFactory().create(fs.baseUrl, () => {})
  await app.init()
  // Created after init: the app would import it
  await fs.create(
    'adonisrc.ts',
    `import { defineConfig } from '@adonisjs/core/app'\n\nexport default defineConfig({})\n`
  )

  const messages: string[] = []
  const logger = {
    action: () => ({ succeeded: () => {}, skipped: () => {}, failed: () => {} }),
    info: (message: string) => messages.push(message),
    log: (message: string) => messages.push(message),
    error: (message: string) => messages.push(message),
    warning: (message: string) => messages.push(message),
    success: (message: string) => messages.push(message),
  }

  const command = new ConfigureCommand(
    app as any,
    {} as any,
    { flags: {}, _: [], args: [], unknownFlags: [] } as any,
    { logger } as any,
    {} as any
  )

  await configure(command)
  return { command, messages }
}

test.group('Configure hook', () => {
  test('publishes the config and registers the provider, commands and middleware', async ({
    assert,
    fs,
  }) => {
    const { command } = await runConfigure(fs)
    assert.notEqual(command.exitCode, 1)

    const config = await fs.contents('config/sentinel.ts')
    assert.include(config, "import { defineConfig } from '@maximemrf/adonisjs-sentinel'")
    assert.include(config, "mode: env.get('SENTINEL_MODE', 'count')")

    const rcFile = await fs.contents('adonisrc.ts')
    assert.include(rcFile, "() => import('@maximemrf/adonisjs-sentinel/sentinel_provider')")
    assert.include(rcFile, "() => import('@maximemrf/adonisjs-sentinel/commands')")

    const kernel = await fs.contents('start/kernel.ts')
    assert.include(
      kernel,
      "sentinel: () => import('@maximemrf/adonisjs-sentinel/sentinel_middleware')"
    )
    assert.include(kernel, "auth: () => import('#middleware/auth_middleware')")

    const env = await fs.contents('start/env.ts')
    assert.include(env, "SENTINEL_MODE: Env.schema.enum.optional(['block', 'count'] as const)")
    assert.include(env, 'SENTINEL_FINGERPRINT_KEY: Env.schema.string.optional()')
    assert.include(await fs.contents('.env'), 'SENTINEL_MODE=count')
  })
    // Loads the TypeScript codemods: 1 s or more on a CI runner, 2 s is the default
    .timeout(15_000)

  test('keeps the SENTINEL_MODE of an app already configured', async ({ assert, fs }) => {
    await runConfigure(fs, { env: 'SENTINEL_MODE=block\n' })
    assert.equal(await fs.contents('.env'), 'SENTINEL_MODE=block\n')
  }).timeout(15_000)

  test('stops when @adonisjs/limiter is not configured', async ({ assert, fs }) => {
    const { command, messages } = await runConfigure(fs, { limiter: false })

    assert.equal(command.exitCode, 1)
    assert.isFalse(await fs.exists('config/sentinel.ts'))
    assert.match(messages[0], /node ace add @adonisjs\/limiter/)
  })
})
