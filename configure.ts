/*
|--------------------------------------------------------------------------
| Configure hook
|--------------------------------------------------------------------------
|
| Called by "node ace configure @maximemrf/adonisjs-sentinel" (and
| "node ace add"). Publishes config/sentinel.ts, registers the provider,
| the commands and the "sentinel" named middleware.
|
*/

import { existsSync } from 'node:fs'
import type ConfigureCommand from '@adonisjs/core/commands/configure'
import { stubsRoot } from './stubs/main.js'

const PACKAGE = '@maximemrf/adonisjs-sentinel'

export async function configure(command: ConfigureCommand) {
  if (!existsSync(command.app.configPath('limiter.ts'))) {
    command.logger.error(
      'Cannot find "config/limiter.ts". Run "node ace add @adonisjs/limiter" first, then run this command again'
    )
    command.exitCode = 1
    return
  }

  const codemods = await command.createCodemods()

  await codemods.makeUsingStub(stubsRoot, 'config/sentinel.stub', {})

  await codemods.updateRcFile((rcFile) => {
    rcFile.addProvider(`${PACKAGE}/sentinel_provider`)
    rcFile.addCommand(`${PACKAGE}/commands`)
  })

  await codemods.registerMiddleware('named', [
    { name: 'sentinel', path: `${PACKAGE}/sentinel_middleware` },
  ])

  await codemods.defineEnvVariables({ SENTINEL_MODE: 'count' })
  await codemods.defineEnvValidations({
    leadingComment: 'Variables for configuring @maximemrf/adonisjs-sentinel',
    variables: {
      SENTINEL_MODE: `Env.schema.enum.optional(['block', 'count'] as const)`,
      SENTINEL_FINGERPRINT_KEY: 'Env.schema.string.optional()',
    },
  })

  command.logger.info('Next steps:')
  command.logger.log(`  - Protect your routes:`)
  command.logger.log(`      router.post('/login', ...).use(middleware.sentinel('login'))`)
  command.logger.log(`      router.post('/signup', ...).use(middleware.sentinel('signup'))`)
  command.logger.log(
    `  - Sentinel starts in count mode: it only logs. Set SENTINEL_MODE=block once the COUNT lines show no false positives`
  )
  command.logger.log(
    `  - Keep SENTINEL_MODE=count in .env.test, or a test suite that logs in often gets blocked`
  )
}
