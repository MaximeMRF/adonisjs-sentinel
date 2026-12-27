import { configProvider } from '@adonisjs/core'
import type { ApplicationService } from '@adonisjs/core/types'
import { assertProductionReady, defineConfig } from '../src/define_config.js'
import { Sentinel } from '../src/sentinel.js'
import type { SentinelConfig, SentinelConfigInput } from '../src/types.js'

declare module '@adonisjs/core/types' {
  interface ContainerBindings {
    sentinel: Sentinel
  }
}

export default class SentinelProvider {
  constructor(protected app: ApplicationService) {}

  /**
   * Key of the app, which signs the challenges: the `appKey` of config/app.ts
   * (v6), else the `APP_KEY` env variable (v7, where the key moved to
   * config/encryption.ts).
   */
  protected appKey(): string | undefined {
    return this.firstKey([
      this.app.config.get<unknown>('app.appKey', undefined),
      process.env.APP_KEY,
    ])
  }

  /**
   * Key of the account hash of the logs: `logging.hashKey`, else the key of
   * the app.
   */
  protected logKey(config: SentinelConfig): string | undefined {
    return this.firstKey([config.logging.hashKey, this.appKey()])
  }

  /**
   * First key that is set. Secrets are released.
   */
  protected firstKey(candidates: unknown[]): string | undefined {
    for (const candidate of candidates) {
      const value =
        typeof (candidate as any)?.release === 'function'
          ? (candidate as { release(): unknown }).release()
          : candidate
      if (typeof value === 'string' && value.length > 0) {
        return value
      }
    }
    return undefined
  }

  /**
   * Config of `config/sentinel.ts`: a plain config, or a config provider
   * (`configProvider.create(async (app) => ...)`) for a config file that
   * reads from elsewhere (a config server, a database). The production
   * check runs here, both at boot and on `sentinel.reload()`.
   */
  protected async resolveConfig(raw: unknown): Promise<SentinelConfig> {
    const isProvider = (raw as { type?: unknown } | null)?.type === 'provider'
    const resolved = (isProvider ? await configProvider.resolve(this.app, raw as any) : raw) as
      SentinelConfigInput | null | undefined
    if (isProvider && (typeof resolved !== 'object' || resolved === null)) {
      // The defaults only observe: they must not replace a config in 'block'
      throw new Error('[Sentinel] the config provider of config/sentinel.ts returned no config')
    }
    const config = defineConfig(resolved ?? {})
    if (this.app.inProduction) {
      assertProductionReady(config)
    }
    return config
  }

  register() {
    this.app.container.singleton(Sentinel, async (resolver) => {
      const raw = this.app.config.get<unknown>('sentinel', defineConfig())
      const source = () => this.resolveConfig(raw)
      const config = await source()
      if (!this.app.container.hasBinding('limiter.manager')) {
        throw new Error(
          '[Sentinel] @adonisjs/limiter is not registered. Run "node ace add @adonisjs/limiter"'
        )
      }
      const limiter = await resolver.make('limiter.manager')
      const logger = await resolver.make('logger')
      const logKey = this.logKey(config)
      if (!logKey && config.logging.enabled && config.logging.account === 'hash') {
        logger.warn(
          '[Sentinel] no key to hash the accounts of the logs (logging.hashKey, app.appKey or APP_KEY): they are hashed with a plain SHA-256, which a list of emails can reverse'
        )
      }
      return new Sentinel(config, limiter, logger, logKey, {
        source,
        appKey: this.appKey(),
        logKey: (next) => this.logKey(next),
        validate: (next) => {
          if (this.app.inProduction) {
            assertProductionReady(next)
          }
        },
      })
    })
    this.app.container.alias('sentinel', Sentinel)
  }

  async boot() {
    // The production check runs while resolving the config (resolveConfig)
    const sentinel = await this.app.container.make(Sentinel)

    try {
      const { registerVineRule } = await import('../src/vine.js')
      registerVineRule(sentinel.disposableEmails)
    } catch (error) {
      // @vinejs/vine is an optional peer dependency
      if ((error as NodeJS.ErrnoException).code !== 'ERR_MODULE_NOT_FOUND') {
        throw error
      }
    }
  }
}
