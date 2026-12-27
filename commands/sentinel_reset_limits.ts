import { isIP } from 'node:net'
import { BaseCommand, flags } from '@adonisjs/core/ace'
import type { CommandOptions } from '@adonisjs/core/types/ace'
import type { LimiterConsumptionOptions } from '@adonisjs/limiter/types'
import { normalizeAccount } from '../src/account.js'
import type { SentinelMode } from '../src/types.js'

const MODES: SentinelMode[] = ['block', 'count']

/**
 * Unblocks an IP address or an account by deleting its Sentinel counters,
 * in both modes. Only Sentinel keys are touched: `limiter.clear()` would
 * truncate the whole table or flush the whole Redis database.
 */
export default class SentinelResetLimits extends BaseCommand {
  static commandName = 'sentinel:reset-limits'
  static description = 'Clear the Sentinel rate limit counters of an IP address or an account'

  static options: CommandOptions = {
    startApp: true,
  }

  @flags.string({
    description: 'IP address to unblock (login, signup, beacon and browser tokens), IPv6 per /64',
  })
  declare ip?: string

  @flags.string({
    description: 'Account to unblock (login). With --ip, also its counter for that IP',
  })
  declare account?: string

  @flags.string({
    description: 'Device to unblock (login and signup), the fsid of the logs',
  })
  declare fsid?: string

  async run() {
    if (!this.ip && !this.account && !this.fsid) {
      this.logger.error('Pass --ip, --account and/or --fsid')
      this.exitCode = 1
      return
    }

    if (this.ip && !isIP(this.ip.trim())) {
      this.logger.error(`"${this.ip}" is not an IP address`)
      this.exitCode = 1
      return
    }

    const sentinel = await this.app.container.make('sentinel')

    // With the default config, an account is only counted per IP: alone,
    // --account would have nothing to delete and the 429 would stay
    if (this.account && !this.ip && !sentinel.loginLimits('account')) {
      this.logger.error(
        'Accounts are only counted per IP (login.maxAttemptsPerAccount is off): pass the IP too, --account <account> --ip <ip>'
      )
      this.exitCode = 1
      return
    }

    const counters: [LimiterConsumptionOptions | undefined, string][] = []
    const ip = this.ip ? sentinel.ipIdentity(this.ip) : undefined
    const account = normalizeAccount(this.account)
    const fsid = this.fsid?.trim()
    for (const mode of MODES) {
      if (ip) {
        counters.push([sentinel.loginLimits('ip'), sentinel.limiterKey('login', mode, 'ip', ip)])
        counters.push([
          sentinel.loginLimits('accountsPerIp'),
          sentinel.limiterKey('login', mode, 'accounts-ip', ip),
        ])
        counters.push([
          sentinel.loginLimits('accountsPerIp') && {
            requests: sentinel.loginLimits('accountsPerIp')!.requests,
            duration: 60,
          },
          sentinel.limiterKey('login', mode, 'accounts-slots', ip),
        ])
        counters.push([sentinel.signupLimits('ip'), sentinel.limiterKey('signup', mode, 'ip', ip)])
        counters.push([
          sentinel.signupLimits('failedIp'),
          sentinel.limiterKey('signup', mode, 'failed-ip', ip),
        ])
        counters.push([sentinel.beaconLimits(), sentinel.limiterKey('beacon', mode, 'ip', ip)])
        counters.push([sentinel.tokenLimits(), sentinel.limiterKey('fingerprint', mode, 'ip', ip)])
        counters.push([
          sentinel.challengeLimits(),
          sentinel.limiterKey('fingerprint', mode, 'challenge-ip', ip),
        ])
      }
      if (account) {
        counters.push([
          sentinel.loginLimits('account'),
          sentinel.limiterKey('login', mode, 'account', sentinel.keyPart(account)),
        ])
      }
      if (ip && account) {
        counters.push([
          sentinel.loginLimits('accountAndIp'),
          sentinel.limiterKey('login', mode, 'account-ip', sentinel.keyPart(account), ip),
        ])
        // Marker of an account already counted in maxAccountsPerIp
        counters.push([
          sentinel.loginLimits('accountsPerIp') && {
            requests: 1,
            duration: sentinel.config.login.windowDuration,
          },
          sentinel.limiterKey('login', mode, 'account-seen', ip, sentinel.keyPart(account)),
        ])
      }
      if (fsid) {
        counters.push([
          sentinel.loginLimits('device'),
          sentinel.limiterKey('login', mode, 'device', sentinel.keyPart(fsid)),
        ])
        counters.push([
          sentinel.signupLimits('device'),
          sentinel.limiterKey('signup', mode, 'device', sentinel.keyPart(fsid)),
        ])
      }
    }

    let deleted = 0
    let store: string | undefined
    for (const [options, key] of counters) {
      // Turned off counters have no key to delete
      if (options) {
        // No memory fallback: this process does not share the memory of the server
        const limiter = sentinel.limiter(options, false)
        store = limiter.name
        if (await limiter.delete(key)) {
          deleted++
        }
      }
    }

    const target = [this.ip, this.account, this.fsid].filter(Boolean).join(' and ')
    if (store === 'memory') {
      this.logger.warning(
        'The memory store lives in the process of the server: this command runs in another one and cannot clear it. Restart the server, or use the Redis or database store'
      )
    }
    if (this.ip && !account) {
      this.logger.info(
        'An account blocked from this IP stays blocked: add --account <account> to unblock it'
      )
    }
    if (deleted === 0) {
      this.logger.warning(`No Sentinel counter found for ${target}: nothing to clear`)
      return
    }
    this.logger.success(`${deleted} Sentinel counter(s) cleared for ${target}`)
  }
}
