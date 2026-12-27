import { createHash, createHmac } from 'node:crypto'
import { isIP, isIPv4, isIPv6 } from 'node:net'
import { RuntimeException, type Exception } from '@adonisjs/core/exceptions'
import type { HttpContext } from '@adonisjs/core/http'
import type { Logger } from '@adonisjs/core/logger'
import type { Limiter } from '@adonisjs/limiter'
import { LimiterManager, stores } from '@adonisjs/limiter'
import type { LimiterConsumptionOptions } from '@adonisjs/limiter/types'
import { errors as limiterErrors } from '@adonisjs/limiter'
import {
  SERVER_CLOCK_DRIFT_MS,
  deriveChallengeKey,
  issueChallenge,
  verifyChallenge,
  type ChallengeFailure,
} from './challenge.js'
import { defineConfig } from './define_config.js'
import { E_BOT_DETECTED, E_TOO_MANY_ATTEMPTS, SentinelException } from './errors.js'
import { collectEvidence } from './evidence.js'
import { failureReason } from './failure_reason.js'
import { detectBot, parseFingerprint } from './fingerprint.js'
import { DisposableEmails } from './services/disposable_emails.js'
import { LeakedPasswords } from './services/leaked_passwords.js'
import { FallbackLimiter, type SentinelLimiter } from './fallback_limiter.js'
import type {
  FingerprintPayload,
  SentinelConfig,
  SentinelConfigInput,
  SentinelDetections,
  SentinelMatch,
  SentinelMode,
  SentinelRequestState,
  SentinelRule,
} from './types.js'

/**
 * `::ffff:1.2.3.4` -> `1.2.3.4` (what Node reports on dual-stack sockets).
 * Some proxies add the port of the client to `X-Forwarded-For`
 * (`1.2.3.4:5001`, `[2001:db8::1]:5001`): left there, every connection would
 * be a new IP and no counter would hold.
 */
function normalizeIp(ip: string): string {
  const trimmed = ip
    .trim()
    .toLowerCase()
    .replace(/^\[([^\]]+)\](?::\d+)?$/, '$1')
    .replace(/^((?:\d+\.){3}\d+):\d+$/, '$1')
  // An IPv6 with a port but no brackets. When it still reads as an address
  // (`2001:db8::1:443`), the port is outside of the /64 that is counted
  const portless = trimmed.replace(/:\d+$/, '')
  if (!isIP(trimmed) && isIPv6(portless)) {
    return normalizeIp(portless)
  }
  if (trimmed.startsWith('::ffff:') && isIPv4(trimmed.slice(7))) {
    return trimmed.slice(7)
  }
  return trimmed
}

/**
 * The 8 groups of an IPv6 address, without zone and `::` shorthand.
 */
function expandIpv6(ip: string): string[] {
  const [head, tail = ''] = ip.split('%')[0].split('::')
  const left = head ? head.split(':') : []
  const right = tail ? tail.split(':') : []

  // Embedded IPv4 (::ffff:1.2.3.4 style) takes two groups
  const last = right.at(-1) ?? left.at(-1)
  if (last?.includes('.')) {
    const [a, b, c, d] = last.split('.').map(Number)
    const groups = [((a << 8) | b).toString(16), ((c << 8) | d).toString(16)]
    if (right.length) right.splice(-1, 1, ...groups)
    else left.splice(-1, 1, ...groups)
  }

  const zeros = Array.from({ length: 8 - left.length - right.length }, () => '0')
  return [...left, ...(ip.includes('::') ? zeros : []), ...right].map((group) =>
    Number.parseInt(group, 16).toString(16)
  )
}

/**
 * The limiter manager of @adonisjs/limiter, whatever its stores.
 */
export interface LimiterManagerLike {
  use(options: LimiterConsumptionOptions): Limiter
  use(store: string, options: LimiterConsumptionOptions): Limiter
  config?: { stores: Record<string, unknown> }
}

export type LoginCounter = 'ip' | 'accountAndIp' | 'account' | 'accountsPerIp' | 'device'
export type SignupCounter = 'ip' | 'failedIp' | 'device'

/**
 * A rate limit counter of a protected route.
 */
export interface Counter {
  options: LimiterConsumptionOptions
  key: string
  message: string
  details: Record<string, unknown>
}

/**
 * Longest User-Agent written in the logs.
 */
const MAX_LOGGED_USER_AGENT = 256

/**
 * At most one warning of a kind per minute: under attack, an outage would
 * otherwise write one line per request.
 */
const WARNING_INTERVAL_MS = 60_000

/**
 * Longest wait for the config source in `reload()`. Reloads run one after the
 * other: a source that never answers would block all the next ones.
 */
const RELOAD_TIMEOUT_MS = 10_000

/**
 * Resolves the config again on `reload()` (the provider passes the
 * `config/sentinel.ts` source).
 */
export type SentinelConfigSource = () => SentinelConfigInput | Promise<SentinelConfigInput>

export interface SentinelOptions {
  /** Source used by `reload()` when no config is passed. */
  source?: SentinelConfigSource
  /** Recomputes the account hash key of the logs after a reload. */
  logKey?: (config: SentinelConfig) => string | undefined
  /** Runs before swapping a config in `reload()` (the provider checks production). */
  validate?: (config: SentinelConfig) => void
  /** Longest wait for `source` in `reload()`. @default 10000 */
  reloadTimeoutMs?: number
  /** APP_KEY of the app. Signs the challenges, required when they are enabled. */
  appKey?: string
}

const FIELD_CHECKS = {
  'login.accountField': 'failed logins are not counted per account',
  'signup.emailField': 'disposable emails are not detected',
  'leakedPasswords.passwordField': 'leaked passwords are not detected',
}

const CHALLENGE_REASONS: Record<ChallengeFailure, string> = {
  missing: 'E_FP_CHALLENGE_MISSING',
  invalid: 'E_FP_CHALLENGE_INVALID',
  expired: 'E_FP_CHALLENGE_EXPIRED',
}

const RULES: SentinelRule[] = ['login', 'signup', 'fingerprint', 'beacon', 'leakedPasswords']

/**
 * Shared state and checks of the Sentinel middleware. Registered as a
 * singleton by the provider.
 */
export class Sentinel {
  readonly disposableEmails: DisposableEmails
  /**
   * Longest wait of a login for the other new accounts being checked from
   * its IP, see `maxAccountsPerIp`.
   */
  slotTimeoutMs = 5000
  #config: SentinelConfig
  #leakedPasswords: LeakedPasswords
  /** Last `reload()` in flight: reloads run one after the other. */
  #reloading: Promise<unknown> = Promise.resolve()

  /** Memory store used while the configured one fails, created on first need. */
  #fallbackManager?: LimiterManager<any>
  #lastStoreWarning = 0
  #lastWeightWarning = 0
  /** Options whose field was seen, or its absence logged. */
  #checkedFields = new Set<string>()
  #leakedPasswordsWarning = { at: 0 }
  #reloadTimeoutMs: number
  /** Tokens sent in a form field, see `takeFormToken`. */
  #formTokens = new WeakMap<HttpContext, string>()
  #configSource?: SentinelConfigSource
  #logKeyResolver?: (config: SentinelConfig) => string | undefined
  #configValidator?: (config: SentinelConfig) => void
  #challengeKey?: Buffer

  constructor(
    config: SentinelConfig,
    protected limiterManager: LimiterManagerLike,
    protected logger: Logger,
    /** Key of the account hash in the logs (APP_KEY). */
    protected logKey?: string,
    options: SentinelOptions = {}
  ) {
    this.#challengeKey = options.appKey ? deriveChallengeKey(options.appKey) : undefined
    this.#assertStore(config)
    this.#assertChallengeKey(config)
    this.#config = config
    this.#configSource = options.source
    this.#logKeyResolver = options.logKey
    this.#configValidator = options.validate
    this.#reloadTimeoutMs = options.reloadTimeoutMs ?? RELOAD_TIMEOUT_MS
    this.disposableEmails = new DisposableEmails()
    this.#leakedPasswords = this.#createLeakedPasswords(config)
  }

  /** Live config. Read only: change it with `reload()`, which validates it. */
  get config(): SentinelConfig {
    return this.#config
  }

  /** Leaked password checker, rebuilt by `reload()` with the new options. */
  get leakedPasswords(): LeakedPasswords {
    return this.#leakedPasswords
  }

  /**
   * Replaces the live config in place: the limiter manager, the logger and
   * this instance stay the same. The input goes through `defineConfig`, so
   * an invalid config throws and the previous one is kept.
   *
   * Without an argument, asks the provider's source (`config/sentinel.ts`
   * resolved again, production check included). With one, the input is a
   * whole config, not a patch: what it leaves out goes back to the defaults.
   *
   * Calls run one after the other, so the last call wins even when an
   * earlier source answers later. A failure is thrown and logged: a timer
   * calling `reload()` has nobody to catch it.
   */
  reload(input?: SentinelConfigInput): Promise<SentinelConfig> {
    const run = this.#reloading.then(
      () => this.#reload(input),
      () => this.#reload(input)
    )
    this.#reloading = run.catch((error) => {
      // Our own messages say which option is wrong. Any other error comes from
      // the source: the caller gets it whole, the logs only its name
      const own = error instanceof Error && error.message.startsWith('[Sentinel] ')
      const reason = own ? error.message.slice('[Sentinel] '.length) : failureReason(error)
      this.logger.warn(
        { sentinel: { event: 'reload_failed', reason } },
        `[Sentinel] reload() failed (${reason}), the previous config is kept`
      )
    })
    return run
  }

  #createLeakedPasswords(config: SentinelConfig) {
    return new LeakedPasswords(config.leakedPasswords, this.logger, this.#leakedPasswordsWarning)
  }

  /**
   * An unknown store would otherwise answer a 500 on every protected route.
   */
  #assertStore({ limiterStore }: SentinelConfig) {
    const known = this.limiterManager.config?.stores
    if (limiterStore !== undefined && known && !Object.hasOwn(known, limiterStore)) {
      throw new RuntimeException(
        `[Sentinel] limiterStore "${limiterStore}" is not a store of config/limiter.ts. Known stores: ${Object.keys(known).join(', ')}`
      )
    }
  }

  /**
   * Without a secret of the server, anyone could sign a challenge.
   */
  #assertChallengeKey({ fingerprint }: SentinelConfig) {
    if (fingerprint.enabled && fingerprint.challenge.enabled && !this.#challengeKey) {
      throw new RuntimeException(
        '[Sentinel] fingerprint.challenge needs the APP_KEY of the app to sign the challenges. Set it in .env ("node ace generate:key")'
      )
    }
  }

  async #readSource(source: SentinelConfigSource): Promise<SentinelConfigInput> {
    const { promise: timeout, reject } = Promise.withResolvers<never>()
    const timer = setTimeout(
      () =>
        reject(
          new RuntimeException(
            `[Sentinel] the config source did not answer within ${this.#reloadTimeoutMs} ms`
          )
        ),
      this.#reloadTimeoutMs
    )
    try {
      return await Promise.race([(async () => source())(), timeout])
    } finally {
      clearTimeout(timer)
    }
  }

  async #reload(input?: SentinelConfigInput): Promise<SentinelConfig> {
    let nextInput = input
    if (nextInput === undefined) {
      if (!this.#configSource) {
        throw new RuntimeException(
          '[Sentinel] reload() without a config needs config/sentinel.ts as a config provider'
        )
      }
      nextInput = await this.#readSource(this.#configSource)
    }

    const next = defineConfig(nextInput)
    this.#configValidator?.(next)
    this.#assertStore(next)
    this.#assertChallengeKey(next)
    const nextLogKey = this.#logKeyResolver ? this.#logKeyResolver(next) : this.logKey
    const nextLeakedPasswords = this.#createLeakedPasswords(next)
    const relaxed: string[] = RULES.filter(
      (rule) =>
        this.#isOn(rule) &&
        this.modeFor(rule) === 'block' &&
        (next[rule].mode ?? next.mode) === 'count'
    )
    if (
      this.challengeEnabled &&
      this.challengeMode === 'block' &&
      (next.fingerprint.challenge.mode ?? next.fingerprint.mode ?? next.mode) === 'count'
    ) {
      relaxed.push('fingerprint.challenge')
    }
    this.#config = next
    this.#leakedPasswords = nextLeakedPasswords
    this.logKey = nextLogKey
    if (relaxed.length > 0) {
      // On purpose or not: a source missing its `mode` gives the default, 'count'
      this.logger.warn(
        { sentinel: { event: 'reload_relaxed', rules: relaxed } },
        `[Sentinel] reload() switched ${relaxed.join(', ')} from 'block' to 'count': nothing is blocked there anymore`
      )
    }
    return next
  }

  #isOn(rule: SentinelRule): boolean {
    if (rule === 'fingerprint' || rule === 'beacon') {
      return this.config.fingerprint.enabled
    }
    return rule === 'leakedPasswords' ? this.config.leakedPasswords.enabled : true
  }

  /**
   * Mode of a rule: its own `mode`, else the global one.
   */
  modeFor(rule: SentinelRule): SentinelMode {
    return this.config[rule].mode ?? this.config.mode
  }

  get challengeEnabled(): boolean {
    const { enabled, challenge } = this.config.fingerprint
    return enabled && challenge.enabled
  }

  /**
   * Mode of the challenge: its own, else the one of the browser check.
   */
  get challengeMode(): SentinelMode {
    return this.config.fingerprint.challenge.mode ?? this.modeFor('fingerprint')
  }

  /**
   * New challenge for an IP identity (see `ipIdentity`). Its id is the nonce
   * of the token it goes in.
   */
  issueChallenge(ip: string): { challenge: string; id: string } {
    // Checked with the config: a challenge is never enabled without a key
    return issueChallenge(this.#challengeKey!, ip)
  }

  /**
   * Rate limit key of a rule. Counters are kept per mode, so switching from
   * `count` to `block` starts from zero instead of blocking at once every
   * IP that was only observed.
   */
  limiterKey(rule: SentinelRule, mode: SentinelMode, ...parts: string[]): string {
    return ['sentinel', mode, rule, ...parts].join(':')
  }

  /**
   * Limiter key part of a value sent by the client (account, fsid): its
   * SHA-256, so a key has a bounded length whatever the input. A raw 900 KB
   * email would otherwise be stored as is, and break stores with a key
   * column of 255 characters (database store on Postgres).
   */
  keyPart(value: string): string {
    return createHash('sha256').update(value).digest('hex')
  }

  /**
   * Rate limit identity of an IP address. IPv4-mapped addresses count as
   * IPv4, and IPv6 addresses per /64: a single host usually gets a whole
   * /64, it could rotate addresses at every attempt otherwise.
   */
  ipIdentity(rawIp: string): string {
    const ip = normalizeIp(rawIp)
    if (!isIPv6(ip)) {
      return ip
    }
    return `${expandIpv6(ip).slice(0, 4).join(':')}::/64`
  }

  /**
   * Options of a login counter, undefined when it is turned off. Always use
   * the same options for a key: the memory store keeps one bucket per
   * options.
   */
  loginLimits(counter: LoginCounter): LimiterConsumptionOptions | undefined {
    const config = this.config.login
    if (!config.rateLimit && counter !== 'device') {
      return undefined
    }
    const requests = {
      ip: config.maxAttemptsPerIp,
      accountAndIp: config.maxAttemptsPerAccountAndIp,
      account: config.maxAttemptsPerAccount,
      accountsPerIp: config.maxAccountsPerIp,
      device: config.maxAttemptsPerDevice,
    }[counter]
    if (requests === false) {
      return undefined
    }
    return { requests, duration: config.windowDuration, blockDuration: config.blockDuration }
  }

  /**
   * Options of a signup counter, undefined when it is turned off.
   */
  signupLimits(counter: SignupCounter): LimiterConsumptionOptions | undefined {
    const config = this.config.signup
    const requests = {
      ip: config.maxSignupsPerIp,
      failedIp: config.maxFailedSignupsPerIp,
      device: config.maxSignupsPerDevice,
    }[counter]
    if (requests === false) {
      return undefined
    }
    return {
      requests,
      duration: counter === 'device' ? config.deviceWindowDuration : config.windowDuration,
      blockDuration: config.blockDuration,
    }
  }

  /**
   * Options of the beacon counter, undefined when it is turned off.
   */
  beaconLimits(): LimiterConsumptionOptions | undefined {
    const config = this.config.beacon
    if (config.maxPerIp === false) {
      return undefined
    }
    return {
      requests: config.maxPerIp,
      duration: config.windowDuration,
      blockDuration: config.blockDuration,
    }
  }

  /**
   * Options of the token counter, undefined when it is turned off.
   */
  tokenLimits(): LimiterConsumptionOptions | undefined {
    const config = this.config.fingerprint
    if (config.maxTokensPerIp === false) {
      return undefined
    }
    return {
      requests: config.maxTokensPerIp,
      duration: config.windowDuration,
      blockDuration: config.blockDuration,
    }
  }

  /**
   * Options of the challenge counter, undefined when it is turned off.
   */
  challengeLimits(): LimiterConsumptionOptions | undefined {
    const config = this.config.fingerprint
    if (config.challenge.maxPerIp === false) {
      return undefined
    }
    return {
      requests: config.challenge.maxPerIp,
      duration: config.windowDuration,
      blockDuration: config.blockDuration,
    }
  }

  /**
   * Points the request costs on the login and signup counters: the highest
   * weight of the rules that matched in `count` mode and of the
   * `weights.custom` hook, 1 otherwise. Always 1
   * when the counter itself is in `count` mode: it blocks nobody, so a weight
   * would only inflate the "would have blocked" lines.
   */
  async weight(ctx: HttpContext, rule: 'login' | 'signup'): Promise<number> {
    if (this.modeFor(rule) === 'count') {
      return 1
    }
    const weights = this.config.weights
    let weight = await this.#customWeight(ctx)
    for (const match of this.state(ctx).matches) {
      if (match.mode !== 'count') {
        continue
      }
      if (match.rule === 'fingerprint') {
        const automated = match.reason === 'E_BOT_DETECTED'
        weight = Math.max(weight, automated ? weights.automatedBrowser : weights.failedBrowserCheck)
      } else if (match.code === 'E_DISPOSABLE_EMAIL') {
        weight = Math.max(weight, weights.disposableEmail)
      }
    }
    return weight
  }

  /**
   * Weight given by the app. A bug in the hook must not lock users out nor
   * answer a 500: the attempt then costs what the other weights say.
   */
  async #customWeight(ctx: HttpContext): Promise<number> {
    const { custom } = this.config.weights
    if (!custom) {
      return 1
    }
    let reason: string
    try {
      const weight = await custom(ctx)
      if (Number.isSafeInteger(weight) && weight >= 1) {
        return weight
      }
      // A hook returning an email by mistake must not write it in the logs
      reason = `returned ${typeof weight === 'number' ? weight : typeof weight}`
    } catch (error) {
      reason = failureReason(error)
    }

    const now = Date.now()
    if (now - this.#lastWeightWarning >= WARNING_INTERVAL_MS) {
      this.#lastWeightWarning = now
      this.logger.warn(
        { sentinel: { event: 'custom_weight_ignored', reason } },
        `[Sentinel] weights.custom failed or did not return an integer of 1 or more (${reason}), its weight is ignored`
      )
    }
    return 1
  }

  /**
   * Points taken from a counter: the weight, capped at its limit so the first
   * attempt on a fresh counter always goes through.
   */
  amount(counter: Counter, weight: number): number {
    return Math.min(weight, counter.options.requests)
  }

  /**
   * Limiter of the configured store. When the store fails, the operation
   * runs on a memory store instead (see `FallbackLimiter`), unless
   * `fallback` is false: `sentinel:reset-limits` runs in its own process,
   * where clearing memory counters would only hide the failure.
   */
  limiter(options: LimiterConsumptionOptions, fallback = true): SentinelLimiter {
    const primary = this.config.limiterStore
      ? this.limiterManager.use(this.config.limiterStore, options)
      : this.limiterManager.use(options)
    if (!fallback || primary.name === 'memory') {
      return primary
    }
    return new FallbackLimiter(
      primary,
      () => this.fallbackManager().use(options),
      (error) => this.warnStoreFailure(error)
    )
  }

  protected fallbackManager(): LimiterManager<any> {
    this.#fallbackManager ??= new LimiterManager(
      { default: 'memory', stores: { memory: stores.memory({}) } },
      // The "limit:exceeded" listeners of the app keep working
      (this.limiterManager as { emitter?: any }).emitter
    )
    return this.#fallbackManager
  }

  warnStoreFailure(error: unknown) {
    const now = Date.now()
    if (now - this.#lastStoreWarning < WARNING_INTERVAL_MS) {
      return
    }
    this.#lastStoreWarning = now
    const name = failureReason(error)
    // Not the error: it holds the command or the SQL, so our keys (an IP, a
    // hashed account)
    const detail = String((error as Error | undefined)?.message ?? '')
      .replaceAll(/sentinel:[^\s'"`,)]+/g, 'sentinel:…')
      .slice(0, 500)
    // A bare `Error` tells nothing (a frozen Redis: "Command timed out")
    const reason = name === 'Error' && detail ? detail : name
    this.logger.warn(
      { sentinel: { event: 'store_unavailable', reason, detail } },
      `[Sentinel] the limiter store failed (${reason}), counting in memory until it answers again (counters per process)`
    )
  }

  /**
   * Logs, once per process and option, a form that does not use the field of
   * the config (`username`...): the check that reads it would never run,
   * without a word.
   */
  checkField(ctx: HttpContext, option: keyof typeof FIELD_CHECKS, field: string) {
    if (this.#checkedFields.has(option)) {
      return
    }
    const value = ctx.request.input(field)
    // An empty field tells nothing: the next request may show more
    if (value === null || value === '') {
      return
    }
    if (value === undefined) {
      // A request without any input (a probe, an empty body) tells nothing
      if (Object.keys(ctx.request.all()).length === 0) {
        return
      }
      this.logger.warn(
        { sentinel: { event: 'field_missing', option, field } },
        `[Sentinel] a request came without "${field}", so ${FIELD_CHECKS[option]}. If your form names it otherwise, set ${option}`
      )
    }
    this.#checkedFields.add(option)
  }

  /**
   * Request state, created on first access.
   */
  state(ctx: HttpContext): SentinelRequestState {
    ctx.sentinel ??= { matches: [], checked: false }
    return ctx.sentinel
  }

  /**
   * The account as written in the logs, see `logging.account`.
   */
  logAccount(input: unknown): string | undefined {
    const isAccount = typeof input === 'string' || typeof input === 'number'
    if (!isAccount || this.config.logging.account === false) {
      return undefined
    }
    const account = String(input).trim().toLowerCase()
    if (this.config.logging.account === 'plain') {
      // Sent by the client: cut, like the user agent
      return account.slice(0, 256)
    }
    const hash = this.logKey
      ? createHmac('sha256', this.logKey).update(account)
      : createHash('sha256').update(account)
    return hash.digest('hex').slice(0, 32)
  }

  /**
   * Request fields of the logs. Flat keys under `sentinel`, so a Loki
   * `| json` gives `sentinel_rule`, `sentinel_ip`...
   */
  logContext(ctx: HttpContext): Record<string, unknown> {
    const ip = ctx.request.ip()
    return {
      method: ctx.request.method(),
      path: ctx.request.url(),
      route: ctx.route?.pattern,
      ip,
      ipIdentity: this.ipIdentity(ip),
      // Sent by the client: cut, a 7 KB header would be copied in every line
      userAgent: ctx.request.header('user-agent')?.slice(0, MAX_LOGGED_USER_AGENT),
    }
  }

  /**
   * Logs a match: `warn` when blocked, `info` when let through.
   */
  logMatch(ctx: HttpContext, match: SentinelMatch) {
    if (!this.config.logging.enabled) {
      return
    }
    const { account, detections, ...details } = match.details ?? {}
    const fields = {
      event: 'match',
      rule: match.rule,
      code: match.code,
      reason: match.reason,
      mode: match.mode,
      action: match.mode === 'block' ? 'blocked' : 'observed',
      description: match.message,
      ...details,
      account: this.logAccount(account),
      detections,
      ...this.logContext(ctx),
    }
    const reason = match.reason && match.reason !== match.code ? ` ${match.reason}` : ''
    const message = `[Sentinel] ${match.mode === 'block' ? 'BLOCK' : 'COUNT'} ${match.rule} ${match.code}${reason}`
    const logger = ctx.logger ?? this.logger
    if (match.mode === 'block') {
      logger.warn({ sentinel: fields }, message)
    } else {
      logger.info({ sentinel: fields }, `${message} (would have blocked)`)
    }
  }

  /**
   * Logs a request that only matched `low` / `medium` rules (nothing to
   * enforce), as `info`. Only with `logging.evidence`.
   */
  logFlagged(ctx: HttpContext, fsid: string, evidence: Record<string, unknown>) {
    if (!this.config.logging.enabled) {
      return
    }
    const logger = ctx.logger ?? this.logger
    logger.info(
      {
        sentinel: {
          event: 'flagged',
          rule: 'fingerprint',
          fsid,
          evidence,
          ...this.logContext(ctx),
        },
      },
      `[Sentinel] FLAGGED fingerprint ${Object.keys(evidence).join(' ')}`
    )
  }

  /**
   * Logs the verdict of a beacon, one `info` line per page load: `clean`,
   * `flagged` (only low / medium rules), `bot` or `invalid` (the token
   * itself failed).
   */
  logBeacon(ctx: HttpContext, page: string | undefined) {
    if (!this.config.logging.enabled) {
      return
    }
    const state = this.state(ctx)
    const failure = state.matches.find((match) => match.rule === 'fingerprint')
    const fingerprint = state.fingerprint
    const rules = Object.fromEntries(
      Object.entries(fingerprint?.detections ?? {})
        .filter(([, { detected }]) => detected)
        .map(([rule, { severity }]) => [rule, severity])
    )
    let verdict: 'clean' | 'flagged' | 'bot' | 'invalid' = 'clean'
    if (failure) {
      verdict = failure.reason === 'E_BOT_DETECTED' ? 'bot' : 'invalid'
    } else if (Object.keys(rules).length > 0) {
      verdict = 'flagged'
    }

    const reason = verdict === 'invalid' ? ` ${failure!.reason}` : ''
    const listed = Object.keys(rules).length ? ` ${Object.keys(rules).join(' ')}` : ''
    const logger = ctx.logger ?? this.logger
    logger.info(
      {
        sentinel: {
          event: 'beacon',
          verdict,
          ...(failure?.reason && verdict === 'invalid' ? { reason: failure.reason } : {}),
          rules,
          fsid: fingerprint?.fsid,
          ...(fingerprint?.agents.length ? { agents: fingerprint.agents } : {}),
          ...(fingerprint?.evidence ? { evidence: fingerprint.evidence } : {}),
          page,
          ...this.logContext(ctx),
        },
      },
      `[Sentinel] BEACON ${verdict}${reason}${listed}`
    )
  }

  /**
   * Logs a protected attempt once the controller ran, as `debug`.
   */
  logAttempt(
    ctx: HttpContext,
    rule: 'login' | 'signup',
    fields: { success: boolean; weight: number; counters: Counter[]; account?: unknown }
  ) {
    if (!this.config.logging.enabled) {
      return
    }
    const logger = ctx.logger ?? this.logger
    logger.debug(
      {
        sentinel: {
          event: 'attempt',
          rule,
          success: fields.success,
          weight: fields.weight,
          counters: fields.counters.map((counter) => counter.details.limit),
          account: this.logAccount(fields.account),
          fsid: this.state(ctx).fingerprint?.fsid,
          ...this.logContext(ctx),
        },
      },
      `[Sentinel] ${rule} attempt ${fields.success ? 'succeeded' : 'failed'}`
    )
  }

  /**
   * Applies a rule that matched. In `block` mode the error is thrown, in
   * `count` mode it is only recorded and the request goes on. Both are
   * logged. `ownMode` replaces the mode of the rule.
   */
  enforce(
    ctx: HttpContext,
    rule: SentinelRule,
    error: Exception,
    details?: Record<string, unknown>,
    ownMode?: SentinelMode
  ): void {
    const observeOnly = this.state(ctx).observeOnly === true
    const mode = observeOnly ? 'count' : (ownMode ?? this.modeFor(rule))
    const match: SentinelMatch = {
      rule,
      code: error.code ?? 'E_SENTINEL',
      ...('reason' in error && typeof error.reason === 'string' ? { reason: error.reason } : {}),
      message: error.message,
      mode,
      ...(details ? { details } : {}),
    }
    this.state(ctx).matches.push(match)
    if (!observeOnly) {
      this.logMatch(ctx, match)
    }

    if (mode === 'block') {
      if (error instanceof SentinelException) {
        error.hidePasswordField(this.config.leakedPasswords.passwordField)
      }
      throw error
    }
  }

  /**
   * Consumes `amount` points. When the limit is reached, enforces the rule
   * with a 429 error. Returns false when the limit is reached in `count` mode.
   *
   * In `count` mode, the "limit:exceeded" event of @adonisjs/limiter is
   * flagged `dryRun: true`: the request goes through, so the listeners of
   * the app must not count it as a block.
   */
  async consume(
    ctx: HttpContext,
    rule: SentinelRule,
    counter: Counter,
    amount = 1,
    ownMode?: SentinelMode
  ): Promise<boolean> {
    try {
      await this.limiter(counter.options).consume(counter.key, amount, {
        dryRun: (ownMode ?? this.modeFor(rule)) === 'count',
      })
      return true
    } catch (error) {
      if (!(error instanceof limiterErrors.E_TOO_MANY_REQUESTS)) {
        throw error
      }
      const retryAfter = error.response.availableIn
      this.enforce(
        ctx,
        rule,
        new E_TOO_MANY_ATTEMPTS(counter.message, retryAfter),
        { ...counter.details, retryAfter },
        ownMode
      )
      return false
    }
  }

  /**
   * Runs a counter update made once the response is decided (points given
   * back after the controller, or after a refusal): a failure of the store
   * is logged, never turned into a 500 for a user who just logged in.
   */
  async afterResponse(operation: () => Promise<unknown>) {
    try {
      await operation()
    } catch (error) {
      this.warnStoreFailure(error)
    }
  }

  /**
   * Tells a successful attempt from a failed one once the controller ran.
   * Without a custom check: a status below 400 (2xx for APIs, 3xx for
   * session forms) and no error flashed to the session. A wrong password
   * on a form is also a redirect: `E_INVALID_CREDENTIALS` flashes its
   * message (`error`, `errorsBag`) and redirects back, and so do
   * validation errors.
   */
  async isSuccessful(
    ctx: HttpContext,
    custom?: (ctx: HttpContext) => boolean | Promise<boolean>
  ): Promise<boolean> {
    if (custom) {
      return custom(ctx)
    }
    const flash = (ctx as any).session?.responseFlashMessages
    const flashedError = flash ? flash.has('error') || flash.has('errorsBag') : false
    return ctx.response.getStatus() < 400 && !flashedError
  }

  /**
   * The `skip` hook of the config, asked once per request even when
   * several Sentinel middleware protect the route. An error of the hook
   * is not caught: letting the request through would open the route.
   */
  async isSkipped(ctx: HttpContext): Promise<boolean> {
    const state = this.state(ctx)
    if (state.skipped === undefined) {
      state.skipped = this.config.skip ? (await this.config.skip(ctx)) === true : false
    }
    return state.skipped
  }

  /**
   * Checks shared by every Sentinel middleware (the browser token). Runs
   * once per request.
   */
  async check(ctx: HttpContext) {
    const state = this.state(ctx)
    if (state.checked) {
      return
    }
    state.checked = true

    await this.checkFingerprint(ctx)
  }

  /**
   * Records a token nonce. False when it was already used: the nonce is
   * kept as long as its token could pass the age check, from a clock
   * `clockSkewMs` ahead to one `clockSkewMs` behind, or as its challenge.
   *
   * The key has no mode, unlike the counters: a used token must stay used when
   * `reload()` switches from `count` to `block`.
   *
   * `increment()` and not `consume()`: a replayed token is not a rate
   * limit, so it must not emit the "limit:exceeded" event of the app.
   * The increment is atomic, the second use reads 2.
   */
  protected async claimNonce(nonce: string): Promise<boolean> {
    const { maxAgeMs, clockSkewMs, challenge } = this.config.fingerprint
    const tokenWindow = maxAgeMs + 2 * clockSkewMs
    // Both windows, whatever the token: in `count` mode, one whose challenge
    // expired still goes through the check of its own age
    const challengeWindow = challenge.enabled ? challenge.maxAgeMs + SERVER_CLOCK_DRIFT_MS : 0
    const options = {
      requests: 1,
      duration: Math.ceil(Math.max(tokenWindow, challengeWindow) / 1000),
    }
    const response = await this.limiter(options).increment(
      ['sentinel', 'fingerprint', 'nonce', nonce].join(':')
    )
    return response.consumed <= 1
  }

  /**
   * Checks the challenge of a token. Undefined when there is none to rely on:
   * turned off, or refused in `count` mode. The token is then judged on its own
   * clock, as without challenges.
   */
  #checkChallenge(
    ctx: HttpContext,
    payload: FingerprintPayload
  ): { ipMatches: boolean } | undefined {
    // The beacon only measures, its client asks for no challenge
    if (!this.challengeEnabled || this.state(ctx).observeOnly) {
      return undefined
    }
    const result = verifyChallenge(this.#challengeKey!, payload.challenge, {
      ip: this.ipIdentity(ctx.request.ip()),
      maxAgeMs: this.config.fingerprint.challenge.maxAgeMs,
    })
    // The nonce is what the store accepts once: another one than the id would
    // let a single challenge serve many tokens
    if (result.valid && result.id === payload.nonce) {
      return result
    }
    const { failure, ageMs } = result.valid
      ? { failure: 'invalid' as const, ageMs: undefined }
      : result
    this.enforce(
      ctx,
      'fingerprint',
      new E_BOT_DETECTED('Browser verification failed', CHALLENGE_REASONS[failure]),
      ageMs === undefined ? undefined : { ageMs },
      this.challengeMode
    )
    return undefined
  }

  /**
   * Takes the token of a classic HTML form (`installForms`) out of the
   * request: a form cannot send a header, the token is in a field named after
   * it. The controller and the validators never see the field.
   *
   * It is removed from `request.original()` too, which the session flashes
   * when a form fails: ~2.5 KB more can overflow a session cookie (4 KB).
   */
  takeFormToken(ctx: HttpContext) {
    const field = this.config.fingerprint.headerName.toLowerCase()
    const body = ctx.request.body()
    if (!body || typeof body !== 'object' || !Object.hasOwn(body, field)) {
      return
    }

    const { [field]: token, ...rest } = body
    const original = { ...ctx.request.original() }
    delete original[field]
    ctx.request.updateBody(rest)
    // Frozen by the bodyparser, there is no setter
    ctx.request.original = () => original

    if (typeof token === 'string') {
      this.#formTokens.set(ctx, token)
    }
  }

  protected async checkFingerprint(ctx: HttpContext) {
    const config = this.config.fingerprint
    if (!config.enabled) {
      return
    }

    const token = ctx.request.header(config.headerName) ?? this.#formTokens.get(ctx)
    if (!token) {
      return this.enforce(
        ctx,
        'fingerprint',
        new E_BOT_DETECTED('Browser verification failed', 'E_FP_TOKEN_MISSING')
      )
    }

    // Before the token is read: a flood of forged tokens would otherwise store
    // one nonce each, even from an IP the login counters already reject. The
    // beacon (observeOnly) has its own counter
    const limits = this.state(ctx).observeOnly ? undefined : this.tokenLimits()
    if (limits) {
      const allowed = await this.consume(ctx, 'fingerprint', {
        options: limits,
        key: this.limiterKey(
          'fingerprint',
          this.modeFor('fingerprint'),
          'ip',
          this.ipIdentity(ctx.request.ip())
        ),
        message: 'Too many browser tokens from this IP address',
        details: { limit: 'tokensPerIp' },
      })
      if (!allowed) {
        return
      }
    }

    const payload = parseFingerprint(token, config.encryptionKey)
    if (!payload) {
      return this.enforce(
        ctx,
        'fingerprint',
        new E_BOT_DETECTED('Browser verification failed', 'E_FP_TOKEN_INVALID')
      )
    }

    const challenge = this.#checkChallenge(ctx, payload)

    // `time` comes from the browser clock: a wrong clock must not lock a
    // real user out. Replays are stopped by the nonce, not by the age. Not
    // read at all with a valid challenge, dated by the server
    const ageMs = challenge ? 0 : Date.now() - payload.time
    if (ageMs > config.maxAgeMs + config.clockSkewMs || ageMs < -config.clockSkewMs) {
      return this.enforce(
        ctx,
        'fingerprint',
        new E_BOT_DETECTED('Browser verification failed', 'E_FP_TOKEN_EXPIRED'),
        { ageMs }
      )
    }

    // Anti-replay: each token is accepted once
    if (!(await this.claimNonce(payload.nonce))) {
      return this.enforce(
        ctx,
        'fingerprint',
        new E_BOT_DETECTED('Browser verification failed', 'E_FP_TOKEN_REPLAYED')
      )
    }

    const userAgent = ctx.request.header('user-agent')
    const { fsid, detections } = detectBot(payload, userAgent, challenge?.ipMatches === false)
    const evidence = this.config.logging.evidence
      ? collectEvidence(payload, detections, userAgent)
      : undefined
    const blocking = Object.entries(detections)
      .filter(
        ([rule, { detected, severity }]) =>
          detected &&
          severity === 'high' &&
          !config.ignoreRules.includes(rule as keyof SentinelDetections)
      )
      .map(([rule]) => rule)
    if (blocking.length) {
      this.enforce(
        ctx,
        'fingerprint',
        new E_BOT_DETECTED('Automated browser detected', 'E_BOT_DETECTED'),
        {
          fsid,
          detections: blocking,
          ...(payload.agents.length ? { agents: payload.agents } : {}),
          ...(evidence ? { evidence } : {}),
        }
      )
    } else if (evidence && Object.keys(evidence).length > 0 && !this.state(ctx).observeOnly) {
      this.logFlagged(ctx, fsid, evidence)
    }

    // Also in count mode and for low / medium rules, so the app can score the request itself
    this.state(ctx).fingerprint = {
      ...payload,
      fsid,
      detections,
      ...(evidence ? { evidence } : {}),
    }
  }
}
