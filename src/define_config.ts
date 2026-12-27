import string from '@adonisjs/core/helpers/string'
import { SERVER_CLOCK_DRIFT_MS } from './challenge.js'
import { RULE_NAMES } from './fpscanner/rules.js'
import type { SentinelConfig, SentinelConfigInput, SentinelDetections } from './types.js'

/**
 * Key of the sandbox and of the examples. It is public, so it is refused
 * in production.
 */
export const DEFAULT_FINGERPRINT_KEY = '__DEFAULT_FPSCANNER_KEY__'

/**
 * Longest time the memory store can keep a counter, a block or a used token: it
 * relies on the timers of Node.js, which fire at once above 2^31 - 1 ms (24.8
 * days). The limits would never be reached, and used tokens accepted again.
 * Whatever the store: the counters go to memory when Redis is down.
 */
const MAX_STORE_SECONDS = 2_147_483
const MAX_NONCE_MS = MAX_STORE_SECONDS * 1000

const DEFAULTS: SentinelConfig = {
  // Logs what would have been blocked: switch to 'block' once the logs
  // show no false positives
  mode: 'count',
  login: {
    accountField: 'email',
    rateLimit: true,
    // High: an IPv4 is often shared (mobile CGNAT, office NAT, VPN), and a
    // neighbour's failures must not block a good password
    maxAttemptsPerIp: 50,
    maxAttemptsPerAccountAndIp: 5,
    maxAttemptsPerAccount: false,
    // Experimental: see its limits in the README
    maxAccountsPerIp: false,
    maxAttemptsPerDevice: false,
    windowDuration: '15 mins',
    blockDuration: '15 mins',
  },
  signup: {
    emailField: 'email',
    blockDisposableEmails: true,
    // Shared IPv4 (CGNAT, NAT): several real people can sign up from one IP
    maxSignupsPerIp: 10,
    // Typos of a whole NAT fit, a bot probing which emails have an account does not
    maxFailedSignupsPerIp: 30,
    windowDuration: '1 hour',
    maxSignupsPerDevice: false,
    deviceWindowDuration: '24 hours',
    blockDuration: '1 hour',
  },
  fingerprint: {
    enabled: false,
    encryptionKey: '',
    headerName: 'x-fp-token',
    maxAgeMs: 60_000,
    clockSkewMs: 300_000,
    ignoreRules: [],
    maxTokensPerIp: 30,
    windowDuration: '1 min',
    blockDuration: '1 min',
    challenge: {
      enabled: false,
      maxAgeMs: 120_000,
      // Above maxTokensPerIp: the client may ask for more than it uses
      maxPerIp: 120,
    },
  },
  beacon: {
    maxPerIp: 30,
    windowDuration: '1 min',
    blockDuration: '10 mins',
  },
  leakedPasswords: {
    enabled: false,
    passwordField: 'password',
    blockFrom: 1,
    timeoutMs: 1500,
    baseUrl: 'https://api.pwnedpasswords.com',
  },
  logging: {
    enabled: true,
    account: 'hash',
    evidence: false,
  },
  weights: {
    failedBrowserCheck: 1,
    automatedBrowser: 5,
    disposableEmail: 3,
  },
}

const DETECTION_RULES: (keyof SentinelDetections)[] = [
  ...RULE_NAMES,
  'userAgentMismatch',
  'incompleteSignals',
  'aiAgent',
  'ipMismatch',
]

type Section = Exclude<keyof SentinelConfig, 'mode' | 'limiterStore' | 'skip'>

/**
 * Options without a default value.
 */
const OPTIONAL: { [S in Section]: (keyof SentinelConfig[S])[] } = {
  login: ['mode', 'isSuccessful'],
  signup: ['mode', 'isSuccessful'],
  fingerprint: ['mode'],
  beacon: ['mode'],
  leakedPasswords: ['mode', 'check'],
  logging: ['hashKey'],
  weights: ['custom'],
}

/**
 * A typo would otherwise keep the default without a word: neither the dev
 * server nor the build of an app stops on a type error at boot.
 */
function assertKnownOptions(config: SentinelConfigInput) {
  const sections = Object.keys(OPTIONAL) as Section[]
  const check = (prefix: string, value: object | undefined, known: string[]) => {
    if (
      value !== undefined &&
      (typeof value !== 'object' || value === null || Array.isArray(value))
    ) {
      const name = prefix ? prefix.slice(0, -1) : 'the config'
      throw new Error(`[Sentinel] ${name} must be an object`)
    }
    for (const name of Object.keys(value ?? {})) {
      if (!known.includes(name)) {
        throw new Error(
          `[Sentinel] unknown option ${prefix}${name}. Known options: ${known.join(', ')}`
        )
      }
    }
  }
  check('', config, ['mode', 'limiterStore', 'skip', ...sections])
  for (const section of sections) {
    const known = [...Object.keys(DEFAULTS[section]), ...OPTIONAL[section]]
    check(`${section}.`, config[section], known)
  }
  check('fingerprint.challenge.', config.fingerprint?.challenge, [
    ...Object.keys(DEFAULTS.fingerprint.challenge),
    'mode',
  ])
}

/**
 * An option set to `undefined` (a value missing from a config server...) gets
 * its default, like an option left out. Spread as is, it would turn off
 * `login.rateLimit` or the account counters.
 */
function withDefaults<T extends object>(defaults: T, options: Partial<T> | undefined): T {
  const given = Object.entries(options ?? {}).filter(([, value]) => value !== undefined)
  return { ...defaults, ...(Object.fromEntries(given) as Partial<T>) }
}

/**
 * Fills the missing options with their defaults and validates the result.
 */
export function defineConfig(config: SentinelConfigInput = {}): SentinelConfig {
  assertKnownOptions(config)
  const resolved: SentinelConfig = {
    // A null is refused by assertModes
    mode: config.mode === undefined ? DEFAULTS.mode : config.mode,
    limiterStore: config.limiterStore,
    skip: config.skip,
    login: withDefaults(DEFAULTS.login, config.login),
    signup: withDefaults(DEFAULTS.signup, config.signup),
    fingerprint: {
      ...withDefaults(DEFAULTS.fingerprint, config.fingerprint as SentinelConfig['fingerprint']),
      challenge: withDefaults(DEFAULTS.fingerprint.challenge, config.fingerprint?.challenge),
    },
    beacon: withDefaults(DEFAULTS.beacon, config.beacon),
    leakedPasswords: withDefaults(DEFAULTS.leakedPasswords, config.leakedPasswords),
    logging: withDefaults(DEFAULTS.logging, config.logging),
    weights: withDefaults(DEFAULTS.weights, config.weights),
  }

  assertModes(resolved)
  assertLimits(resolved)
  assertTypes(resolved)

  const { custom, ...weights } = resolved.weights
  if (custom !== undefined && typeof custom !== 'function') {
    throw new Error('[Sentinel] weights.custom must be a function')
  }
  for (const [name, weight] of Object.entries(weights)) {
    if (!Number.isInteger(weight) || weight < 1) {
      throw new Error(`[Sentinel] weights.${name} must be an integer of 1 or more`)
    }
  }

  assertLeakedPasswords(resolved.leakedPasswords)

  // @adonisjs/limiter parses durations on the first request that uses them:
  // a typo would answer a 500 on that route only, after a clean boot
  const durations = {
    'login.windowDuration': resolved.login.windowDuration,
    'login.blockDuration': resolved.login.blockDuration,
    'signup.windowDuration': resolved.signup.windowDuration,
    'signup.deviceWindowDuration': resolved.signup.deviceWindowDuration,
    'signup.blockDuration': resolved.signup.blockDuration,
    'fingerprint.windowDuration': resolved.fingerprint.windowDuration,
    'fingerprint.blockDuration': resolved.fingerprint.blockDuration,
    'beacon.windowDuration': resolved.beacon.windowDuration,
    'beacon.blockDuration': resolved.beacon.blockDuration,
  }
  for (const [name, duration] of Object.entries(durations)) {
    assertDuration(name, duration, name.endsWith('.blockDuration') ? 0 : 1)
  }

  if (resolved.fingerprint.enabled && !resolved.fingerprint.encryptionKey) {
    throw new Error(
      '[Sentinel] fingerprint.encryptionKey is required when fingerprint is enabled. Generate one with "openssl rand -hex 32" and set it as SENTINEL_FINGERPRINT_KEY'
    )
  }

  return resolved
}

/**
 * A refused value for an error message: `"20" (string)`.
 */
function received(value: unknown): string {
  const text = typeof value === 'number' ? String(value) : JSON.stringify(value)
  return `${String(text).slice(0, 50)} (${typeof value})`
}

/**
 * Anything but 'block' only observes: a typo such as 'Block' would turn the
 * protection off without a word.
 */
function assertModes(config: SentinelConfig) {
  const modes = {
    'mode': config.mode,
    'login.mode': config.login.mode,
    'signup.mode': config.signup.mode,
    'fingerprint.mode': config.fingerprint.mode,
    'fingerprint.challenge.mode': config.fingerprint.challenge.mode,
    'beacon.mode': config.beacon.mode,
    'leakedPasswords.mode': config.leakedPasswords.mode,
  }
  for (const [name, mode] of Object.entries(modes)) {
    if (mode !== undefined && mode !== 'block' && mode !== 'count') {
      throw new Error(`[Sentinel] ${name} must be 'block' or 'count', not ${received(mode)}`)
    }
  }
}

/**
 * 0 would refuse everyone, and a string or NaN breaks the counter.
 */
function assertLimits({ login, signup, fingerprint, beacon }: SentinelConfig) {
  const limits = {
    'login.maxAttemptsPerIp': login.maxAttemptsPerIp,
    'login.maxAttemptsPerAccountAndIp': login.maxAttemptsPerAccountAndIp,
    'login.maxAttemptsPerAccount': login.maxAttemptsPerAccount,
    'login.maxAccountsPerIp': login.maxAccountsPerIp,
    'login.maxAttemptsPerDevice': login.maxAttemptsPerDevice,
    'signup.maxSignupsPerIp': signup.maxSignupsPerIp,
    'signup.maxFailedSignupsPerIp': signup.maxFailedSignupsPerIp,
    'signup.maxSignupsPerDevice': signup.maxSignupsPerDevice,
    'fingerprint.maxTokensPerIp': fingerprint.maxTokensPerIp,
    'fingerprint.challenge.maxPerIp': fingerprint.challenge.maxPerIp,
    'beacon.maxPerIp': beacon.maxPerIp,
  }
  for (const [name, limit] of Object.entries(limits)) {
    if (limit !== false && (!Number.isSafeInteger(limit) || limit < 1)) {
      throw new Error(
        `[Sentinel] ${name} must be an integer of 1 or more, or false to turn it off, not ${received(limit)}`
      )
    }
  }

  // The client asks for one challenge per token: a lower limit would refuse
  // people that `maxTokensPerIp` lets in (an office behind one IP...)
  const { enabled, challenge, maxTokensPerIp } = fingerprint
  if (
    enabled &&
    challenge.enabled &&
    maxTokensPerIp !== false &&
    challenge.maxPerIp !== false &&
    challenge.maxPerIp < maxTokensPerIp
  ) {
    throw new Error(
      `[Sentinel] fingerprint.challenge.maxPerIp (${challenge.maxPerIp}) must not be below fingerprint.maxTokensPerIp (${maxTokensPerIp}): each token needs its challenge. Raise it, or set it to false`
    )
  }
}

/**
 * A string such as 'false' is truthy, a null turns the option off, and a
 * wrong field name or age disables a check: all without a word.
 */
function assertTypes({
  login,
  signup,
  fingerprint,
  leakedPasswords,
  logging,
  skip,
}: SentinelConfig) {
  const booleans = {
    'login.rateLimit': login.rateLimit,
    'signup.blockDisposableEmails': signup.blockDisposableEmails,
    'fingerprint.enabled': fingerprint.enabled,
    'fingerprint.challenge.enabled': fingerprint.challenge.enabled,
    'leakedPasswords.enabled': leakedPasswords.enabled,
    'logging.enabled': logging.enabled,
    'logging.evidence': logging.evidence,
  }
  for (const [name, value] of Object.entries(booleans)) {
    if (typeof value !== 'boolean') {
      throw new Error(`[Sentinel] ${name} must be true or false`)
    }
  }

  // Not shown: it may be a real key
  if (typeof fingerprint.encryptionKey !== 'string') {
    throw new Error('[Sentinel] fingerprint.encryptionKey must be a string')
  }
  if (logging.account !== false && !['hash', 'plain'].includes(logging.account)) {
    throw new Error("[Sentinel] logging.account must be 'hash', 'plain' or false")
  }
  const ignored: unknown = fingerprint.ignoreRules
  const unknownRule = Array.isArray(ignored)
    ? ignored.find((rule) => !DETECTION_RULES.includes(rule))
    : ignored
  if (!Array.isArray(ignored) || unknownRule !== undefined) {
    throw new Error(
      `[Sentinel] fingerprint.ignoreRules must be a list of rules, not ${received(unknownRule)}. Known rules: ${DETECTION_RULES.join(', ')}`
    )
  }

  const names = {
    'login.accountField': login.accountField,
    'signup.emailField': signup.emailField,
    'leakedPasswords.passwordField': leakedPasswords.passwordField,
    'fingerprint.headerName': fingerprint.headerName,
  }
  for (const [name, value] of Object.entries(names)) {
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(`[Sentinel] ${name} must be a non-empty string`)
    }
  }

  const functions = {
    'skip': skip,
    'login.isSuccessful': login.isSuccessful,
    'signup.isSuccessful': signup.isSuccessful,
  }
  for (const [name, value] of Object.entries(functions)) {
    if (value !== undefined && typeof value !== 'function') {
      throw new Error(`[Sentinel] ${name} must be a function`)
    }
  }

  const ages = {
    'fingerprint.maxAgeMs': fingerprint.maxAgeMs,
    'fingerprint.clockSkewMs': fingerprint.clockSkewMs,
  }
  for (const [name, value] of Object.entries(ages)) {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`[Sentinel] ${name} must be a number of milliseconds, 0 or more`)
    }
  }
  if (fingerprint.maxAgeMs + 2 * fingerprint.clockSkewMs > MAX_NONCE_MS) {
    throw new Error(
      `[Sentinel] fingerprint.maxAgeMs + 2 x fingerprint.clockSkewMs must not exceed ${MAX_NONCE_MS} ms (24.8 days): used tokens could not be remembered that long`
    )
  }
  // Below a second (120 meant as seconds...), real users would be refused
  const { maxAgeMs } = fingerprint.challenge
  const longest = MAX_NONCE_MS - SERVER_CLOCK_DRIFT_MS
  if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 1000 || maxAgeMs > longest) {
    throw new Error(
      `[Sentinel] fingerprint.challenge.maxAgeMs must be a number of milliseconds, from 1000 to ${longest} (24.8 days)`
    )
  }
}

/**
 * A mistake here would otherwise turn the check off with a warning at best,
 * since passwords are let through without an answer.
 */
function assertLeakedPasswords(config: SentinelConfig['leakedPasswords']) {
  const { blockFrom, timeoutMs, check, baseUrl } = config
  if (!Number.isInteger(blockFrom) || blockFrom < 1) {
    throw new Error('[Sentinel] leakedPasswords.blockFrom must be an integer of 1 or more')
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
    throw new Error('[Sentinel] leakedPasswords.timeoutMs must be an integer from 1 to 60000')
  }
  if (check !== undefined && typeof check !== 'function') {
    throw new Error('[Sentinel] leakedPasswords.check must be a function')
  }

  // `fetch` refuses credentials, and the path is added at the end
  const url = URL.canParse(baseUrl) ? new URL(baseUrl) : undefined
  if (
    !url ||
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    /[?#]/.test(baseUrl)
  ) {
    throw new Error(
      '[Sentinel] leakedPasswords.baseUrl must be an http(s) URL without credentials nor query string, like https://api.pwnedpasswords.com'
    )
  }
}

/**
 * A duration as @adonisjs/limiter reads it ('15 mins', '1h', or seconds),
 * of `min` seconds or more. A block of 0 only blocks until the window ends.
 */
function assertDuration(name: string, duration: string | number, min: number) {
  let seconds: number
  try {
    seconds = string.seconds.parse(duration)
  } catch {
    seconds = Number.NaN
  }
  if (!Number.isFinite(seconds) || seconds < min) {
    throw new Error(
      `[Sentinel] ${name}: invalid duration ${JSON.stringify(duration)}. Use seconds or an expression like '15 mins', '1 hour', '1h'`
    )
  }
  if (seconds > MAX_STORE_SECONDS) {
    throw new Error(
      `[Sentinel] ${name}: ${JSON.stringify(duration)} is too long, the limit is ${MAX_STORE_SECONDS} seconds (24.8 days): the memory store could not count that long`
    )
  }
}

/**
 * The sandbox key is public: anyone could forge fingerprint tokens with it.
 * Called by the provider in production.
 */
export function assertProductionReady(config: SentinelConfig) {
  if (config.fingerprint.enabled && config.fingerprint.encryptionKey === DEFAULT_FINGERPRINT_KEY) {
    throw new Error(
      '[Sentinel] fingerprint.encryptionKey is the public sandbox key. Set your own key (SENTINEL_FINGERPRINT_KEY) in production'
    )
  }
}
