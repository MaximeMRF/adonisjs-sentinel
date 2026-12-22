import string from '@adonisjs/core/helpers/string'
import type { SentinelConfig, SentinelConfigInput } from './types.js'

/**
 * Key of the sandbox and of the examples. It is public, so it is refused
 * in production.
 */
export const DEFAULT_FINGERPRINT_KEY = '__DEFAULT_FPSCANNER_KEY__'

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

/**
 * Fills the missing options with their defaults and validates the result.
 */
export function defineConfig(config: SentinelConfigInput = {}): SentinelConfig {
  const resolved: SentinelConfig = {
    mode: config.mode ?? DEFAULTS.mode,
    limiterStore: config.limiterStore,
    skip: config.skip,
    login: { ...DEFAULTS.login, ...config.login },
    signup: { ...DEFAULTS.signup, ...config.signup },
    fingerprint: { ...DEFAULTS.fingerprint, ...config.fingerprint },
    beacon: { ...DEFAULTS.beacon, ...config.beacon },
    leakedPasswords: { ...DEFAULTS.leakedPasswords, ...config.leakedPasswords },
    logging: { ...DEFAULTS.logging, ...config.logging },
    weights: { ...DEFAULTS.weights, ...config.weights },
  }

  assertModes(resolved)
  assertLimits(resolved)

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
 * Anything but 'block' only observes: a typo such as 'Block' would turn the
 * protection off without a word.
 */
function assertModes(config: SentinelConfig) {
  const modes = {
    'mode': config.mode,
    'login.mode': config.login.mode,
    'signup.mode': config.signup.mode,
    'fingerprint.mode': config.fingerprint.mode,
    'beacon.mode': config.beacon.mode,
    'leakedPasswords.mode': config.leakedPasswords.mode,
  }
  for (const [name, mode] of Object.entries(modes)) {
    if (mode !== undefined && mode !== 'block' && mode !== 'count') {
      throw new Error(`[Sentinel] ${name} must be 'block' or 'count'`)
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
    'beacon.maxPerIp': beacon.maxPerIp,
  }
  for (const [name, limit] of Object.entries(limits)) {
    if (limit !== false && (!Number.isSafeInteger(limit) || limit < 1)) {
      throw new Error(`[Sentinel] ${name} must be an integer of 1 or more, or false to turn it off`)
    }
  }
}

/**
 * A mistake here would otherwise turn the check off with a warning at best,
 * since passwords are let through without an answer.
 */
function assertLeakedPasswords(config: SentinelConfig['leakedPasswords']) {
  const { blockFrom, timeoutMs, passwordField, check, baseUrl } = config
  if (!Number.isInteger(blockFrom) || blockFrom < 1) {
    throw new Error('[Sentinel] leakedPasswords.blockFrom must be an integer of 1 or more')
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) {
    throw new Error('[Sentinel] leakedPasswords.timeoutMs must be an integer from 1 to 60000')
  }
  if (typeof passwordField !== 'string' || passwordField.length === 0) {
    throw new Error('[Sentinel] leakedPasswords.passwordField must be the name of a field')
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
