import { createHash } from 'node:crypto'
import type { Logger } from '@adonisjs/core/logger'
import type { SentinelConfig } from '../types.js'

/**
 * A line of the range API: the 35 last characters of a SHA-1 and how many
 * times the password was seen. Padding lines have a count of 0.
 */
const RANGE_LINE = /^([0-9A-F]{35}):(\d+)$/i

/**
 * At most one "unavailable" warning per minute, or an outage would write
 * one line per signup.
 */
const WARNING_INTERVAL_MS = 60_000

/**
 * Short name of a failure (`TimeoutError`, `ENOTFOUND`...). The error itself
 * is never logged: the one of an HTTP client can hold the URL it called, so
 * the hash of the password with a custom `check`.
 */
function failureReason(error: unknown): string {
  const { code, cause, name } = (error ?? {}) as {
    code?: unknown
    cause?: { code?: unknown }
    name?: unknown
  }
  return String([code, cause?.code, name].find((value) => typeof value === 'string') ?? 'Error')
}

/**
 * Passwords found in known data breaches, from Pwned Passwords (Have I Been
 * Pwned) or your own source. Off by default: it is the only network call of
 * Sentinel.
 *
 * Only the first 5 characters of the SHA-1 leave the app, the comparison
 * runs here. The hash is never stored nor logged: it is unsalted, so almost
 * as sensitive as the password.
 */
export class LeakedPasswords {
  constructor(
    protected config: SentinelConfig['leakedPasswords'],
    protected logger: Logger,
    /** Shared by the instances `reload()` creates, or each one would warn again. */
    protected lastWarning = { at: 0 }
  ) {}

  /**
   * How many times the password was seen in breaches, 0 when it is unknown.
   * Null when there is no answer: option off, not a password, source down or
   * too slow. Never throws.
   */
  async count(password: unknown): Promise<number | null> {
    if (!this.config.enabled || typeof password !== 'string' || password.length === 0) {
      return null
    }

    const sha1 = createHash('sha1').update(password).digest('hex').toUpperCase()
    try {
      const count = await this.#lookup(sha1)
      if (!Number.isFinite(count) || count < 0) {
        throw new TypeError('not a count')
      }
      return count
    } catch (error) {
      this.#warn(error)
      return null
    }
  }

  /**
   * True when the password was seen `blockFrom` times or more. False when
   * there is no answer: an outage must not stop your users.
   */
  async isLeaked(password: unknown): Promise<boolean> {
    const count = await this.count(password)
    return count !== null && count >= this.config.blockFrom
  }

  async #lookup(sha1: string): Promise<number> {
    const signal = AbortSignal.timeout(this.config.timeoutMs)
    const { check } = this.config
    if (!check) {
      return this.#fetchCount(sha1, signal)
    }

    // A check that ignores the signal must not hold the request
    const { promise: timeout, reject } = Promise.withResolvers<never>()
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    // The async wrapper matters: a check throwing at once, before race() listens
    // to `timeout`, would leave an unhandled rejection that stops the process
    return Promise.race([(async () => check(sha1, signal))(), timeout])
  }

  async #fetchCount(sha1: string, signal: AbortSignal): Promise<number> {
    const baseUrl = this.config.baseUrl.replace(/\/+$/, '')
    const response = await fetch(`${baseUrl}/range/${sha1.slice(0, 5)}`, {
      // Padding hides the size of the answer, which could tell the prefix
      headers: { 'Add-Padding': 'true', 'User-Agent': 'adonisjs-sentinel' },
      signal,
    })
    if (!response.ok) {
      await response.body?.cancel()
      throw Object.assign(new Error('unexpected status'), { code: `HTTP_${response.status}` })
    }

    const suffix = sha1.slice(5)
    const body = await response.text()
    let lines = 0
    for (const line of body.split('\n')) {
      const match = RANGE_LINE.exec(line.trim())
      if (!match) {
        continue
      }
      lines++
      if (match[1].toUpperCase() === suffix) {
        return Number(match[2])
      }
    }
    // Every prefix has hashes: an HTML page or an empty body is a broken
    // source, not a safe password
    if (lines === 0) {
      throw Object.assign(new Error('not a range'), { code: 'INVALID_RESPONSE' })
    }
    return 0
  }

  #warn(error: unknown) {
    const now = Date.now()
    if (now - this.lastWarning.at < WARNING_INTERVAL_MS) {
      return
    }
    this.lastWarning.at = now
    const reason = failureReason(error)
    this.logger.warn(
      { sentinel: { event: 'leaked_passwords_unavailable', reason } },
      `[Sentinel] leaked passwords could not be checked (${reason}), passwords are let through`
    )
  }
}
