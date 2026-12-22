import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import { E_DISPOSABLE_EMAIL, E_LEAKED_PASSWORD, E_TOO_MANY_ATTEMPTS } from '../errors.js'
import { fieldValues } from '../request_fields.js'
import type { Counter, Sentinel, SignupCounter } from '../sentinel.js'

interface SignupCounterEntry extends Counter {
  /** The signups the counter keeps: created accounts, or failed attempts. */
  counts: 'success' | 'failure'
}

/**
 * Fake account protection of the signup route: disposable emails,
 * successful signups per IP and per device, failed signups per IP (email
 * enumeration) and, when enabled, leaked passwords.
 */
export async function protectSignup(sentinel: Sentinel, ctx: HttpContext, next: NextFn) {
  const config = sentinel.config.signup
  const mode = sentinel.modeFor('signup')

  if (config.blockDisposableEmails) {
    sentinel.checkField(ctx, 'signup.emailField', config.emailField)
  }
  const emails = fieldValues(ctx, config.emailField)
  const domain = emails.map((email) => sentinel.disposableEmails.domainOf(email)).find(Boolean)
  if (domain && config.blockDisposableEmails) {
    sentinel.enforce(ctx, 'signup', new E_DISPOSABLE_EMAIL(), { domain })
  }

  const ip = sentinel.ipIdentity(ctx.request.ip())
  const fsid = sentinel.state(ctx).fingerprint?.fsid
  const candidates: {
    name: SignupCounter
    parts?: string[]
    message: string
    details: Record<string, unknown>
    counts: SignupCounterEntry['counts']
  }[] = [
    {
      name: 'ip',
      parts: ['ip', ip],
      message: 'Too many signups from this IP address',
      details: { limit: 'ip' },
      counts: 'success',
    },
    {
      name: 'failedIp',
      parts: ['failed-ip', ip],
      message: 'Too many failed signups from this IP address',
      details: { limit: 'failedIp' },
      counts: 'failure',
    },
    {
      name: 'device',
      parts: fsid ? ['device', sentinel.keyPart(fsid)] : undefined,
      message: 'Too many signups from this device',
      details: { limit: 'device', fsid },
      counts: 'success',
    },
  ]

  const counters: SignupCounterEntry[] = []
  for (const { name, parts, message, details, counts } of candidates) {
    const options = sentinel.signupLimits(name)
    if (parts && options) {
      counters.push({
        options,
        key: sentinel.limiterKey('signup', mode, ...parts),
        message,
        details,
        counts,
      })
    }
  }

  /**
   * Reserve the points before the controller, so parallel bursts cannot
   * slip through, then give back those of the counters the outcome does not
   * concern: a created account frees its failure point, a failed signup
   * (typo, email already taken) its success points. A disposable email that
   * was let through costs more, unless the counters only observe.
   */
  const weight = Math.max(
    await sentinel.weight(ctx, 'signup'),
    mode === 'block' && domain && !config.blockDisposableEmails
      ? sentinel.config.weights.disposableEmail
      : 1
  )
  const refund = async (entries: SignupCounterEntry[]) => {
    for (const counter of entries) {
      await sentinel.afterResponse(() =>
        sentinel.limiter(counter.options).decrement(counter.key, sentinel.amount(counter, weight))
      )
    }
  }
  const giveBack = (counts: SignupCounterEntry['counts']) =>
    refund(counters.filter((counter) => counter.counts === counts))

  let withinLimits = true
  const reserved: SignupCounterEntry[] = []
  try {
    for (const counter of counters) {
      const amount = sentinel.amount(counter, weight)
      const allowed = await sentinel.consume(ctx, 'signup', counter, amount)
      reserved.push(counter)
      withinLimits &&= allowed
    }
  } catch (error) {
    // Nothing was created: a client that keeps retrying while one counter
    // blocks it must not fill the others and stay blocked longer
    if (error instanceof E_TOO_MANY_ATTEMPTS) {
      await refund(reserved)
    }
    throw error
  }

  // After the counters, so a flood does not turn into calls to the API, in
  // count mode either
  if (withinLimits) {
    const { enabled, passwordField } = sentinel.config.leakedPasswords
    if (enabled) {
      sentinel.checkField(ctx, 'leakedPasswords.passwordField', passwordField)
    }
    const passwords = fieldValues(ctx, passwordField)
    const leaked = await Promise.all(
      passwords.map((password) => sentinel.leakedPasswords.isLeaked(password))
    )
    if (leaked.includes(true)) {
      try {
        // No count in the details, they are logged: a high one tells the password
        sentinel.enforce(ctx, 'leakedPasswords', new E_LEAKED_PASSWORD())
      } catch (error) {
        // Refused: a failed signup
        await giveBack('success')
        throw error
      }
    }
  }

  await next()

  const success = await sentinel.isSuccessful(ctx, config.isSuccessful)
  sentinel.logAttempt(ctx, 'signup', {
    success,
    weight,
    counters,
    account: emails[0],
  })
  await giveBack(success ? 'failure' : 'success')
}
