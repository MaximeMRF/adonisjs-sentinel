import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import { E_TOO_MANY_ATTEMPTS } from '../errors.js'
import type { Counter, LoginCounter, Sentinel } from '../sentinel.js'

/**
 * Normalizes the account identifier from an untrusted body. Anything that
 * is not a string (number, array, object...) is ignored.
 */
function normalizeAccount(input: unknown): string | undefined {
  if (typeof input !== 'string') return undefined
  const account = input.trim().toLowerCase()
  return account.length > 0 ? account : undefined
}

type LoginCounterEntry = Counter & {
  onSuccess: 'decrement' | 'delete'
  /** Counts accounts, not attempts: always 1 point, whatever the weight. */
  weighted: boolean
}

/**
 * Brute force and credential stuffing protection of the login route.
 *
 * Points are reserved per IP, account (per IP and overall) and device
 * before the controller runs, so attackers are rejected before any
 * password hashing. Successful logins give the points back.
 */
export async function protectLogin(sentinel: Sentinel, ctx: HttpContext, next: NextFn) {
  const config = sentinel.config.login
  const mode = sentinel.modeFor('login')
  const ip = sentinel.ipIdentity(ctx.request.ip())
  const account = normalizeAccount(ctx.request.input(config.accountField))
  const fsid = sentinel.state(ctx).fingerprint?.fsid

  const candidates: {
    name: LoginCounter
    parts: string[] | undefined
    message: string
    details: Record<string, unknown>
  }[] = [
    {
      name: 'ip',
      parts: ['ip', ip],
      message: 'Too many login attempts from this IP address',
      details: { limit: 'ip' },
    },
    {
      name: 'accountAndIp',
      parts: account ? ['account-ip', sentinel.keyPart(account), ip] : undefined,
      message: 'Too many login attempts for this account',
      details: { limit: 'accountAndIp', account },
    },
    {
      name: 'account',
      parts: account ? ['account', sentinel.keyPart(account)] : undefined,
      message: 'Too many login attempts for this account',
      details: { limit: 'account', account },
    },
    {
      name: 'device',
      parts: fsid ? ['device', sentinel.keyPart(fsid)] : undefined,
      message: 'Too many login attempts from this device',
      details: { limit: 'device', fsid },
    },
  ]

  const counters: LoginCounterEntry[] = []
  for (const { name, parts, message, details } of candidates) {
    const options = sentinel.loginLimits(name)
    if (parts && options) {
      counters.push({
        options,
        key: sentinel.limiterKey('login', mode, ...parts),
        message,
        details,
        // The owner proved their identity from this IP. The overall account
        // counter only gets its points back: one login of the owner must not
        // wipe an attack spread over many IPs
        onSuccess: name === 'accountAndIp' ? 'delete' : 'decrement',
        weighted: true,
      })
    }
  }

  /**
   * Different accounts failing from this IP. A marker per IP and account
   * remembers the accounts already counted in the window: retrying the same
   * account costs nothing more here (the counters above handle it).
   */
  const accountsOptions = account ? sentinel.loginLimits('accountsPerIp') : undefined
  const seen = accountsOptions
    ? {
        limiter: sentinel.limiter({ requests: 1, duration: config.windowDuration }),
        key: sentinel.limiterKey('login', mode, 'account-seen', ip, sentinel.keyPart(account!)),
        accountsKey: sentinel.limiterKey('login', mode, 'accounts-ip', ip),
        counted: false,
      }
    : undefined
  if (seen && accountsOptions) {
    seen.counted = (await seen.limiter.remaining(seen.key)) === 0
    if (!seen.counted) {
      counters.push({
        options: accountsOptions,
        key: seen.accountsKey,
        message: 'Too many accounts tried from this IP address',
        details: { limit: 'accountsPerIp' },
        onSuccess: 'decrement',
        weighted: false,
      })
    }
  }

  /**
   * 1. Reserve the points BEFORE running the controller. `consume()` is
   * an atomic increment-and-check: parallel bursts cannot slip through.
   * Suspicious requests (rules matched in count mode) cost more points.
   */
  const weight = await sentinel.weight(ctx, 'login')
  const points = (counter: LoginCounterEntry) =>
    counter.weighted ? sentinel.amount(counter, weight) : 1
  const reserved: LoginCounterEntry[] = []
  try {
    for (const counter of counters) {
      await sentinel.consume(ctx, 'login', counter, points(counter))
      reserved.push(counter)
    }
  } catch (error) {
    // Refused before any password was checked: the counters already charged
    // get their points back. Otherwise a client blocked on one account that
    // keeps retrying would end up blocking everyone behind its IP
    if (error instanceof E_TOO_MANY_ATTEMPTS) {
      for (const counter of reserved) {
        await sentinel.afterResponse(() =>
          sentinel.limiter(counter.options).decrement(counter.key, points(counter))
        )
      }
    }
    throw error
  }

  /**
   * 2. Run the controller. Errors it throws are already turned into a
   * response (400, redirect back...) when next() returns.
   */
  await next()

  /**
   * 3. Successful login: give the points back. Failures keep them.
   */
  const success = await sentinel.isSuccessful(ctx, config.isSuccessful)
  sentinel.logAttempt(ctx, 'login', { success, weight, counters, account })
  if (success) {
    for (const counter of counters) {
      const limiter = sentinel.limiter(counter.options)
      await sentinel.afterResponse(() =>
        counter.onSuccess === 'delete'
          ? limiter.delete(counter.key)
          : limiter.decrement(counter.key, points(counter))
      )
    }
    if (seen?.counted && accountsOptions) {
      // Counted by an earlier failure: the owner proved their identity, the
      // account stops counting. decrement() never goes below 0, even when the
      // counter expired before the marker
      await sentinel.afterResponse(async () => {
        await seen.limiter.delete(seen.key)
        await sentinel.limiter(accountsOptions).decrement(seen.accountsKey, 1)
      })
    }
  } else if (seen && !seen.counted && counters.some((counter) => !counter.weighted)) {
    // Failed: this account is counted for the rest of the window
    await sentinel.afterResponse(() => seen.limiter.increment(seen.key))
  }
}
