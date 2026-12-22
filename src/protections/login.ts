import { setTimeout } from 'node:timers/promises'
import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import { errors as limiterErrors } from '@adonisjs/limiter'
import { normalizeAccount } from '../account.js'
import { E_TOO_MANY_ATTEMPTS } from '../errors.js'
import { fieldValues } from '../request_fields.js'
import type { Counter, LoginCounter, Sentinel } from '../sentinel.js'

type LoginCounterEntry = Counter & {
  onSuccess: 'decrement' | 'delete'
}

/**
 * Seconds before a slot is freed when the process stopped during a login.
 */
const SLOT_DURATION = 60

type CounterKey = Pick<Counter, 'options' | 'key'>

interface AccountsCounter {
  /** Accounts that failed. */
  counter: Counter
  /** Set once the account is counted. */
  marker: CounterKey
  /** New accounts being checked right now. */
  slots: CounterKey
  /** A point was taken before the controller (counter full, count mode). */
  charged: boolean
  hasSlot: boolean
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
  // More than one when the client sends the field in several places: each one
  // is counted, the controller may read any of them
  const values = fieldValues(ctx, config.accountField)
  const accounts = [...new Set(values.map(normalizeAccount).filter((value) => value !== undefined))]
  const account = accounts.at(0)
  // Where the database tells `Jane` from `jane`, they share a counter here:
  // logging in to `Jane` must not wipe the failures on `jane`. The reverse
  // stays possible (see the README)
  const isExact = values.length === 1 && String(values[0]).trim() === account
  if (config.rateLimit) {
    sentinel.checkField(ctx, 'login.accountField', config.accountField)
  }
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
    ...accounts.map((value) => ({
      name: 'accountAndIp' as const,
      parts: ['account-ip', sentinel.keyPart(value), ip],
      message: 'Too many login attempts for this account',
      details: { limit: 'accountAndIp', account: value },
    })),
    ...accounts.map((value) => ({
      name: 'account' as const,
      parts: ['account', sentinel.keyPart(value)],
      message: 'Too many login attempts for this account',
      details: { limit: 'account', account: value },
    })),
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
        // wipe an attack spread over many IPs. With several accounts in the
        // request, nothing tells which one logged in: no counter is wiped
        onSuccess: name === 'accountAndIp' && isExact ? 'delete' : 'decrement',
      })
    }
  }

  /**
   * Different accounts failing from this IP. Only counts once the login
   * failed: reserved like the counters above, a few people logging in at the
   * same time behind one IP would fill it without a single failure. Parallel
   * attempts wait for a slot instead, see `takeSlot`.
   *
   * A marker per IP and account remembers the accounts already counted in
   * the window: retrying the same account costs nothing more here.
   */
  const accountsOptions = account ? sentinel.loginLimits('accountsPerIp') : undefined
  const accountsPerIp: AccountsCounter | undefined = accountsOptions
    ? {
        counter: {
          options: accountsOptions,
          key: sentinel.limiterKey('login', mode, 'accounts-ip', ip),
          message: 'Too many accounts tried from this IP address',
          details: { limit: 'accountsPerIp' },
        },
        marker: {
          options: { requests: 1, duration: config.windowDuration },
          key: sentinel.limiterKey(
            'login',
            mode,
            'account-seen',
            ip,
            sentinel.keyPart(accounts.join('\n'))
          ),
        },
        slots: {
          options: { requests: accountsOptions.requests, duration: SLOT_DURATION },
          key: sentinel.limiterKey('login', mode, 'accounts-slots', ip),
        },
        charged: false,
        hasSlot: false,
      }
    : undefined

  /**
   * 1. Reserve the points BEFORE running the controller. `consume()` is
   * an atomic increment-and-check: parallel bursts cannot slip through.
   * Suspicious requests (rules matched in count mode) cost more points.
   */
  const weight = await sentinel.weight(ctx, 'login')
  const points = (counter: LoginCounterEntry) => sentinel.amount(counter, weight)
  const reserved: LoginCounterEntry[] = []
  try {
    if (accountsPerIp && mode === 'block') {
      // First: a refusal must not leave a key per account in the store
      await refuseNewAccount(sentinel, ctx, accountsPerIp)
    }
    for (const counter of counters) {
      await sentinel.consume(ctx, 'login', counter, points(counter))
      reserved.push(counter)
    }
    if (accountsPerIp && !accountsPerIp.charged) {
      await takeSlot(sentinel, ctx, accountsPerIp)
    }
  } catch (error) {
    // Refused before any password was checked: the counters already charged
    // get their points back. Otherwise a client blocked on one account that
    // keeps retrying would end up blocking everyone behind its IP. Not with
    // several accounts in the request, which no form sends: a blocked account
    // next to a random one would create keys in the store for free
    if (error instanceof E_TOO_MANY_ATTEMPTS && accounts.length <= 1) {
      for (const counter of reserved) {
        await sentinel.afterResponse(() =>
          sentinel.limiter(counter.options).decrement(counter.key, points(counter))
        )
      }
    }
    throw error
  }

  try {
    /**
     * 2. Run the controller. Errors it throws are already turned into a
     * response (400, redirect back...) when next() returns.
     */
    await next()

    /**
     * 3. Successful login: give the points back. Failures keep them.
     */
    const success = await sentinel.isSuccessful(ctx, config.isSuccessful)
    const logged = accountsPerIp ? [...counters, accountsPerIp.counter] : counters
    sentinel.logAttempt(ctx, 'login', { success, weight, counters: logged, account })
    if (success) {
      for (const counter of counters) {
        const limiter = sentinel.limiter(counter.options)
        await sentinel.afterResponse(() =>
          counter.onSuccess === 'delete'
            ? limiter.delete(counter.key)
            : limiter.decrement(counter.key, points(counter))
        )
      }
    }
    if (accountsPerIp) {
      await sentinel.afterResponse(() => settleAccount(sentinel, accountsPerIp, success))
    }
  } finally {
    // After the failure is counted: the next attempt sees one or the other
    if (accountsPerIp?.hasSlot) {
      await sentinel.afterResponse(() =>
        sentinel.limiter(accountsPerIp.slots.options).decrement(accountsPerIp.slots.key, 1)
      )
    }
  }
}

/**
 * Refuses an account not counted yet once the IP reached the limit: starts
 * the block and emits "limit:exceeded". Goes on in count mode only.
 */
async function refuseNewAccount(sentinel: Sentinel, ctx: HttpContext, accounts: AccountsCounter) {
  const { counter, marker } = accounts
  if (
    (await sentinel.limiter(marker.options).remaining(marker.key)) > 0 &&
    (await sentinel.limiter(counter.options).remaining(counter.key)) === 0
  ) {
    await sentinel.consume(ctx, 'login', counter)
    accounts.charged = true
  }
}

/**
 * Lets a new account through when the failed accounts of the IP and the ones
 * being checked right now fit in the limit together. Otherwise it waits: the
 * logins in progress either succeed and leave their slot, or fail and fill
 * the counter. So a parallel burst tries no more accounts than one attempt at
 * a time, and people logging in together are only slowed down.
 *
 * In count mode nothing waits, the counter only observes.
 */
async function takeSlot(sentinel: Sentinel, ctx: HttpContext, accounts: AccountsCounter) {
  const { counter, marker, slots } = accounts
  const limit = counter.options.requests
  const failures = sentinel.limiter(counter.options)
  const markers = sentinel.limiter(marker.options)
  const inProgress = sentinel.limiter(slots.options)
  const deadline = Date.now() + sentinel.slotTimeoutMs

  while (true) {
    // Already counted: a retry costs nothing here
    if ((await markers.remaining(marker.key)) === 0) {
      return
    }

    const left = await failures.remaining(counter.key)
    if (left === 0) {
      // Refuses the account, starts the block and emits "limit:exceeded".
      // Goes on in count mode only
      await sentinel.consume(ctx, 'login', counter)
      accounts.charged = true
      return
    }
    if (sentinel.modeFor('login') === 'count') {
      return
    }

    // Read first, so the attempts that wait do not take slots in turn
    if ((await inProgress.remaining(slots.key)) > limit - left) {
      // Taken before the failures are read again: a login ending in between
      // is seen twice at worst, never missed
      const { consumed } = await inProgress.increment(slots.key)
      if (consumed <= (await failures.remaining(counter.key))) {
        accounts.hasSlot = true
        return
      }
      await inProgress.decrement(slots.key, 1)
    }

    if (Date.now() >= deadline) {
      // Not a failure: refused without starting the block
      sentinel.enforce(
        ctx,
        'login',
        new E_TOO_MANY_ATTEMPTS('Too many logins in progress from this IP address', 1),
        { limit: 'accountsInProgress', retryAfter: 1 }
      )
      return
    }
    await setTimeout(25 + Math.random() * 50)
  }
}

/**
 * Updates the accounts counter once the login is decided. The marker is
 * atomic: of parallel failures on one account a single one counts, and of
 * parallel successes a single one takes the account off. Otherwise an
 * attacker owning one account could empty the counter with it.
 */
async function settleAccount(sentinel: Sentinel, accounts: AccountsCounter, success: boolean) {
  const { counter, marker, charged } = accounts
  const limiter = sentinel.limiter(counter.options)
  const markers = sentinel.limiter(marker.options)

  if (success) {
    const wasCounted = await markers.delete(marker.key)
    const giveBack = Number(wasCounted) + Number(charged)
    if (giveBack > 0) {
      await limiter.decrement(counter.key, giveBack)
    }
    return
  }

  const { consumed } = await markers.increment(marker.key)
  const isNew = consumed === 1
  if (isNew && !charged) {
    try {
      // consume() and not increment(): going over the limit starts the block.
      // This request already went through, hence dryRun
      await limiter.consume(counter.key, 1, { dryRun: true })
    } catch (error) {
      if (!(error instanceof limiterErrors.E_TOO_MANY_REQUESTS)) {
        throw error
      }
    }
  } else if (!isNew && charged) {
    await limiter.decrement(counter.key, 1)
  }
}
