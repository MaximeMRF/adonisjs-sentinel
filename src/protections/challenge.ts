import type { HttpContext } from '@adonisjs/core/http'
import { E_TOO_MANY_ATTEMPTS } from '../errors.js'
import type { Sentinel } from '../sentinel.js'

/**
 * Challenge route: gives the browser client the signed ticket it puts in its
 * next token. Nothing is stored here, a flood only costs an HMAC.
 *
 * Answers a bare 429 above the limit, like the beacon: nothing is flashed to
 * the session of a real visitor. The client then sends its token without a
 * challenge, and the protected route decides.
 */
export async function protectChallenge(sentinel: Sentinel, ctx: HttpContext) {
  // A cached challenge would be shared by several visitors, then refused as a replay
  ctx.response.header('Cache-Control', 'no-store')

  if (!sentinel.challengeEnabled) {
    return ctx.response.noContent()
  }

  const ip = sentinel.ipIdentity(ctx.request.ip())
  const options = sentinel.challengeLimits()
  // Skipped requests get their challenge, without being counted
  if (options && !(await sentinel.isSkipped(ctx))) {
    const mode = sentinel.challengeMode
    try {
      await sentinel.consume(
        ctx,
        'fingerprint',
        {
          options,
          key: sentinel.limiterKey('fingerprint', mode, 'challenge-ip', ip),
          message: 'Too many challenges asked from this IP address',
          details: { limit: 'challengesPerIp' },
        },
        1,
        mode
      )
    } catch (error) {
      if (error instanceof E_TOO_MANY_ATTEMPTS) {
        ctx.response.header('Retry-After', String(error.retryAfter))
        return ctx.response.status(429)
      }
      // Even the memory fallback failed: a login matters more than this limit
      sentinel.warnStoreFailure(error)
    }
  }

  const { challenge, id } = sentinel.issueChallenge(ip)
  return ctx.response.json({ challenge, nonce: id })
}
