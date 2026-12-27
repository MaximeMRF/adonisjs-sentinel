import type { HttpContext } from '@adonisjs/core/http'
import { E_TOO_MANY_ATTEMPTS } from '../errors.js'
import type { Sentinel } from '../sentinel.js'

/**
 * Sent by the browser client. Another site cannot add a header to a request
 * unless the CORS config of the app lets it: without this check, a page with
 * 200 `<img>` of this route would use up the challenges of its visitors.
 */
export const CHALLENGE_HEADER = 'x-sentinel-challenge'

/**
 * Challenge route: gives the browser client the signed ticket it puts in its
 * next token. The challenge is not stored, only a counter per IP.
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

  // Before the counter: such a request must cost nothing to the visitor
  if (!ctx.request.header(CHALLENGE_HEADER)) {
    return ctx.response.status(400)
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
