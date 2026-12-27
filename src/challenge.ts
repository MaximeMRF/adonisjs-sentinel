import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

/**
 * Challenge: a dated ticket signed by the server, that the browser client puts
 * in its token. The clock and the random id of the token then come from the
 * server, so a token cannot be prepared ahead without asking for one.
 *
 * Format: `v1.<base64url(json)>.<base64url(hmac)>`. The signature covers the
 * encoded string as a whole and is checked before anything is decoded: no
 * boundary between two fields can be moved (the flaw of CVE-2025-68113).
 */
const VERSION = 'v1'

/** A real challenge is under 200 characters. */
export const MAX_CHALLENGE_LENGTH = 512

/**
 * Tolerated drift between the clocks of two servers of the same app.
 */
export const SERVER_CLOCK_DRIFT_MS = 5000

export type ChallengeFailure = 'missing' | 'invalid' | 'expired'

export type ChallengeResult =
  | { valid: true; id: string; ipMatches: boolean }
  | { valid: false; failure: ChallengeFailure; ageMs?: number }

/**
 * Key of the challenges: derived from the APP_KEY, so a signature made here is
 * of no use anywhere else in the app.
 */
export function deriveChallengeKey(appKey: string): Buffer {
  return createHmac('sha256', appKey).update('sentinel:challenge:v1').digest()
}

function sign(key: Buffer, signed: string): Buffer {
  return createHmac('sha256', key).update(signed).digest()
}

/**
 * Keyed and salted with the id: the challenge travels through the browser, it
 * tells nothing about the address the server sees.
 */
function ipTag(key: Buffer, id: string, ip: string): string {
  return createHmac('sha256', key).update(`ip:${id}:${ip}`).digest('base64url').slice(0, 22)
}

/**
 * `ip` is the rate limit identity of the address (IPv6 per /64).
 */
export function issueChallenge(key: Buffer, ip: string, now = Date.now()) {
  const id = randomBytes(16).toString('hex')
  const content = JSON.stringify({ iat: now, id, ip: ipTag(key, id, ip) })
  const signed = `${VERSION}.${Buffer.from(content).toString('base64url')}`
  return { challenge: `${signed}.${sign(key, signed).toString('base64url')}`, id }
}

/**
 * Signature, then age. The single use is checked by the caller, which owns
 * the store.
 */
export function verifyChallenge(
  key: Buffer,
  challenge: string | undefined,
  options: { ip: string; maxAgeMs: number; now?: number }
): ChallengeResult {
  if (challenge === undefined) {
    return { valid: false, failure: 'missing' }
  }
  const end = challenge.lastIndexOf('.')
  if (
    challenge.length > MAX_CHALLENGE_LENGTH ||
    !challenge.startsWith(`${VERSION}.`) ||
    end <= VERSION.length
  ) {
    return { valid: false, failure: 'invalid' }
  }

  const signed = challenge.slice(0, end)
  // Compared as text: base64url decoding ignores stray characters, several
  // strings would pass for the same signature
  const expected = Buffer.from(sign(key, signed).toString('base64url'))
  const received = Buffer.from(challenge.slice(end + 1))
  if (received.length !== expected.length || !timingSafeEqual(received, expected)) {
    return { valid: false, failure: 'invalid' }
  }

  // Signed by us: the content has the shape written by `issueChallenge`
  const { iat, id, ip } = JSON.parse(
    Buffer.from(signed.slice(VERSION.length + 1), 'base64url').toString('utf8')
  ) as { iat: number; id: string; ip: string }

  const ageMs = (options.now ?? Date.now()) - iat
  if (ageMs > options.maxAgeMs || ageMs < -SERVER_CLOCK_DRIFT_MS) {
    return { valid: false, failure: 'expired', ageMs }
  }
  return { valid: true, id, ipMatches: ip === ipTag(key, id, options.ip) }
}
