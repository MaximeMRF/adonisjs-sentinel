import { inflateRawSync } from 'node:zlib'
import { fingerprintId } from './fpscanner/fingerprint_id.js'
import { runDetectionRules } from './fpscanner/rules.js'
import { parseSignals, unreadableShare } from './fpscanner/shape.js'
import { usableString } from './fpscanner/utils.js'
import { MAX_CHALLENGE_LENGTH } from './challenge.js'
import type { FingerprintPayload, SentinelDetections } from './types.js'

/**
 * A deflated payload above this size is refused (decompression bomb).
 */
const MAX_PAYLOAD_BYTES = 256 * 1024

/**
 * Longest fsid kept. A real one stays under 200 characters, even with the
 * longest IANA time zone.
 */
const MAX_FSID = 256

function xor(data: Uint8Array, key: string): Buffer {
  const keyBytes = Buffer.from(key, 'utf8')
  const out = Buffer.alloc(data.length)
  for (const [i, byte] of data.entries()) {
    out[i] = byte ^ keyBytes[i % keyBytes.length]
  }
  return out
}

/**
 * Decodes a token of the browser client:
 * `z.` + base64(deflate-raw(json) XOR key), or `j.` + base64(json XOR key)
 * for browsers without CompressionStream. The key is shipped to the
 * browser, so this is obfuscation against naive scripts, not a secret.
 */
export function decryptFingerprint(token: string, key: string): string {
  const [format, body = ''] = token.split('.', 2)
  const data = xor(Buffer.from(body, 'base64'), key)

  if (format === 'z') {
    return inflateRawSync(data, { maxOutputLength: MAX_PAYLOAD_BYTES }).toString('utf8')
  }
  if (format === 'j' && data.length <= MAX_PAYLOAD_BYTES) {
    return data.toString('utf8')
  }
  throw new Error('Unknown token format')
}

/**
 * Inverse of `decryptFingerprint` (the encoder of the browser client), for
 * tests and server side clients.
 */
export { encryptPayload as encryptFingerprint } from '../client/token.js'

/**
 * Decoded and validated payload, or null when the token is not one of ours.
 * Unknown fields are dropped.
 */
export function parseFingerprint(token: string, key: string): FingerprintPayload | null {
  let payload: unknown
  try {
    payload = JSON.parse(decryptFingerprint(token, key))
  } catch {
    return null
  }

  if (typeof payload !== 'object' || payload === null) {
    return null
  }

  // Clients of 0.1, still in the cache of a browser, send no agents
  const { time, nonce, signals, agents = [], challenge } = payload as Record<string, unknown>
  const parsedSignals = parseSignals(signals)
  if (
    typeof time !== 'number' ||
    !Number.isFinite(time) ||
    typeof nonce !== 'string' ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(nonce) ||
    !Array.isArray(agents) ||
    agents.length > 16 ||
    !agents.every((agent) => typeof agent === 'string' && agent.length <= 64) ||
    !parsedSignals
  ) {
    return null
  }

  // A challenge that cannot be ours stays in as an empty one, refused later:
  // dropped, it would read as a client that never asked for one
  const isReadable = typeof challenge === 'string' && challenge.length <= MAX_CHALLENGE_LENGTH
  return {
    time,
    nonce,
    signals: parsedSignals,
    agents,
    ...(challenge === undefined ? {} : { challenge: isReadable ? challenge : '' }),
  }
}

/**
 * Rules of FPScanner plus the ones of Sentinel, run on the server from the
 * raw signals: a verdict sent by the browser would be forged as easily as
 * the token itself. `userAgent` is the `User-Agent` header of the request,
 * `ipMismatch` the verdict of the challenge.
 */
export function detectBot(payload: FingerprintPayload, userAgent?: string, ipMismatch = false) {
  const fpscanner = runDetectionRules(payload.signals)
  const tokenUserAgent = usableString(payload.signals.browser.userAgent)

  const detections: SentinelDetections = {
    ...fpscanner,
    // A token generated in a browser, then sent by a script
    userAgentMismatch: {
      detected:
        userAgent !== undefined && tokenUserAgent !== undefined && userAgent !== tokenUserAgent,
      severity: 'high',
    },
    // Most signals blanked: a browser fills almost all of them
    incompleteSignals: { detected: unreadableShare(payload.signals) >= 0.5, severity: 'medium' },
    aiAgent: { detected: payload.agents.length > 0, severity: 'medium' },
    ipMismatch: { detected: ipMismatch, severity: 'medium' },
  }

  // Bounded by the shape checks already, capped in case a future signal is not
  return { fsid: fingerprintId(payload.signals, fpscanner).slice(0, MAX_FSID), detections }
}
