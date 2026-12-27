/**
 * Sentinel client token encoder.
 *
 * No DOM access, so it can run in the browser and be tested from Node
 * against the server `decryptFingerprint`.
 *
 * Format: `z.` + base64( deflate-raw(utf8(JSON)) XOR utf8(key) ), or `j.`
 * without compression when CompressionStream is missing. Compressed, the
 * signals of FPScanner fit in ~2 KB instead of ~6 KB: proxies such as nginx
 * reject header lines above 8 KB by default.
 */

import type { FingerprintSignals } from '../src/fpscanner/types.js'

export interface SentinelPayload {
  /** Generation timestamp in ms, checked server-side against `maxAgeMs`. */
  time: number
  /** Random id of this token. The server accepts each nonce once. */
  nonce: string
  /** Raw signals of FPScanner. The server runs the detection rules on them. */
  signals: FingerprintSignals
  /** AI agents found in the page. */
  agents: string[]
  /** Challenge signed by the server. Its id is then the `nonce`. */
  challenge?: string
}

export const HEADER_NAME = 'x-fp-token'

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  // Chunked to avoid call stack limits on large payloads
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize))
  }
  return btoa(binary)
}

async function deflate(data: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([data as BlobPart])
    .stream()
    .pipeThrough(new CompressionStream('deflate-raw'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

export async function encryptPayload(payload: SentinelPayload, key: string): Promise<string> {
  if (!key) {
    throw new Error('[sentinel] Encryption key must not be empty.')
  }

  const encoder = new TextEncoder()
  const json = encoder.encode(JSON.stringify(payload))
  const compressed = typeof CompressionStream === 'function'
  const data = compressed ? await deflate(json) : json
  const keyBytes = encoder.encode(key)
  const out = new Uint8Array(data.length)

  for (const [i, datum] of data.entries()) {
    out[i] = datum ^ keyBytes[i % keyBytes.length]
  }

  return `${compressed ? 'z' : 'j'}.${bytesToBase64(out)}`
}
