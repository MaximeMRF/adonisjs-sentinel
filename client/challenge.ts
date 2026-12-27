/**
 * Asks the app for a challenge (`middleware.sentinel('challenge')`): the date
 * and the random id of the next token, signed by the server.
 */

import { withTimeout } from './timeout.js'
import type { SentinelPayload } from './token.js'

export type ServerChallenge = Required<Pick<SentinelPayload, 'challenge' | 'nonce'>>

/** Undefined when the server has its challenges turned off (204). */
async function fetchChallenge(
  url: string,
  signal: AbortSignal
): Promise<ServerChallenge | undefined> {
  const response = await fetch(url, {
    // The server refuses the requests without it: another site cannot send it
    headers: { 'accept': 'application/json', 'x-sentinel-challenge': '1' },
    cache: 'no-store',
    signal,
  })
  if (response.status === 204) return undefined
  if (!response.ok) throw new Error(`answered ${response.status}`)
  const body = (await response.json()) as Partial<ServerChallenge> | null
  if (typeof body?.challenge !== 'string' || typeof body.nonce !== 'string') {
    throw new Error('not a challenge, check the route')
  }
  return { challenge: body.challenge, nonce: body.nonce }
}

/**
 * Never rejects: a login must not depend on this route. Without an answer in
 * `timeoutMs`, the token goes without a challenge and the server decides.
 */
export async function challengeRequest(
  url: string,
  timeoutMs: number
): Promise<ServerChallenge | undefined> {
  const controller = new AbortController()
  try {
    return await withTimeout(fetchChallenge(url, controller.signal), timeoutMs, 'challenge')
  } catch (error) {
    controller.abort()
    console.warn(`[sentinel] token built without a challenge (${url}):`, error)
    return undefined
  }
}
