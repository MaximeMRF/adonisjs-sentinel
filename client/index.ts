/**
 * Sentinel browser client.
 *
 * Generates the `x-fp-token` header checked by the Sentinel middleware
 * when `fingerprint.enabled` is true.
 *
 * @example
 * import { createSentinel } from '@maximemrf/adonisjs-sentinel/client'
 *
 * const sentinel = createSentinel({ key: import.meta.env.VITE_SENTINEL_FINGERPRINT_KEY })
 *
 * // Option A: drop-in fetch
 * await sentinel.fetch('/api/v1/auth/login', { method: 'POST', body })
 *
 * // Option B: any other HTTP client, one call per request
 * const headers = await sentinel.headers()
 *
 * // Option C: Inertia v3
 * import { http } from '@inertiajs/react'
 * sentinel.installInertia(http)
 *
 * // Option D: classic HTML forms
 * sentinel.installForms('form[data-sentinel]')
 *
 * // A verdict for every visitor, once per page load
 * sentinel.beacon('/_sentinel')
 */

import type { FingerprintSignals } from '../src/fpscanner/types.js'
import { agents } from './agents.js'
import { challengeRequest } from './challenge.js'
import { collectLiveSignals, collectSignals } from './fpscanner/collect.js'
import { HEADER_NAME, encryptPayload, type SentinelPayload } from './token.js'
import { formSubmitHandler } from './forms.js'
import { withTimeout } from './timeout.js'
import {
  inertiaRequestHandler,
  type InertiaHttpLike,
  type InstallInertiaOptions,
} from './inertia.js'

export type { SentinelPayload } from './token.js'
export type { FingerprintSignals } from '../src/fpscanner/types.js'
export { encryptPayload } from './token.js'
export type { InertiaHttpLike, InertiaRequest, InstallInertiaOptions } from './inertia.js'

export interface SentinelClientOptions {
  /**
   * Must match `fingerprint.encryptionKey` on the server. Anything shipped
   * to the browser is public: this key is obfuscation, not a secret.
   */
  key: string
  /** @default 'x-fp-token' */
  headerName?: string
  /**
   * Longest wait for a token, in milliseconds. Above it, the request is sent
   * without one rather than never: the server decides. @default 3000
   */
  timeoutMs?: number
  /**
   * Route of your app protected by `middleware.sentinel('challenge')`
   * (`/_sentinel/challenge`). Set, the client asks it for a challenge before each
   * token. Without an answer just before `timeoutMs`, the token goes without
   * one: the server decides. Needs `fingerprint.challenge.enabled` on the server.
   */
  challengeUrl?: string
}

export interface SentinelClient {
  /** Builds the raw payload (useful for debugging). */
  payload(): Promise<SentinelPayload>
  /**
   * Returns a fresh encrypted token. Call it per request: each token is
   * accepted once. Rejects when it cannot be built within `timeoutMs`.
   */
  token(): Promise<string>
  /**
   * Returns `{ [headerName]: token }`, ready to spread into any headers
   * object. Never rejects: `{}` when the token cannot be built in time.
   */
  headers(): Promise<Record<string, string>>
  /** `fetch` with the token header injected. */
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>
  /**
   * Registers a request handler on the `http` client of Inertia v3. By
   * default, every request but GET and HEAD to the origin of the page gets
   * a token. Returns a function that removes it.
   */
  installInertia(http: InertiaHttpLike, options?: InstallInertiaOptions): () => void
  /**
   * Adds a token to the classic HTML forms that match a CSS selector, in a
   * hidden field, when they are submitted. Only POST forms to the same
   * origin. Select the forms of routes protected by Sentinel only: it removes
   * the field from the request, another route would keep it in its input.
   * Returns a function that stops it.
   */
  installForms(selector: string): () => void
  /**
   * Posts one token to the beacon route (`middleware.sentinel('beacon')`),
   * with the current path, so the server logs a verdict for the visitor.
   * Sends the `XSRF-TOKEN` cookie of AdonisJS as `X-XSRF-TOKEN` when there
   * is one (Shield CSRF). Never throws.
   */
  beacon(url?: string): Promise<void>
}

/** Kept from `timeoutMs` to build the token once the challenge route gave up. */
const ENCODING_MARGIN_MS = 300

/** 128 random bits, hex encoded. */
function createNonce(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** Value of a cookie readable from JavaScript. */
export function readCookie(cookies: string, name: string): string | undefined {
  for (const part of cookies.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) {
      return decodeURIComponent(rest.join('='))
    }
  }
  return undefined
}

/** The iframe signal needs `document.body`. */
function domReady(): Promise<void> {
  if (document.readyState !== 'loading') return Promise.resolve()
  return new Promise((resolve) => {
    document.addEventListener('DOMContentLoaded', () => resolve(), { once: true })
  })
}

export function createSentinel(options: SentinelClientOptions): SentinelClient {
  const key = options.key
  const headerName = options.headerName ?? HEADER_NAME
  const timeoutMs = options.timeoutMs ?? 3000
  const challengeUrl = options.challengeUrl
  if (!key) {
    // A build without the variable: no token, so the beacon would stay silent
    console.warn(
      '[sentinel] no key: set VITE_SENTINEL_FINGERPRINT_KEY and rebuild the frontend. Requests go without a browser token'
    )
  }

  let signalsPromise: Promise<FingerprintSignals> | null = null

  /**
   * FPScanner takes up to a few seconds (Worker, WebGPU, media devices):
   * the signals are collected once per page.
   */
  function getSignals(): Promise<FingerprintSignals> {
    if (signalsPromise) return signalsPromise
    signalsPromise = domReady().then(collectSignals)
    // Allow a retry if collection failed
    signalsPromise.catch(() => {
      signalsPromise = null
    })
    return signalsPromise
  }

  async function payload(): Promise<SentinelPayload> {
    const signals = await getSignals()
    // A driver or an agent can attach after the page load: automation signals
    // and agents are collected again
    const live = await collectLiveSignals()

    return {
      time: Date.now(),
      nonce: createNonce(),
      signals: { ...signals, automation: live.automation },
      agents: agents(),
    }
  }

  async function buildToken(): Promise<string> {
    return encryptPayload(await payload(), key)
  }

  async function buildChallengedToken(url: string): Promise<string> {
    const [content, challenge] = await Promise.all([
      payload(),
      challengeRequest(url, Math.max(timeoutMs - ENCODING_MARGIN_MS, timeoutMs / 2)),
    ])
    return encryptPayload({ ...content, ...challenge }, key)
  }

  function token(): Promise<string> {
    return withTimeout(challengeUrl ? buildChallengedToken(challengeUrl) : buildToken(), timeoutMs)
  }

  async function headers(): Promise<Record<string, string>> {
    try {
      return { [headerName]: await token() }
    } catch (error) {
      // A login must not depend on the browser check being able to run
      console.warn('[sentinel] request sent without a browser token:', error)
      return {}
    }
  }

  async function sentinelFetch(input: RequestInfo | URL, init: RequestInit = {}) {
    const merged = new Headers(init.headers)
    for (const [name, value] of Object.entries(await headers())) merged.set(name, value)
    return fetch(input, { ...init, headers: merged })
  }

  function installInertia(http: InertiaHttpLike, installOptions: InstallInertiaOptions = {}) {
    return http.onRequest(inertiaRequestHandler(headers, installOptions.only))
  }

  function installForms(selector: string): () => void {
    const handler = formSubmitHandler(headers, selector)
    // On the document: runs after the listeners of the form, and covers the
    // forms added to the page later
    document.addEventListener('submit', handler)
    return () => document.removeEventListener('submit', handler)
  }

  async function beacon(url = '/_sentinel'): Promise<void> {
    try {
      const beaconHeaders: Record<string, string> = {
        'content-type': 'application/json',
        'accept': 'application/json',
        // No timeout: nobody waits for a beacon
        [headerName]: await buildToken(),
      }
      const xsrf = readCookie(document.cookie, 'XSRF-TOKEN')
      if (xsrf) {
        beaconHeaders['x-xsrf-token'] = xsrf
      }
      const response = await fetch(url, {
        method: 'POST',
        headers: beaconHeaders,
        body: JSON.stringify({ page: location.pathname }),
        credentials: 'same-origin',
        keepalive: true,
      })
      // 429 is its rate limit. Anything else is a setup mistake (no route, a
      // CSRF refusal that redirects) that would stay unnoticed
      if (response.status !== 204 && response.status !== 429) {
        console.warn(
          `[sentinel] the beacon was not recorded (${url} ${response.redirected ? 'was redirected, as when Shield refuses it' : `answered ${response.status}`}). Check the route, and enableXsrfCookie in config/shield.ts`
        )
      }
    } catch {
      // A beacon is best effort: never break the page
    }
  }

  // Warm up the signals so the first request is not delayed
  if (typeof window !== 'undefined') {
    void getSignals().catch(() => {})
  }

  return {
    payload,
    token,
    headers,
    fetch: sentinelFetch,
    installInertia,
    installForms,
    beacon,
  }
}
