import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { Socket } from 'node:net'
import { IncomingMessage, ServerResponse } from 'node:http'
import type { HttpContext } from '@adonisjs/core/http'
import { LoggerFactory } from '@adonisjs/core/factories/logger'
import { HttpContextFactory, RequestFactory, ResponseFactory } from '@adonisjs/core/factories/http'
import { LimiterManager, stores } from '@adonisjs/limiter'
import { defineConfig } from '../src/define_config.js'
import { encryptFingerprint } from '../src/fingerprint.js'
import SentinelMiddleware from '../src/middleware/sentinel_middleware.js'
import { Sentinel } from '../src/sentinel.js'
import type { FingerprintSignals } from '../src/fpscanner/types.js'
import type { FingerprintPayload, SentinelConfigInput, SentinelRoute } from '../src/types.js'

export const KEY = 'test-fingerprint-key'
export const APP_KEY = 'test-app-key-of-32-characters-xx'

/**
 * Sentinel on an in-memory limiter.
 */
export function createSentinel(
  config: SentinelConfigInput = {},
  logKey?: string,
  emitter?: { emit(event: string, data: unknown): unknown }
) {
  const limiter = new LimiterManager(
    {
      default: 'memory',
      stores: { memory: stores.memory({}) },
    },
    emitter as any
  )
  const logger = new LoggerFactory().merge({ enabled: false }).create()

  // The tests enforce unless they ask for count, the default of apps
  return new Sentinel(defineConfig({ mode: 'block', ...config }), limiter, logger, logKey, {
    appKey: APP_KEY,
  })
}

export type LogEntry = { level: string; fields: any; message: string }

/**
 * Replaces the logger of the request, recording what is logged.
 */
export function captureLogs(ctx: HttpContext): LogEntry[] {
  const entries: LogEntry[] = []
  const record = (level: string) => (fields: any, message: string) => {
    entries.push({ level, fields, message })
  }
  ;(ctx as any).logger = { warn: record('warn'), info: record('info'), debug: record('debug') }
  return entries
}

/**
 * HTTP context of a request coming from `ip`, with a parsed body.
 */
export function createContext(
  options: {
    ip?: string
    body?: Record<string, unknown>
    headers?: Record<string, string>
    /** Reads the IP from `X-Forwarded-For`, as behind a trusted proxy. */
    trustProxy?: boolean
  } = {}
): HttpContext {
  const req = new IncomingMessage(new Socket())
  Object.defineProperty(req.socket, 'remoteAddress', { value: options.ip ?? '203.0.113.7' })
  req.headers = { ...options.headers }
  const res = new ServerResponse(req)

  const request = new RequestFactory()
    .merge({ req, res, ...(options.trustProxy ? { config: { trustProxy: () => true } } : {}) })
    .create()
  const response = new ResponseFactory().merge({ req, res }).create()
  const ctx = new HttpContextFactory().merge({ request, response }).create()
  ctx.request.updateBody(options.body ?? {})
  return ctx
}

/**
 * Fake session, recording what is flashed.
 */
export function fakeSession(ctx: HttpContext, flashed: Record<string, unknown> = {}) {
  const session = {
    flashed,
    responseFlashMessages: { has: (key: string) => key in flashed },
    flashExcept: () => {},
    // Called by `redirect('back')` once @adonisjs/session is loaded
    pull: () => undefined,
    flash: (key: string, value: unknown) => {
      flashed[key] = value
    },
    flashErrors: (errors: Record<string, string>) => {
      flashed.errorsBag = errors
    },
  }
  ;(ctx as any).session = session
  return session
}

/**
 * Signals of a desktop Chrome on Linux, captured with the client and
 * cleaned of the headless traits.
 */
const CHROME_SIGNALS: FingerprintSignals = JSON.parse(
  readFileSync(new URL('./fixtures/chrome_signals.json', import.meta.url), 'utf8')
)

export const USER_AGENT = CHROME_SIGNALS.browser.userAgent as string

export function browserSignals(edit?: (signals: FingerprintSignals) => void): FingerprintSignals {
  const signals = structuredClone(CHROME_SIGNALS)
  edit?.(signals)
  return signals
}

export type TokenInput = Partial<Omit<FingerprintPayload, 'signals'>> & {
  signals?: (signals: FingerprintSignals) => void
}

/**
 * Fresh token of a regular browser, with a new nonce at every call.
 */
export function fingerprintToken(payload: TokenInput = {}, key = KEY) {
  return encryptFingerprint(
    {
      time: Date.now(),
      nonce: randomBytes(16).toString('hex'),
      agents: [],
      ...payload,
      signals: browserSignals(payload.signals),
    },
    key
  )
}

/**
 * Runs a middleware with a controller answering `status`.
 */
export async function run(
  middleware: { handle(ctx: HttpContext, next: () => Promise<void>): Promise<unknown> },
  ctx: HttpContext,
  controller: (ctx: HttpContext) => void = (c) => c.response.status(200)
) {
  let reached = false
  await middleware.handle(ctx, async () => {
    reached = true
    controller(ctx)
  })
  return reached
}

/**
 * `middleware.sentinel(route)`
 */
export function protect(sentinel: Sentinel, route?: SentinelRoute) {
  const middleware = new SentinelMiddleware(sentinel)
  return {
    handle: (ctx: HttpContext, next: () => Promise<void>) => middleware.handle(ctx, next, route),
  }
}
