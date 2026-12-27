import type { HttpContext } from '@adonisjs/core/http'
import type {
  DetectionRuleResult,
  FastBotDetectionDetails,
  FingerprintSignals,
} from './fpscanner/types.js'

/**
 * `block` rejects matching requests. `count` only logs them and lets them
 * through, to measure false positives before enforcing.
 */
export type SentinelMode = 'block' | 'count'

/**
 * Routes protected by `middleware.sentinel(route)`.
 */
export type SentinelRoute = 'login' | 'signup' | 'beacon' | 'challenge'

/**
 * Config sections that can reject a request.
 */
export type SentinelRule = 'login' | 'signup' | 'fingerprint' | 'beacon' | 'leakedPasswords'

/**
 * Resolved configuration, see `defineConfig` for the defaults.
 */
export interface SentinelConfig {
  /** Default mode for every rule. @default 'count' */
  mode: SentinelMode
  /** Limiter store of `config/limiter.ts`. @default the default store */
  limiterStore?: string
  /**
   * Requests Sentinel leaves alone: no check, no counter, no log. For your
   * monitoring, the end-to-end tests of your app or a known NAT. Only trust
   * what a client cannot forge: a secret header, or an IP read behind a
   * configured `trustProxy`.
   */
  skip?: (ctx: HttpContext) => boolean | Promise<boolean>
  /**
   * Failed logins, counted before the password is hashed: per IP, per account,
   * per device. A successful login gives its points back.
   */
  login: {
    /** Overrides the global mode. */
    mode?: SentinelMode
    /**
     * Request field holding the account identifier: set it when your form uses
     * another one (`username`, `user.email`), or failed logins are only counted
     * per IP. @default 'email'
     */
    accountField: string
    /**
     * Turns the IP and account counters off, to keep your own rate limiting
     * and only use the device counter of the browser check. @default true
     */
    rateLimit: boolean
    /** Failed logins per IP address, every account together. `false` turns the counter off. @default 50 */
    maxAttemptsPerIp: number | false
    /**
     * Failed logins per account from one IP address. Scoped to the IP, so a
     * third party cannot lock the owner out. @default 5
     */
    maxAttemptsPerAccountAndIp: number | false
    /**
     * Failed logins per account from every IP address, against attacks spread
     * over many IPs. Off by default: reaching it locks the owner out too, so
     * a third party could keep an account locked. Keep it high when you turn
     * it on (50 for example). @default false
     */
    maxAttemptsPerAccount: number | false
    /**
     * Experimental, off by default: read its limits in the README first.
     * Different accounts with a failed login from one IP address. A person
     * gets 1 or 2 accounts wrong, a credential stuffing bot tries a new one
     * at every attempt. Each account counts once per window, however many
     * times it fails, and a successful login takes its account off. Once the
     * limit is reached, the IP can only log in to accounts already counted,
     * even with the right password. In `block`, the logins on new accounts
     * wait for each other, 5 seconds at most, then get a 429. Start with 5,
     * higher when many users share one IP. @default false
     */
    maxAccountsPerIp: number | false
    /** Failed logins per browser fingerprint, when fingerprint is enabled. @default false */
    maxAttemptsPerDevice: number | false
    /** @default '15 mins' */
    windowDuration: string | number
    /** @default '15 mins' */
    blockDuration: string | number
    /**
     * Tells a successful login from a failed one, once the controller ran.
     * Needed when the controller catches the invalid credentials error
     * itself and redirects back without flashing an error.
     * @default status below 400 and no `error` / `errorsBag` flashed to the session
     */
    isSuccessful?: (ctx: HttpContext) => boolean | Promise<boolean>
  }
  /**
   * Signups per IP and per device, disposable emails, email enumeration.
   */
  signup: {
    /** Overrides the global mode. */
    mode?: SentinelMode
    /** Request field holding the email. @default 'email' */
    emailField: string
    /**
     * Rejects disposable emails with a 422. When false, they go through but
     * cost `weights.disposableEmail` signups. @default true
     */
    blockDisposableEmails: boolean
    /** Successful signups per IP address. `false` turns the counter off. @default 10 */
    maxSignupsPerIp: number | false
    /**
     * Failed signups per IP address, in the same window: email already
     * taken, validation errors... Stops email enumeration through the
     * signup form, which the success counter gives back. `false` turns
     * the counter off. @default 30
     */
    maxFailedSignupsPerIp: number | false
    /** @default '1 hour' */
    windowDuration: string | number
    /**
     * Successful signups per browser fingerprint, when fingerprint is enabled:
     * one browser creating many accounts. @default false
     */
    maxSignupsPerDevice: number | false
    /** @default '24 hours' */
    deviceWindowDuration: string | number
    /** @default '1 hour' */
    blockDuration: string | number
    /**
     * Tells a successful signup from a failed one, once the controller ran.
     * Failed signups (validation errors...) give their points back.
     * @default status below 400 and no `error` / `errorsBag` flashed to the session
     */
    isSuccessful?: (ctx: HttpContext) => boolean | Promise<boolean>
  }
  /**
   * Browser check, with the client `@maximemrf/adonisjs-sentinel/client`.
   */
  fingerprint: {
    /** Overrides the global mode. */
    mode?: SentinelMode
    /**
     * Requires the token sent by the browser client. Off by default:
     * without the client, every request would be rejected.
     * @default false
     */
    enabled: boolean
    /** Required when enabled. Shared with the browser client. */
    encryptionKey: string
    /** @default 'x-fp-token' */
    headerName: string
    /** Token lifetime, against replays. @default 60000 */
    maxAgeMs: number
    /**
     * Tolerated error of the browser clock, both ways: a token is accepted
     * from `clockSkewMs` in the future to `maxAgeMs + clockSkewMs` old. The
     * nonce is kept that long. @default 300000 (5 minutes)
     */
    clockSkewMs: number
    /**
     * Rules that never block, for a false positive of your app (`hasCDP` when
     * your users keep DevTools open). Still reported in
     * `ctx.sentinel.fingerprint.detections` and the evidence. @default []
     */
    ignoreRules: (keyof SentinelDetections)[]
    /**
     * Challenge signed by the server, asked by the client before each token
     * (`challengeUrl` option of `createSentinel`). The age and the single use of
     * a token are then checked on values the browser cannot choose. Needs the
     * route `middleware.sentinel('challenge')` and an APP_KEY.
     */
    challenge: {
      /** @default false */
      enabled: boolean
      /**
       * What a missing, invalid or expired challenge does. Start with `count`:
       * the clients still in the cache of the browsers send no challenge.
       * @default the mode of fingerprint, else the global one
       */
      mode?: SentinelMode
      /** Lifetime of a challenge, read on the clock of the server. @default 120000 */
      maxAgeMs: number
      /**
       * Challenges given per IP address (IPv6 per /64), with the durations of
       * `fingerprint`. `false` turns the limit off. @default 120
       */
      maxPerIp: number | false
    }
    /**
     * Browser tokens read per IP address (IPv6 per /64), all protected routes
     * together but the beacon, which has its own limit. Counted before the
     * token is read: every token read stores a nonce, and the key is public,
     * so a client could forge tokens to fill the limiter store. Above it,
     * `block` answers a 429 and `count` logs, without reading the token.
     * Raise it when many users share an IP. `false` turns it off. @default 30
     */
    maxTokensPerIp: number | false
    /** @default '1 min' */
    windowDuration: string | number
    /** @default '1 min' */
    blockDuration: string | number
  }
  /**
   * Rate limit of the beacon route, per IP address (IPv6 per /64): one
   * beacon per page load, so a client far above it is flooding the route.
   * In `count` mode a flood is logged as a match, without reading the token
   * nor logging a verdict. In `block` mode the beacon answers 429 before reading the
   * token: no decryption, no nonce written.
   */
  beacon: {
    /** Overrides the global mode. */
    mode?: SentinelMode
    /** Beacons per IP address. `false` turns the counter off. @default 30 */
    maxPerIp: number | false
    /** @default '1 min' */
    windowDuration: string | number
    /** @default '10 mins' */
    blockDuration: string | number
  }
  /**
   * Passwords found in known data breaches (Pwned Passwords). Checked on
   * signup, and wherever you call `sentinel.leakedPasswords.isLeaked()`.
   */
  leakedPasswords: {
    /** Overrides the global mode. `block` refuses the signup with a 422. */
    mode?: SentinelMode
    /**
     * Off by default: it is the only network call of Sentinel. The first 5
     * characters of the SHA-1 of the password are sent, never the password
     * nor its hash. @default false
     */
    enabled: boolean
    /**
     * Request field holding the password on signup. Never flashed to the
     * session by the errors of Sentinel. @default 'password'
     */
    passwordField: string
    /**
     * Leaked from this number of appearances in breaches. Half of the list
     * was seen 3 times or less: a low count is not a good password. @default 1
     */
    blockFrom: number
    /** Without an answer in time, the password is let through. At most 60000. @default 1500 */
    timeoutMs: number
    /**
     * Your own mirror of the API, answering `/range/<5 characters>` the same
     * way. @default 'https://api.pwnedpasswords.com'
     */
    baseUrl: string
    /**
     * Replaces the API with your own source. Gets the full SHA-1 (uppercase
     * hex) and returns how many times it was seen, 0 when unknown. The hash is
     * unsalted: do not log it, do not send it to a third party.
     */
    check?: (sha1: string, signal: AbortSignal) => number | Promise<number>
  }
  /**
   * Structured logs of every match (JSON with the pino logger of AdonisJS,
   * ready for Loki, Datadog, ELK...). Blocks are logged as `warn`, matches
   * let through in `count` mode as `info`, every protected attempt as
   * `debug`.
   */
  logging: {
    /** @default true */
    enabled: boolean
    /**
     * How the account (email) appears in the logs. `hash` is a keyed
     * HMAC-SHA256 (APP_KEY): the same account always gets the same value,
     * so you can follow an attack without storing emails. @default 'hash'
     */
    account: 'hash' | 'plain' | false
    /**
     * Key of the `hash` HMAC. Defaults to the `appKey` of `config/app.ts`
     * (AdonisJS v6), else the `APP_KEY` environment variable (AdonisJS v7
     * moved the key to `config/encryption.ts`). Without any key, accounts
     * are hashed with a plain SHA-256, which a list of emails can reverse.
     */
    hashKey?: string | { release(): string }
    /**
     * Adds, for every detection rule that matched (`high`, `medium` and
     * `low`), the signal values it decided on: `cpuCount: 96`, both user
     * agents of a mismatch... Requests that only match `low` / `medium`
     * rules are logged too (`info`, event `flagged`). These values describe
     * the device: only those of the matched rules are logged. @default false
     */
    evidence: boolean
  }
  /**
   * Points an attempt costs on the login and signup counters, when a rule
   * in `count` mode matched the request. A normal attempt costs 1, so a
   * suspicious client runs out of attempts sooner instead of only being
   * logged. The highest matching weight applies, capped at the limit of
   * the counter. Weights only apply
   * while the login or signup counters are in `block` mode.
   */
  weights: {
    /** Browser token missing, invalid, expired or replayed. @default 1 */
    failedBrowserCheck: number
    /** Automated browser detected by the browser check. @default 5 */
    automatedBrowser: number
    /** Disposable email on signup, when not rejected. @default 3 */
    disposableEmail: number
    /**
     * Your own signals (unusual country...): the points this attempt costs,
     * an integer of 1 or more. Keep it small, the counter per IP is shared.
     * Runs before the counters, so also for attempts they refuse, and has no
     * timeout: keep it fast. `ctx.sentinel.fingerprint` is undefined without
     * a valid browser token. An error or another value is logged and
     * ignored. Not called while the counters are in `count` mode.
     */
    custom?: (ctx: HttpContext) => number | Promise<number>
  }
}

type RootOption = 'mode' | 'limiterStore' | 'skip'

type FingerprintInput = Partial<Omit<SentinelConfig['fingerprint'], 'challenge'>> & {
  challenge?: Partial<SentinelConfig['fingerprint']['challenge']>
}

/**
 * What users write in `config/sentinel.ts`: every option is optional.
 */
export type SentinelConfigInput = Partial<Pick<SentinelConfig, RootOption>> & {
  // Mapped over `keyof Omit`, the editor shows the documentation of each section
  [Section in keyof Omit<SentinelConfig, RootOption>]?: Section extends 'fingerprint'
    ? FingerprintInput
    : Partial<SentinelConfig[Section]>
}

export interface SentinelMatch {
  rule: SentinelRule
  code: string
  /**
   * Why the browser check failed: E_FP_TOKEN_MISSING, E_FP_TOKEN_INVALID,
   * E_FP_TOKEN_EXPIRED, E_FP_TOKEN_REPLAYED, E_FP_CHALLENGE_MISSING,
   * E_FP_CHALLENGE_INVALID, E_FP_CHALLENGE_EXPIRED or E_BOT_DETECTED.
   */
  reason?: string
  message: string
  /** `count` means the request was let through. */
  mode: SentinelMode
  /** Rule specific context (disposable domain, throttled key...). */
  details?: Record<string, unknown>
}

/**
 * Decoded token of the browser client.
 */
export interface FingerprintPayload {
  /** Generation timestamp in ms. */
  time: number
  /** Random id of the token, accepted once. */
  nonce: string
  /** Signals of FPScanner, validated. */
  signals: FingerprintSignals
  /** AI agents found in the page (Sentinel signal). Empty with a 0.1 client. */
  agents: string[]
  /** Challenge signed by the server, as sent by the client: not verified yet. */
  challenge?: string
}

/**
 * The 21 rules of FPScanner plus the ones of Sentinel, evaluated by the
 * server. Only `high` rules block, the others are there for your scoring.
 */
export type SentinelDetections = FastBotDetectionDetails & {
  /** The user agent of the token is not the one of the request. */
  userAgentMismatch: DetectionRuleResult
  /** Half of the signals or more could not be read. */
  incompleteSignals: DetectionRuleResult
  /** An AI agent drives the page. It may act for a real user: never blocks. */
  aiAgent: DetectionRuleResult
  /**
   * The challenge was given to another IP address. Happens to real users (wifi
   * to 4G, IPv6 then IPv4): never blocks. Always false without a valid challenge.
   */
  ipMismatch: DetectionRuleResult
}

/**
 * What Sentinel learned about the request, for your own risk scoring.
 */
export interface SentinelRequestState {
  /** Every rule that matched, in both modes. */
  matches: SentinelMatch[]
  /** Set when a valid browser token was received. */
  fingerprint?: FingerprintPayload & {
    /** FPScanner id, computed by the server from the signals. */
    fsid: string
    detections: SentinelDetections
    /** Values behind the matched rules, with `logging.evidence`. */
    evidence?: Record<string, unknown>
  }
  /** The shared checks already ran (several Sentinel middleware on a route). */
  checked: boolean
  /** Result of the `skip` hook, asked once per request. */
  skipped?: boolean
  /**
   * Browser check of the beacon: nothing is enforced nor logged as a
   * match, the beacon writes a single verdict line instead. Only its own
   * rate limit can reject it.
   */
  observeOnly?: boolean
}

declare module '@adonisjs/core/http' {
  interface HttpContext {
    sentinel?: SentinelRequestState
  }
}
