import { Exception } from '@adonisjs/core/exceptions'
import type { HttpContext } from '@adonisjs/core/http'

const PASSWORD_NAME = /passw|passphrase|pwd/i

/**
 * Above it, the input is not flashed at all: no form has that many password
 * fields, and the session compares every field with every hidden name, so
 * thousands of them in one request would freeze the server for seconds.
 */
const MAX_PASSWORD_FIELDS = 50

/**
 * Base of the Sentinel errors. Answers like the errors of @adonisjs/auth:
 * JSON for API requests, flash message and redirect back for HTML forms.
 *
 * The client only gets a generic message and code: which counter, rule or
 * browser check matched stays on the server (`error.message`, the logs and
 * `ctx.sentinel.matches`), so an attacker cannot learn what to change.
 */
export abstract class SentinelException extends Exception {
  /**
   * Translation key, used when @adonisjs/i18n is installed.
   */
  abstract identifier: string

  /**
   * What the client gets, whatever made the request fail.
   */
  abstract publicMessage: string

  /**
   * Code sent to the client. @default the code of the error
   */
  protected publicCode() {
    return this.code
  }

  protected getResponseMessage(error: this, ctx: HttpContext) {
    if ('i18n' in ctx) {
      return (ctx.i18n as any).t(error.identifier, {}, error.publicMessage) as string
    }
    return error.publicMessage
  }

  /**
   * Fields never flashed to the session.
   */
  #hiddenFields = ['_csrf', '_method', 'password', 'password_confirmation', 'passwordConfirmation']

  /**
   * Keeps the password field of the config out of the session too. The
   * session only excludes top-level keys: `user` for `user.password`.
   */
  hidePasswordField(field: string) {
    const [key] = field.split('.')
    this.#hiddenFields.push(key, `${key}_confirmation`, `${key}Confirmation`)
  }

  /**
   * Any other top-level field named after a password (`new_password`,
   * `repeatPassword`, `pwd`) stays out of the session too.
   */
  #flashInput(ctx: HttpContext, session: any) {
    const names = Object.keys(ctx.request.original()).filter((name) => PASSWORD_NAME.test(name))
    if (names.length <= MAX_PASSWORD_FIELDS) {
      session.flashExcept([...this.#hiddenFields, ...names])
    }
  }

  /**
   * Extra fields of the JSON error.
   */
  protected meta(): Record<string, unknown> {
    return {}
  }

  async handle(error: this, ctx: HttpContext) {
    const message = this.getResponseMessage(error, ctx)

    switch (ctx.request.accepts(['html', 'application/vnd.api+json', 'json'])) {
      case 'html':
      case null: {
        const session = (ctx as any).session
        if (session) {
          error.#flashInput(ctx, session)
          session.flash('error', message)
          session.flashErrors({ [this.publicCode()!]: message })
          ctx.response.redirect('back', true)
        } else {
          ctx.response.status(error.status).send(message)
        }
        break
      }
      case 'json':
        ctx.response
          .status(error.status)
          .send({ errors: [{ code: this.publicCode(), message, ...this.meta() }] })
        break
      case 'application/vnd.api+json':
        ctx.response
          .status(error.status)
          .send({ errors: [{ code: this.publicCode(), title: message, meta: this.meta() }] })
        break
    }
  }
}

/**
 * Login or signup rate limit reached. Sets the `Retry-After` header.
 */
export class TooManyAttemptsException extends SentinelException {
  static status = 429
  static code = 'E_TOO_MANY_ATTEMPTS'
  identifier = 'errors.E_TOO_MANY_ATTEMPTS'
  publicMessage = 'Too many attempts. Please try again later'

  constructor(
    /** Which limit was reached, for the logs. */
    message: string,
    /** Seconds before a new attempt is allowed. */
    public retryAfter: number
  ) {
    super(message)
  }

  protected meta() {
    return { retryAfter: this.retryAfter }
  }

  async handle(error: this, ctx: HttpContext) {
    ctx.response.header('Retry-After', String(error.retryAfter))
    return super.handle(error, ctx)
  }
}

/**
 * Signup with a disposable email address.
 */
export class DisposableEmailException extends SentinelException {
  static status = 422
  static code = 'E_DISPOSABLE_EMAIL'
  identifier = 'errors.E_DISPOSABLE_EMAIL'
  publicMessage = 'This email address cannot be used'

  constructor(message = 'Disposable email addresses are not allowed') {
    super(message)
  }
}

/**
 * Signup with a password found in a data breach. Told to the client: it is
 * the password they are choosing, they can only fix it if they know.
 */
export class LeakedPasswordException extends SentinelException {
  static status = 422
  static code = 'E_LEAKED_PASSWORD'
  identifier = 'errors.E_LEAKED_PASSWORD'
  publicMessage = 'This password appeared in a data breach. Please choose another one'

  constructor(message = 'Password found in a data breach') {
    super(message)
  }
}

/**
 * Missing, invalid, expired or replayed browser token, or automated browser.
 */
export class BotDetectedException extends SentinelException {
  static status = 403
  static code = 'E_BOT_DETECTED'
  identifier = 'errors.E_REQUEST_BLOCKED'
  publicMessage = 'Request blocked'

  constructor(
    message = 'Browser verification failed',
    /**
     * E_FP_TOKEN_MISSING, E_FP_TOKEN_INVALID, E_FP_TOKEN_EXPIRED,
     * E_FP_TOKEN_REPLAYED, E_FP_CHALLENGE_MISSING, E_FP_CHALLENGE_INVALID,
     * E_FP_CHALLENGE_EXPIRED or E_BOT_DETECTED. Never sent to the client.
     */
    public reason = 'E_BOT_DETECTED'
  ) {
    super(message)
  }

  /**
   * "Bot detected" would tell a bot what to fix.
   */
  protected publicCode() {
    return 'E_REQUEST_BLOCKED'
  }
}

export const E_TOO_MANY_ATTEMPTS = TooManyAttemptsException
export const E_DISPOSABLE_EMAIL = DisposableEmailException
export const E_LEAKED_PASSWORD = LeakedPasswordException
export const E_BOT_DETECTED = BotDetectedException

export const errors = {
  E_TOO_MANY_ATTEMPTS,
  E_DISPOSABLE_EMAIL,
  E_LEAKED_PASSWORD,
  E_BOT_DETECTED,
}
