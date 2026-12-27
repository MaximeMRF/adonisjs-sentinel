import { inject } from '@adonisjs/core'
import { RuntimeException } from '@adonisjs/core/exceptions'
import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import { protectBeacon } from '../protections/beacon.js'
import { protectChallenge } from '../protections/challenge.js'
import { protectLogin } from '../protections/login.js'
import { protectSignup } from '../protections/signup.js'
// Value import: the container reads the constructor types to inject Sentinel
// eslint-disable-next-line @typescript-eslint/consistent-type-imports
import { Sentinel } from '../sentinel.js'
import type { SentinelRoute } from '../types.js'

const ROUTES: SentinelRoute[] = ['login', 'signup', 'beacon', 'challenge']

/**
 * The Sentinel middleware.
 *
 * - `middleware.sentinel('login')`: brute force and credential stuffing
 * - `middleware.sentinel('signup')`: disposable emails and fake accounts
 * - `middleware.sentinel('beacon')`: one browser verdict per page load, only rate limited per IP
 * - `middleware.sentinel('challenge')`: signed challenge for the browser client, only rate limited per IP
 * - `middleware.sentinel()`: browser token only, for any sensitive route
 */
@inject()
export default class SentinelMiddleware {
  constructor(protected sentinel: Sentinel) {}

  async handle(ctx: HttpContext, next: NextFn, route?: SentinelRoute) {
    if (route !== undefined && !ROUTES.includes(route)) {
      throw new RuntimeException(
        `Unknown Sentinel route "${route}". Use middleware.sentinel('login'), middleware.sentinel('signup'), middleware.sentinel('beacon'), middleware.sentinel('challenge') or middleware.sentinel()`
      )
    }

    // First: the field must not reach the controller, even when skipped
    this.sentinel.takeFormToken(ctx)

    // Asks the `skip` hook itself: a skipped request still gets its challenge
    if (route === 'challenge') {
      return protectChallenge(this.sentinel, ctx)
    }

    if (await this.sentinel.isSkipped(ctx)) {
      // The beacon answers nothing else, so a skipped one only gets its 204
      return route === 'beacon' ? ctx.response.noContent() : next()
    }

    // Before the shared checks: the beacon turns enforcement off for the request
    if (route === 'beacon') {
      return protectBeacon(this.sentinel, ctx)
    }

    await this.sentinel.check(ctx)

    if (route === 'login') {
      return protectLogin(this.sentinel, ctx, next)
    }
    if (route === 'signup') {
      return protectSignup(this.sentinel, ctx, next)
    }
    return next()
  }
}
