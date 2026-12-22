import type { HttpContext } from '@adonisjs/core/http'

function nested(data: unknown, path: string): unknown {
  let value = data
  for (const segment of path.split('.')) {
    if (typeof value !== 'object' || value === null || !Object.hasOwn(value, segment)) {
      return undefined
    }
    value = (value as Record<string, unknown>)[segment]
  }
  return value
}

/**
 * Every value the controller may read for a field, without duplicates. There
 * is a single one, unless the client plays with where it writes the field:
 *
 * - in the query string and in the body: `request.input()` and the validators
 *   read the first, `request.body()` the second;
 * - for `user.email`, as `{ user: { email } }` and as a literal `"user.email"`
 *   key: validators read the first, `request.input()` the second.
 *
 * Checking one of them would let the client show us a value and use another.
 */
export function fieldValues(ctx: HttpContext, path: string): unknown[] {
  const { request } = ctx
  const body: Record<string, unknown> = request.body() ?? {}
  const values = [
    request.input(path),
    nested(request.all(), path),
    nested(body, path),
    Object.hasOwn(body, path) ? body[path] : undefined,
  ]
  return [...new Set(values)].filter((value) => value !== undefined && value !== null)
}
