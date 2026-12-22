/**
 * Account identifier as Sentinel counts it, from an untrusted body: trimmed,
 * in lower case. Anything that is not a string or a number (array, object...)
 * is ignored. A JSON number counts like its text: a phone number sent as
 * `33612345678` finds the same user as `"33612345678"`.
 *
 * Nothing smarter on purpose. Merging more spellings (accents...) than the
 * database does would let a lookalike account clear the counter of another,
 * and Unicode normalization is quadratic on hostile input.
 */
export function normalizeAccount(input: unknown): string | undefined {
  if (typeof input !== 'string' && typeof input !== 'number') {
    return undefined
  }
  const account = String(input).trim().toLowerCase()
  return account.length > 0 ? account : undefined
}
