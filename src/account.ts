/**
 * Account identifier as Sentinel counts it, from an untrusted body. Anything
 * that is not a string or a number (array, object...) is ignored.
 *
 * - A JSON number counts like its text: a phone number sent as `33612345678`
 *   finds the same user as `"33612345678"`.
 * - Case, accents and invisible characters do not count: MySQL compares
 *   `jane` and `jané` as equal by default, so each spelling would otherwise
 *   give a bot new tries on the same account.
 */
export function normalizeAccount(input: unknown): string | undefined {
  if (typeof input !== 'string' && typeof input !== 'number') {
    return undefined
  }
  const account = String(input)
    .normalize('NFKD')
    .replaceAll(/[\p{M}\p{Cf}\p{Cc}]/gu, '')
    .trim()
    .toLowerCase()
  return account.length > 0 ? account : undefined
}
