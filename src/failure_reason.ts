/**
 * Short name of a failure (`TimeoutError`, `ENOTFOUND`...), for the logs. An
 * error thrown by the code of the app is never logged itself: the one of an
 * HTTP client can hold the URL and the headers it sent, so a token or the
 * hash of a password.
 */
export function failureReason(error: unknown): string {
  const { code, cause, name } = (error ?? {}) as {
    code?: unknown
    cause?: { code?: unknown }
    name?: unknown
  }
  return String([code, cause?.code, name].find((value) => typeof value === 'string') ?? 'Error')
}
