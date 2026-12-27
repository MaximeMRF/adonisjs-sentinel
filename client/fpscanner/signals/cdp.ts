import { ERROR } from '../../../src/fpscanner/utils.js'

export function cdp() {
  const original = Object.getOwnPropertyDescriptor(Error, 'prepareStackTrace')
  try {
    let wasAccessed = false
    ;(Error as any).prepareStackTrace = function () {
      wasAccessed = true
      return ''
    }
    const err = new Error('')
    // Sentinel: console.debug instead of console.log, so visitors do not get an
    // Error in their console. CDP still serializes it (Runtime.consoleAPICalled).
    console.debug(err)

    return wasAccessed
  } catch (e) {
    return ERROR
  } finally {
    // Sentinel: put back, or `error.stack` is no longer a string for the whole
    // page, which breaks the error reporters (Sentry...)
    if (original) Object.defineProperty(Error, 'prepareStackTrace', original)
    else delete (Error as any).prepareStackTrace
  }
}
