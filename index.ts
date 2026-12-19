/*
|--------------------------------------------------------------------------
| Package entrypoint
|--------------------------------------------------------------------------
*/

export { configure } from './configure.js'
export { stubsRoot } from './stubs/main.js'
export { defineConfig, DEFAULT_FINGERPRINT_KEY } from './src/define_config.js'
export { Sentinel, type SentinelConfigSource, type SentinelOptions } from './src/sentinel.js'
export { errors } from './src/errors.js'
export { encryptFingerprint, decryptFingerprint } from './src/fingerprint.js'

/**
 * Types only: brings `vine.string().notDisposable()` and `ctx.sentinel` to
 * the app, without importing @vinejs/vine at runtime (optional peer).
 */
export type {} from './src/vine.js'
export type * from './src/types.js'
