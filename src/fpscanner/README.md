# FPScanner fork

Browser signals and detection rules of [FPScanner](https://github.com/antoinevastel/fpscanner) by Antoine Vastel, MIT licensed (see `LICENSE`), forked from **1.0.8** (upstream commit `4255cfd`, 2026-08-05).

## Layout

| Path                                 | Content                                          | Origin                                                      |
| ------------------------------------ | ------------------------------------------------ | ----------------------------------------------------------- |
| `client/fpscanner/signals/`          | Signal collectors (browser)                      | FPScanner `src/signals/`, without `nonce`, `time` and `url` |
| `client/fpscanner/collect.ts`        | Collection of every signal                       | Rewrite of `collectFingerprint`                             |
| `client/agents.ts`                   | AI agent markers                                 | Sentinel                                                    |
| `src/fpscanner/detections/`          | The 21 detection rules (pure, run by the server) | FPScanner `src/detections/`                                 |
| `src/fpscanner/rules.ts`             | Rule list and severities                         | Rewrite of `getDetectionRules`                              |
| `src/fpscanner/fingerprint_id.ts`    | `fsid` (FS1 format), computed by the server      | `generateFingerprintScannerId`, unchanged                   |
| `src/fpscanner/shape.ts`             | Validation of the signals sent by the browser    | Sentinel                                                    |
| `src/fpscanner/types.ts`, `utils.ts` | Types and helpers                                | FPScanner                                                   |

## Changes from upstream

- **The server runs the rules and computes the fsid.** Upstream computes `fastBotDetection` in the browser, so anyone holding the (public) key can forge `false`.
- **Key given at runtime** (`createSentinel({ key })`) instead of `npx fpscanner build`, which rewrites `node_modules/fpscanner/dist`. No `javascript-obfuscator`, `terser` or `ua-parser-js` in the dependencies of the app.
- **Signals collected once per page**, automation signals again for every token (upstream collects everything, ~1 to 3 s, for each token).
- **Nonce** of 128 bits from `crypto.getRandomValues` (upstream: `Math.random`, 11 characters), single use on the server.
- **Compressed token** (deflate-raw): ~2.4 KB instead of ~8 KB, under the 8 KB header line limit of nginx. Upstream also stringifies the JSON twice.
- `cdp`: `console.debug` instead of `console.log`, so visitors do not get an `Error` in their console. Still detected over CDP (checked with `Runtime.enable`). `Error.prepareStackTrace` is put back afterwards: upstream leaves its own, and `error.stack` is no longer a string for the whole page.
- `playwright`: also `__pwClock`, set by `page.clock` without any exposed binding ([upstream PR #93](https://github.com/antoinevastel/fpscanner/pull/93)). With Playwright 1.62, `__playwright__binding__controller__` and `__pwWebSocketDispatch` always come with `__playwright__binding__`, and `__playwright_builtins__` is never set, so they are not checked.
- `headlessChromeScreenResolution` and `hasHighCPUCount` are `medium` instead of `high`: a real window can be 800x600, a workstation can have more than 70 threads.
- `ai`: `Summarizer.availability()` gives up after 1 s (`ERROR`). On a fresh Chrome profile it never settles and the token is never built (upstream PR #88, not merged).
- `worker`: reads `navigator.webdriver` when the browser exposes it. Chrome and Firefox do not expose it in workers (checked with Playwright 1.62, it stays `NA`), so `hasWebdriverWorker` does not fire there, upstream or here.
- Files formatted with the Prettier config of the package and excluded from ESLint, to stay close to upstream.

## Syncing with upstream

1. Diff upstream `src/signals/` and `src/detections/` against the tag above (format them with Prettier first).
2. Report new signals in `collect.ts` and `shape.ts`, new rules in `rules.ts`, and keep the fsid algorithm identical.
3. Update the version and commit at the top of this file.
