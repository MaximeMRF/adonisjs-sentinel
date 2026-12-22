/**
 * Detection rules of FPScanner (`getDetectionRules` / `runDetectionRules`),
 * run on the server: a verdict computed in the browser can be forged by
 * anyone holding the key.
 */

import { hasBotUserAgent } from './detections/hasBotUserAgent.js'
import { hasCDP } from './detections/hasCDP.js'
import { hasGPUMismatch } from './detections/hasGPUMismatch.js'
import { hasHeadlessChromeScreenResolution } from './detections/hasHeadlessChromeScreenResolution.js'
import { hasHighCPUCount } from './detections/hasHighCPUCount.js'
import { hasImpossibleDeviceMemory } from './detections/hasImpossibleDeviceMemory.js'
import { hasInconsistentEtsl } from './detections/hasInconsistentEtsl.js'
import { hasMismatchLanguages } from './detections/hasMismatchLanguages.js'
import { hasMismatchPlatformIframe } from './detections/hasMismatchPlatformIframe.js'
import { hasMismatchPlatformWorker } from './detections/hasMismatchPlatformWorker.js'
import { hasMismatchWebGLInWorker } from './detections/hasMismatchWebGLInWorker.js'
import { hasMissingChromeObject } from './detections/hasMissingChromeObject.js'
import { hasPlatformMismatch } from './detections/hasPlatformMismatch.js'
import { hasPlaywright } from './detections/hasPlaywright.js'
import { hasSeleniumProperty } from './detections/hasSeleniumProperty.js'
import { hasSwiftshaderRenderer } from './detections/hasSwiftshaderRenderer.js'
import { hasUTCTimezone } from './detections/hasUTCTimezone.js'
import { hasWebdriver } from './detections/hasWebdriver.js'
import { hasWebdriverIframe } from './detections/hasWebdriverIframe.js'
import { hasWebdriverWorker } from './detections/hasWebdriverWorker.js'
import { hasWebdriverWritable } from './detections/hasWebdriverWritable.js'
import type {
  DetectionSeverity,
  FastBotDetectionDetails,
  Fingerprint,
  FingerprintSignals,
} from './types.js'

/**
 * Severities of upstream, except the screen and CPU rules: `medium` here,
 * a real 800x600 window or a workstation with many threads must not block.
 */
const RULES: [
  name: keyof FastBotDetectionDetails,
  severity: DetectionSeverity,
  test: (fingerprint: Fingerprint) => boolean,
][] = [
  ['headlessChromeScreenResolution', 'medium', hasHeadlessChromeScreenResolution],
  ['hasWebdriver', 'high', hasWebdriver],
  ['hasWebdriverWritable', 'high', hasWebdriverWritable],
  ['hasSeleniumProperty', 'high', hasSeleniumProperty],
  ['hasCDP', 'high', hasCDP],
  ['hasPlaywright', 'high', hasPlaywright],
  ['hasImpossibleDeviceMemory', 'high', hasImpossibleDeviceMemory],
  ['hasHighCPUCount', 'medium', hasHighCPUCount],
  ['hasMissingChromeObject', 'high', hasMissingChromeObject],
  ['hasWebdriverIframe', 'high', hasWebdriverIframe],
  ['hasWebdriverWorker', 'high', hasWebdriverWorker],
  ['hasMismatchWebGLInWorker', 'high', hasMismatchWebGLInWorker],
  ['hasMismatchPlatformIframe', 'high', hasMismatchPlatformIframe],
  ['hasMismatchPlatformWorker', 'high', hasMismatchPlatformWorker],
  ['hasSwiftshaderRenderer', 'low', hasSwiftshaderRenderer],
  ['hasUTCTimezone', 'medium', hasUTCTimezone],
  ['hasMismatchLanguages', 'low', hasMismatchLanguages],
  ['hasInconsistentEtsl', 'high', hasInconsistentEtsl],
  ['hasBotUserAgent', 'high', hasBotUserAgent],
  ['hasGPUMismatch', 'high', hasGPUMismatch],
  ['hasPlatformMismatch', 'high', hasPlatformMismatch],
]

export const RULE_NAMES = RULES.map(([name]) => name)

/**
 * Runs every rule. A rule that throws counts as not detected, like in
 * FPScanner: the payload is validated beforehand, so a throw is a bug.
 */
export function runDetectionRules(signals: FingerprintSignals): FastBotDetectionDetails {
  const fingerprint = { signals } as Fingerprint
  const results = {} as FastBotDetectionDetails

  for (const [name, severity, test] of RULES) {
    let detected = false
    try {
      detected = test(fingerprint) === true
    } catch {}
    results[name] = { detected, severity }
  }

  return results
}
