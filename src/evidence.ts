/**
 * Evidence of the detection rules: for each rule that matched, the signal
 * values it decided on, so a false positive can be told from a bot without
 * logging the whole fingerprint. Only used when `logging.evidence` is on.
 */

import { describeEnvironment } from './fpscanner/detections/environment.js'
import { unreadableShare } from './fpscanner/shape.js'
import type { DetectionSeverity, Fingerprint } from './fpscanner/types.js'
import type { FingerprintPayload, SentinelDetections } from './types.js'

export type RuleEvidence = { severity: DetectionSeverity } & Record<string, unknown>

/**
 * Long strings (user agents, renderers) are cut so a forged payload cannot
 * flood the logs.
 */
const MAX_STRING = 256

function clip(value: unknown): unknown {
  if (typeof value === 'string') {
    return value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…` : value
  }
  if (Array.isArray(value)) {
    return value.slice(0, 16).map(clip)
  }
  if (value && typeof value === 'object') {
    return clipDeep(value as Record<string, unknown>)
  }
  return value
}

type Extractor = (payload: FingerprintPayload, userAgentHeader?: string) => Record<string, unknown>

const contextOf = (p: FingerprintPayload, context: 'iframe' | 'webWorker') => {
  const c = p.signals.contexts[context]
  return {
    webdriver: { page: p.signals.automation.webdriver, [context]: c.webdriver },
    platform: { page: p.signals.device.platform, [context]: c.platform },
  }
}

const EXTRACTORS: Record<keyof SentinelDetections, Extractor> = {
  headlessChromeScreenResolution: (p) => {
    const s = p.signals.device.screenResolution
    return {
      screen: `${s.width}x${s.height}`,
      available: `${s.availableWidth}x${s.availableHeight}`,
      inner: `${s.innerWidth}x${s.innerHeight}`,
    }
  },
  hasWebdriver: (p) => ({ webdriver: p.signals.automation.webdriver }),
  hasWebdriverWritable: (p) => ({ webdriverWritable: p.signals.automation.webdriverWritable }),
  hasSeleniumProperty: (p) => ({ selenium: p.signals.automation.selenium }),
  hasCDP: (p) => ({
    cdp: p.signals.automation.cdp,
    note: 'also true when DevTools is open',
  }),
  hasPlaywright: (p) => ({ playwright: p.signals.automation.playwright }),
  hasImpossibleDeviceMemory: (p) => ({ memory: p.signals.device.memory }),
  hasHighCPUCount: (p) => ({ cpuCount: p.signals.device.cpuCount }),
  hasMissingChromeObject: (p) => {
    const { os, engine } = describeEnvironment({ signals: p.signals } as Fingerprint)
    return { chrome: p.signals.browser.features.chrome, os, engine }
  },
  hasWebdriverIframe: (p) => ({ webdriver: contextOf(p, 'iframe').webdriver }),
  hasWebdriverWorker: (p) => ({ webdriver: contextOf(p, 'webWorker').webdriver }),
  hasMismatchWebGLInWorker: (p) => ({
    page: { vendor: p.signals.graphics.webGL.vendor, renderer: p.signals.graphics.webGL.renderer },
    worker: {
      vendor: p.signals.contexts.webWorker.vendor,
      renderer: p.signals.contexts.webWorker.renderer,
    },
  }),
  hasMismatchPlatformIframe: (p) => ({ platform: contextOf(p, 'iframe').platform }),
  hasMismatchPlatformWorker: (p) => ({ platform: contextOf(p, 'webWorker').platform }),
  hasSwiftshaderRenderer: (p) => ({ renderer: p.signals.graphics.webGL.renderer }),
  hasUTCTimezone: (p) => ({ timezone: p.signals.locale.internationalization.timezone }),
  hasMismatchLanguages: (p) => ({
    language: p.signals.locale.languages.language,
    languages: p.signals.locale.languages.languages,
  }),
  hasInconsistentEtsl: (p) => {
    const { os, engine, isDesktop } = describeEnvironment({ signals: p.signals } as Fingerprint)
    return { etsl: p.signals.browser.etsl, engine, os, isDesktop }
  },
  hasBotUserAgent: (p) => ({
    page: p.signals.browser.userAgent,
    iframe: p.signals.contexts.iframe.userAgent,
    worker: p.signals.contexts.webWorker.userAgent,
  }),
  hasGPUMismatch: (p) => ({
    webGL: { vendor: p.signals.graphics.webGL.vendor, renderer: p.signals.graphics.webGL.renderer },
    webGPU: { vendor: p.signals.graphics.webgpu.vendor },
    userAgent: p.signals.browser.userAgent,
  }),
  hasPlatformMismatch: (p) => ({
    platform: p.signals.device.platform,
    highEntropyPlatform: p.signals.browser.highEntropyValues.platform,
    userAgent: p.signals.browser.userAgent,
  }),
  userAgentMismatch: (p, header) => ({ token: p.signals.browser.userAgent, header }),
  incompleteSignals: (p) => ({
    unreadableShare: Math.round(unreadableShare(p.signals) * 100) / 100,
  }),
  aiAgent: (p) => ({ agents: p.agents }),
  // The IP of the request is in the log line, the other one is only known hashed
  ipMismatch: () => ({ challenge: 'given to another IP address' }),
}

function clipDeep(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(value)
      .slice(0, 16)
      .map(([key, child]) => [key.slice(0, 64), clip(child)])
  )
}

/**
 * Evidence of every rule that matched, whatever its severity. Empty when
 * nothing matched.
 */
export function collectEvidence(
  payload: FingerprintPayload,
  detections: SentinelDetections,
  userAgentHeader?: string
): Record<string, RuleEvidence> {
  const evidence: Record<string, RuleEvidence> = {}
  for (const [rule, { detected, severity }] of Object.entries(detections)) {
    if (!detected) {
      continue
    }
    const extractor = EXTRACTORS[rule as keyof SentinelDetections]
    let values: Record<string, unknown> = {}
    try {
      values = extractor ? clipDeep(extractor(payload, userAgentHeader)) : {}
    } catch {
      // A rule that matched on a payload the extractor cannot read: keep the severity
    }
    evidence[rule] = { severity, ...values }
  }
  return evidence
}
