/**
 * Sentinel addition (not in FPScanner): AI agents that drive a real browser,
 * found by what their extension adds to the page. An extension update can
 * break a marker, so each one is checked against the real agent before it is
 * added, with the version it was checked on.
 */

/**
 * Claude in Chrome, checked on 1.0.117 (2026-12-16), over MCP and from its
 * side panel. Its cursor and indicators live in a closed shadow root. The host
 * is a bare `<div>` whose style is reset by `all: initial; display: contents`.
 * It is added when the agent takes over the tab, not when the extension is
 * only installed.
 */
function claude(): boolean {
  const roots = [document.body, document.documentElement]
  return roots.some((root) =>
    Array.from(root?.children ?? []).some((element) => {
      if (
        element.tagName !== 'DIV' ||
        element.attributes.length > 0 ||
        element.childNodes.length > 0 ||
        // Open shadow root: not the one of Claude, which is closed (null)
        element.shadowRoot
      ) {
        return false
      }
      const style = getComputedStyle(element)
      return (
        style.display === 'contents' &&
        style.color === 'rgb(0, 0, 0)' &&
        style.fontStyle === 'normal' &&
        style.fontWeight === '400'
      )
    })
  )
}

const AGENT_MARKERS: [agent: string, found: () => boolean][] = [['claude', claude]]

/** Names of the AI agents found in the page. */
export function agents(): string[] {
  return AGENT_MARKERS.filter(([, found]) => {
    try {
      return found()
    } catch {
      return false
    }
  }).map(([agent]) => agent)
}
