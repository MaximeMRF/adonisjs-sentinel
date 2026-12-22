import { readFileSync } from 'node:fs'
import { domainToASCII } from 'node:url'

/**
 * Snapshot of github.com/disposable-email-domains/disposable-email-domains
 * (CC0), bundled so the check works offline and from the first request.
 */
const BUNDLED_LIST = new URL('../../data/disposable_email_domains.txt', import.meta.url)

/**
 * Longest domain name of the DNS (a final dot comes on top).
 */
const MAX_DOMAIN = 253

export function parseDomains(text: string): string[] {
  return text
    .split('\n')
    .map((domain) => domain.trim().toLowerCase())
    .filter((domain) => domain.length > 0 && !domain.startsWith('#'))
}

/**
 * Disposable email domains, in memory. The bundled list is read on first
 * use and updated with the releases of the package: no network call.
 */
export class DisposableEmails {
  #domains?: Set<string>

  get size() {
    return this.#load().size
  }

  #load(): Set<string> {
    this.#domains ??= new Set(parseDomains(readFileSync(BUNDLED_LIST, 'utf8')))
    return this.#domains
  }

  /**
   * Adds domains of your own.
   */
  add(...domains: string[]) {
    const known = this.#load()
    for (const domain of domains) {
      known.add(domain.trim().toLowerCase())
    }
  }

  /**
   * Disposable domain of the email, or null. Subdomains of a listed domain
   * are disposable too (`x.mailinator.com`). Invalid input returns null and
   * is left to the validation of the app.
   */
  domainOf(email: unknown): string | null {
    if (typeof email !== 'string') {
      return null
    }

    const at = email.lastIndexOf('@')
    if (at < 1) {
      return null
    }

    const domains = this.#load()
    const domain = email.slice(at + 1).trim()
    // Runs before the validator of the app: without this limit, 100 KB of
    // labels would freeze the server for seconds
    if (domain.length > MAX_DOMAIN + 1) {
      return null
    }
    // `ⓜailinator.com` is delivered to mailinator.com. Empty when it is invalid
    const ascii = domainToASCII(domain) || domain
    const labels = ascii.toLowerCase().replace(/\.$/, '').split('.')

    for (let i = 0; i < labels.length - 1; i++) {
      const candidate = labels.slice(i).join('.')
      if (domains.has(candidate)) {
        return candidate
      }
    }
    return null
  }

  isDisposable(email: unknown): boolean {
    return this.domainOf(email) !== null
  }
}
