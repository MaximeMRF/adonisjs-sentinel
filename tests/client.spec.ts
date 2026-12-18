import { test } from '@japa/runner'
import { createSentinel } from '../client/index.js'
import { inertiaRequestHandler } from '../client/inertia.js'
import { agents } from '../client/agents.js'
import { encryptPayload } from '../client/token.js'
import { SUMMARIZER_TIMEOUT_MS, ai } from '../client/fpscanner/signals/ai.js'
import { multimediaDevices } from '../client/fpscanner/signals/multimediaDevices.js'
import { detectBot, parseFingerprint } from '../src/fingerprint.js'
import { KEY, USER_AGENT, browserSignals } from './helpers.js'

test.group('Browser client', () => {
  test('tokens of the client are read by the server', async ({ assert }) => {
    const payload = {
      time: Date.now(),
      nonce: '0123456789abcdef0123456789abcdef',
      agents: ['claude'],
      signals: browserSignals((s) => (s.locale.languages.languages = ['fr-FR', 'é_🙂'])),
    }
    // Unknown fields are dropped
    const token = await encryptPayload({ ...payload, extra: true } as typeof payload, KEY)

    assert.match(token, /^z\./)
    assert.deepEqual(parseFingerprint(token, KEY), payload)
  })

  test('refuses the signals copied as is into the fsid when they are oversized', async ({
    assert,
  }) => {
    const parse = async (edit: Parameters<typeof browserSignals>[0]) =>
      parseFingerprint(
        await encryptPayload(
          { time: Date.now(), nonce: 'a'.repeat(32), agents: [], signals: browserSignals(edit) },
          KEY
        ),
        KEY
      )

    assert.isNull(await parse((s) => (s.locale.internationalization.timezone = 'T'.repeat(4096))))
    assert.isNull(await parse((s) => (s.browser.features.bitmask = '1'.repeat(65))))
    assert.isNull(await parse((s) => (s.browser.extensions.bitmask = 'x')))
    // Markers of a signal that could not be read stay valid
    assert.isNotNull(await parse((s) => (s.browser.extensions.bitmask = 'ERROR')))
    assert.isNotNull(await parse((s) => (s.locale.internationalization.timezone = 'ERROR')))
  })

  test('compresses the signals to fit in a header', async ({ assert }) => {
    const token = await encryptPayload(
      { time: Date.now(), nonce: 'a'.repeat(32), agents: [], signals: browserSignals() },
      KEY
    )
    // nginx rejects header lines above 8 KB by default
    assert.isBelow(token.length, 4096)
  })

  test('falls back to plain JSON without CompressionStream', async ({ assert, cleanup }) => {
    const original = globalThis.CompressionStream
    ;(globalThis as any).CompressionStream = undefined
    cleanup(() => {
      globalThis.CompressionStream = original
    })

    const payload = {
      time: Date.now(),
      nonce: 'b'.repeat(32),
      agents: [],
      signals: browserSignals(),
    }
    const token = await encryptPayload(payload, KEY)

    assert.match(token, /^j\./)
    assert.deepEqual(parseFingerprint(token, KEY), payload)
  })

  test('refuses an empty key', async ({ assert }) => {
    await assert.rejects(
      () => encryptPayload({ time: 0, nonce: 'x', agents: [], signals: browserSignals() }, ''),
      /must not be empty/
    )
  })
})

test.group('Browser client | Summarizer', (group) => {
  group.each.setup(() => {
    const originalWindow = (globalThis as any).window
    return () => {
      ;(globalThis as any).window = originalWindow
    }
  })

  test('keeps the values of availability()', async ({ assert }) => {
    ;(globalThis as any).window = { Summarizer: { availability: async () => 'available' } }

    assert.deepEqual(await ai(), {
      summarizerAvailability: 'available',
      summarizerLanguageAvailability: 'available',
    })
  })

  test('gives up when availability() never settles', async ({ assert }) => {
    ;(globalThis as any).window = { Summarizer: { availability: () => new Promise(() => {}) } }

    const start = Date.now()
    assert.deepEqual(await ai(), {
      summarizerAvailability: 'ERROR',
      summarizerLanguageAvailability: 'ERROR',
    })
    assert.isBelow(Date.now() - start, SUMMARIZER_TIMEOUT_MS + 500)
  })
})

test.group('Browser client | Multimedia devices', (group) => {
  group.each.setup(() => {
    const original = Object.getOwnPropertyDescriptor(globalThis, 'navigator')!
    return () => {
      Object.defineProperty(globalThis, 'navigator', original)
    }
  })

  const stubNavigator = (value: unknown) =>
    Object.defineProperty(globalThis, 'navigator', { value, configurable: true })

  const parse = async (devices: unknown) =>
    parseFingerprint(
      await encryptPayload(
        {
          time: Date.now(),
          nonce: 'm'.repeat(32),
          agents: [],
          signals: browserSignals((s) => ((s.device as any).multimediaDevices = devices)),
        },
        KEY
      ),
      KEY
    )

  test('counts the devices by kind', async ({ assert }) => {
    stubNavigator({
      mediaDevices: {
        enumerateDevices: async () => [
          { kind: 'audiooutput' },
          { kind: 'audioinput' },
          { kind: 'audioinput' },
          { kind: 'videoinput' },
        ],
      },
    })

    assert.deepEqual(await multimediaDevices(), { speakers: 1, microphones: 2, webcams: 1 })
  })

  test('keeps the same keys without navigator.mediaDevices', async ({ assert }) => {
    // Outside a secure context (plain HTTP on a LAN IP), or media APIs turned off
    stubNavigator({})

    assert.deepEqual(await multimediaDevices(), {
      speakers: 'NA',
      microphones: 'NA',
      webcams: 'NA',
    })
  })

  test('a browser without navigator.mediaDevices is not refused', async ({ assert }) => {
    stubNavigator({})
    const payload = await parse(await multimediaDevices())

    // Was E_FP_TOKEN_INVALID: real people were blocked in 'block' mode
    assert.isNotNull(payload)
    const detected = Object.entries(detectBot(payload!, USER_AGENT).detections)
      .filter(([, result]) => result.detected)
      .map(([rule]) => rule)
    assert.deepEqual(detected, [])
  })

  test('refuses the keys of enumerateDevices()', async ({ assert }) => {
    // The shape the client sent before the fix: the server only knows its own keys
    assert.isNull(await parse({ audiooutput: 'NA', audioinput: 'NA', videoinput: 'NA' }))
  })
})

test.group('Browser client | Inertia', (group) => {
  group.each.setup(() => {
    const names = ['document', 'location'] as const
    const original = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name))
    const define = (name: string, value: unknown) =>
      Object.defineProperty(globalThis, name, { value, configurable: true, writable: true })

    define('document', { baseURI: 'https://app.test/login' })
    define('location', { origin: 'https://app.test' })
    return () => {
      for (const [i, name] of names.entries()) {
        if (original[i]) Object.defineProperty(globalThis, name, original[i])
        else delete (globalThis as any)[name]
      }
    }
  })

  const headers = async () => ({ 'x-fp-token': 'fresh-token' })

  test('adds the token to the requests that change something', async ({ assert }) => {
    const handler = inertiaRequestHandler(headers)
    const config = await handler({
      method: 'post',
      url: '/login',
      headers: { 'X-Inertia': true },
    })

    assert.deepEqual(config.headers, { 'X-Inertia': true, 'x-fp-token': 'fresh-token' })
  })

  test('leaves GET and HEAD requests untouched', async ({ assert }) => {
    let built = 0
    const handler = inertiaRequestHandler(async () => {
      built++
      return {}
    })

    const get = { method: 'get', url: '/dashboard', headers: { 'X-Inertia': true } }
    assert.strictEqual(await handler(get), get)
    await handler({ method: 'HEAD', url: '/' })
    assert.equal(built, 0)
  })

  test('sends no token to another origin by default', async ({ assert }) => {
    const handler = inertiaRequestHandler(headers)
    const tokenFor = async (url: string) => {
      const request: { method: string; url: string; headers?: Record<string, unknown> } = {
        method: 'post',
        url,
      }
      const config = await handler(request)
      return config.headers?.['x-fp-token']
    }

    assert.equal(await tokenFor('https://app.test/login'), 'fresh-token')
    assert.isUndefined(await tokenFor('https://other.test/contact'))
    assert.isUndefined(await tokenFor('//other.test/contact'))
    assert.isUndefined(await tokenFor('http://app.test/login'))
    assert.isUndefined(await tokenFor('https://api.app.test/login'))

    // An API of the app on another origin: `only` replaces the default filter
    const api = inertiaRequestHandler(headers, ({ url }) => url.startsWith('https://api.app.test/'))
    const login = await api({ method: 'post', url: 'https://api.app.test/login', headers: {} })
    assert.deepEqual(login.headers, { 'x-fp-token': 'fresh-token' })
  })

  test('only picks the requests that get a token', async ({ assert }) => {
    const handler = inertiaRequestHandler(headers, ({ url }) => url === '/login')
    const request = (
      url: string
    ): { method: string; url: string; headers?: Record<string, unknown> } => ({
      method: 'post',
      url,
    })

    const profile = await handler(request('/profile'))
    const login = await handler(request('/login'))
    assert.isUndefined(profile.headers)
    assert.equal(login.headers?.['x-fp-token'], 'fresh-token')
  })

  test('installInertia registers the handler and returns its remover', async ({ assert }) => {
    const handlers: Array<(config: any) => any> = []
    const remove = () => {}
    const http = {
      onRequest(handler: (config: any) => any) {
        handlers.push(handler)
        return remove
      },
    }
    const client = createSentinel({ key: KEY })

    assert.strictEqual(client.installInertia(http), remove)
    assert.lengthOf(handlers, 1)
    // A GET goes through without building a token (no browser needed)
    const get = { method: 'get', url: '/' }
    assert.strictEqual(await handlers[0](get), get)
  })
})

test.group('Browser client | AI agents', (group) => {
  const INITIAL = {
    display: 'contents',
    color: 'rgb(0, 0, 0)',
    fontStyle: 'normal',
    fontWeight: '400',
  }

  /** Element as Claude in Chrome 1.0.117 adds it (captured on 2026-12-16). */
  const host = (edit: Record<string, unknown> = {}) => ({
    tagName: 'DIV',
    attributes: [],
    childNodes: [],
    shadowRoot: null,
    style: INITIAL,
    ...edit,
  })

  const page = (body: unknown[], html: unknown[] = []) => {
    ;(globalThis as any).document = {
      body: { children: body },
      documentElement: { children: html },
    }
  }

  group.each.setup(() => {
    const names = ['document', 'getComputedStyle'] as const
    const original = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name))
    ;(globalThis as any).getComputedStyle = (element: any) => element.style
    return () => {
      for (const [i, name] of names.entries()) {
        delete (globalThis as any)[name]
        if (original[i]) Object.defineProperty(globalThis, name, original[i])
      }
    }
  })

  test('finds Claude in Chrome, in the body or the html element', ({ assert }) => {
    page([host({ tagName: 'FORM', childNodes: [{}] }), host()])
    assert.deepEqual(agents(), ['claude'])

    page([], [host()])
    assert.deepEqual(agents(), ['claude'])
  })

  test('ignores the elements of a regular page', ({ assert }) => {
    page([
      host({ tagName: 'SECTION' }),
      host({ attributes: [{ name: 'id' }] }),
      host({ childNodes: [{}] }),
      host({ shadowRoot: {} }),
      host({ style: { ...INITIAL, display: 'block' } }),
      host({ style: { ...INITIAL, color: 'rgb(18, 52, 86)' } }),
      host({ style: { ...INITIAL, fontStyle: 'italic' } }),
      host({ style: { ...INITIAL, fontWeight: '700' } }),
    ])
    assert.deepEqual(agents(), [])
  })

  test('never throws', ({ assert }) => {
    ;(globalThis as any).document = undefined
    assert.deepEqual(agents(), [])
  })
})
