import { test } from '@japa/runner'
import { createSentinel } from '../client/index.js'
import { challengeRequest } from '../client/challenge.js'
import { inertiaRequestHandler } from '../client/inertia.js'
import { agents } from '../client/agents.js'
import { cdp } from '../client/fpscanner/signals/cdp.js'
import { encryptPayload } from '../client/token.js'
import { SUMMARIZER_TIMEOUT_MS, ai } from '../client/fpscanner/signals/ai.js'
import { multimediaDevices } from '../client/fpscanner/signals/multimediaDevices.js'
import { decryptFingerprint, detectBot, parseFingerprint } from '../src/fingerprint.js'
import {
  KEY,
  USER_AGENT,
  browserSignals,
  createContext,
  createSentinel as serverSentinel,
  protect,
  run,
} from './helpers.js'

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

  test('the CDP check leaves the errors of the page as they were', ({ assert, cleanup }) => {
    const before = Object.getOwnPropertyDescriptor(Error, 'prepareStackTrace')
    cleanup(() => {
      if (before) Object.defineProperty(Error, 'prepareStackTrace', before)
      else delete (Error as any).prepareStackTrace
    })
    cdp()
    assert.deepEqual(Object.getOwnPropertyDescriptor(Error, 'prepareStackTrace'), before)

    const custom = () => 'of the page'
    ;(Error as any).prepareStackTrace = custom
    cdp()
    assert.strictEqual((Error as any).prepareStackTrace, custom)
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

test.group('Browser client | challenge', (group) => {
  const originalFetch = globalThis.fetch
  const originalWarn = console.warn
  let warnings: unknown[][] = []
  let requests: { url: string; init: RequestInit }[] = []

  group.each.setup(() => {
    warnings = []
    requests = []
    console.warn = (...args: unknown[]) => warnings.push(args)
    return () => {
      globalThis.fetch = originalFetch
      console.warn = originalWarn
    }
  })

  const answer = (respond: (init: RequestInit) => Response | Promise<Response>) => {
    globalThis.fetch = (async (url: string, init: RequestInit = {}) => {
      requests.push({ url, init })
      return respond(init)
    }) as typeof fetch
  }
  const ask = (timeoutMs = 3000) =>
    challengeRequest('/_sentinel/challenge', timeoutMs) as Promise<
      { challenge: string; nonce: string } | undefined
    >

  test('reads the challenge and its nonce, past any cache', async ({ assert }) => {
    answer(() => Response.json({ challenge: 'v1.a.b', nonce: 'c'.repeat(32), other: 1 }))

    assert.deepEqual(await ask(), { challenge: 'v1.a.b', nonce: 'c'.repeat(32) })
    assert.equal(requests[0].url, '/_sentinel/challenge')
    assert.equal(requests[0].init.cache, 'no-store')
    assert.isUndefined(requests[0].init.method)
    assert.lengthOf(warnings, 0)
  })

  test('a 204 means challenges are off on the server: no warning', async ({ assert }) => {
    answer(() => new Response(null, { status: 204 }))
    assert.isUndefined(await ask())
    assert.lengthOf(warnings, 0)
  })

  test('a broken route never rejects, and says why', async ({ assert }) => {
    const broken: (() => Response)[] = [
      () => new Response('Not found', { status: 404 }),
      () => new Response(null, { status: 429 }),
      () => new Response('<html>login page</html>'),
      () => Response.json({ hello: 'world' }),
      () => Response.json(null),
      () => {
        throw new TypeError('Failed to fetch')
      },
    ]
    for (const respond of broken) {
      answer(respond)
      assert.isUndefined(await ask())
    }
    assert.lengthOf(warnings, broken.length)
  })

  test('a slow route is given up, and its request aborted', async ({ assert }) => {
    answer(() => new Promise<Response>(() => {}))
    const start = performance.now()

    assert.isUndefined(await ask(50))
    assert.isBelow(performance.now() - start, 1000)
    assert.isTrue(requests[0].init.signal!.aborted)
  })

  test('createSentinel puts the challenge in its tokens, not in the beacon', async ({
    assert,
    cleanup,
  }) => {
    const names = ['document', 'location'] as const
    const original = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name))
    const define = (name: string, value: unknown) =>
      Object.defineProperty(globalThis, name, { value, configurable: true, writable: true })
    define('document', { readyState: 'complete', cookie: '' })
    define('location', { pathname: '/login' })
    cleanup(() => {
      for (const [i, name] of names.entries()) {
        if (original[i]) Object.defineProperty(globalThis, name, original[i])
        else delete (globalThis as any)[name]
      }
    })
    const read = (token: string) => JSON.parse(decryptFingerprint(token, KEY))
    const nonce = 'c'.repeat(32)
    answer(() => Response.json({ challenge: 'v1.a.b', nonce }))

    const client = createSentinel({ key: KEY, challengeUrl: '/_sentinel/challenge' })
    const headers = await client.headers()
    assert.containSubset(read(headers['x-fp-token']), { challenge: 'v1.a.b', nonce })
    assert.deepEqual(
      requests.map(({ url }) => url),
      ['/_sentinel/challenge']
    )

    await client.beacon('/_sentinel')
    assert.equal(requests[1].url, '/_sentinel')
    const beacon = new Headers(requests[1].init.headers).get('x-fp-token')!
    assert.notProperty(read(beacon), 'challenge')

    // Without the option: no request, no challenge
    const plain = read(await createSentinel({ key: KEY }).token())
    assert.notProperty(plain, 'challenge')
    assert.lengthOf(requests, 2)

    // A route that never answers: the token still leaves in time, without it
    answer(() => new Promise<Response>(() => {}))
    const slow = createSentinel({ key: KEY, challengeUrl: '/slow', timeoutMs: 1000 })
    assert.notProperty(read(await slow.token()), 'challenge')

    // A slow network: an answer after half of the time is still used
    answer(async () => {
      await new Promise((resolve) => setTimeout(resolve, 900))
      return Response.json({ challenge: 'v1.a.b', nonce })
    })
    const late = createSentinel({ key: KEY, challengeUrl: '/late', timeoutMs: 1500 })
    assert.containSubset(read(await late.token()), { challenge: 'v1.a.b', nonce })

    // A short `timeoutMs` still leaves time for the route
    answer(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20))
      return Response.json({ challenge: 'v1.a.b', nonce })
    })
    const short = createSentinel({ key: KEY, challengeUrl: '/short', timeoutMs: 280 })
    assert.containSubset(read(await short.token()), { challenge: 'v1.a.b', nonce })
  })

  test('the server accepts the token built with its challenge', async ({ assert }) => {
    const server = serverSentinel({
      fingerprint: { enabled: true, encryptionKey: KEY, challenge: { enabled: true } },
    })
    answer(async (init) => {
      const ctx = createContext({ headers: init.headers as Record<string, string> })
      await run(protect(server, 'challenge'), ctx)
      return Response.json(ctx.response.getBody())
    })
    const token = await encryptPayload(
      {
        time: 0,
        nonce: 'd'.repeat(32),
        agents: [],
        signals: browserSignals(),
        ...(await ask()),
      },
      KEY
    )
    const headers = { 'x-fp-token': token, 'user-agent': USER_AGENT }
    assert.isTrue(await run(protect(server), createContext({ headers })))
    // Still fits in a header behind nginx
    assert.isBelow(token.length, 4096)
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
