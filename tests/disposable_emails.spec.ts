import { test } from '@japa/runner'
import { DisposableEmails } from '../src/services/disposable_emails.js'

function createList() {
  return new DisposableEmails()
}

function offline(cleanup: (fn: () => void) => void) {
  const originalFetch = globalThis.fetch
  globalThis.fetch = () => Promise.reject(new Error('network disabled'))
  cleanup(() => {
    globalThis.fetch = originalFetch
  })
}

test.group('Disposable emails', () => {
  test('uses the bundled list without network', ({ assert, cleanup }) => {
    offline(cleanup)
    const list = createList()

    assert.isAbove(list.size, 5000)
    assert.equal(list.domainOf('john@yopmail.com'), 'yopmail.com')
    assert.equal(list.domainOf('John@MAILINATOR.com'), 'mailinator.com')
    assert.isNull(list.domainOf('john@gmail.com'))
  })

  test('catches subdomains of listed domains', ({ assert }) => {
    const list = createList()

    assert.equal(list.domainOf('john@inbox.mailinator.com'), 'mailinator.com')
    assert.isNull(list.domainOf('john@mailinator.com.example.org'))
  })

  test('ignores anything that is not an email', ({ assert }) => {
    const list = createList()

    for (const input of [
      undefined,
      null,
      42,
      ['john@yopmail.com'],
      '',
      'yopmail.com',
      '@yopmail.com',
    ]) {
      assert.isNull(list.domainOf(input))
    }
  })

  test('a huge domain does not freeze the server', ({ assert }) => {
    const list = createList()
    const start = performance.now()
    assert.isNull(list.domainOf(`x@${'a.'.repeat(50_000)}mailinator.com`))
    // 8 seconds without the limit
    assert.isBelow(performance.now() - start, 500)

    const label = 'a'.repeat(63)
    const longest = `${label}.${label}.${label}.${'b'.repeat(46)}.mailinator.com`
    assert.lengthOf(longest, 253)
    assert.equal(list.domainOf(`x@${longest}.`), 'mailinator.com')
  })

  test('catches the Unicode spellings of a listed domain', ({ assert }) => {
    const list = createList()
    assert.equal(list.domainOf('a@ⓜailinator.com'), 'mailinator.com')
    assert.equal(list.domainOf('a@mailina\u00ADtor.com'), 'mailinator.com')
    assert.isNull(list.domainOf('a@bücher.example'))
    assert.isNull(list.domainOf('a@not a domain.com'))
  })

  test('accepts domains of your own', ({ assert }) => {
    const list = createList()
    list.add('Competitor-Trash.io')

    assert.isTrue(list.isDisposable('john@competitor-trash.io'))
  })
})
