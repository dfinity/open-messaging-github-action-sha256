// Tests of src/address.mjs.
//
// What is taken for an address: the three forms, the bounds of an id and of
// a secret, the hosts http is taken for, ports and letter case. What is
// refused, each with its reason. The canister id a keyless host starts
// with. What is masked of an address input. No reason repeats a piece of
// the address it refuses.

import assert from 'node:assert/strict'
import { EOL } from 'node:os'
import { describe, test } from 'node:test'

import { isLoopback, isPrincipalText, maskCandidates, parseAddress } from '../src/address.mjs'
import { MIN_SECRET_LENGTH, createCore } from '../src/core.mjs'

/**
 * A character by its code point: this file is ASCII only.
 * @param {number} code
 * @returns {string}
 */
const ch = (code) => String.fromCodePoint(code)

const SECRET = 'a1b2c3d4'.repeat(8) // 64 lower-case hex digits
// A second made-up secret in an address (a password, a query value), joined from pieces so that no secret scanner takes it for a key.
const TOKEN = ['Zk7Qm2Xv', '9Tb4Ln6R', 'w8Yp3Hs5', 'Jd1Gf0Cu'].join('')
const HOST = 'messaging.example.test'
const GATEWAY = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
const GATEWAY_2 = 'rrkah-fqaaa-aaaaa-aaaaq-cai'
const KEYLESS_HOST = `${GATEWAY}.gateway.test`

const WEBHOOK_PATH = `/api/hooks/WH-0007/${SECRET}`
const SENDER_PATH = `/api/senders/SN-0001/${SECRET}`
const KEYLESS_PATH = '/api/senders/SN-0001'
const WEBHOOK = `https://${HOST}${WEBHOOK_PATH}`
const SENDER = `https://${HOST}${SENDER_PATH}`
const KEYLESS = `https://${KEYLESS_HOST}${KEYLESS_PATH}`

/**
 * The three forms: the input each is passed as, a host it may stand on, and
 * its path, written from an id and a secret.
 */
const FORMS = [
  {
    name: 'a webhook',
    kind: /** @type {const} */ ('webhook'),
    letters: 'WH',
    host: HOST,
    credential: true,
    path: (/** @type {string} */ id, /** @type {string} */ secret) => `/api/hooks/${id}/${secret}`,
  },
  {
    name: 'a sender with its credential',
    kind: /** @type {const} */ ('sender'),
    letters: 'SN',
    host: HOST,
    credential: true,
    path: (/** @type {string} */ id, /** @type {string} */ secret) => `/api/senders/${id}/${secret}`,
  },
  {
    name: 'a keyless sender',
    kind: /** @type {const} */ ('sender'),
    letters: 'SN',
    host: KEYLESS_HOST,
    credential: false,
    path: (/** @type {string} */ id) => `/api/senders/${id}`,
  },
]

/**
 * The pieces of an input that no reason may repeat: the whole of it, and
 * every run of 16 or more of the characters a name, a secret or a token is
 * made of.
 * @param {string} text
 * @returns {string[]}
 */
function longPieces(text) {
  const pieces = text.split(/[^A-Za-z0-9._-]+/).filter((piece) => piece.length >= 16)
  return text.length >= 16 ? [text, ...pieces] : pieces
}

/**
 * Read an address that must be taken.
 * @param {'webhook' | 'sender'} kind
 * @param {string} text
 * @returns {import('../src/address.mjs').Address}
 */
function taken(kind, text) {
  const result = parseAddress(kind, text)
  assert.equal(result.problem, undefined, 'the address was refused')
  assert.ok(result.address !== undefined && result.address !== null, 'no address came back')
  return result.address
}

/**
 * Read an address that must be refused, and return the reason. The reason is
 * one printable line and repeats no long piece of what it refuses.
 * @param {'webhook' | 'sender'} kind
 * @param {string} text
 * @returns {string}
 */
function refused(kind, text) {
  const result = parseAddress(kind, text)
  assert.equal(result.address, undefined, 'the address was taken')
  const problem = result.problem
  assert.equal(typeof problem, 'string', 'no reason came back')
  assert.match(String(problem), /^[ -~]+$/, 'the reason is not one line of printable ASCII')
  for (const piece of longPieces(text)) {
    assert.ok(!String(problem).includes(piece), 'the reason repeats a piece of the address')
  }
  return String(problem)
}

describe('the three addresses', () => {
  test('a channel webhook', () => {
    assert.deepEqual(taken('webhook', WEBHOOK), {
      kind: 'webhook',
      id: 'WH-0007',
      keyless: false,
      gatewayId: null,
      protocol: 'https:',
      hostname: HOST,
      port: 443,
      hostHeader: HOST,
      path: WEBHOOK_PATH,
      local: false,
      href: WEBHOOK,
    })
  })

  test('a sender with its credential', () => {
    assert.deepEqual(taken('sender', SENDER), {
      kind: 'sender',
      id: 'SN-0001',
      keyless: false,
      gatewayId: null,
      protocol: 'https:',
      hostname: HOST,
      port: 443,
      hostHeader: HOST,
      path: SENDER_PATH,
      local: false,
      href: SENDER,
    })
  })

  test('a sender without a credential: keyless, with the gateway id read from the host', () => {
    assert.deepEqual(taken('sender', KEYLESS), {
      kind: 'sender',
      id: 'SN-0001',
      keyless: true,
      gatewayId: GATEWAY,
      protocol: 'https:',
      hostname: KEYLESS_HOST,
      port: 443,
      hostHeader: KEYLESS_HOST,
      path: KEYLESS_PATH,
      local: false,
      href: KEYLESS,
    })
  })

  test('a taken address carries no problem', () => {
    const result = parseAddress('webhook', WEBHOOK)
    assert.equal(result.problem, undefined)
    assert.equal(result.address?.id, 'WH-0007')
  })

  test('a refused address carries a problem and no address', () => {
    const result = parseAddress('webhook', `${WEBHOOK}/`)
    assert.equal(result.address, undefined)
    assert.equal(typeof result.problem, 'string')
    assert.notEqual(result.problem, '')
  })

  test('an empty value is refused', () => {
    refused('webhook', '')
    refused('sender', '')
  })

  test('a value of blanks alone is refused', () => {
    refused('webhook', '   ')
    refused('sender', '\t\n')
  })
})

describe('the digits of an id', () => {
  for (const form of FORMS) {
    for (let digits = 4; digits <= 9; digits += 1) {
      test(`${form.name}: ${digits} digits are taken`, () => {
        const id = `${form.letters}-${'123456789'.slice(0, digits)}`
        const address = taken(form.kind, `https://${form.host}${form.path(id, SECRET)}`)
        assert.equal(address.id, id)
        assert.equal(address.path, form.path(id, SECRET))
      })
    }

    test(`${form.name}: digits of zero are digits`, () => {
      assert.equal(taken(form.kind, `https://${form.host}${form.path(`${form.letters}-0000`, SECRET)}`).id, `${form.letters}-0000`)
      assert.equal(
        taken(form.kind, `https://${form.host}${form.path(`${form.letters}-000000000`, SECRET)}`).id,
        `${form.letters}-000000000`,
      )
    })

    for (const digits of [0, 1, 3, 10, 11, 24]) {
      test(`${form.name}: ${digits} digits are refused`, () => {
        const id = `${form.letters}-${'123456789012345678901234'.slice(0, digits)}`
        refused(form.kind, `https://${form.host}${form.path(id, SECRET)}`)
      })
    }

    /** @type {[string, string][]} */
    const badIds = [
      ['lower-case letters', `${form.letters.toLowerCase()}-0007`],
      ['no dash', `${form.letters}0007`],
      ['an underscore for the dash', `${form.letters}_0007`],
      ['two dashes', `${form.letters}--0007`],
      ['the letters of the other kind', `${form.letters === 'WH' ? 'SN' : 'WH'}-0007`],
      ['the letters of a channel', 'CH-000012'],
      ['a letter among the digits', `${form.letters}-00a7`],
      ['a letter after the digits', `${form.letters}-0007x`],
      ['a sign', `${form.letters}-+007`],
      ['a point', `${form.letters}-00.07`],
      ['digits outside ASCII', `${form.letters}-${ch(0x0660).repeat(3)}${ch(0x0667)}`],
      ['full-width digits', `${form.letters}-${ch(0xff10).repeat(3)}${ch(0xff17)}`],
      ['digits alone', '0007'],
      ['no id at all', ''],
    ]
    for (const [name, id] of badIds) {
      test(`${form.name}: an id with ${name} is refused`, () => {
        refused(form.kind, `https://${form.host}${form.path(id, SECRET)}`)
      })
    }
  }
})

describe('the secret of an address', () => {
  for (const form of FORMS.filter((each) => each.credential)) {
    const withSecret = (/** @type {string} */ secret) => `https://${form.host}${form.path(`${form.letters}-0007`, secret)}`

    for (const secret of ['0'.repeat(64), 'f'.repeat(64), '0123456789abcdef'.repeat(4), SECRET]) {
      test(`${form.name}: 64 lower-case hex digits are taken (${secret.slice(0, 8)}...)`, () => {
        const address = taken(form.kind, withSecret(secret))
        assert.equal(address.keyless, false)
        assert.equal(address.path, form.path(`${form.letters}-0007`, secret))
        assert.equal(address.href, withSecret(secret))
      })
    }

    for (const length of [1, 16, 32, 63, 65, 66, 128]) {
      test(`${form.name}: ${length} hex digits are refused`, () => {
        refused(form.kind, withSecret('a1b2c3d4'.repeat(16).slice(0, length)))
      })
    }

    /** @type {[string, string][]} */
    const badSecrets = [
      ['all in upper case', SECRET.toUpperCase()],
      ['with one upper-case letter at its start', `A${SECRET.slice(1)}`],
      ['with one upper-case letter at its end', `${SECRET.slice(0, 63)}F`],
      ['with one upper-case letter in the middle', `${SECRET.slice(0, 32)}C${SECRET.slice(33)}`],
      ['with the letter g', `g${SECRET.slice(1)}`],
      ['with the letter z in the middle', `${SECRET.slice(0, 31)}z${SECRET.slice(32)}`],
      ['with the letter x after a zero', `0x${SECRET.slice(2)}`],
      ['with a dash', `${SECRET.slice(0, 20)}-${SECRET.slice(21)}`],
      ['with an underscore', `${SECRET.slice(0, 20)}_${SECRET.slice(21)}`],
      ['with a point', `${SECRET.slice(0, 20)}.${SECRET.slice(21)}`],
      ['with a plus sign', `${SECRET.slice(0, 20)}+${SECRET.slice(21)}`],
      ['with a percent-encoded digit', `%61${SECRET.slice(1)}`],
      ['with a full-width digit', `${ch(0xff11)}${SECRET.slice(1)}`],
    ]
    for (const [name, secret] of badSecrets) {
      test(`${form.name}: a secret ${name} is refused`, () => {
        refused(form.kind, withSecret(secret))
      })
    }
  }

  test('a sender whose credential is too short is not read as keyless', () => {
    refused('sender', `https://${KEYLESS_HOST}/api/senders/SN-0001/${SECRET.slice(0, 63)}`)
  })

  test('a webhook has no form without its secret', () => {
    refused('webhook', `https://${HOST}/api/hooks/WH-0007`)
    refused('webhook', `https://${KEYLESS_HOST}/api/hooks/WH-0007`)
  })
})

describe('http is taken for this machine alone', () => {
  /** @type {[string, string, number | null][]} authority, hostname, port */
  const local = [
    ['localhost', 'localhost', null],
    ['localhost:8080', 'localhost', 8080],
    ['gateway.localhost:4943', 'gateway.localhost', 4943],
    ['a.b.localhost', 'a.b.localhost', null],
    ['127.0.0.1', '127.0.0.1', null],
    ['127.0.0.1:8000', '127.0.0.1', 8000],
    ['[::1]', '::1', null],
    ['[::1]:8000', '::1', 8000],
  ]
  for (const [authority, hostname, port] of local) {
    test(`http://${authority} is taken, as a local host`, () => {
      const address = taken('webhook', `http://${authority}${WEBHOOK_PATH}`)
      assert.equal(address.protocol, 'http:')
      assert.equal(address.hostname, hostname)
      assert.equal(address.port, port ?? 80)
      assert.equal(address.local, true)
      assert.equal(address.id, 'WH-0007')
    })

    test(`https://${authority} is taken, as a local host`, () => {
      const address = taken('sender', `https://${authority}${SENDER_PATH}`)
      assert.equal(address.protocol, 'https:')
      assert.equal(address.hostname, hostname)
      assert.equal(address.port, port ?? 443)
      assert.equal(address.local, true)
      assert.equal(address.id, 'SN-0001')
    })
  }

  test('a keyless sender on a local replica: http://<canister id>.localhost:<port>', () => {
    const text = `http://${GATEWAY}.localhost:4943${KEYLESS_PATH}`
    assert.deepEqual(taken('sender', text), {
      kind: 'sender',
      id: 'SN-0001',
      keyless: true,
      gatewayId: GATEWAY,
      protocol: 'http:',
      hostname: `${GATEWAY}.localhost`,
      port: 4943,
      hostHeader: `${GATEWAY}.localhost:4943`,
      path: KEYLESS_PATH,
      local: true,
      href: text,
    })
  })

  test('the IPv6 loopback keeps its brackets in the host header and in the address, not in the host name', () => {
    const text = `http://[::1]:8000${WEBHOOK_PATH}`
    const address = taken('webhook', text)
    assert.equal(address.hostname, '::1')
    assert.equal(address.hostHeader, '[::1]:8000')
    assert.equal(address.href, text)
  })

  for (const host of [
    HOST,
    KEYLESS_HOST,
    'localhost.example.test',
    'localhost.test',
    'notlocalhost',
    'localhost-1',
    'my-localhost.test',
    '127.0.0.1.example.test',
  ]) {
    test(`http://${host} is refused: the address must be https`, () => {
      assert.equal(refused('webhook', `http://${host}${WEBHOOK_PATH}`), 'the address must start with https:// (http:// is taken for localhost only)')
      assert.equal(refused('webhook', `http://${host}:8080${WEBHOOK_PATH}`), 'the address must start with https:// (http:// is taken for localhost only)')
    })
  }

  test('http to a keyless address on another machine is refused', () => {
    assert.equal(refused('sender', `http://${KEYLESS_HOST}${KEYLESS_PATH}`), 'the address must start with https:// (http:// is taken for localhost only)')
  })

  for (const host of ['127.0.0.2', '127.1', '10.0.0.1', '192.168.1.10', '0.0.0.0', '2130706433', '[::2]', '[fe80::1]', '[::ffff:127.0.0.1]']) {
    test(`http://${host} is refused`, () => {
      refused('webhook', `http://${host}${WEBHOOK_PATH}`)
      refused('webhook', `http://${host}:8000${WEBHOOK_PATH}`)
    })
  }

  // A host whose last label is a number is one a reader of addresses takes
  // for an IPv4 address, however the labels before it are written.
  for (const host of ['10.0.0.1', '192.168.1.10', '0.0.0.0', '127.1', '2130706433', '0x7f.1', '0x7f000001', '1a7.0.0.1', 'example.5', 'gateway.test.0x10', 'a.b.0x', '017700000001']) {
    test(`https://${host} is refused: the one IPv4 host taken is 127.0.0.1`, () => {
      assert.equal(refused('webhook', `https://${host}${WEBHOOK_PATH}`), 'the only IPv4 host taken is 127.0.0.1')
      assert.equal(refused('webhook', `https://${host}:8443${WEBHOOK_PATH}`), 'the only IPv4 host taken is 127.0.0.1')
      assert.equal(refused('webhook', `https://${host.toUpperCase()}${WEBHOOK_PATH}`), 'the only IPv4 host taken is 127.0.0.1')
    })
  }

  for (const host of ['gateway5.test', '5.example.test', '0x7f.example.test', '127.0.0.1.example.test', 'example.x5', 'example.5x', 'example.0xg']) {
    test(`https://${host} is taken: its last label is no number`, () => {
      assert.equal(taken('webhook', `https://${host}${WEBHOOK_PATH}`).hostname, host)
    })
  }

  test('a host on another machine is not local', () => {
    assert.equal(taken('webhook', WEBHOOK).local, false)
    assert.equal(taken('sender', KEYLESS).local, false)
  })
})

describe('the scheme', () => {
  for (const scheme of ['ftp://', 'ws://', 'wss://', 'file://', 'gopher://', 'htp://', 'httpss://', 'https+x://']) {
    test(`${scheme} is refused: the address must start with https://`, () => {
      assert.equal(refused('webhook', `${scheme}${HOST}${WEBHOOK_PATH}`), 'the address must start with https://')
      assert.equal(refused('sender', `${scheme}${KEYLESS_HOST}${KEYLESS_PATH}`), 'the address must start with https://')
    })
  }

  test('an address without a scheme is refused: it must start with https://', () => {
    assert.equal(refused('webhook', `${HOST}${WEBHOOK_PATH}`), 'the address must start with https://')
    assert.equal(refused('sender', `${KEYLESS_HOST}${KEYLESS_PATH}`), 'the address must start with https://')
  })

  for (const start of ['https:/', 'https:', 'https//', 'https:///', '://', '//', ':']) {
    test(`an address that starts with "${start}" and then its host is refused`, () => {
      refused('webhook', `${start}${HOST}${WEBHOOK_PATH}`)
      refused('sender', `${start}${KEYLESS_HOST}${KEYLESS_PATH}`)
    })
  }

  test('the scheme alone is refused', () => {
    refused('webhook', 'https://')
    refused('webhook', 'https:')
    refused('webhook', 'https')
  })

  test('a scheme in upper case is refused or read as the same scheme, never as another', () => {
    /** @type {[string, string][]} */
    const cases = [
      [`HTTPS://${HOST}${WEBHOOK_PATH}`, 'https:'],
      [`Https://${HOST}${WEBHOOK_PATH}`, 'https:'],
      [`hTTPs://${HOST}:8443${WEBHOOK_PATH}`, 'https:'],
      [`HTTP://localhost:8080${WEBHOOK_PATH}`, 'http:'],
      [`Http://127.0.0.1:8080${WEBHOOK_PATH}`, 'http:'],
    ]
    for (const [text, protocol] of cases) {
      const result = parseAddress('webhook', text)
      if (result.address === undefined) {
        assert.equal(typeof result.problem, 'string')
        continue
      }
      assert.equal(result.address.protocol, protocol)
      assert.ok(result.address.href.startsWith(`${protocol}//`))
      assert.equal(result.address.path, WEBHOOK_PATH)
    }
  })

  test('http to another machine is refused in any letter case of the scheme', () => {
    for (const scheme of ['HTTP', 'Http', 'hTTp', 'httP']) {
      refused('webhook', `${scheme}://${HOST}${WEBHOOK_PATH}`)
      refused('sender', `${scheme}://${HOST}:8080${SENDER_PATH}`)
      refused('sender', `${scheme}://${KEYLESS_HOST}${KEYLESS_PATH}`)
    }
  })
})

describe('ports', () => {
  test('https without a port is port 443, and the host header names no port', () => {
    const address = taken('webhook', WEBHOOK)
    assert.equal(address.port, 443)
    assert.equal(address.hostHeader, HOST)
  })

  test('http without a port is port 80, and the host header names no port', () => {
    const address = taken('webhook', `http://localhost${WEBHOOK_PATH}`)
    assert.equal(address.port, 80)
    assert.equal(address.hostHeader, 'localhost')
  })

  for (const port of [1, 80, 4943, 8443, 65535]) {
    test(`https on port ${port} is taken, and the host header names the port`, () => {
      const text = `https://${HOST}:${port}${WEBHOOK_PATH}`
      const address = taken('webhook', text)
      assert.equal(address.port, port)
      assert.equal(address.hostname, HOST)
      assert.equal(address.hostHeader, `${HOST}:${port}`)
      assert.equal(address.href, text)
    })
  }

  for (const port of [1, 443, 4943, 8080, 65535]) {
    test(`http on port ${port} of a local host is taken, and the host header names the port`, () => {
      const text = `http://localhost:${port}${SENDER_PATH}`
      const address = taken('sender', text)
      assert.equal(address.port, port)
      assert.equal(address.hostHeader, `localhost:${port}`)
      assert.equal(address.href, text)
    })
  }

  test('the port a scheme has by itself may be written out', () => {
    const secure = taken('webhook', `https://${HOST}:443${WEBHOOK_PATH}`)
    assert.equal(secure.port, 443)
    assert.match(secure.hostHeader, /^messaging\.example\.test(?::443)?$/)
    const plain = taken('webhook', `http://localhost:80${WEBHOOK_PATH}`)
    assert.equal(plain.port, 80)
    assert.match(plain.hostHeader, /^localhost(?::80)?$/)
  })

  test('a keyless address may name a port', () => {
    const address = taken('sender', `https://${KEYLESS_HOST}:8443${KEYLESS_PATH}`)
    assert.equal(address.port, 8443)
    assert.equal(address.gatewayId, GATEWAY)
    assert.equal(address.hostHeader, `${KEYLESS_HOST}:8443`)
  })

  for (const port of ['0', '65536', '70000', '99999', '100000', '123456', '-1', '+443', 'abc', '80a', 'a80', '4.43', '0x1bb', '', ':443', '443:443', '443:']) {
    test(`the port "${port}" is refused`, () => {
      refused('webhook', `https://${HOST}:${port}${WEBHOOK_PATH}`)
      refused('sender', `http://localhost:${port}${SENDER_PATH}`)
      refused('sender', `https://${KEYLESS_HOST}:${port}${KEYLESS_PATH}`)
    })
  }
})

describe('the letter case of a host', () => {
  test('an upper-case host is taken and read in lower case', () => {
    const address = taken('webhook', `https://MESSAGING.Example.TEST${WEBHOOK_PATH}`)
    assert.equal(address.hostname, HOST)
    assert.equal(address.hostHeader, HOST)
    assert.equal(address.href, WEBHOOK)
    assert.equal(address.path, WEBHOOK_PATH)
  })

  test('an upper-case host with a port is taken and read in lower case', () => {
    const address = taken('sender', `https://MESSAGING.EXAMPLE.TEST:8443${SENDER_PATH}`)
    assert.equal(address.hostname, HOST)
    assert.equal(address.hostHeader, `${HOST}:8443`)
    assert.equal(address.href, `https://${HOST}:8443${SENDER_PATH}`)
  })

  test('the gateway id of an upper-case keyless host is read in lower case', () => {
    const address = taken('sender', `https://${KEYLESS_HOST.toUpperCase()}${KEYLESS_PATH}`)
    assert.equal(address.gatewayId, GATEWAY)
    assert.equal(address.hostname, KEYLESS_HOST)
    assert.equal(address.href, KEYLESS)
  })

  test('an upper-case LOCALHOST is this machine', () => {
    const address = taken('webhook', `http://LOCALHOST:8080${WEBHOOK_PATH}`)
    assert.equal(address.hostname, 'localhost')
    assert.equal(address.local, true)
  })

  for (const path of [
    `/API/HOOKS/WH-0007/${SECRET}`,
    `/Api/Hooks/WH-0007/${SECRET}`,
    `/api/Hooks/WH-0007/${SECRET}`,
    `/api/hooks/Wh-0007/${SECRET}`,
  ]) {
    test(`the path keeps its letter case: ${path.slice(0, 19)} is refused`, () => {
      refused('webhook', `https://${HOST}${path}`)
    })
  }

  test('the path of a sender keeps its letter case', () => {
    refused('sender', `https://${HOST}/api/Senders/SN-0001/${SECRET}`)
    refused('sender', `https://${KEYLESS_HOST}/API/senders/SN-0001`)
    refused('sender', `https://${KEYLESS_HOST}/api/senders/sn-0001`)
  })
})

describe('a host with a raw label', () => {
  /** @type {['webhook' | 'sender', string][]} */
  const withRaw = [
    ['webhook', `https://raw.${HOST}${WEBHOOK_PATH}`],
    ['webhook', `https://messaging.raw.example.test${WEBHOOK_PATH}`],
    ['webhook', `https://messaging.example.raw${WEBHOOK_PATH}`],
    ['webhook', `https://${GATEWAY}.raw.gateway.test${WEBHOOK_PATH}`],
    ['webhook', `https://RAW.${HOST}${WEBHOOK_PATH}`],
    ['webhook', `https://messaging.Raw.example.test:8443${WEBHOOK_PATH}`],
    ['webhook', `http://raw.localhost:4943${WEBHOOK_PATH}`],
    ['sender', `https://raw.${HOST}${SENDER_PATH}`],
    ['sender', `https://${GATEWAY}.raw.gateway.test${KEYLESS_PATH}`],
    ['sender', `http://${GATEWAY}.raw.localhost:4943${KEYLESS_PATH}`],
    ['sender', `https://${GATEWAY}.gateway.raw.test${KEYLESS_PATH}`],
  ]
  for (const [kind, text] of withRaw) {
    test(`${kind}: ${text.slice(0, text.indexOf('/api/'))} is refused, and the reason says to remove raw.`, () => {
      const problem = refused(kind, text)
      assert.equal(problem, 'the host holds a `raw` label, which is served unverified: remove `raw.` from the address')
    })
  }

  for (const host of ['rawhide.example.test', 'draw.example.test', 'raw-data.example.test', 'x-raw.example.test', 'raw1.example.test', 'messaging.rawr.test']) {
    test(`${host} has no raw label and is taken`, () => {
      assert.equal(taken('webhook', `https://${host}${WEBHOOK_PATH}`).hostname, host)
    })
  }
})

describe('a query, a fragment, user-info', () => {
  for (const tail of ['?', '?x=1', `?token=${TOKEN}`, `?${TOKEN}`, '?a=1&b=2']) {
    test(`a webhook address that ends in "${tail.slice(0, 9)}" is refused for its query`, () => {
      assert.equal(refused('webhook', `${WEBHOOK}${tail}`), 'the address holds a query or a fragment')
    })
  }

  test('a sender address with a query is refused for its query', () => {
    assert.equal(refused('sender', `${SENDER}?channel=general`), 'the address holds a query or a fragment')
    assert.equal(refused('sender', `${KEYLESS}?channel=general`), 'the address holds a query or a fragment')
  })

  for (const tail of ['#', '#top', `#${TOKEN}`]) {
    test(`a webhook address that ends in "${tail.slice(0, 5)}" is refused for its fragment`, () => {
      assert.equal(refused('webhook', `${WEBHOOK}${tail}`), 'the address holds a query or a fragment')
    })
  }

  test('a sender address with a fragment is refused for its fragment', () => {
    assert.equal(refused('sender', `${SENDER}#general`), 'the address holds a query or a fragment')
    assert.equal(refused('sender', `${KEYLESS}#general`), 'the address holds a query or a fragment')
  })

  /** @type {[string, string][]} */
  const userInfo = [
    ['a user name', 'ci'],
    ['a user name and a password', `ci:${TOKEN}`],
    ['a password alone', `:${TOKEN}`],
    ['a token for a user name', TOKEN],
    ['an empty user-info', ''],
  ]
  for (const [name, info] of userInfo) {
    test(`an address with ${name} before its host is refused for it`, () => {
      assert.equal(refused('webhook', `https://${info}@${HOST}${WEBHOOK_PATH}`), 'the address holds a user name or a password')
      assert.equal(refused('sender', `https://${info}@${HOST}${SENDER_PATH}`), 'the address holds a user name or a password')
      assert.equal(refused('sender', `https://${info}@${KEYLESS_HOST}${KEYLESS_PATH}`), 'the address holds a user name or a password')
    })
  }

  test('user-info does not make another host a local one', () => {
    refused('webhook', `http://localhost@${HOST}${WEBHOOK_PATH}`)
    refused('webhook', `http://localhost:8080@${HOST}${WEBHOOK_PATH}`)
    refused('webhook', `http://127.0.0.1@${HOST}${WEBHOOK_PATH}`)
  })
})

describe('blanks and control characters', () => {
  /** @type {[string, string][]} */
  const unwelcome = [
    ['a blank', ' '],
    ['a tab', '\t'],
    ['a line feed', '\n'],
    ['a carriage return', '\r'],
    ['a line break of two characters', '\r\n'],
    ['a vertical tab', ch(0x0b)],
    ['a form feed', ch(0x0c)],
    ['a NUL', ch(0x00)],
    ['an escape character', ch(0x1b)],
    ['a DEL', ch(0x7f)],
    ['a next-line character', ch(0x85)],
    ['a C1 control', ch(0x9f)],
    ['a no-break space', ch(0xa0)],
    ['a line separator', ch(0x2028)],
    ['a paragraph separator', ch(0x2029)],
    ['an ideographic space', ch(0x3000)],
    ['a zero-width space', ch(0x200b)],
    ['a right-to-left override', ch(0x202e)],
    ['a byte-order mark', ch(0xfeff)],
  ]
  for (const [name, c] of unwelcome) {
    test(`a webhook address with ${name} inside is refused, wherever it stands`, () => {
      refused('webhook', `ht${c}tps://${HOST}${WEBHOOK_PATH}`)
      refused('webhook', `https://${c}${HOST}${WEBHOOK_PATH}`)
      refused('webhook', `https://messaging${c}.example.test${WEBHOOK_PATH}`)
      refused('webhook', `https://${HOST}${c}${WEBHOOK_PATH}`)
      refused('webhook', `https://${HOST}/api/${c}hooks/WH-0007/${SECRET}`)
      refused('webhook', `https://${HOST}/api/hooks/WH-00${c}07/${SECRET}`)
      refused('webhook', `https://${HOST}/api/hooks/WH-0007/${c}${SECRET}`)
      refused('webhook', `https://${HOST}/api/hooks/WH-0007/${SECRET.slice(0, 32)}${c}${SECRET.slice(32)}`)
    })

    test(`a sender address with ${name} inside is refused, wherever it stands`, () => {
      refused('sender', `https://${HOST}/api/senders/SN-0001/${SECRET.slice(0, 63)}${c}${SECRET.slice(63)}`)
      refused('sender', `https://${HOST}/api/senders/SN-0001${c}/${SECRET}`)
      refused('sender', `https://${GATEWAY}${c}.gateway.test${KEYLESS_PATH}`)
      refused('sender', `https://${KEYLESS_HOST}/api/senders/SN-${c}0001`)
      refused('sender', `https://${KEYLESS_HOST}/api/senders/SN-000${c}1`)
    })
  }

  test('two addresses in one value are refused', () => {
    refused('webhook', `${WEBHOOK} ${WEBHOOK}`)
    refused('webhook', `${WEBHOOK}\n${WEBHOOK}`)
    refused('webhook', `${WEBHOOK},${WEBHOOK}`)
  })
})

// An address copied with the quotes or the brackets of the place it stood in
// is refused in a sentence of its own, which says what to store instead.

describe('an address in quotes or brackets', () => {
  const IN_QUOTES = 'the address stands in quotes or brackets: store the address alone'
  const NO_SCHEME = 'the address must start with https://'
  const A_BLANK = 'the address holds a blank or a line break'
  const PATH_RULE = {
    webhook: 'the path must be /api/hooks/WH-<4 to 9 digits>/<64 lower-case hex digits>, with nothing after it',
    sender: 'the path must be /api/senders/SN-<4 to 9 digits>, with or without /<64 lower-case hex digits> after it',
  }

  // The three addresses, each with the input it is passed as.
  /** @type {['webhook' | 'sender', string, string][]} */
  const three = [
    ['webhook', 'a webhook address', WEBHOOK],
    ['sender', 'a sender address with its credential', SENDER],
    ['sender', 'a keyless sender address', KEYLESS],
  ]

  // What an address begins with, and what it ends with, to be refused in the sentence.
  /** @type {[string, string][]} */
  const first = [
    ['a double quote', '"'],
    ['a single quote', "'"],
    ['a backtick', '`'],
    ['a less-than sign', '<'],
    ['an opening round bracket', '('],
    ['an opening square bracket', '['],
    ['an opening curly bracket', '{'],
  ]
  /** @type {[string, string][]} */
  const last = [
    ['a double quote', '"'],
    ['a single quote', "'"],
    ['a backtick', '`'],
    ['a greater-than sign', '>'],
    ['a closing round bracket', ')'],
    ['a closing curly bracket', '}'],
  ]
  /** @type {[string, string, string][]} */
  const pairs = [
    ['double quotes', '"', '"'],
    ['single quotes', "'", "'"],
    ['backticks', '`', '`'],
    ['angle brackets', '<', '>'],
    ['round brackets', '(', ')'],
    ['square brackets', '[', ']'],
    ['curly brackets', '{', '}'],
  ]

  test('the characters of this group are seven at the start and six at the end', () => {
    assert.equal(new Set(first.map(([, c]) => c)).size, 7)
    assert.equal(new Set(last.map(([, c]) => c)).size, 6)
    for (const [, c] of [...first, ...last]) assert.equal(c.length, 1)
  })

  for (const [kind, name, address] of three) {
    test(`${name} by itself is taken, and reads as it is written`, () => {
      const read = taken(kind, address)
      assert.equal(read.kind, kind)
      assert.equal(read.href, address)
    })

    for (const [what, c] of first) {
      test(`${name} that begins with ${what} is refused: it stands in quotes or brackets`, () => {
        assert.equal(refused(kind, `${c}${address}`), IN_QUOTES)
      })
    }

    for (const [what, c] of last) {
      test(`${name} that ends with ${what} is refused: it stands in quotes or brackets`, () => {
        assert.equal(refused(kind, `${address}${c}`), IN_QUOTES)
      })
    }

    for (const [what, open, close] of pairs) {
      test(`${name} in ${what} is refused: it stands in quotes or brackets`, () => {
        assert.equal(refused(kind, `${open}${address}${close}`), IN_QUOTES)
      })
    }

    test(`${name} that ends with a closing square bracket is refused for its path: a host may end with one`, () => {
      assert.equal(refused(kind, `${address}]`), PATH_RULE[kind])
    })

    test(`${name} that ends with an opening bracket or a less-than sign is refused for its path`, () => {
      for (const c of ['<', '(', '[', '{']) assert.equal(refused(kind, `${address}${c}`), PATH_RULE[kind], `ends with "${c}"`)
    })

    test(`${name} that begins with a closing bracket or a greater-than sign is refused for the scheme it does not start with`, () => {
      for (const c of ['>', ')', ']', '}']) assert.equal(refused(kind, `${c}${address}`), NO_SCHEME, `begins with "${c}"`)
    })
  }

  test('a host written [::1] with no path after it keeps the sentence about the path', () => {
    assert.equal(refused('webhook', 'http://[::1]'), PATH_RULE.webhook)
    assert.equal(refused('sender', 'http://[::1]'), PATH_RULE.sender)
    assert.equal(refused('webhook', 'HTTP://[::1]'), PATH_RULE.webhook)
    // With its path, such an address is taken.
    assert.equal(taken('webhook', `http://[::1]${WEBHOOK_PATH}`).hostname, '::1')
    assert.equal(taken('sender', `http://[::1]:4943${SENDER_PATH}`).hostname, '::1')
  })

  test('blanks around the value are dropped first: the quotes are the first and the last of what is left', () => {
    assert.equal(refused('webhook', `  "${WEBHOOK}"  `), IN_QUOTES)
    assert.equal(refused('webhook', `\n'${WEBHOOK}'\r\n`), IN_QUOTES)
    assert.equal(refused('sender', `\t<${KEYLESS}>\n`), IN_QUOTES)
    // One end alone, behind or before the blanks.
    assert.equal(refused('sender', ` ${SENDER}" `), IN_QUOTES)
    assert.equal(refused('webhook', `  "${WEBHOOK}`), IN_QUOTES)
    assert.equal(refused('sender', `\n(${KEYLESS}  `), IN_QUOTES)
    assert.equal(refused('webhook', `${WEBHOOK}'\n`), IN_QUOTES)
  })

  test('a blank or a line break inside the quotes is named before the quotes are', () => {
    assert.equal(refused('webhook', `"${WEBHOOK} "`), A_BLANK)
    assert.equal(refused('webhook', `" ${WEBHOOK}"`), A_BLANK)
    assert.equal(refused('webhook', `"${WEBHOOK}\n"`), A_BLANK)
    assert.equal(refused('sender', `(${SENDER}\t)`), A_BLANK)
  })

  test('the quotes are named before what stands inside them is read', () => {
    /** @type {['webhook' | 'sender', string][]} */
    const inside = [
      ['webhook', WEBHOOK_PATH],
      ['webhook', `//${HOST}${WEBHOOK_PATH}`],
      ['webhook', `http://${HOST}${WEBHOOK_PATH}`],
      ['webhook', `ftp://${HOST}${WEBHOOK_PATH}`],
      ['webhook', `${WEBHOOK}?x=1`],
      ['webhook', `https://ci:${TOKEN}@${HOST}${WEBHOOK_PATH}`],
      ['webhook', `https://raw.${HOST}${WEBHOOK_PATH}`],
      ['webhook', `${WEBHOOK}/github`],
      ['webhook', SENDER],
      ['sender', WEBHOOK],
      ['sender', `https://${HOST}${KEYLESS_PATH}`],
      ['sender', SECRET],
      ['webhook', ''],
    ]
    for (const [index, [kind, text]] of inside.entries()) {
      assert.equal(refused(kind, `"${text}"`), IN_QUOTES, `value ${index}, in double quotes`)
      assert.equal(refused(kind, `'${text}`), IN_QUOTES, `value ${index}, after a single quote`)
      assert.equal(refused(kind, `${text})`), IN_QUOTES, `value ${index}, before a round bracket`)
    }
  })

  test('one such character alone, or a pair with nothing inside, is refused in the same sentence', () => {
    for (const text of ['"', "'", '`', '<', '(', '[', '{', '>', ')', '}', '""', "''", '``', '<>', '()', '[]', '{}']) {
      assert.equal(refused('webhook', text), IN_QUOTES, text)
      assert.equal(refused('sender', text), IN_QUOTES, text)
    }
    // A closing square bracket alone is a text like any other that starts with no scheme.
    assert.equal(refused('webhook', ']'), NO_SCHEME)
    assert.equal(refused('sender', ']'), NO_SCHEME)
  })

  test('a quote or a bracket inside the address, and none at its ends, is refused for what it breaks', () => {
    const NO_HOST_NAME = 'the host of the address is not a host name'
    for (const c of ['"', "'", '`', '<', '>', '(', ')', '{', '}']) {
      assert.equal(refused('webhook', `https://${HOST}/api/hooks/WH-0007/${c}${SECRET}`), PATH_RULE.webhook, `"${c}" before the secret`)
      assert.equal(refused('webhook', `https://${HOST}/api/hooks/${c}WH-0007${c}/${SECRET}`), PATH_RULE.webhook, `"${c}" around the id`)
      assert.equal(refused('sender', `https://${HOST}/api/senders/SN-0001${c}/${SECRET}`), PATH_RULE.sender, `"${c}" after the id`)
      assert.equal(refused('webhook', `https://messaging${c}.example.test${WEBHOOK_PATH}`), NO_HOST_NAME, `"${c}" in the host`)
      assert.equal(refused('webhook', `https://${c}${HOST}${c}${WEBHOOK_PATH}`), NO_HOST_NAME, `"${c}" around the host`)
    }
  })

  test('the sentence is the same whatever the address, and holds nothing of it', () => {
    const other = `https://other.example.test/api/hooks/WH-123456789/${'5'.repeat(64)}`
    assert.equal(refused('webhook', `"${other}"`), IN_QUOTES)
    assert.equal(refused('webhook', `"${TOKEN}"`), IN_QUOTES)
    assert.equal(refused('sender', `<${'x'.repeat(100_000)}>`), IN_QUOTES)
    assert.doesNotMatch(IN_QUOTES, /example|messaging|WH-|SN-|[0-9]/)
  })

  test('the credential of an address in quotes or brackets is a candidate for masking by itself, and so is the value as it stands', () => {
    /** @type {string[]} */
    const texts = []
    for (const address of [WEBHOOK, SENDER]) {
      for (const [, c] of first) texts.push(`${c}${address}`)
      for (const [, c] of last) texts.push(`${address}${c}`)
      for (const [, open, close] of pairs) texts.push(`${open}${address}${close}`)
    }
    assert.equal(texts.length, 40)
    for (const text of texts) {
      const candidates = maskCandidates(text)
      const where = text.replace(SECRET, '<secret>')
      assert.ok(candidates.includes(SECRET), `${where}: the credential is not a candidate by itself`)
      assert.ok(candidates.includes(text), `${where}: the value as it stands is not a candidate`)
    }
  })

  test('an address in double quotes: the value as it stands, its host, its last piece as it is written, and the credential', () => {
    // What begins with a quote begins with no scheme: the host is a piece like any other.
    const text = `"${WEBHOOK}"`
    assert.deepEqual([...maskCandidates(text)].sort(), [text, HOST, `${SECRET}"`, SECRET].sort())
  })
})

describe('an address with no host', () => {
  /** @type {['webhook' | 'sender', string, string][]} */
  const paths = [
    ['webhook', 'a webhook', WEBHOOK_PATH],
    ['sender', 'a sender with its credential', SENDER_PATH],
    ['sender', 'a keyless sender', KEYLESS_PATH],
  ]
  for (const [kind, name, path] of paths) {
    test(`the path of ${name} alone: the gateway is not wired, and the operator is the one to ask`, () => {
      const problem = refused(kind, path)
      assert.equal(problem, "the address has no host: the install's gateway is not wired, and its operator is the one to ask")
    })
  }

  test('a scheme and a path with no host between them are refused', () => {
    refused('webhook', `https://${WEBHOOK_PATH}`)
    refused('webhook', `https:${WEBHOOK_PATH}`)
    refused('sender', `https://${KEYLESS_PATH}`)
    refused('webhook', `https://:443${WEBHOOK_PATH}`)
  })

  test('two slashes and a host: the host is there, and the address is refused for the scheme it lacks', () => {
    /** @type {['webhook' | 'sender', string][]} */
    const cases = [
      ['webhook', `//${HOST}${WEBHOOK_PATH}`],
      ['sender', `//${HOST}${SENDER_PATH}`],
      ['sender', `//${KEYLESS_HOST}${KEYLESS_PATH}`],
    ]
    for (const [kind, text] of cases) {
      const problem = refused(kind, text)
      assert.doesNotMatch(problem, /no host/)
      assert.doesNotMatch(problem, /operator/)
      assert.equal(problem, 'the address must start with https://')
    }
  })
})

describe('a host that is no host name', () => {
  /** @type {[string, string][]} */
  const hosts = [
    ['nothing', ''],
    ['a point alone', '.'],
    ['a point first', `.${HOST}`],
    ['two points together', 'messaging..example.test'],
    ['a bracket that is not closed', '[::1'],
    ['a name in brackets', `[${HOST}]`],
    ['characters after the brackets', '[::1]x'],
    ['a less-than sign', 'messaging<.example.test'],
    ['a greater-than sign', 'messaging>.example.test'],
    ['a backslash', 'messaging\\.example.test'],
    ['a caret', 'messaging^.example.test'],
    ['a bar', 'messaging|.example.test'],
    ['a percent-encoded point', 'messaging%2eexample.test'],
    ['a letter outside ASCII', `m${ch(0xe9)}ssaging.example.test`],
    ['a full-width point', `messaging${ch(0xff0e)}example.test`],
  ]
  for (const [name, host] of hosts) {
    test(`a host with ${name} is refused`, () => {
      refused('webhook', `https://${host}${WEBHOOK_PATH}`)
      refused('sender', `https://${host}:8443${SENDER_PATH}`)
      refused('webhook', `http://${host}${WEBHOOK_PATH}`)
    })
  }
})

describe('addresses that are not posting addresses', () => {
  test('the older form of a webhook address is named as such, and the reason says to replace it', () => {
    for (const text of [`https://${HOST}/webhooks/old_${SECRET}`, `https://${HOST}/webhooks/${SECRET}`]) {
      const problem = refused('webhook', text)
      assert.equal(problem, "this is the older form of a webhook address (/webhooks/...): replace the address on the channel's Integrations tab, which moves the webhook to the Slack format")
    }
  })

  test('the older form is refused as a sender too', () => {
    refused('sender', `https://${HOST}/webhooks/old_${SECRET}`)
    refused('sender', `https://${KEYLESS_HOST}/webhooks/old_${SECRET}`)
  })

  test('a webhook address that ends in /github is the address of a GitHub webhook', () => {
    assert.equal(refused('webhook', `${WEBHOOK}/github`), 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address')
    assert.equal(refused('webhook', `${WEBHOOK}/github/`), 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address')
  })

  test('an address of a GitHub webhook is named as such when it is passed as sender', () => {
    assert.equal(refused('sender', `${WEBHOOK}/github`), 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address')
    assert.equal(refused('sender', `${WEBHOOK}/github/`), 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address')
  })

  for (const word of ['find', 'update', 'delete', 'events', 'answer', 'status', 'post', 'a', 'x'.repeat(32)]) {
    const name = word.length > 8 ? `a word of ${word.length} letters` : `/${word}`
    test(`a sender address with ${name} after its credential is not a posting address`, () => {
      assert.equal(refused('sender', `${SENDER}/${word}`), "this address has a word after the credential: it asks the sender something or changes a message. The posting address ends at the sender's credential, or at its id")
      assert.equal(refused('sender', `https://${KEYLESS_HOST}${SENDER_PATH}/${word}`), "this address has a word after the credential: it asks the sender something or changes a message. The posting address ends at the sender's credential, or at its id")
      assert.equal(refused('sender', `${SENDER}/${word}/`), "this address has a word after the credential: it asks the sender something or changes a message. The posting address ends at the sender's credential, or at its id")
    })
  }

  for (const word of ['find', 'update', 'delete', 'events', 'answer']) {
    test(`a keyless address that ends in /${word} is not a posting address`, () => {
      assert.equal(refused('sender', `${KEYLESS}/${word}`), "this address has a word after the sender's id, and the action only posts: the posting address ends at the sender's credential, or at its id")
      assert.equal(refused('sender', `${KEYLESS}/${word}/`), "this address has a word after the sender's id, and the action only posts: the posting address ends at the sender's credential, or at its id")
    })
  }

  /** @type {[string, string][]} */
  const notWords = [
    ['a word of 33 letters', 'x'.repeat(33)],
    ['a word with an upper-case letter', 'Find'],
    ['a word in upper case', 'UPDATE'],
    ['a word with a digit', 'find2'],
    ['a word with a dash', 'find-all'],
    ['two words', 'find/update'],
    ['a word and a query', 'find?x=1'],
  ]
  for (const [name, tail] of notWords) {
    test(`a sender address with ${name} after its credential is refused`, () => {
      refused('sender', `${SENDER}/${tail}`)
    })
  }

  for (const word of ['find', 'update', 'delete', 'events', 'answer', 'post']) {
    test(`a webhook address with /${word} after its secret is refused`, () => {
      refused('webhook', `${WEBHOOK}/${word}`)
    })
  }
})

describe('the wrong kind of address for the input', () => {
  test('a sender address with its credential, passed as webhook: the reason names the sender input', () => {
    assert.equal(refused('webhook', SENDER), "this is a sender's address: pass it as `sender`, with `channel`")
  })

  test('a keyless sender address, passed as webhook: the reason names the sender input', () => {
    assert.equal(refused('webhook', KEYLESS), "this is a sender's address: pass it as `sender`, with `channel`")
  })

  test('a webhook address, passed as sender: the reason names the webhook input', () => {
    assert.equal(refused('sender', WEBHOOK), "this is a webhook's address: pass it as `webhook`")
    assert.equal(refused('sender', `https://${KEYLESS_HOST}${WEBHOOK_PATH}`), "this is a webhook's address: pass it as `webhook`")
  })
})

describe('a path that is none of the three', () => {
  /** @type {['webhook' | 'sender', string, string][]} */
  const paths = [
    ['webhook', 'a trailing slash', `${WEBHOOK}/`],
    ['sender', 'a trailing slash', `${SENDER}/`],
    ['sender', 'a trailing slash after the id', `${KEYLESS}/`],
    ['webhook', 'two trailing slashes', `${WEBHOOK}//`],
    ['webhook', 'a second secret', `${WEBHOOK}/${SECRET}`],
    ['sender', 'a second credential', `${SENDER}/${SECRET}`],
    ['webhook', 'two more segments', `${WEBHOOK}/x/y`],
    ['webhook', 'an extension', `${WEBHOOK}.json`],
    ['webhook', 'a percent-encoded blank', `${WEBHOOK}%20`],
    ['webhook', 'a parameter', `${WEBHOOK};a=b`],
    ['webhook', 'no path', `https://${HOST}`],
    ['webhook', 'the root', `https://${HOST}/`],
    ['webhook', 'the first segment alone', `https://${HOST}/api`],
    ['webhook', 'two segments', `https://${HOST}/api/hooks`],
    ['webhook', 'two segments and a slash', `https://${HOST}/api/hooks/`],
    ['sender', 'no path', `https://${KEYLESS_HOST}`],
    ['sender', 'two segments', `https://${KEYLESS_HOST}/api/senders`],
    ['sender', 'two segments and a slash', `https://${KEYLESS_HOST}/api/senders/`],
    ['webhook', 'a segment before the path', `https://${HOST}/x${WEBHOOK_PATH}`],
    ['webhook', 'a doubled first slash', `https://${HOST}/${WEBHOOK_PATH}`],
    ['webhook', 'a doubled inner slash', `https://${HOST}/api//hooks/WH-0007/${SECRET}`],
    ['webhook', 'a dot segment', `https://${HOST}/api/hooks/../hooks/WH-0007/${SECRET}`],
    ['webhook', 'a single dot segment', `https://${HOST}/api/./hooks/WH-0007/${SECRET}`],
    ['webhook', 'another first segment', `https://${HOST}/v1/hooks/WH-0007/${SECRET}`],
    ['webhook', 'a versioned path', `https://${HOST}/api/v1/hooks/WH-0007/${SECRET}`],
    ['webhook', 'hook in the singular', `https://${HOST}/api/hook/WH-0007/${SECRET}`],
    ['sender', 'sender in the singular', `https://${HOST}/api/sender/SN-0001/${SECRET}`],
    ['webhook', 'a backslash for a slash', `https://${HOST}/api/hooks/WH-0007\\${SECRET}`],
    ['webhook', 'backslashes throughout', `https:\\\\${HOST}\\api\\hooks\\WH-0007\\${SECRET}`],
    ['webhook', 'the secret before the id', `https://${HOST}/api/hooks/${SECRET}/WH-0007`],
    ['sender', 'the credential alone', `https://${HOST}/api/senders/${SECRET}`],
  ]
  for (const [kind, name, text] of paths) {
    test(`${kind}: ${name} is refused`, () => {
      refused(kind, text)
    })
  }

  test('a wrong path is not taken for another cause', () => {
    for (const text of [`${WEBHOOK}/`, `https://${HOST}/api/hooks/WH-007/${SECRET}`, `https://${HOST}/api/hooks/WH-0007/${SECRET.slice(1)}`]) {
      const problem = refused('webhook', text)
      assert.doesNotMatch(problem, /no host/)
      assert.doesNotMatch(problem, /older form/)
      assert.doesNotMatch(problem, /GitHub webhook/)
      assert.doesNotMatch(problem, /raw\./)
    }
  })

  test('github elsewhere than at the end of the path does not make it the address of a GitHub webhook', () => {
    for (const text of [
      `https://${HOST}/github${WEBHOOK_PATH}`,
      `${WEBHOOK}/github/deliveries`,
      `${WEBHOOK}/githubs`,
      `${WEBHOOK}/my-github`,
      `https://${HOST}/api/github/WH-0007/${SECRET}`,
    ]) {
      assert.doesNotMatch(refused('webhook', text), /GitHub webhook/)
    }
  })

  test('webhooks elsewhere than at the start of the path does not make it the older form', () => {
    for (const text of [
      `https://${HOST}/api/webhooks/WH-0007/${SECRET}`,
      `https://${HOST}/api/hooks/webhooks/${SECRET}`,
      `https://${HOST}/webhooks`,
      `https://${HOST}/webhooksold_${SECRET}`,
    ]) {
      assert.doesNotMatch(refused('webhook', text), /older form/)
    }
  })
})

describe('the host of a keyless address', () => {
  for (const id of [GATEWAY, GATEWAY_2]) {
    test(`a host that starts with ${id} is taken, and that is the gateway id`, () => {
      const address = taken('sender', `https://${id}.gateway.test${KEYLESS_PATH}`)
      assert.equal(address.keyless, true)
      assert.equal(address.gatewayId, id)
      assert.equal(address.hostname, `${id}.gateway.test`)
    })
  }

  test('the gateway id is the first label, whatever follows it', () => {
    assert.equal(taken('sender', `https://${GATEWAY}.test${KEYLESS_PATH}`).gatewayId, GATEWAY)
    assert.equal(taken('sender', `https://${GATEWAY}.a.b.c.gateway.test${KEYLESS_PATH}`).gatewayId, GATEWAY)
    assert.equal(taken('sender', `https://${GATEWAY}.${GATEWAY_2}.gateway.test${KEYLESS_PATH}`).gatewayId, GATEWAY)
  })

  /** @type {[string, string][]} */
  const hosts = [
    ['has no canister id', 'gateway.test'],
    ['is one plain name', 'gateway'],
    ['has the canister id as its second label', `www.${GATEWAY}.gateway.test`],
    ['has the canister id as its last label', `gateway.${GATEWAY}`],
    ['is the canister id alone', GATEWAY],
    ['starts with a canister id of a wrong checksum', `s${GATEWAY.slice(1)}.gateway.test`],
    ['starts with a canister id without its dashes', `${GATEWAY.replaceAll('-', '')}.gateway.test`],
    ['starts with a canister id cut short', `${GATEWAY.slice(0, -4)}.gateway.test`],
    ['starts with a canister id and more in the same label', `${GATEWAY}x.gateway.test`],
    ['starts with a prefix and the canister id in one label', `x-${GATEWAY}.gateway.test`],
  ]
  for (const [name, host] of hosts) {
    test(`a keyless address whose host ${name} is refused: the first label must be a canister id`, () => {
      assert.equal(refused('sender', `https://${host}${KEYLESS_PATH}`), "a sender's address without its credential must have the gateway's canister id as the first label of its host (as in <canister id>.icp0.io): the identity token is asked for that canister")
    })
  }

  for (const authority of ['localhost:4943', '127.0.0.1:4943', '[::1]:4943', 'gateway.localhost:4943']) {
    test(`a keyless address at http://${authority} is refused: no canister id starts the host`, () => {
      refused('sender', `http://${authority}${KEYLESS_PATH}`)
    })
  }

  test('with its credential a sender needs no canister id in the host', () => {
    const address = taken('sender', SENDER)
    assert.equal(address.keyless, false)
    assert.equal(address.gatewayId, null)
  })

  test('with its credential a sender on a canister host is not keyless, and no gateway id is read', () => {
    const address = taken('sender', `https://${KEYLESS_HOST}${SENDER_PATH}`)
    assert.equal(address.keyless, false)
    assert.equal(address.gatewayId, null)
  })

  test('a webhook on a canister host is not keyless, and no gateway id is read', () => {
    const address = taken('webhook', `https://${KEYLESS_HOST}${WEBHOOK_PATH}`)
    assert.equal(address.keyless, false)
    assert.equal(address.gatewayId, null)
  })
})

// The text form of a principal, written here from its definition: the bytes
// are preceded by their CRC-32 (four bytes, big-endian), the whole is written
// in base 32 without padding, in lower case, in groups of five digits.

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567'

/**
 * @param {number[]} bytes
 * @returns {number}
 */
function crc32Of(bytes) {
  let crc = 0xffffffff
  for (const byte of bytes) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
  }
  return (crc ^ 0xffffffff) >>> 0
}

/**
 * @param {string} digits
 * @returns {string}
 */
function grouped(digits) {
  return (digits.match(/.{1,5}/g) ?? []).join('-')
}

/**
 * @param {number[]} bytes
 * @returns {string}
 */
function principalText(bytes) {
  const crc = crc32Of(bytes)
  const all = [crc >>> 24, (crc >>> 16) & 0xff, (crc >>> 8) & 0xff, crc & 0xff, ...bytes]
  let bits = ''
  for (const byte of all) bits += byte.toString(2).padStart(8, '0')
  while (bits.length % 5 !== 0) bits += '0'
  let digits = ''
  for (let at = 0; at < bits.length; at += 5) digits += BASE32[Number.parseInt(bits.slice(at, at + 5), 2)]
  return grouped(digits)
}

/**
 * Made-up bytes of a principal.
 * @param {number} length
 * @returns {number[]}
 */
function bytesOf(length) {
  return Array.from({ length }, (_, at) => (at * 37 + length * 11 + 5) & 0xff)
}

describe('isPrincipalText', () => {
  test('the encoder of this file writes the two well-known ids', () => {
    assert.equal(principalText([0, 0, 0, 0, 0, 0, 0, 2, 1, 1]), GATEWAY)
    assert.equal(principalText([0, 0, 0, 0, 0, 0, 0, 1, 1, 1]), GATEWAY_2)
  })

  for (const id of [GATEWAY, GATEWAY_2]) {
    test(`${id} is a principal`, () => {
      assert.equal(isPrincipalText(id), true)
    })
  }

  for (let length = 1; length <= 29; length += 1) {
    test(`the text of ${length} byte(s) is a principal`, () => {
      assert.equal(isPrincipalText(principalText(bytesOf(length))), true)
    })
  }

  test('the text of 30 bytes is not a principal: one has 29 at most', () => {
    assert.equal(isPrincipalText(principalText(bytesOf(30))), false)
    assert.equal(isPrincipalText(principalText(bytesOf(40))), false)
  })

  test('a wrong checksum is refused', () => {
    assert.equal(isPrincipalText(`s${GATEWAY.slice(1)}`), false)
    assert.equal(isPrincipalText(`${GATEWAY.slice(0, 2)}k${GATEWAY.slice(3)}`), false)
    // The checksum of one id before the bytes of the other.
    assert.equal(isPrincipalText(`${GATEWAY.slice(0, 8)}${GATEWAY_2.slice(8)}`), false)
  })

  test('changed bytes under the same checksum are refused', () => {
    assert.equal(isPrincipalText('ryjl3-tyaaa-aaaaa-aaabb-cai'), false)
    assert.equal(isPrincipalText('ryjl3-tyaaa-aaaab-aaaba-cai'), false)
    assert.equal(isPrincipalText('ryjl3-tyaaa-aaaaa-aaaba-eai'), false)
  })

  test('any one changed digit is refused', () => {
    for (const id of [GATEWAY, GATEWAY_2]) {
      for (let at = 0; at < id.length; at += 1) {
        if (id[at] === '-') continue
        for (const digit of BASE32) {
          if (digit === id[at]) continue
          const changed = `${id.slice(0, at)}${digit}${id.slice(at + 1)}`
          assert.equal(isPrincipalText(changed), false, `${changed} was taken for a principal`)
        }
      }
    }
  })

  test('bits set in what the last digit leaves unused are refused', () => {
    // 23 digits carry 115 bits and 14 bytes take 112: the last three bits are nothing.
    assert.equal(isPrincipalText(`${GATEWAY.slice(0, -1)}j`), false)
    assert.equal(isPrincipalText(`${GATEWAY.slice(0, -1)}p`), false)
  })

  test('a digit more than the bytes need is refused', () => {
    // Where the bytes fill their digits to the last bit, one more digit of
    // zero bits reads as the same bytes: it is still not their text.
    for (const length of [1, 6, 11, 16, 21, 26]) {
      const text = principalText(bytesOf(length))
      const longer = grouped(`${text.replaceAll('-', '')}a`)
      assert.equal(isPrincipalText(text), true, `the text of ${length} byte(s) was refused`)
      assert.equal(isPrincipalText(longer), false, `${longer} was taken for a principal`)
    }
  })

  test('a digit less is refused', () => {
    assert.equal(isPrincipalText(GATEWAY.slice(0, -1)), false)
    assert.equal(isPrincipalText(GATEWAY.slice(0, -4)), false)
  })

  test('the text of a principal with one of its dashes left out is refused', () => {
    for (let length = 1; length <= 29; length += 1) {
      const text = principalText(bytesOf(length))
      for (let at = 0; at < text.length; at += 1) {
        if (text[at] !== '-') continue
        const joined = `${text.slice(0, at)}${text.slice(at + 1)}`
        assert.equal(isPrincipalText(joined), false, `${joined} was taken for a principal`)
      }
    }
  })

  test('the text of a principal with a dash one place off is refused', () => {
    for (let length = 1; length <= 29; length += 1) {
      const text = principalText(bytesOf(length))
      for (let at = 1; at < text.length - 1; at += 1) {
        if (text[at] !== '-') continue
        const early = `${text.slice(0, at - 1)}-${text[at - 1]}${text.slice(at + 1)}`
        const late = `${text.slice(0, at)}${text[at + 1]}-${text.slice(at + 2)}`
        assert.equal(isPrincipalText(early), false, `${early} was taken for a principal`)
        assert.equal(isPrincipalText(late), false, `${late} was taken for a principal`)
      }
    }
  })

  test('the text of a principal in upper case, whatever its length, is refused', () => {
    for (let length = 1; length <= 29; length += 1) {
      const text = principalText(bytesOf(length))
      if (text.toUpperCase() !== text) assert.equal(isPrincipalText(text.toUpperCase()), false, `${text.toUpperCase()} was taken for a principal`)
    }
  })

  const digits = GATEWAY.replaceAll('-', '')
  /** @type {[string, string][]} */
  const wrongGrouping = [
    ['no dashes', digits],
    ['one dash missing', GATEWAY.replace('-', '')],
    ['the last dash missing', `${GATEWAY.slice(0, 23)}${GATEWAY.slice(24)}`],
    ['groups of four', (digits.match(/.{1,4}/g) ?? []).join('-')],
    ['groups of six', (digits.match(/.{1,6}/g) ?? []).join('-')],
    ['a first group of four', `${digits.slice(0, 4)}-${grouped(digits.slice(4))}`],
    ['a dash one place early', `${digits.slice(0, 4)}-${digits.slice(4, 10)}-${grouped(digits.slice(10))}`],
    ['a short group in the middle', `${digits.slice(0, 5)}-${digits.slice(5, 8)}-${grouped(digits.slice(8))}`],
    ['a doubled dash', GATEWAY.replace('-', '--')],
    ['a dash at the end', `${GATEWAY}-`],
    ['a dash at the start', `-${GATEWAY}`],
    ['underscores for dashes', GATEWAY.replaceAll('-', '_')],
    ['points for dashes', GATEWAY.replaceAll('-', '.')],
    ['blanks for dashes', GATEWAY.replaceAll('-', ' ')],
  ]
  for (const [name, text] of wrongGrouping) {
    test(`wrong grouping is refused: ${name}`, () => {
      assert.equal(isPrincipalText(text), false)
    })
  }

  /** @type {[string, string][]} */
  const upperCase = [
    ['all of it', GATEWAY.toUpperCase()],
    ['the first letter', `R${GATEWAY.slice(1)}`],
    ['the last letter', `${GATEWAY.slice(0, -1)}I`],
    ['a letter in the middle', GATEWAY.replace('tyaaa', 'tyAaa')],
    ['all of the other id', GATEWAY_2.toUpperCase()],
  ]
  for (const [name, text] of upperCase) {
    test(`an upper-case letter is refused: ${name}`, () => {
      assert.equal(isPrincipalText(text), false)
    })
  }

  /** @type {[string, string][]} */
  const notText = [
    ['nothing', ''],
    ['a dash', '-'],
    ['one group', 'aaaaa'],
    ['a plain word', 'gateway'],
    ['a host name', 'gateway.test'],
    ['the digit 0', GATEWAY.replace('tyaaa', 'ty0aa')],
    ['the digit 1', GATEWAY.replace('tyaaa', 'ty1aa')],
    ['the digit 8', GATEWAY.replace('tyaaa', 'ty8aa')],
    ['the digit 9', GATEWAY.replace('tyaaa', 'ty9aa')],
    ['a letter outside ASCII', GATEWAY.replace('tyaaa', `ty${ch(0xe1)}aa`)],
    ['a blank before it', ` ${GATEWAY}`],
    ['a blank after it', `${GATEWAY} `],
    ['a line break after it', `${GATEWAY}\n`],
    ['a point and a name after it', KEYLESS_HOST],
    ['two ids with a dash between them', `${GATEWAY}-${GATEWAY_2}`],
    ['an id twice over', `${GATEWAY}${GATEWAY}`],
  ]
  for (const [name, text] of notText) {
    test(`not the text of a principal: ${name}`, () => {
      assert.equal(isPrincipalText(text), false)
    })
  }
})

describe('isLoopback', () => {
  for (const hostname of ['localhost', 'gateway.localhost', 'a.b.localhost', `${GATEWAY}.localhost`, '127.0.0.1', '::1']) {
    test(`${hostname} is this machine`, () => {
      assert.equal(isLoopback(hostname), true)
    })
  }

  for (const hostname of [
    HOST,
    KEYLESS_HOST,
    'localhost.example.test',
    'localhost.test',
    'notlocalhost',
    'xlocalhost',
    'localhost-1',
    'local',
    'host',
    '',
    '10.0.0.1',
    '192.168.1.10',
    '0.0.0.0',
    '1.0.0.127',
    '127.0.0.1.example.test',
    '::2',
    'fe80::1',
  ]) {
    test(`"${hostname}" is not this machine`, () => {
      assert.equal(isLoopback(hostname), false)
    })
  }
})

describe('maskCandidates', () => {
  /**
   * @param {string[]} list
   * @returns {string[]}
   */
  const sorted = (list) => [...list].sort()

  test('a webhook address: the whole address and its secret', () => {
    assert.deepEqual(sorted(maskCandidates(WEBHOOK)), sorted([WEBHOOK, SECRET]))
  })

  test('a sender address with its credential: the whole address and the credential', () => {
    assert.deepEqual(sorted(maskCandidates(SENDER)), sorted([SENDER, SECRET]))
  })

  test('a keyless address: the whole address', () => {
    assert.deepEqual(maskCandidates(KEYLESS), [KEYLESS])
  })

  test('a local address: the whole address and its secret', () => {
    const text = `http://${GATEWAY}.localhost:4943${SENDER_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, SECRET]))
  })

  test('nothing is masked of an empty value', () => {
    assert.deepEqual(maskCandidates(''), [])
    assert.deepEqual(maskCandidates('   '), [])
    assert.deepEqual(maskCandidates('\n'), [])
  })

  test('no candidate is empty', () => {
    const values = [
      ...[WEBHOOK, SENDER, KEYLESS, `${WEBHOOK}/`, `${WEBHOOK}//`, `${WEBHOOK}?`, `${WEBHOOK}#`, '/', '//', 'https://', '?&=#'],
      // Nothing in front of an "@", nothing after a colon, blanks alone in front of the host.
      ...[`https://@${HOST}${WEBHOOK_PATH}`, `https://:@${HOST}${WEBHOOK_PATH}`, `https://ci:@${HOST}${WEBHOOK_PATH}`],
      ...[`https://  @${HOST}${WEBHOOK_PATH}`, `https:// ci @${HOST}${WEBHOOK_PATH}`, `https://ci: :${TOKEN}@${HOST}${WEBHOOK_PATH}`],
      ...['https://@', 'https://:@', 'https://@/', 'https://%40', 'https://%3A%40', '@', ':', ':@', '%', ' / ', ' @ ', '\n\n'],
    ]
    let candidates = 0
    for (const [index, text] of values.entries()) {
      for (const candidate of maskCandidates(text)) {
        assert.notEqual(candidate, '', `value ${index}`)
        candidates += 1
      }
    }
    assert.ok(candidates >= 40, 'hardly any candidate was looked at')
  })

  test('nothing in front of the "@", or nothing after the colon: what is there is a candidate, and nothing empty beside it', () => {
    const none = `https://@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(none)), sorted([none, SECRET]))
    const colon = `https://:@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(colon)), sorted([colon, ':', SECRET]))
    const name = `https://ci:@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(name)), sorted([name, 'ci:', SECRET]))
    // Blanks alone in front of the host: no word, and the value as a whole is no candidate.
    assert.deepEqual(maskCandidates(`https://  @${HOST}${WEBHOOK_PATH}`), [SECRET])
    assert.deepEqual(maskCandidates('https://@'), ['https://@'])
    assert.deepEqual(sorted(maskCandidates('https://:@')), sorted(['https://:@', ':']))
  })

  test('the id is never a candidate, nor a piece of one: it may be printed', () => {
    /** @type {[string, string][]} */
    const cases = [
      ['WH-0007', WEBHOOK],
      ['SN-0001', SENDER],
      ['SN-0001', KEYLESS],
      ['WH-123456789', `https://${HOST}/api/hooks/WH-123456789/${SECRET}`],
      ['SN-123456789', `https://${HOST}/api/senders/SN-123456789/${SECRET}`],
      ['SN-123456789', `https://${KEYLESS_HOST}/api/senders/SN-123456789`],
    ]
    for (const [id, text] of cases) {
      for (const candidate of maskCandidates(text)) {
        assert.ok(!id.includes(candidate), `a candidate would blank out ${id}`)
        assert.ok(!`webhook ${id}`.includes(candidate) && !`sender ${id}`.includes(candidate))
      }
    }
  })

  test('blanks around the value: the address as it is read is a candidate, and its secret', () => {
    for (const raw of [`  ${WEBHOOK}  `, `${WEBHOOK}\n`, `\t${WEBHOOK}\r\n`]) {
      const candidates = maskCandidates(raw)
      assert.ok(candidates.includes(WEBHOOK), 'the address is not a candidate')
      assert.ok(candidates.includes(SECRET), 'the secret is not a candidate')
    }
  })

  /** @type {[string, string][]} */
  const refusedAddresses = [
    ['a trailing slash', `${WEBHOOK}/`],
    ['/github', `${WEBHOOK}/github`],
    ['a word after the credential', `${SENDER}/find`],
    ['a query', `${WEBHOOK}?x=1`],
    ['an empty query', `${WEBHOOK}?`],
    ['a fragment', `${SENDER}#top`],
    ['http to another machine', `http://${HOST}${WEBHOOK_PATH}`],
    ['another scheme', `ftp://${HOST}${WEBHOOK_PATH}`],
    ['a scheme in upper case', `HTTPS://${HOST}${WEBHOOK_PATH}`],
    ['no scheme', `${HOST}${WEBHOOK_PATH}`],
    ['no host', WEBHOOK_PATH],
    ['user-info', `https://ci:${TOKEN}@${HOST}${WEBHOOK_PATH}`],
    ['a raw label', `https://raw.${HOST}${WEBHOOK_PATH}`],
    ['a port that is none', `https://${HOST}:99999${WEBHOOK_PATH}`],
    ['the wrong first segments', `https://${HOST}/hooks/WH-0007/${SECRET}`],
    ['an id of three digits', `https://${HOST}/api/hooks/WH-007/${SECRET}`],
    ['the secret alone', SECRET],
  ]
  for (const [name, text] of refusedAddresses) {
    test(`an address that is refused for ${name}: the whole value and the secret are candidates`, () => {
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(text), 'the whole value is not a candidate')
      assert.ok(candidates.includes(SECRET), 'the secret is not a candidate')
    })
  }

  /** @type {[string, string][]} */
  const wrongSecrets = [
    ['of 63 digits', SECRET.slice(1)],
    ['of 65 digits', `${SECRET}0`],
    ['in upper case', SECRET.toUpperCase()],
    ['with another letter', `g${SECRET.slice(1)}`],
    ['of 128 digits', `${SECRET}${SECRET}`],
    ['that is another kind of token', TOKEN],
  ]
  for (const [name, secret] of wrongSecrets) {
    test(`a secret ${name} is a candidate all the same`, () => {
      for (const text of [`https://${HOST}/api/hooks/WH-0007/${secret}`, `https://${HOST}/api/senders/SN-0001/${secret}`]) {
        const candidates = maskCandidates(text)
        assert.ok(candidates.includes(text), 'the whole value is not a candidate')
        assert.ok(candidates.includes(secret), 'the secret is not a candidate')
      }
    })
  }

  test('the older form: the whole value and its long piece are candidates', () => {
    const text = `https://${HOST}/webhooks/old_${SECRET}`
    const candidates = maskCandidates(text)
    assert.ok(candidates.includes(text))
    assert.ok(candidates.includes(`old_${SECRET}`))
  })

  test('a long piece after the path is a candidate too', () => {
    assert.ok(maskCandidates(`${WEBHOOK}?${TOKEN}`).includes(TOKEN))
    assert.ok(maskCandidates(`${WEBHOOK}#${TOKEN}`).includes(TOKEN))
    assert.ok(maskCandidates(`${WEBHOOK}/${TOKEN}`).includes(TOKEN))
    assert.ok(maskCandidates(`${KEYLESS}/${TOKEN}`).includes(TOKEN))
    const withKey = `${WEBHOOK}?key=${TOKEN}`
    assert.ok(maskCandidates(withKey).some((candidate) => candidate !== withKey && candidate.includes(TOKEN)))
  })
})

// A credential is a secret wherever it stands. So it is a candidate without
// what stands beside it in the value: a quote, a full stop, a bracket, a
// second address. The value as a whole is a candidate where it is one line
// with no blank in it, and only there: a value of several words or lines is
// masked by its pieces, so that no mask runs over a blank or a line break.

describe('maskCandidates: the credential by itself', () => {
  /** The credential of a second address in the same value. */
  const SECOND = '0f9e8d7c'.repeat(8)
  const OTHER = `https://${HOST}/api/senders/SN-0001/${SECOND}`

  /**
   * @param {string[]} list
   * @returns {string[]}
   */
  const sorted = (list) => [...list].sort()

  /** @type {[string, (address: string) => string][]} */
  const beside = [
    ['in double quotes', (address) => `"${address}"`],
    ['in single quotes', (address) => `'${address}'`],
    ['in backticks', (address) => `\`${address}\``],
    ['followed by a full stop', (address) => `${address}.`],
    ['followed by a comma', (address) => `${address},`],
    ['followed by a semicolon', (address) => `${address};`],
    ['in round brackets', (address) => `(${address})`],
    ['in square brackets', (address) => `[${address}]`],
    ['in angle brackets', (address) => `<${address}>`],
    ['inside a JSON object', (address) => JSON.stringify({ webhook: address })],
    ['inside a JSON object of several lines', (address) => JSON.stringify({ webhook: address }, null, 2)],
    ['inside a JSON object that escapes each slash', (address) => JSON.stringify({ webhook: address }).replaceAll('/', '\\/')],
    ['inside a JSON list of two', (address) => JSON.stringify([address, address])],
    ['inside a markdown link', (address) => `[the address](${address})`],
    ['inside a link with its label after a bar', (address) => `<${address}|the address>`],
    ['after the name of its input', (address) => `webhook: ${address}`],
    ['after the name of a variable', (address) => `ADDRESS=${address}`],
    ['inside a sentence', (address) => `the address is ${address}, and no more`],
    ['with backslashes for its slashes', (address) => address.replaceAll('/', '\\')],
  ]
  for (const [name, wrap] of beside) {
    test(`an address ${name}: its credential is a candidate by itself`, () => {
      for (const address of [WEBHOOK, SENDER]) {
        const text = wrap(address)
        assert.notEqual(text, address)
        const candidates = maskCandidates(text)
        assert.ok(candidates.includes(SECRET), 'the credential is not a candidate by itself')
        // The value as a whole: a candidate where no blank and no line break stands in it, and only there.
        assert.equal(candidates.includes(text), !/\s/.test(text), 'the whole value')
        for (const [index, candidate] of candidates.entries()) assert.equal(/\s/.test(candidate), false, `candidate ${index} holds a blank or a line break`)
      }
    })
  }

  test('of the values of this group, five hold a blank or a line break and fourteen hold none', () => {
    const withBlank = beside.filter(([, wrap]) => /[ \n]/.test(wrap(WEBHOOK)))
    assert.equal(beside.length, 19)
    assert.equal(withBlank.length, 5)
  })

  test('an address followed by a full stop: the whole value, its last piece as it is written, and the credential', () => {
    const text = `${WEBHOOK}.`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `${SECRET}.`, SECRET]))
  })

  test('an address with backslashes for its slashes: the whole value and the credential', () => {
    const text = WEBHOOK.replaceAll('/', '\\')
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, SECRET]))
  })

  test('the credential alone, with a mark beside it, is a candidate by itself', () => {
    const texts = [`"${SECRET}"`, `'${SECRET}'`, `${SECRET}.`, `${SECRET},`, `(${SECRET})`, `secret: ${SECRET}`, `SECRET=${SECRET}`, `${SECRET}\\n`]
    for (const [index, text] of texts.entries()) {
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(SECRET), `value ${index}: the credential is not a candidate by itself`)
      assert.equal(candidates.includes(text), !text.includes(' '), `value ${index}: the whole value`)
    }
    // The one value of the list with a blank in it: the credential alone is left.
    assert.deepEqual(maskCandidates(`secret: ${SECRET}`), [SECRET])
  })

  /** @type {[string, string][]} */
  const escaped = [
    ['%2F for each of its slashes', WEBHOOK.replaceAll('/', '%2F')],
    ['every mark of it written as a percent escape', encodeURIComponent(WEBHOOK)],
    ['%2F for the slashes inside its path', `https://${HOST}/api%2Fhooks%2FWH-0007%2F${SECRET}`],
    ['%2F before its credential', `https://${HOST}/api/hooks/WH-0007%2F${SECRET}`],
    ['%2f, in lower case, before its credential', `https://${HOST}/api/hooks/WH-0007%2f${SECRET}`],
    ['no scheme, and %2F for each of its slashes', `${HOST}${WEBHOOK_PATH.replaceAll('/', '%2F')}`],
  ]
  for (const [name, text] of escaped) {
    test(`an address with ${name}: its credential is a candidate by itself, and so is the whole value`, () => {
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(SECRET), 'the credential is not a candidate by itself')
      assert.ok(candidates.includes(text), 'the whole value is not a candidate')
    })
  }

  test('an address with %2F before its credential: what is written is a candidate as it stands, and the credential as it reads', () => {
    const text = `https://${HOST}/api/hooks/WH-0007%2F${SECRET}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `WH-0007%2F${SECRET}`, `2F${SECRET}`, SECRET]))
  })

  // What follows an address: a percent sign that starts no escape, or escapes that read as no text.
  /** @type {[string, string][]} */
  const strays = [
    ['a percent sign alone', '/%'],
    ['a percent sign at the end of a query', '?rate=100%'],
    ['a percent sign and one digit', '/%4'],
    ['a percent sign and two letters that are no digits', '/%zz'],
    ['two percent signs', '/%%'],
    ['an escape of the older kind', '/%u0041'],
    ['a byte that starts no character', '/%FF'],
    ['a byte that goes on a character none started', '/%80'],
    ['the first byte of a character of two, with no second', '/%C3'],
    ['a character of three bytes cut short', '/%E0%A4'],
    ['half of a surrogate pair written as escapes', '/%ED%A0%80'],
  ]
  for (const [name, tail] of strays) {
    test(`an address with %2F before its credential, and ${name} after it: the %2F is read all the same, and the credential is a candidate by itself`, () => {
      const text = `https://${HOST}/api/hooks/WH-0007%2F${SECRET}${tail}`
      assert.throws(() => decodeURIComponent(text), URIError)
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `WH-0007%2F${SECRET}`, `2F${SECRET}`, SECRET]))
    })
  }

  // Escapes that read as no text right before the %2F, in one run of escapes with it. With the %2F read, what stands
  // in front of it is a piece of its own, and a candidate where it has 16 characters.
  /** @type {[string, string, string[]][]} */
  const strayBefore = [
    ['a byte that starts no character', '%FF', []],
    ['a byte that goes on a character none started', '%80', []],
    ['the first byte of a character of two, with no second', '%C3', []],
    ['a character of three bytes cut short', '%E0%A4', []],
    ['half of a surrogate pair written as escapes', '%ED%A0%80', ['WH-0007%ED%A0%80']],
    ['a character of two bytes, then a byte that starts none', '%C3%A9%FF', []],
  ]
  for (const [name, before, more] of strayBefore) {
    test(`an address with ${name} right before the %2F of its credential: the %2F is read all the same, and the credential is a candidate by itself`, () => {
      const text = `https://${HOST}/api/hooks/WH-0007${before}%2F${SECRET}`
      assert.throws(() => decodeURIComponent(text), URIError)
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `WH-0007${before}%2F${SECRET}`, `2F${SECRET}`, SECRET, ...more]))
    })
  }

  test('an address with %2F for each of its slashes, and a percent sign that starts no escape at its end: every escape is read, and the sign stays', () => {
    const text = `${WEBHOOK.replaceAll('/', '%2F')}%`
    assert.throws(() => decodeURIComponent(text), URIError)
    // As written: the whole value, and the run after the last "%". As read: the last piece with its sign, and the credential.
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `2F${SECRET}`, `${SECRET}%`, SECRET]))
  })

  test('a percent sign that starts no escape stays as it is written: the piece it stands in is a candidate with it', () => {
    const run = TOKEN.slice(0, 16)
    for (const tail of ['%', '%z', '%zz', '%4', '%%']) {
      const text = `https://${HOST}/v1/${run}${tail}`
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `${run}${tail}`, run]), `ends with "${tail}"`)
    }
    // In a query, where the piece it stands in is short: nothing is a candidate for it.
    const withQuery = `https://${HOST}/x?rate=100%&key=${TOKEN}`
    assert.deepEqual(sorted(maskCandidates(withQuery)), sorted([withQuery, TOKEN]))
  })

  test('an escape that reads as no text stays as it is written: nothing of it is dropped, and the runs beside it are not put together', () => {
    const first = TOKEN.slice(0, 16)
    const second = TOKEN.slice(16)
    assert.equal(second.length, 16)
    for (const escape of ['%FF', '%80', '%C3', '%E0%A4', '%ED%A0%80']) {
      const text = `https://${HOST}/v1/${first}${escape}${second}`
      assert.throws(() => decodeURIComponent(escape), URIError)
      const candidates = maskCandidates(text)
      // The whole value, the piece with the escape in it, and the run of letters and digits on each side of the last "%".
      assert.deepEqual(sorted(candidates), sorted([text, `${first}${escape}${second}`, first, `${escape.slice(-2)}${second}`]), `with ${escape}`)
      assert.equal(candidates.includes(`${first}${second}`), false, `with ${escape}: the two runs are put together`)
      for (const candidate of candidates) assert.ok(text.includes(candidate), `with ${escape}: a candidate is no part of the value`)
    }
  })

  test('a percent sign that starts no escape in front of the host, and %2F before the credential: the credential is a candidate by itself', () => {
    const text = `https://messaging%.example.test/api/hooks/WH-0007%2F${SECRET}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `WH-0007%2F${SECRET}`, `2F${SECRET}`, SECRET]))
  })

  test('a credential written as percent escapes, character by character: a candidate as it is written, and as it reads', () => {
    const written = [...SECRET].map((c) => `%${c.charCodeAt(0).toString(16)}`).join('')
    assert.equal(decodeURIComponent(written), SECRET)
    const text = `https://${HOST}/api/hooks/WH-0007/${written}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, written, SECRET]))
  })

  // A value of two addresses, and its candidates, all of them. A scheme and a host are read at
  // the start of the value alone: the host of the second address is a piece like any other, and
  // so is the host of the first where the value begins with a quote.
  /** @type {[string, string, string[]][]} */
  const two = [
    ['after a blank', `${WEBHOOK} ${OTHER}`, [SECRET, HOST, SECOND]],
    ['after a tab', `${WEBHOOK}\t${OTHER}`, [SECRET, HOST, SECOND]],
    ['on the next line', `${WEBHOOK}\n${OTHER}`, [SECRET, HOST, SECOND]],
    ['on the next line, after a line break of two characters', `${WEBHOOK}\r\n${OTHER}`, [SECRET, HOST, SECOND]],
    ['after an empty line', `${WEBHOOK}\n\n${OTHER}`, [SECRET, HOST, SECOND]],
    ['after a comma and a blank', `${WEBHOOK}, ${OTHER}`, [`${SECRET},`, SECRET, HOST, SECOND]],
    ['on the next line, each of the two in quotes', `"${WEBHOOK}"\n"${OTHER}"`, [HOST, `${SECRET}"`, SECRET, `${SECOND}"`, SECOND]],
  ]
  for (const [name, text, all] of two) {
    test(`a second address ${name}: each of the two credentials is a candidate by itself`, () => {
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(SECRET), 'the first credential is not a candidate by itself')
      assert.ok(candidates.includes(SECOND), 'the second credential is not a candidate by itself')
    })

    test(`a second address ${name}: the value as a whole is no candidate, and no candidate runs over the blank or the line break`, () => {
      const candidates = maskCandidates(text)
      assert.equal(candidates.includes(text), false, 'the value of two addresses is a candidate as a whole')
      assert.deepEqual(sorted(candidates), sorted(all), 'the candidates of the value, all of them')
      assert.ok(candidates.length >= 2, 'the two credentials are not among the candidates')
      for (const [index, candidate] of candidates.entries()) {
        assert.equal(/\s/.test(candidate), false, `candidate ${index} holds a blank or a line break`)
        assert.ok(text.includes(candidate), `candidate ${index} is no part of the value`)
      }
    })
  }

  test('a value of two lines, an address on each: the two credentials and the host of the second line, and never the two lines together', () => {
    // A scheme and a host are read at the start of the value alone: the host of the second line is a piece like any other.
    for (const [index, between] of ['\n', '\r\n', '\r', '\n\n', ' \n ', '\n\t'].entries()) {
      assert.deepEqual(sorted(maskCandidates(`${WEBHOOK}${between}${OTHER}`)), sorted([SECRET, HOST, SECOND]), `line break ${index}`)
    }
  })

  test('a value of two lines, an address on the first: its credential alone', () => {
    assert.deepEqual(maskCandidates(`${WEBHOOK}\nsecond-line`), [SECRET])
    assert.deepEqual(maskCandidates(`${WEBHOOK}\r\nsecond-line`), [SECRET])
    assert.deepEqual(maskCandidates(`${SENDER}\n# a note`), [SECRET])
    // The same on one line is a candidate as a whole, with its last piece as it is written.
    assert.deepEqual(sorted(maskCandidates(`${WEBHOOK}.second-line`)), sorted([`${WEBHOOK}.second-line`, `${SECRET}.second-line`, SECRET]))
  })

  test('a value of two lines, an address on the second: its credential, and the host with it', () => {
    assert.deepEqual(sorted(maskCandidates(`first-line\n${WEBHOOK}`)), sorted([HOST, SECRET]))
  })

  for (const code of [0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0xa0, 0x2028, 0x2029, 0x3000, 0xfeff]) {
    test(`a value with the white space of code ${code} in it is no candidate as a whole: its pieces are`, () => {
      const text = `${WEBHOOK}${ch(code)}second-line`
      assert.deepEqual(maskCandidates(text), [SECRET])
      // At an end of the value it is dropped, and what is left is one line.
      assert.deepEqual(sorted(maskCandidates(`${ch(code)}${WEBHOOK}${ch(code)}`)), sorted([WEBHOOK, SECRET]))
    })
  }

  for (const code of [0x00, 0x1b, 0x7f]) {
    test(`a value with the control character of code ${code} in it is no white space: the value is a candidate as a whole`, () => {
      const text = `${WEBHOOK}${ch(code)}second-line`
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `${SECRET}${ch(code)}second-line`, SECRET]))
    })
  }

  for (const [name, between] of [
    ['a blank', '%20'],
    ['a line break', '%0A'],
    ['a line break of two characters', '%0D%0A'],
  ]) {
    test(`a second address after ${name} written as a percent escape: each of the two credentials is a candidate by itself`, () => {
      const text = `${WEBHOOK}${between}${OTHER}`
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(SECRET), 'the first credential is not a candidate by itself')
      assert.ok(candidates.includes(SECOND), 'the second credential is not a candidate by itself')
      assert.ok(candidates.includes(text), 'the whole value is not a candidate')
      for (const [index, candidate] of candidates.entries()) assert.equal(/\s/.test(candidate), false, `candidate ${index} holds a blank or a line break`)
    })
  }

  /** @type {[string, string][]} */
  const malformed = [
    ['a percent sign alone after it', `${WEBHOOK}/%`],
    ['a percent sign and one digit after it', `${WEBHOOK}/%4`],
    ['a percent sign and two letters that are no digits after it', `${WEBHOOK}/%zz`],
    ['a character of several bytes cut short after it', `${WEBHOOK}/%E0%A4%A`],
    ['a first byte of two, and no second, after it', `${WEBHOOK}/%C3`],
    ['a byte that starts no character after it', `${WEBHOOK}/%FF`],
    ['a byte that goes on a character none started after it', `${WEBHOOK}/%80`],
    ['half of a surrogate pair, written as an escape, after it', `${WEBHOOK}/%ED%A0%80`],
    ['an escape of the older kind after it', `${WEBHOOK}/%u0041`],
    ['two percent signs after it', `${WEBHOOK}/%%`],
    ['a percent sign right after its credential', `${WEBHOOK}%`],
    ['a percent sign before it', `%${WEBHOOK}`],
    ['a percent sign in its host', `https://messaging%.example.test${WEBHOOK_PATH}`],
    ['a percent sign in its query', `${WEBHOOK}?rate=100%`],
  ]
  for (const [name, text] of malformed) {
    test(`an address with ${name}: nothing is thrown, and the credential and the whole value are candidates`, () => {
      assert.throws(() => decodeURIComponent(text), URIError)
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(SECRET), 'the credential is not a candidate by itself')
      assert.ok(candidates.includes(text), 'the whole value is not a candidate')
    })
  }

  test('percent signs alone, however many: nothing is thrown, and nothing but the value itself is a candidate', () => {
    for (const text of ['%', '%%', '%%%', '%zz', '100%', '%E0%A4%A', '%4%4%4%4%4', '%'.repeat(100_000)]) {
      const candidates = maskCandidates(text)
      for (const candidate of candidates) assert.equal(candidate, text)
      // A value of the least length the logger masks, or longer, is a candidate.
      if (text.length >= MIN_SECRET_LENGTH) assert.deepEqual(candidates, [text])
    }
  })
})

// What stands in front of the path. A scheme and a host are no secret: the
// host is cut off before the pieces are looked for. A user name and a
// password in front of the host are a secret of their own: a candidate
// together, word by word, and the password of each word by itself.

describe('maskCandidates: the scheme, the user and the host in front of the path', () => {
  /**
   * @param {string[]} list
   * @returns {string[]}
   */
  const sorted = (list) => [...list].sort()

  /**
   * The candidates of a value whose host is HOST. But for the whole value,
   * none of them may hold the host.
   * @param {string} text
   * @returns {string[]}
   */
  function withoutTheHost(text) {
    const candidates = maskCandidates(text)
    for (const [index, candidate] of candidates.entries()) {
      if (candidate !== text) assert.equal(candidate.includes(HOST), false, `candidate ${index} holds the host`)
    }
    return candidates
  }

  /** @type {[string, string][]} */
  const users = [
    ['a user name and a password', `ci:${TOKEN}`],
    ['a user name alone', TOKEN],
    ['a password and no user name', `:${TOKEN}`],
  ]
  for (const [name, user] of users) {
    test(`${name} in front of the host: a candidate as written, without the "@", beside the whole value and the credential`, () => {
      for (const scheme of ['https', 'http', 'HTTPS', 'ftp']) {
        const text = `${scheme}://${user}@${HOST}${WEBHOOK_PATH}`
        const candidates = withoutTheHost(text)
        assert.ok(candidates.includes(user), `${scheme}: what stands in front of the host is not a candidate`)
        assert.ok(candidates.includes(text), `${scheme}: the whole value is not a candidate`)
        assert.ok(candidates.includes(SECRET), `${scheme}: the credential is not a candidate`)
      }
    })
  }

  test('a password that holds an "@": what stands in front of the host runs to the last "@" before the path', () => {
    const user = `ci:${TOKEN.slice(0, 16)}@${TOKEN.slice(16)}`
    const text = `https://${user}@${HOST}${WEBHOOK_PATH}`
    const candidates = withoutTheHost(text)
    assert.ok(candidates.includes(user), 'the user name and the whole password are not a candidate together')
    assert.ok(candidates.includes(text), 'the whole value is not a candidate')
    assert.ok(candidates.includes(SECRET), 'the credential is not a candidate')
  })

  test('a user name and a password in front of the host: the two together, the password by itself, the whole value and the credential', () => {
    for (const scheme of ['https', 'http', 'HTTPS', 'ftp']) {
      const text = `${scheme}://ci:${TOKEN}@${HOST}${WEBHOOK_PATH}`
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `ci:${TOKEN}`, TOKEN, SECRET]), scheme)
    }
  })

  test('a password and no user name: as it is written after the scheme, and by itself', () => {
    const text = `https://:${TOKEN}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `:${TOKEN}`, TOKEN, SECRET]))
  })

  test('a user name alone: one candidate, and nothing is taken out of it', () => {
    const text = `https://${TOKEN}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, TOKEN, SECRET]))
  })

  test('a password is a candidate by itself whatever it is made of, and however short', () => {
    const marks = `https://ci:s3cr3t!$*,;~.@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(marks)), sorted([marks, 'ci:s3cr3t!$*,;~.', 's3cr3t!$*,;~.', SECRET]))
    const short = `https://ci:pw@${HOST}/x`
    assert.deepEqual(sorted(maskCandidates(short)), sorted([short, 'ci:pw', 'pw']))
  })

  test('the password is what stands after the first colon, further colons included', () => {
    const password = `${TOKEN.slice(0, 16)}:${TOKEN.slice(16)}`
    const text = `https://ci:${password}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `ci:${password}`, password, SECRET]))
  })

  test('a password that holds an "@" is a candidate by itself, whole', () => {
    const password = `${TOKEN.slice(0, 16)}@${TOKEN.slice(16)}`
    const text = `https://ci:${password}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `ci:${password}`, password, SECRET]))
  })

  /** @type {[string, string][]} */
  const gaps = [
    ['a blank', ' '],
    ['three blanks', '   '],
    ['a tab', '\t'],
    ['a line feed', '\n'],
    ['a line break of two characters', '\r\n'],
    ['a no-break space', ch(0xa0)],
  ]
  for (const [name, gap] of gaps) {
    test(`a login of two words parted by ${name}: each word is a candidate, the password of the second by itself, and the value as a whole is none`, () => {
      const text = `https://ci${gap}team:${TOKEN}@${HOST}${WEBHOOK_PATH}`
      assert.deepEqual(sorted(maskCandidates(text)), sorted(['ci', `team:${TOKEN}`, TOKEN, SECRET]))
    })
  }

  test('a login of two words, each with a password: the two words, and each password by itself', () => {
    const second = '0f9e8d7c'.repeat(4)
    const text = `https://ci:${TOKEN} bot:${second}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([`ci:${TOKEN}`, TOKEN, `bot:${second}`, second, SECRET]))
  })

  test('a login that begins or ends with a blank: its one word, and the password by itself', () => {
    for (const [index, login] of [` ci:${TOKEN}`, `ci:${TOKEN} `, `  ci:${TOKEN}\t`].entries()) {
      assert.deepEqual(sorted(maskCandidates(`https://${login}@${HOST}${WEBHOOK_PATH}`)), sorted([`ci:${TOKEN}`, TOKEN, SECRET]), `login ${index}`)
    }
  })

  test('a login written with percent escapes is a candidate as it reads: the two together, and the password by itself', () => {
    // "%3A" for the colon and "%40" for the "@": as it is written, the value has nothing in front of its host.
    const text = `https://ci%3A${TOKEN}%40${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `ci:${TOKEN}`, TOKEN, SECRET]))
  })

  test('a blank written as a percent escape inside a login: the login as it is written, and word by word as it reads', () => {
    for (const escape of ['%20', '%09', '%0A', '%0D%0A']) {
      const login = `ci${escape}team:${TOKEN}`
      const text = `https://${login}@${HOST}${WEBHOOK_PATH}`
      const candidates = maskCandidates(text)
      assert.deepEqual(sorted(candidates), sorted([text, login, TOKEN, SECRET, 'ci', `team:${TOKEN}`]), escape)
      for (const candidate of candidates) assert.equal(/\s/.test(candidate), false, `${escape}: a candidate holds a blank or a line break`)
    }
  })

  test('a value that begins with no scheme has no login to look for: the piece it stands in is a candidate, and the password by itself is none', () => {
    const short = `ci:pw@${HOST}/x`
    assert.deepEqual(sorted(maskCandidates(short)), sorted([short, `ci:pw@${HOST}`]))
    // A password that is a long run of the characters a credential is made of is a candidate as that run.
    const long = `ci:${TOKEN}@${HOST}${WEBHOOK_PATH}`
    assert.deepEqual(sorted(maskCandidates(long)), sorted([long, `ci:${TOKEN}@${HOST}`, TOKEN, SECRET]))
  })

  test('a scheme in whatever letter case, and whichever it is: the host is cut off after it, and is no candidate', () => {
    for (const scheme of ['HTTPS', 'Https', 'hTTps', 'HTTP', 'ftp', 'FTP', 'wss', 'git+ssh']) {
      const text = `${scheme}://${HOST}${WEBHOOK_PATH}`
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, SECRET]), scheme)
    }
  })

  test('a query or a fragment right after the host is searched like a path', () => {
    for (const mark of ['?', '#']) {
      const bare = `https://${HOST}${mark}${TOKEN}`
      assert.deepEqual(sorted(maskCandidates(bare)), sorted([bare, TOKEN]), `after "${mark}"`)
      const withName = `https://${HOST}${mark}key=${TOKEN}`
      assert.deepEqual(sorted(maskCandidates(withName)), sorted([withName, TOKEN]), `after "${mark}key="`)
    }
  })
})

describe('maskCandidates: every long run of the characters a credential is made of', () => {
  /** 16 of the characters a credential or a token is made of, and 15 of them: the two halves of the made-up token, the second less its last character. */
  const SIXTEEN = TOKEN.slice(0, 16)
  const FIFTEEN = TOKEN.slice(16, 31)

  /**
   * @param {string[]} list
   * @returns {string[]}
   */
  const sorted = (list) => [...list].sort()

  test('the two runs of this group are of 16 and of 15 characters', () => {
    assert.match(SIXTEEN, /^[A-Za-z0-9_-]{16}$/)
    assert.match(FIFTEEN, /^[A-Za-z0-9_-]{15}$/)
  })

  test('a run of 16 characters inside a longer piece is a candidate by itself, beside the piece', () => {
    const text = `https://${HOST}/v1.${SIXTEEN}.json`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `v1.${SIXTEEN}.json`, SIXTEEN]))
  })

  test('a run of 15 characters is not', () => {
    const text = `https://${HOST}/v1.${FIFTEEN}.json`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `v1.${FIFTEEN}.json`]))
  })

  test('a piece of 16 characters is a candidate, and one of 15 is not', () => {
    // A full stop in the middle: no run of the piece is long, so the piece counts by its own length.
    const sixteen = `${SIXTEEN.slice(0, 7)}.${SIXTEEN.slice(8)}`
    const fifteen = sixteen.slice(1)
    assert.equal(sixteen.length, 16)
    assert.deepEqual(sorted(maskCandidates(`https://${HOST}/x/${sixteen}/y`)), sorted([`https://${HOST}/x/${sixteen}/y`, sixteen]))
    assert.deepEqual(maskCandidates(`https://${HOST}/x/${fifteen}/y`), [`https://${HOST}/x/${fifteen}/y`])
  })

  test('a run is a candidate as a whole: no part of it is one of its own', () => {
    const run = `${SIXTEEN}${FIFTEEN}${SIXTEEN}`
    const text = `https://${HOST}/v1.${run}.json`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `v1.${run}.json`, run]))
  })

  test('letters, digits, the underscore and the dash go on a run; every other character of ASCII ends it', () => {
    let goOn = 0
    for (let code = 0x21; code <= 0x7e; code += 1) {
      const c = String.fromCharCode(code)
      const both = `${SIXTEEN}${c}${FIFTEEN}`
      const text = `https://${HOST}/${both}`
      /** @type {string[]} */
      let expected
      if ((code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || c === '_' || c === '-') {
        // One run of 32 characters.
        expected = [text, both]
        goOn += 1
      } else if ('/?#&='.includes(c)) {
        // Two pieces, and the one of 16 is long enough.
        expected = [text, SIXTEEN]
      } else {
        // One piece, and the run of 16 that stands in it.
        expected = [text, both, SIXTEEN]
      }
      assert.deepEqual(sorted(maskCandidates(text)), sorted(expected), `the character of code ${code}`)
    }
    assert.equal(goOn, 64)
  })

  test('a blank or a line break of any kind ends a run and a piece', () => {
    for (const code of [0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0xa0, 0x2028, 0x2029, 0x3000, 0xfeff]) {
      const text = `https://${HOST}/${SIXTEEN}${ch(code)}${FIFTEEN}`
      // Of the pieces of the value, the one of 16 characters alone is long enough.
      assert.deepEqual(
        maskCandidates(text).filter((candidate) => candidate !== text),
        [SIXTEEN],
        `the character of code ${code}`,
      )
    }
  })

  test('a letter outside ASCII ends a run, and stays inside its piece', () => {
    const both = `${SIXTEEN}${ch(0xe9)}${FIFTEEN}`
    const text = `https://${HOST}/${both}`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, both, SIXTEEN]))
  })

  test('a run in a query or in a fragment is a candidate like one in the path', () => {
    const other = SIXTEEN.split('').reverse().join('')
    const text = `https://${HOST}/hooks?key=(${SIXTEEN})#[${other}]`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `(${SIXTEEN})`, SIXTEEN, `[${other}]`, other]))
  })

  test('a run that a percent escape breaks as it is written is a candidate once the escape is read', () => {
    // A dash written as %2D, between two runs of 8 characters.
    const written = `${SIXTEEN.slice(0, 8)}%2D${SIXTEEN.slice(8)}`
    const read = `${SIXTEEN.slice(0, 8)}-${SIXTEEN.slice(8)}`
    const text = `https://${HOST}/v1.${written}.json`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `v1.${written}.json`, `v1.${read}.json`, read]))
  })

  test('a run right after a percent escape: a candidate with the two digits of the escape as it is written, and without them as it reads', () => {
    // %2E is a full stop: as written its two digits go on the run, as read it ends the run.
    const text = `https://${HOST}/v1%2E${SIXTEEN}%2Ejson`
    assert.deepEqual(sorted(maskCandidates(text)), sorted([text, `v1%2E${SIXTEEN}%2Ejson`, `2E${SIXTEEN}`, `v1.${SIXTEEN}.json`, SIXTEEN]))
  })

  for (const [bytes, written, code] of /** @type {[string, string, number][]} */ ([
    ['two', '%C3%A9', 0xe9],
    ['three', '%E2%82%AC', 0x20ac],
    ['four', '%F0%9F%98%80', 0x1f600],
  ])) {
    test(`a character of ${bytes} bytes written as percent escapes is read as the one character it is`, () => {
      // Between two runs of 8 characters: no run is long, as written or as read, and the piece is a candidate both ways.
      const piece = `v1.${SIXTEEN.slice(0, 8)}${written}${SIXTEEN.slice(8)}.json`
      const read = `v1.${SIXTEEN.slice(0, 8)}${ch(code)}${SIXTEEN.slice(8)}.json`
      const text = `https://${HOST}/${piece}`
      assert.deepEqual(sorted(maskCandidates(text)), sorted([text, piece, read]))
    })
  }
})

// Generated addresses. The generator is seeded, so a run can be repeated.

const HEX = '0123456789abcdef'
const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const MIXED = `${LOWER}${LOWER.toUpperCase()}${DIGITS}`

/**
 * @param {number} seed
 * @returns {() => number} In [0, 1).
 */
function prng(seed) {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/**
 * @param {() => number} random
 * @param {number} min
 * @param {number} max
 * @returns {number} A whole number from min to max.
 */
const int = (random, min, max) => min + Math.floor(random() * (max - min + 1))

/**
 * @template T
 * @param {() => number} random
 * @param {T[]} list
 * @returns {T}
 */
const pick = (random, list) => /** @type {T} */ (list[Math.floor(random() * list.length)])

/**
 * @param {() => number} random
 * @param {string} alphabet
 * @param {number} length
 * @returns {string}
 */
const chars = (random, alphabet, length) => Array.from({ length }, () => alphabet[Math.floor(random() * alphabet.length)]).join('')

/**
 * Every run of `size` characters of a text, or the text when it is shorter.
 * @param {string} text
 * @param {number} size
 * @returns {string[]}
 */
function windows(text, size) {
  if (text.length <= size) return [text]
  return Array.from({ length: text.length - size + 1 }, (_, at) => text.slice(at, at + size))
}

const INSERTED = [' ', '\t', '\n', '\r', ch(0x00), ch(0x1b), ch(0x7f), ch(0x85), ch(0xa0), ch(0x2028), ch(0x200b), ch(0xfeff)]

/**
 * An address that is none of the three, with the parts of it that are secret
 * or that name the install.
 * @param {() => number} random
 * @returns {{ what: string, kind: 'webhook' | 'sender', text: string, secrets: string[] }}
 */
function badAddress(random) {
  const secret = chars(random, HEX, 64)
  const token = chars(random, MIXED, int(random, 20, 40))
  const label = `gw${chars(random, `${LOWER}${DIGITS}`, 10)}`
  const host = `${label}.example.test`
  /** @type {'webhook' | 'sender'} */
  const kind = pick(random, ['webhook', 'sender'])
  const folder = kind === 'webhook' ? 'hooks' : 'senders'
  const letters = kind === 'webhook' ? 'WH' : 'SN'
  const id = `${letters}-${chars(random, DIGITS, int(random, 4, 9))}`
  const path = `/api/${folder}/${id}/${secret}`
  const good = `https://${host}${path}`
  const at = int(random, 0, 63)

  /** @type {(() => { what: string, kind?: 'webhook' | 'sender', text: string, secrets?: string[] })[]} */
  const makers = [
    () => ({ what: 'http to another machine', text: `http://${host}${path}` }),
    () => ({ what: 'another scheme', text: `${pick(random, ['ftp', 'ws', 'wss', 'file', 'gopher'])}://${host}${path}` }),
    () => ({ what: 'no scheme', text: `${host}${path}` }),
    () => ({ what: 'user-info', text: `https://${pick(random, [`ci:${token}`, token, `:${token}`])}@${host}${path}` }),
    () => ({ what: 'a query', text: `${good}?${pick(random, [token, `key=${token}`, `a=1&b=${token}`])}` }),
    () => ({ what: 'a fragment', text: `${good}#${token}` }),
    () => {
      const cut = int(random, 1, good.length - 1)
      return { what: 'a blank or a control character', text: `${good.slice(0, cut)}${pick(random, INSERTED)}${good.slice(cut)}` }
    },
    () => ({
      what: 'a raw label',
      text: `https://${pick(random, [`raw.${host}`, `${label}.raw.example.test`, `${GATEWAY}.raw.${host}`])}${path}`,
    }),
    () => ({
      what: 'more after the path',
      text: `${good}${pick(random, ['/github', '/find', '/update', '/delete', '/events', '/answer', `/${chars(random, LOWER, int(random, 1, 32))}`, '/', '//', `/${token}`])}`,
    }),
    () => ({ what: 'the older form', text: `https://${host}/webhooks/old_${secret}` }),
    () => ({ what: 'no host', text: path }),
    () => {
      const wrong = pick(random, [
        secret.slice(1),
        `${secret}${chars(random, HEX, 1)}`,
        `${secret.slice(0, at)}${pick(random, [...'ABCDEF'])}${secret.slice(at + 1)}`,
        `${secret.slice(0, at)}${pick(random, [...'ghxz-_.%'])}${secret.slice(at + 1)}`,
        secret.slice(0, 32),
        `${secret}${secret}`,
      ])
      return { what: 'a wrong secret', text: `https://${host}/api/${folder}/${id}/${wrong}`, secrets: [wrong] }
    },
    () => {
      const wrong = pick(random, [
        `${letters}-${chars(random, DIGITS, int(random, 0, 3))}`,
        `${letters}-${chars(random, DIGITS, int(random, 10, 14))}`,
        `${letters.toLowerCase()}-${chars(random, DIGITS, 4)}`,
        `${letters}${chars(random, DIGITS, 4)}`,
        `${letters}-${chars(random, DIGITS, 3)}x`,
      ])
      return { what: 'a wrong id', text: `https://${host}/api/${folder}/${wrong}/${secret}` }
    },
    () => ({ what: 'the other kind of address', kind: kind === 'webhook' ? 'sender' : 'webhook', text: good }),
    () => ({
      what: 'a keyless address without a canister id',
      kind: 'sender',
      text: `https://${pick(random, [host, `${pick(random, [...'bcdefgh'])}${GATEWAY.slice(1)}.${host}`, `${label}.${GATEWAY}.example.test`])}/api/senders/SN-${chars(random, DIGITS, 4)}`,
    }),
    () => ({ what: 'a port that is none', text: `https://${host}:${pick(random, ['0', '65536', '99999', 'abc', '-1', '', '123456'])}${path}` }),
    () => ({
      what: 'other first segments',
      text: `https://${host}${pick(random, ['/api/hook/', '/API/hooks/', '/hooks/', '/api/v1/hooks/', '/api/sender/', '/'])}${id}/${secret}`,
    }),
    () => ({ what: 'no address at all', text: pick(random, [secret, token, `${token}/${secret}`, `${token}@${secret}`]) }),
  ]
  const made = pick(random, makers)()
  return { what: made.what, kind: made.kind ?? kind, text: made.text, secrets: [secret, token, label, ...(made.secrets ?? [])] }
}

/**
 * An address that is one of the three, with what must be read from it.
 * @param {() => number} random
 */
function goodAddress(random) {
  const secret = chars(random, HEX, 64)
  const form = pick(random, ['webhook', 'sender', 'keyless'])
  const local = random() < 0.4
  const scheme = local && random() < 0.7 ? 'http' : 'https'
  const name = `gw${chars(random, `${LOWER}${DIGITS}`, 8)}`
  const gateway = pick(random, [GATEWAY, GATEWAY_2])
  /** @type {string} */
  let authority
  if (form === 'keyless') {
    authority = `${gateway}.${local ? pick(random, ['localhost', `${name}.localhost`]) : `${name}.example.test`}`
  } else {
    authority = local ? pick(random, ['localhost', `${name}.localhost`, '127.0.0.1', '[::1]']) : `${name}.example.test`
  }
  const port = pick(random, [null, null, 1, 4943, 8080, 8443, 65535])
  const id = `${form === 'webhook' ? 'WH' : 'SN'}-${chars(random, DIGITS, int(random, 4, 9))}`
  const path = form === 'webhook' ? `/api/hooks/${id}/${secret}` : form === 'sender' ? `/api/senders/${id}/${secret}` : `/api/senders/${id}`
  const hostHeader = port === null ? authority : `${authority}:${port}`
  const text = `${scheme}://${hostHeader}${path}`
  return {
    text,
    secret: form === 'keyless' ? null : secret,
    expected: {
      kind: form === 'webhook' ? 'webhook' : 'sender',
      id,
      keyless: form === 'keyless',
      gatewayId: form === 'keyless' ? gateway : null,
      protocol: `${scheme}:`,
      hostname: authority === '[::1]' ? '::1' : authority,
      port: port ?? (scheme === 'https' ? 443 : 80),
      hostHeader,
      path,
      local,
      href: text,
    },
  }
}

describe('over generated addresses', () => {
  test('no reason repeats a secret part of the address it refuses', () => {
    const random = prng(20261207)
    const seen = new Set()
    for (let n = 0; n < 4000; n += 1) {
      const made = badAddress(random)
      seen.add(made.what)
      const result = parseAddress(made.kind, made.text)
      assert.equal(result.address, undefined, `case ${n} (${made.what}) was taken`)
      const problem = result.problem
      assert.equal(typeof problem, 'string', `case ${n} (${made.what}) has no reason`)
      assert.match(String(problem), /^[ -~]+$/, `case ${n} (${made.what}): the reason is not one printable line`)
      assert.ok(!String(problem).includes(made.text), `case ${n} (${made.what}): the reason repeats the address`)
      for (const secret of made.secrets) {
        for (const piece of windows(secret, 10)) {
          assert.ok(!String(problem).includes(piece), `case ${n} (${made.what}): the reason repeats a piece of the address`)
        }
      }
    }
    assert.equal(seen.size, 18, 'not every kind of wrong address was generated')
  })

  test('a reason does not depend on the secret it refuses', () => {
    // The same wrong address with two different secrets is refused in the same words.
    const one = 'a'.repeat(64)
    const two = '5'.repeat(64)
    /** @type {['webhook' | 'sender', (secret: string) => string][]} */
    const shapes = [
      ['webhook', (secret) => `http://${HOST}/api/hooks/WH-0007/${secret}`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}/`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}/github`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}?${secret}`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}#${secret}`],
      ['webhook', (secret) => `https://${secret}@${HOST}/api/hooks/WH-0007/${secret}`],
      ['webhook', (secret) => `https://raw.${HOST}/api/hooks/WH-0007/${secret}`],
      ['webhook', (secret) => `https://${HOST}/webhooks/old_${secret}`],
      ['webhook', (secret) => `/api/hooks/WH-0007/${secret}`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-007/${secret}`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}0`],
      ['webhook', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret} ${secret}`],
      ['webhook', (secret) => `https://${HOST}/api/senders/SN-0001/${secret}`],
      ['sender', (secret) => `https://${HOST}/api/hooks/WH-0007/${secret}`],
      ['sender', (secret) => `https://${HOST}/api/senders/SN-0001/${secret}/find`],
      ['sender', (secret) => `https://${HOST}/api/senders/SN-0001/${secret}/${secret}`],
      ['sender', (secret) => secret],
    ]
    for (const [kind, shape] of shapes) {
      assert.equal(refused(kind, shape(one)), refused(kind, shape(two)))
    }
  })

  test('an address of one of the three forms is taken, and read as written', () => {
    const random = prng(7120261)
    for (let n = 0; n < 1500; n += 1) {
      const made = goodAddress(random)
      const result = parseAddress(/** @type {'webhook' | 'sender'} */ (made.expected.kind), made.text)
      assert.equal(result.problem, undefined, `case ${n} was refused`)
      assert.deepEqual(result.address, made.expected, `case ${n}`)
    }
  })

  test('the address of a result reads as the same result', () => {
    const random = prng(99)
    for (let n = 0; n < 300; n += 1) {
      const made = goodAddress(random)
      const kind = /** @type {'webhook' | 'sender'} */ (made.expected.kind)
      const upper = made.text.replace(/^(https?:\/\/)([^/]+)/, (_, scheme, authority) => `${scheme}${authority.toUpperCase()}`)
      const first = taken(kind, upper)
      assert.deepEqual(taken(kind, first.href), first, `case ${n}`)
    }
  })

  test('the whole value and its secret are candidates for masking, taken or not: the whole value where no white space stands in it', () => {
    // Those of the characters the generator puts into an address that are white space.
    const white = [' ', '\t', '\n', '\r', ch(0xa0), ch(0x2028), ch(0xfeff)]
    const random = prng(424242)
    let whole = 0
    let parted = 0
    // Of the values with white space in them: how many had it inside the credential, how many of
    // those were left with a part too short to mask, and how many had it in front of the host.
    let cutCredential = 0
    let shortPart = 0
    let brokenScheme = 0
    for (let n = 0; n < 500; n += 1) {
      const good = goodAddress(random)
      const candidates = maskCandidates(good.text)
      assert.ok(candidates.includes(good.text), `case ${n}: the whole address is not a candidate`)
      if (good.secret !== null) assert.ok(candidates.includes(good.secret), `case ${n}: the secret is not a candidate`)
      for (const candidate of candidates) assert.ok(!good.expected.id.includes(candidate), `case ${n}: a candidate would blank out the id`)

      const bad = badAddress(random)
      const ofBad = maskCandidates(bad.text)
      if (white.some((c) => bad.text.includes(c))) {
        // Masked by its pieces: no mask may run over a blank or a line break.
        assert.ok(!ofBad.includes(bad.text), `case ${n} (${bad.what}): a value with white space in it is a candidate as a whole`)
        // The one value the generator makes with white space in it is an address with one such
        // character put into it. Its credential is its last 64 characters: whole where the
        // character stands in front of it, and else in the two parts the character leaves of it.
        assert.equal(bad.what, 'a blank or a control character', `case ${n}`)
        const credential = String(bad.secrets[0])
        const at = bad.text.split('').findIndex((c) => white.includes(c))
        const start = bad.text.length - 1 - credential.length
        const parts = at <= start ? [bad.text.slice(-credential.length)] : [bad.text.slice(start, at), bad.text.slice(at + 1)]
        assert.equal(parts.join(''), credential, `case ${n} (${bad.what}): the credential is not where this test looks for it`)
        // The candidates, all of them: each part of the credential of 16 characters or more, and
        // the host where the character stands in the scheme, since the value then begins with none.
        const long = parts.filter((part) => part.length >= 16)
        const noScheme = !bad.text.startsWith('https://')
        const expected = noScheme ? [`${bad.secrets[2]}.example.test`, ...long] : long
        assert.deepEqual([...ofBad].sort(), [...expected].sort(), `case ${n} (${bad.what}): the pieces that are candidates`)
        parted += 1
        if (parts.length === 2) cutCredential += 1
        if (long.length < parts.length) shortPart += 1
        if (noScheme) brokenScheme += 1
      } else {
        assert.ok(ofBad.includes(bad.text), `case ${n} (${bad.what}): the whole value is not a candidate`)
        whole += 1
      }
      for (const candidate of ofBad) {
        assert.notEqual(candidate, '', `case ${n} (${bad.what}): an empty candidate`)
        assert.ok(!white.some((c) => candidate.includes(c)), `case ${n} (${bad.what}): a candidate holds white space`)
      }
    }
    assert.equal(whole + parted, 500)
    assert.ok(parted >= 10, 'hardly any value with white space in it was generated')
    assert.ok(cutCredential >= 3, 'hardly any credential was cut in two')
    assert.ok(shortPart >= 1, 'no credential was left with a part too short to mask')
    assert.ok(brokenScheme >= 1, 'no value had its white space in the scheme')
  })

  test('a secret that stands as a whole piece of a refused address is a candidate', () => {
    const random = prng(31337)
    const tails = ['', '/', '/github', '/find', '/x/y', '?a=b', '?', '#x', '#']
    const starts = ['https://', 'http://', 'HTTPS://', 'ftp://', '', '//', `https://ci:${TOKEN}@`]
    for (let n = 0; n < 500; n += 1) {
      const secret = chars(random, HEX, 64)
      const folder = pick(random, ['hooks/WH-0007', 'senders/SN-0001', 'hooks/WH-1', 'senders/sn-0001'])
      const text = `${pick(random, starts)}gw${chars(random, LOWER, 6)}.example.test/api/${folder}/${secret}${pick(random, tails)}`
      const candidates = maskCandidates(text)
      assert.ok(candidates.includes(text), `case ${n}: the whole value is not a candidate`)
      assert.ok(candidates.includes(secret), `case ${n}: the secret is not a candidate`)
    }
  })

  test('a very long value is refused like any other, and nothing of it is repeated', () => {
    const long = 'a1b2c3d4'.repeat(25000)
    /** @type {['webhook' | 'sender', string][]} */
    const cases = [
      ['webhook', `https://${HOST}/api/hooks/WH-0007/${long}`],
      ['webhook', `https://${long}.example.test${WEBHOOK_PATH}`],
      ['webhook', `https://${'a.'.repeat(60000)}test${WEBHOOK_PATH}`],
      ['webhook', `https://${HOST}${'/x'.repeat(60000)}`],
      ['webhook', `https://${HOST}/api/hooks/WH-${'7'.repeat(100000)}/${SECRET}`],
      ['webhook', `${WEBHOOK}?${long}`],
      ['webhook', `https://${long}@${HOST}${WEBHOOK_PATH}`],
      ['sender', `https://${KEYLESS_HOST}/api/senders/SN-0001/${SECRET}/${'x'.repeat(100000)}`],
      ['sender', `https://${'a-'.repeat(60000)}a.gateway.test${KEYLESS_PATH}`],
      ['sender', long],
      ['sender', `${'https://'.repeat(20000)}${HOST}`],
      ['sender', ' '.repeat(100000)],
    ]
    for (const [kind, text] of cases) {
      const problem = refused(kind, text)
      assert.ok(problem.length < 1000, 'the reason grows with the value')
      assert.ok(!problem.includes('a1b2c3d4a1b2c3d4'))
    }
  })
})

// What is masked of any value at all. A value is made here of runs of the
// characters a credential is made of, of marks, blanks and control
// characters, and of percent escapes, those that read and those that do not.

const VALUE_MARKS = [
  ...'/?#&=:.-_~+,;!$*()[]{}<>"|^`@\\',
  "'",
  ' ',
  '\t',
  '\n',
  '\r',
  ch(0x00),
  ch(0x0b),
  ch(0x0c),
  ch(0x1b),
  ch(0x7f),
  ch(0x85),
  ch(0xa0),
  ch(0xe9),
  ch(0x200b),
  ch(0x2028),
  ch(0xfeff),
  ch(0xd800),
  ch(0xdc00),
  ch(0x1f600),
]
const VALUE_ESCAPES = ['%2F', '%2f', '%20', '%0A', '%0D', '%09', '%41', '%61', '%2D', '%5F', '%25', '%3A', '%40', '%C3%A9', '%E2%82%AC', '%F0%9F%98%80']
const VALUE_NO_ESCAPES = ['%', '%%', '%4', '%zz', '%G1', '%C3', '%E0%A4', '%FF', '%80', '%ED%A0%80', '%u0041']
const VALUE_STARTS = ['', '', 'https://', 'http://', 'HTTPS://', 'ftp://', '//', ' ', `https://${HOST}/`, `https://${HOST}/api/hooks/WH-0007/`, `${HOST}/`]

/**
 * A value of any kind.
 * @param {() => number} random
 * @param {boolean} reads Only percent escapes that read.
 * @returns {string}
 */
function anyValue(random, reads) {
  let out = pick(random, VALUE_STARTS)
  const parts = int(random, 0, 12)
  for (let n = 0; n < parts; n += 1) {
    const kind = int(random, 0, 9)
    if (kind < 4) out += chars(random, `${MIXED}_-`, int(random, 1, 40))
    else if (kind < 7) out += pick(random, VALUE_MARKS)
    else if (kind < 9 || reads) out += pick(random, VALUE_ESCAPES)
    else out += pick(random, VALUE_NO_ESCAPES)
  }
  return out
}

/**
 * A value without its "@": none written out, and none written as the escape
 * "%40". Taking one out can put another together, so it is done until none
 * is left.
 * @param {string} text
 * @returns {string}
 */
function withoutAt(text) {
  let out = text
  for (;;) {
    const next = out.replaceAll('@', '').replaceAll('%40', '')
    if (next === out) return out
    out = next
  }
}

/**
 * Is `part` a part of `text`, as it is written or with percent escapes of it
 * read? Each escape of one character may be read or left as it is written,
 * whatever stands elsewhere in the text.
 * @param {string} text
 * @param {string} part
 * @returns {boolean}
 */
function isPartRead(text, part) {
  // What may stand for the text from each place: the character as it is
  // written and, where the escapes of one character start there, that character.
  /** @type {[string, number][][]} */
  const steps = []
  for (let at = 0; at < text.length; at += 1) {
    /** @type {[string, number][]} */
    const here = [[text.charAt(at), at + 1]]
    // One character is written as one to four escapes.
    for (let bytes = 1; bytes <= 4 && text.charAt(at) === '%'; bytes += 1) {
      const written = text.slice(at, at + 3 * bytes)
      if (written.length < 3 * bytes || !/^(?:%[0-9A-Fa-f]{2})+$/.test(written)) break
      try {
        here.push([decodeURIComponent(written), at + 3 * bytes])
        break
      } catch {
        // No character yet: one more byte may make it one.
      }
    }
    steps.push(here)
  }
  // The places of the text that a start of the part may end at, for each length of that start.
  /** @type {Set<number>[]} */
  const reached = Array.from({ length: part.length + 1 }, () => new Set())
  for (let at = 0; at <= text.length; at += 1) reached[0]?.add(at)
  for (let done = 0; done < part.length; done += 1) {
    for (const at of reached[done] ?? []) {
      for (const [stands, next] of steps[at] ?? []) {
        if (part.startsWith(stands, done)) reached[done + stands.length]?.add(next)
      }
    }
  }
  return (reached[part.length]?.size ?? 0) > 0
}

describe('maskCandidates, over generated values', () => {
  /**
   * @param {string[]} list
   * @returns {string[]}
   */
  const sorted = (list) => [...list].sort()

  /**
   * The mask lines the logger of the action writes for the candidates of a
   * value, each registered the way the step registers it.
   * @param {string} text
   * @returns {string[]}
   */
  function maskLines(text) {
    /** @type {string[]} */
    const written = []
    const core = createCore({
      env: {},
      write: (line) => {
        written.push(line)
      },
    })
    for (const candidate of maskCandidates(text)) core.mask(candidate)
    return written
  }

  test('an address of one of the three forms: the whole address and its secret, and nothing else', () => {
    const random = prng(5150)
    let keyless = 0
    for (let n = 0; n < 1000; n += 1) {
      const made = goodAddress(random)
      if (made.secret === null) keyless += 1
      assert.deepEqual(sorted(maskCandidates(made.text)), sorted(made.secret === null ? [made.text] : [made.text, made.secret]), `case ${n}`)
    }
    assert.ok(keyless > 200, 'hardly any keyless address was generated')
  })

  test('whatever the value, nothing is thrown: the candidates are the whole value, where no blank stands in it, and parts of it, as written or with its percent escapes read', () => {
    const random = prng(8128)
    let read = 0
    let unreadable = 0
    let wholes = 0
    let parted = 0
    for (let n = 0; n < 2000; n += 1) {
      const text = anyValue(random, n % 2 === 0)
      const whole = text.trim()
      const candidates = maskCandidates(text)
      assert.ok(Array.isArray(candidates), `case ${n}: no list came back`)
      assert.equal(new Set(candidates).size, candidates.length, `case ${n}: a candidate is given twice`)
      if (whole === '') {
        assert.deepEqual(candidates, [], `case ${n}`)
        continue
      }
      // The value as a whole: a candidate where it is one line with no blank in it, and only there.
      const oneWord = !/\s/.test(whole)
      assert.equal(candidates.includes(whole), oneWord, `case ${n}: the whole value`)
      if (oneWord) wholes += 1
      else parted += 1
      try {
        decodeURIComponent(whole)
      } catch {
        unreadable += 1
      }
      for (const candidate of candidates) {
        assert.equal(typeof candidate, 'string', `case ${n}`)
        assert.notEqual(candidate, '', `case ${n}: an empty candidate`)
        assert.equal(/\s/.test(candidate), false, `case ${n}: a candidate holds a blank or a line break`)
        if (whole.includes(candidate)) continue
        // Not as it is written: then with escapes of it read, whichever of them read.
        assert.ok(isPartRead(whole, candidate), `case ${n}: a candidate is no part of the value`)
        read += 1
      }
    }
    assert.ok(read > 200, 'hardly any candidate came of a percent escape that was read')
    assert.ok(unreadable > 200, 'hardly any value held a percent sign that starts no escape')
    assert.ok(wholes > 500, 'hardly any value was one line with no blank in it')
    assert.ok(parted > 200, 'hardly any value held a blank or a line break')
  })

  test('every candidate but the whole value is a piece of at least 16 characters, with no blank and no line break in it', () => {
    // A user name and a password before the host are candidates word by
    // word, as they are written and as they read, so no value of this test
    // has an "@": not written out, and not as the escape "%40".
    const random = prng(1729)
    let pieces = 0
    let escaped = 0
    for (let n = 0; n < 2000; n += 1) {
      const made = anyValue(random, n % 2 === 0)
      if (made.includes('%40')) escaped += 1
      const text = withoutAt(made)
      assert.equal(/@|%40/.test(text), false, `case ${n}: an "@" is left`)
      const whole = text.trim()
      for (const candidate of maskCandidates(text)) {
        if (candidate === whole) continue
        pieces += 1
        assert.ok(candidate.length >= 16, `case ${n}: a candidate of ${candidate.length} characters`)
        assert.ok(candidate.length >= MIN_SECRET_LENGTH, `case ${n}: a candidate shorter than the least length the logger masks`)
        assert.equal(/\s/.test(candidate), false, `case ${n}: a candidate holds a blank or a line break`)
      }
    }
    assert.ok(pieces > 2000, 'hardly any piece was generated')
    assert.ok(escaped > 50, 'hardly any value held an "@" written as an escape')
  })

  test('a candidate of fewer than 16 characters that is not the whole value comes of an "@" alone, written out or as the escape "%40"', () => {
    const random = prng(1729)
    let short = 0
    let ofAnEscape = 0
    for (let n = 0; n < 2000; n += 1) {
      const text = anyValue(random, n % 2 === 0)
      const whole = text.trim()
      const brief = maskCandidates(text).filter((candidate) => candidate !== whole && candidate.length < 16)
      if (brief.length === 0) continue
      short += brief.length
      assert.ok(/@|%40/.test(whole), `case ${n}: a short candidate of a value with no "@"`)
      if (!whole.includes('@')) ofAnEscape += 1
      // Each stands in front of an "@" of the value as it reads, with no "/" in it: a word of what is in front of the host, or its password.
      for (const candidate of brief) {
        assert.equal(/[/\s]/.test(candidate), false, `case ${n}: a short candidate holds a slash or a blank`)
        assert.ok(isPartRead(whole, candidate), `case ${n}: a short candidate is no part of the value`)
      }
      // Without its "@", the same value has no such candidate.
      const bare = withoutAt(text)
      for (const candidate of maskCandidates(bare)) {
        assert.ok(candidate === bare.trim() || candidate.length >= 16, `case ${n}: a short candidate is left without the "@"`)
      }
    }
    assert.ok(short >= 10, 'hardly any short candidate was generated')
    assert.ok(ofAnEscape > 0, 'no short candidate came of an "@" written as an escape')
  })

  test('a hostile value is read like any other: nothing is thrown, and its credential is a candidate where it stands by itself', () => {
    const long = 'a1b2c3d4'.repeat(25000)
    // Each value, and whether the credential of this file stands in it with no character of its own kind beside it.
    /** @type {[string, boolean][]} */
    const values = [
      [ch(0x00).repeat(20), false],
      [`${ch(0x00)}${WEBHOOK}${ch(0x00)}`, true],
      [`${ch(0x1b)}[31m${WEBHOOK}${ch(0x1b)}[0m`, true],
      [`${WEBHOOK}${ch(0xd800)}`, true],
      [`${ch(0xdc00)}${ch(0xd800)}`.repeat(10), false],
      [`${WEBHOOK}${ch(0x1f600)}`, true],
      [`${ch(0x202e)}${WEBHOOK}`, true],
      ['::add-mask::', false],
      [`::error::${WEBHOOK}`, true],
      [long, false],
      [`https://${HOST}/api/hooks/WH-0007/${long}`, false],
      [`https://${long}.example.test${WEBHOOK_PATH}`, true],
      [`https://${long}@${HOST}${WEBHOOK_PATH}`, true],
      [`https://${'@'.repeat(50000)}${HOST}${WEBHOOK_PATH}`, true],
      [`https://${'a.'.repeat(60000)}test${WEBHOOK_PATH}`, true],
      [`https://${HOST}${'/x'.repeat(100000)}`, false],
      [`${'https://'.repeat(20000)}${HOST}`, false],
      [`${'a'.repeat(100000)}:/`, false],
      ['%41'.repeat(50000), false],
      ['%'.repeat(100000), false],
      [`${WEBHOOK}/${'%E2%82%AC'.repeat(10000)}`, true],
      [`${WEBHOOK}?${'a=b&'.repeat(50000)}`, true],
      [`https://${HOST}/${Array.from({ length: 5000 }, (_, n) => `piece-${String(n).padStart(12, '0')}`).join('/')}`, false],
      [`${WEBHOOK}${' '.repeat(100000)}x`, true],
    ]
    for (const [index, [text, withCredential]] of values.entries()) {
      const candidates = maskCandidates(text)
      assert.equal(candidates.includes(text), !text.includes(' '), `value ${index}: the whole value`)
      assert.equal(new Set(candidates).size, candidates.length, `value ${index}: a candidate is given twice`)
      assert.ok(!candidates.includes(''), `value ${index}: an empty candidate`)
      assert.equal(candidates.includes(SECRET), withCredential, `value ${index}: the credential`)
    }
  })

  test('through the logger of the action, a candidate shorter than the least length it masks leaves no mask line', () => {
    const short = 'c'.repeat(MIN_SECRET_LENGTH - 1)
    const least = 'c'.repeat(MIN_SECRET_LENGTH)
    /** @type {[string, string[]][]} */
    const cases = [
      ['abc', []],
      [short, []],
      [least, [least]],
      [`  ${short}  `, []],
      [`https://ci:pw@${HOST}/x`, [`https://ci:pw@${HOST}/x`]],
      [`https://@${HOST}/x`, [`https://@${HOST}/x`]],
      [WEBHOOK, [WEBHOOK, SECRET]],
      [SENDER, [SENDER, SECRET]],
      [KEYLESS, [KEYLESS]],
      [`${WEBHOOK}.`, [`${WEBHOOK}.`, `${SECRET}.`, SECRET]],
    ]
    for (const [text, masked] of cases) {
      assert.deepEqual(sorted(maskLines(text)), sorted(masked.map((value) => `::add-mask::${value}${EOL}`)), `value ${JSON.stringify(text.replaceAll(SECRET, '<secret>'))}`)
    }
  })

  test('through the logger of the action, over generated values: each mask line is of a candidate of at least the least length', () => {
    const random = prng(6174)
    let lines = 0
    let short = 0
    for (let n = 0; n < 500; n += 1) {
      const text = n % 5 === 0 ? chars(random, `${MIXED}@:/ `, int(random, 0, 12)) : anyValue(random, n % 2 === 0)
      const whole = text.trim()
      if (whole !== '' && whole.length < MIN_SECRET_LENGTH) short += 1
      const candidates = maskCandidates(text)
      const written = maskLines(text)
      const masked = written.map((line) => {
        assert.ok(line.startsWith('::add-mask::') && line.endsWith(EOL), `case ${n}: a line that is no mask`)
        // What the line carries, with the escapes of a command read back.
        return line.slice('::add-mask::'.length, -EOL.length).replaceAll('%0D', '\r').replaceAll('%0A', '\n').replaceAll('%25', '%')
      })
      for (const value of masked) assert.ok(value.length >= MIN_SECRET_LENGTH, `case ${n}: a mask of ${value.length} characters`)
      assert.deepEqual(
        masked,
        candidates.map((candidate) => candidate.replace(/^[\s\u0085]+|[\s\u0085]+$/g, '')).filter((candidate) => candidate.length >= MIN_SECRET_LENGTH),
        `case ${n}`,
      )
      lines += masked.length
    }
    assert.ok(lines > 500, 'hardly any mask was registered')
    assert.ok(short > 50, 'hardly any value was shorter than the least length')
  })
})

// One character away from a good address. Every text that differs from a good
// address by one character (one changed, one put in, one left out) is read
// here by the rules as they are stated, and the module must agree: taken
// where the rules take it, refused where they refuse it.

const EDIT_ALPHABET = `${LOWER}${DIGITS}./:-`

/**
 * Every text one character away from `text`.
 * @param {string} text
 * @param {string} alphabet
 * @returns {string[]}
 */
function oneAway(text, alphabet) {
  /** @type {Set<string>} */
  const out = new Set()
  for (let at = 0; at <= text.length; at += 1) {
    for (const c of alphabet) {
      out.add(`${text.slice(0, at)}${c}${text.slice(at)}`)
      if (at < text.length) out.add(`${text.slice(0, at)}${c}${text.slice(at + 1)}`)
    }
    if (at < text.length) out.add(`${text.slice(0, at)}${text.slice(at + 1)}`)
  }
  out.delete(text)
  return [...out]
}

/**
 * Is `text` what `principalText` writes for some bytes?
 * @param {string} text
 * @returns {boolean}
 */
function writtenAsPrincipal(text) {
  if (!/^[a-z2-7]+(?:-[a-z2-7]+)*$/.test(text)) return false
  let bits = ''
  for (const digit of text.replaceAll('-', '')) bits += BASE32.indexOf(digit).toString(2).padStart(5, '0')
  /** @type {number[]} */
  const bytes = []
  for (let at = 0; at + 8 <= bits.length; at += 8) bytes.push(Number.parseInt(bits.slice(at, at + 8), 2))
  return bytes.length >= 5 && bytes.length <= 33 && principalText(bytes.slice(4)) === text
}

/**
 * What the rules say of a text made of lower-case letters, digits, points,
 * slashes, colons and dashes: true when it is one of the three addresses,
 * false when it is not, null where the rules do not say (zeros before a port,
 * a host that ends in a number and is not 127.0.0.1, a label that starts or
 * ends with a dash, a point after the last label).
 * @param {'webhook' | 'sender'} kind
 * @param {string} text
 * @returns {boolean | null}
 */
function byTheRules(kind, text) {
  const parts = /^(https?):\/\/([^/]*)(.*)$/.exec(text)
  if (!parts) return false
  const scheme = String(parts[1])
  const path = String(parts[3])
  const authority = /^([^:]*)(?::([0-9]+))?$/.exec(String(parts[2]))
  if (!authority) return false
  const host = String(authority[1])
  const port = authority[2]
  if (port !== undefined && (Number(port) < 1 || Number(port) > 65535)) return false
  if (host === '' || host.startsWith('.') || host.includes('..')) return false
  const labels = host.split('.')
  if (labels.includes('raw')) return false
  const local = host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1'
  if (scheme === 'http' && !local) return false

  /** @type {boolean} */
  let pathTaken
  if (kind === 'webhook') {
    pathTaken = /^\/api\/hooks\/WH-[0-9]{4,9}\/[0-9a-f]{64}$/.test(path)
  } else {
    const sender = /^\/api\/senders\/SN-[0-9]{4,9}(\/[0-9a-f]{64})?$/.exec(path)
    pathTaken = sender !== null && (sender[1] !== undefined || (labels.length >= 2 && writtenAsPrincipal(String(labels[0]))))
  }
  if (!pathTaken) return false

  if (port !== undefined && port.length > 1 && port.startsWith('0')) return null
  if (host.endsWith('.')) return null
  // A last label that reads as a number, in base ten or sixteen.
  if (host !== '127.0.0.1' && /^(?:[0-9]+|0x[0-9a-f]*)$/.test(String(labels[labels.length - 1]))) return null
  if (labels.some((label) => label.startsWith('-') || label.endsWith('-'))) return null
  return true
}

describe('one character away from a good address', () => {
  /** @type {['webhook' | 'sender', string][]} */
  const good = [
    ['webhook', `https://raw1.example.test:8443/api/hooks/WH-0007/${SECRET}`],
    ['webhook', `http://localhost:8080/api/hooks/WH-123456789/${SECRET}`],
    ['webhook', `http://127.0.0.1:80/api/hooks/WH-0007/${SECRET}`],
    ['webhook', `https://a.localhost/api/hooks/WH-0007/${SECRET}`],
    ['sender', `https://${HOST}/api/senders/SN-0001/${SECRET}`],
    ['sender', `http://gateway.localhost/api/senders/SN-123456789/${SECRET}`],
    ['sender', `https://${GATEWAY}.gateway.test/api/senders/SN-0001`],
    ['sender', `http://${GATEWAY_2}.localhost:4943/api/senders/SN-12345`],
  ]

  test('the rules of this file take the good addresses, each as its own kind alone', () => {
    for (const [kind, text] of good) {
      assert.equal(byTheRules(kind, text), true)
      assert.equal(byTheRules(kind === 'webhook' ? 'sender' : 'webhook', text), false)
    }
  })

  for (const [kind, text] of good) {
    test(`${kind}: ${text.replace(SECRET, '<secret>')}`, () => {
      let takenCount = 0
      let refusedCount = 0
      for (const near of oneAway(text, EDIT_ALPHABET)) {
        for (const as of /** @type {('webhook' | 'sender')[]} */ (['webhook', 'sender'])) {
          const want = byTheRules(as, near)
          if (want === null) continue
          const result = parseAddress(as, near)
          const where = `${JSON.stringify(near.replace(SECRET, '<secret>'))} as ${as}`
          if (want) {
            assert.equal(result.problem, undefined, `refused: ${where}`)
            const written = /^(https?):\/\/([^/:]*)(?::([0-9]+))?(\/.*)$/.exec(near)
            assert.ok(written !== null)
            assert.equal(result.address?.kind, as)
            assert.equal(result.address?.protocol, `${written[1]}:`, `read otherwise than written: ${where}`)
            assert.equal(result.address?.hostname, written[2], `read otherwise than written: ${where}`)
            assert.equal(
              result.address?.port,
              written[3] === undefined ? (written[1] === 'https' ? 443 : 80) : Number(written[3]),
              `read otherwise than written: ${where}`,
            )
            assert.equal(result.address?.path, written[4], `read otherwise than written: ${where}`)
            takenCount += 1
          } else {
            assert.equal(result.address, undefined, `taken: ${where}`)
            assert.equal(typeof result.problem, 'string')
            for (const piece of longPieces(near)) assert.ok(!String(result.problem).includes(piece), `the reason repeats a piece of ${where}`)
            refusedCount += 1
          }
        }
      }
      assert.ok(takenCount > 0, 'no neighbour was taken')
      assert.ok(refusedCount > takenCount, 'most neighbours are refused')
    })
  }

  test('one character away from the text of a principal is no principal', () => {
    const alphabet = `${LOWER}${DIGITS}-`
    const texts = [GATEWAY, GATEWAY_2, ...[1, 2, 5, 6, 10, 11, 20, 28, 29].map((length) => principalText(bytesOf(length)))]
    for (const text of texts) {
      assert.equal(writtenAsPrincipal(text), true)
      assert.equal(isPrincipalText(text), true)
      for (const near of oneAway(text, alphabet)) {
        assert.equal(isPrincipalText(near), writtenAsPrincipal(near), `${near}`)
      }
    }
  })
})

// A few characters away, from a wider alphabet. Whatever is taken of such a
// text must keep every rule, and that is read here from the text itself.

/**
 * A taken address keeps every rule, and says what was written.
 * @param {'webhook' | 'sender'} kind
 * @param {string} written The text, without the blanks around it.
 * @param {import('../src/address.mjs').Address} address
 * @param {string} where
 */
function keepsEveryRule(kind, written, address, where) {
  const parts = /^(https?):\/\/(\[::1\]|[a-z0-9.-]+)(?::([0-9]+))?(\/[!-~]*)$/i.exec(written)
  assert.ok(parts !== null, `taken, and not an address: ${where}`)
  assert.ok(!/[?#@]/.test(written), `taken with a query, a fragment or user-info: ${where}`)
  const scheme = String(parts[1]).toLowerCase()
  const host = String(parts[2]).toLowerCase()
  const hostname = host === '[::1]' ? '::1' : host
  const usual = scheme === 'https' ? 443 : 80
  const port = parts[3] === undefined ? usual : Number(parts[3])
  const path = String(parts[4])
  const labels = hostname.split('.')
  const thisMachine = hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1' || hostname === '::1'

  assert.ok(port >= 1 && port <= 65535, `taken with a port that is none: ${where}`)
  assert.ok(!hostname.startsWith('.') && !hostname.includes('..'), `taken with an empty label in its host: ${where}`)
  assert.ok(!labels.includes('raw'), `taken with a raw label: ${where}`)
  assert.ok(scheme === 'https' || thisMachine, `taken over http to another machine: ${where}`)
  const match =
    kind === 'webhook'
      ? /^\/api\/hooks\/(WH-[0-9]{4,9})\/([0-9a-f]{64})$/.exec(path)
      : /^\/api\/senders\/(SN-[0-9]{4,9})(?:\/([0-9a-f]{64}))?$/.exec(path)
  assert.ok(match !== null, `taken with a path that is none of the three: ${where}`)
  const keyless = kind === 'sender' && match[2] === undefined
  if (keyless) {
    assert.ok(labels.length >= 2 && writtenAsPrincipal(String(labels[0])), `taken as keyless without a canister id: ${where}`)
  }

  const { hostHeader, href, ...rest } = address
  assert.deepEqual(
    rest,
    {
      kind,
      id: match[1],
      keyless,
      gatewayId: keyless ? labels[0] : null,
      protocol: `${scheme}:`,
      hostname,
      port,
      path,
      local: thisMachine,
    },
    `read otherwise than written: ${where}`,
  )
  // The port a scheme has by itself is named only where it was written.
  const short = host
  const long = `${host}:${port}`
  const headers = port !== usual ? [long] : parts[3] === undefined ? [short] : [short, long]
  assert.ok(headers.includes(hostHeader), `the host header is not the host as written: ${where}`)
  assert.ok(headers.map((header) => `${scheme}://${header}${path}`).includes(href), `the address is not the one written: ${where}`)
}

describe('a few characters away from a good address', () => {
  const WIDE = [
    ...LOWER,
    ...DIGITS,
    ...'ABCDEFGXZ./:-_?#@[]%\\ ~+=&;,!$()*<>"|^{}',
    "'",
    '\t',
    '\n',
    '\r',
    ch(0x00),
    ch(0x1b),
    ch(0x7f),
    ch(0x85),
    ch(0xa0),
    ch(0xe9),
    ch(0x0660),
    ch(0x200b),
    ch(0x2028),
    ch(0xff0e),
    ch(0xff11),
    ch(0x1f600),
  ]

  /**
   * A text with some of its characters changed, put in or left out.
   * @param {() => number} random
   * @param {string} text
   * @param {string[]} alphabet
   * @param {number} count
   * @returns {string}
   */
  function edited(random, text, alphabet, count) {
    let out = text
    for (let n = 0; n < count; n += 1) {
      const at = int(random, 0, out.length)
      const c = pick(random, alphabet)
      const how = int(random, 0, 2)
      if (how === 0) out = `${out.slice(0, at)}${c}${out.slice(at)}`
      else if (how === 1) out = `${out.slice(0, at)}${c}${out.slice(at + 1)}`
      else out = `${out.slice(0, at)}${out.slice(at + 1)}`
    }
    return out
  }

  /**
   * Read a text as both kinds. What is taken keeps every rule; what is
   * refused has a reason that repeats nothing of it; and where the text is
   * made of the characters `byTheRules` reads, the module agrees with it.
   * @param {string} text
   * @param {string} where
   * @returns {number} How many of the two readings were taken.
   */
  function readBothWays(text, where) {
    let count = 0
    for (const kind of /** @type {('webhook' | 'sender')[]} */ (['webhook', 'sender'])) {
      const result = parseAddress(kind, text)
      const want = /^[a-z0-9./:-]+$/.test(text) ? byTheRules(kind, text) : null
      if (result.address === undefined) {
        assert.notEqual(want, true, `refused: ${where} as ${kind}`)
        assert.equal(typeof result.problem, 'string', `no reason: ${where} as ${kind}`)
        assert.match(String(result.problem), /^[ -~]+$/, `the reason is not one printable line: ${where} as ${kind}`)
        for (const piece of longPieces(text)) {
          assert.ok(!String(result.problem).includes(piece), `the reason repeats a piece of ${where} as ${kind}`)
        }
        continue
      }
      assert.notEqual(want, false, `taken: ${where} as ${kind}`)
      assert.equal(result.problem, undefined, `taken with a problem: ${where} as ${kind}`)
      keepsEveryRule(kind, text.trim(), result.address, `${where} as ${kind}`)
      count += 1
    }
    return count
  }

  test('the rules of this file hold for the good addresses themselves', () => {
    const random = prng(2718)
    for (let n = 0; n < 500; n += 1) {
      const made = goodAddress(random)
      assert.equal(readBothWays(made.text, `case ${n}, ${made.text}`), 1, `case ${n} is not taken as one kind alone`)
    }
  })

  test('characters of an address changed, put in or left out: what is taken keeps every rule', () => {
    const random = prng(60606)
    const narrow = [...EDIT_ALPHABET]
    let takenCount = 0
    for (let n = 0; n < 6000; n += 1) {
      const made = goodAddress(random)
      const text = edited(random, made.text, narrow, int(random, 1, 3))
      takenCount += readBothWays(text, `case ${n}, ${JSON.stringify(text)}`)
    }
    assert.ok(takenCount > 50, 'hardly any changed address was taken')
  })

  test('characters of any kind changed, put in or left out: what is taken keeps every rule', () => {
    const random = prng(161803)
    let takenCount = 0
    for (let n = 0; n < 6000; n += 1) {
      const made = goodAddress(random)
      const text = edited(random, made.text, WIDE, int(random, 1, 4))
      takenCount += readBothWays(text, `case ${n}, ${JSON.stringify(text)}`)
    }
    assert.ok(takenCount > 20, 'hardly any changed address was taken')
  })
})
