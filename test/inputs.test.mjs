// Tests of src/inputs.mjs.
//
// The inputs of the action, their defaults, bounds and combinations: what is
// taken, what is refused, that `fail-on-error` is read before everything
// else, and that no refusal repeats a value it was given.

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createCore } from '../src/core.mjs'
import {
  CHANNEL_MAX,
  ESCAPE_ENV_MAX,
  FALSE_VALUES,
  InputError,
  MENTION_MODES,
  RETRIES_DEFAULT,
  RETRIES_MAX,
  THREAD_MAX,
  TIMEOUT_DEFAULT_S,
  TIMEOUT_MAX_S,
  TIMEOUT_MIN_S,
  expandable,
  isEnvName,
  namedAddress,
  readFailOnError,
  readInputs,
} from '../src/inputs.mjs'

/**
 * A character by its code point: this file is ASCII only.
 * @param {number} code
 * @returns {string}
 */
const ch = (code) => String.fromCodePoint(code)

const SECRET = 'c0ffee11'.repeat(8) // 64 lower-case hex digits
// A second made-up secret in an address (a password, a query value), joined from pieces so that no secret scanner takes it for a key.
const TOKEN = ['Zk7Qm2Xv', '9Tb4Ln6R', 'w8Yp3Hs5', 'Jd1Gf0Cu'].join('')
const HOST = 'messaging.example.test'
const GATEWAY = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
const WEBHOOK = `https://${HOST}/api/hooks/WH-0007/${SECRET}`
const SENDER = `https://${HOST}/api/senders/SN-0001/${SECRET}`
const KEYLESS = `https://${GATEWAY}.gateway.test/api/senders/SN-0001`
const CHANNEL = 'CH-000012'
const MESSAGE = 'The nightly build passed.'
const PAYLOAD = '{"text":"The nightly build passed.","attachments":[{"title":"Details"}]}'

/** The inputs of the interface. */
const INPUT_NAMES = [
  'webhook',
  'sender',
  'channel',
  'message',
  'payload',
  'thread',
  'escape-env',
  'allow-mentions',
  'fail-on-error',
  'retries',
  'timeout',
]

/**
 * @typedef {Record<string, string>} Values Inputs by name, as the runner hands them over.
 */

/** @type {(more?: Values) => Values} */
const viaWebhook = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })
/** @type {(more?: Values) => Values} */
const viaSender = (more = {}) => ({ sender: SENDER, channel: CHANNEL, message: MESSAGE, ...more })
/** @type {(more?: Values) => Values} */
const viaKeyless = (more = {}) => ({ sender: KEYLESS, channel: CHANNEL, message: MESSAGE, ...more })

/**
 * A stand-in for the runner protocol. `input(name)` reads from a map and
 * gives a value as the real one does: trimmed already, empty when not set.
 * It records which inputs were read, in order, and all it was asked to say.
 * @param {Values} [values]
 */
function fakeCore(values = {}) {
  /** @type {string[]} */
  const read = []
  /** @type {string[]} */
  const said = []
  const say = (/** @type {string} */ text) => {
    said.push(String(text))
  }
  return {
    read,
    said,
    input(/** @type {string} */ name) {
      read.push(name)
      return Object.hasOwn(values, name) ? String(values[name]) : ''
    },
    mask: say,
    hide: say,
    redact: (/** @type {string} */ text) => text,
    info: say,
    debug: say,
    notice: say,
    warning: say,
    error: say,
    output(/** @type {string} */ name, /** @type {string} */ value) {
      said.push(`${name}=${value}`)
      return true
    },
  }
}

/**
 * Read inputs that must be taken.
 * @param {Values} values
 */
function read(values) {
  return readInputs(fakeCore(values))
}

/**
 * Nothing of the given values is in a text. Short values are left out: a
 * word of two letters is in any sentence.
 * @param {string} text
 * @param {Values} values
 */
function keepsQuiet(text, values) {
  for (const [name, value] of Object.entries(values)) {
    if (value.length >= 8) assert.ok(!text.includes(value), `the value of ${name} is repeated`)
  }
}

/**
 * Read inputs that must be refused, and return the words of the refusal:
 * an InputError, one printable line, with nothing of a long value in it.
 * @param {Values} values
 * @returns {string}
 */
function refusal(values) {
  const core = fakeCore(values)
  /** @type {unknown} */
  let caught
  let taken = false
  try {
    readInputs(core)
    taken = true
  } catch (error) {
    caught = error
  }
  assert.equal(taken, false, 'the inputs were taken')
  assert.ok(caught instanceof InputError, 'the refusal is not an InputError')
  assert.ok(caught instanceof Error)
  assert.equal(caught.name, 'InputError')
  assert.match(caught.message, /^[ -~]+$/, 'the refusal is not one line of printable ASCII')
  for (const line of core.said) keepsQuiet(line, values)
  return caught.message
}

/**
 * The words of the refusal of one wrong value. They name the input, repeat
 * nothing of the other inputs, and do not repeat the value. Where the words
 * hold the value all the same, because it is a word of the rule itself (as
 * `MSG-` is of the rule for `thread`), another wrong value is refused in the
 * very same words: they are the action's own.
 * @param {string} name The input.
 * @param {string} value Its wrong value.
 * @param {Values} base The other inputs.
 * @param {string[]} others Other wrong values of that input.
 * @returns {string}
 */
function refusalOf(name, value, base, others) {
  const message = refusal({ ...base, [name]: value })
  assert.ok(message.includes(name), `the refusal does not name ${name}`)
  keepsQuiet(message, base)
  if (message.includes(value)) {
    const other = others.find((each) => !each.includes(value) && !value.includes(each))
    assert.ok(other !== undefined, 'no other wrong value to compare with')
    assert.equal(message, refusal({ ...base, [name]: other }), `the refusal of ${name} repeats its value`)
  }
  return message
}

/**
 * @param {string[]} list
 * @returns {string[]}
 */
const sorted = (list) => [...list].sort()

describe('the bounds and defaults of the interface', () => {
  test('retries: 3 by default, 5 at most', () => {
    assert.equal(RETRIES_DEFAULT, 3)
    assert.equal(RETRIES_MAX, 5)
  })

  test('timeout: 60 seconds by default, from 15 to 180', () => {
    assert.equal(TIMEOUT_DEFAULT_S, 60)
    assert.equal(TIMEOUT_MIN_S, 15)
    assert.equal(TIMEOUT_MAX_S, 180)
  })

  test('thread: 40 characters at most', () => {
    assert.equal(THREAD_MAX, 40)
  })

  test('allow-mentions: none, users or all', () => {
    assert.deepEqual(sorted([...MENTION_MODES]), ['all', 'none', 'users'])
  })

  test('escape-env: 50 names at most', () => {
    assert.equal(ESCAPE_ENV_MAX, 50)
  })

  test('channel: a bound in whole characters, wide enough for an id', () => {
    assert.ok(Number.isInteger(CHANNEL_MAX))
    assert.ok(CHANNEL_MAX >= CHANNEL.length)
  })

  test('channel: 200 characters at most', () => {
    assert.equal(CHANNEL_MAX, 200)
  })
})

describe('InputError', () => {
  test('it is an Error by the name of InputError, with its message', () => {
    const error = new InputError('`retries` must be a whole number')
    assert.ok(error instanceof Error)
    assert.equal(error.name, 'InputError')
    assert.equal(error.message, '`retries` must be a whole number')
  })
})

describe('what the inputs read as', () => {
  test('a webhook and a message, and every default', () => {
    const { address, ...rest } = read(viaWebhook())
    assert.deepEqual(rest, {
      channel: null,
      content: { kind: 'message', text: MESSAGE },
      thread: null,
      escapeEnv: [],
      allowMentions: 'none',
      retries: 3,
      timeoutMs: 60000,
    })
    assert.equal(address.kind, 'webhook')
    assert.equal(address.id, 'WH-0007')
    assert.equal(address.keyless, false)
    assert.equal(address.gatewayId, null)
    assert.equal(address.href, WEBHOOK)
  })

  test('a sender with its credential, a channel and a message', () => {
    const { address, ...rest } = read(viaSender())
    assert.deepEqual(rest, {
      channel: CHANNEL,
      content: { kind: 'message', text: MESSAGE },
      thread: null,
      escapeEnv: [],
      allowMentions: 'none',
      retries: 3,
      timeoutMs: 60000,
    })
    assert.equal(address.kind, 'sender')
    assert.equal(address.id, 'SN-0001')
    assert.equal(address.keyless, false)
    assert.equal(address.gatewayId, null)
    assert.equal(address.href, SENDER)
  })

  test('a sender without a credential: keyless, with the gateway id of its host', () => {
    const { address, ...rest } = read(viaKeyless())
    assert.deepEqual(rest, {
      channel: CHANNEL,
      content: { kind: 'message', text: MESSAGE },
      thread: null,
      escapeEnv: [],
      allowMentions: 'none',
      retries: 3,
      timeoutMs: 60000,
    })
    assert.equal(address.kind, 'sender')
    assert.equal(address.id, 'SN-0001')
    assert.equal(address.keyless, true)
    assert.equal(address.gatewayId, GATEWAY)
    assert.equal(address.href, KEYLESS)
  })

  test('every input set at once', () => {
    const { address, ...rest } = read({
      sender: KEYLESS,
      channel: 'release-management',
      payload: PAYLOAD,
      thread: 'MSG-000312',
      'escape-env': 'PR_TITLE, BRANCH',
      'allow-mentions': 'users',
      'fail-on-error': 'false',
      retries: '5',
      timeout: '180',
    })
    assert.deepEqual(
      { ...rest, escapeEnv: sorted(rest.escapeEnv) },
      {
        channel: 'release-management',
        content: { kind: 'payload', json: PAYLOAD },
        thread: 'MSG-000312',
        escapeEnv: ['BRANCH', 'PR_TITLE'],
        allowMentions: 'users',
        retries: 5,
        timeoutMs: 180000,
      },
    )
    assert.equal(address.id, 'SN-0001')
    assert.equal(address.keyless, true)
  })

  test('a message is kept as it was written', () => {
    const text = 'Build <!channel> failed & *nobody* saw `it`:\n  ${env:PR_TITLE}\n> see <https://ci.example.test/runs/7|run 7>'
    assert.deepEqual(read(viaWebhook({ message: text })).content, { kind: 'message', text })
  })

  test('a payload is kept as it was written', () => {
    const json = `{ "text" : "caf${ch(0xe9)} & co",\n  "blocks": [] }`
    assert.deepEqual(read(viaWebhook({ message: '', payload: json })).content, { kind: 'payload', json })
  })

  test('it asks for the eleven inputs of the interface, and for no other', () => {
    for (const values of [viaWebhook(), viaSender(), viaKeyless(), viaWebhook({ message: '', payload: PAYLOAD })]) {
      const core = fakeCore(values)
      readInputs(core)
      assert.deepEqual(sorted([...new Set(core.read)]), sorted(INPUT_NAMES))
    }
  })

  test('a refused read asks for no input the interface does not have', () => {
    for (const values of [{}, viaWebhook({ retries: '9' }), viaSender({ channel: '' }), viaWebhook({ 'fail-on-error': 'maybe' })]) {
      const core = fakeCore(values)
      assert.throws(() => readInputs(core), InputError)
      for (const name of core.read) assert.ok(INPUT_NAMES.includes(name), `it asked for ${name}`)
    }
  })

  test('reading says nothing of the values', () => {
    const values = viaSender({ thread: 'MSG-000312', 'escape-env': 'PR_TITLE_TEXT' })
    const core = fakeCore(values)
    readInputs(core)
    for (const line of core.said) keepsQuiet(line, values)
  })
})

describe('exactly one of webhook and sender', () => {
  /** @type {[string, Values][]} */
  const neither = [
    ['nothing else', {}],
    ['a message', { message: MESSAGE }],
    ['a channel and a message', { channel: CHANNEL, message: MESSAGE }],
    ['every other input', { channel: CHANNEL, payload: PAYLOAD, thread: 'MSG-000312', retries: '2', timeout: '30' }],
  ]
  for (const [name, values] of neither) {
    test(`neither, with ${name}: refused, and the refusal names both`, () => {
      const message = refusal(values)
      assert.equal(message, 'neither `webhook` nor `sender` is set (a secret that this run may not read arrives empty)')
      keepsQuiet(message, values)
    })
  }

  /** @type {[string, Values][]} */
  const both = [
    ['a webhook and a sender with its credential', { webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE }],
    ['a webhook and a keyless sender', { webhook: WEBHOOK, sender: KEYLESS, channel: CHANNEL, message: MESSAGE }],
    ['a webhook and a sender, without a channel', { webhook: WEBHOOK, sender: SENDER, message: MESSAGE }],
    ['the same address twice', { webhook: WEBHOOK, sender: WEBHOOK, message: MESSAGE }],
    ['a webhook and a sender that is no address', { webhook: WEBHOOK, sender: 'no-address-at-all', message: MESSAGE }],
    ['a webhook that is no address and a sender', { webhook: 'no-address-at-all', sender: SENDER, channel: CHANNEL, message: MESSAGE }],
  ]
  for (const [name, values] of both) {
    test(`${name}: refused, and nothing of either is repeated`, () => {
      const message = refusal(values)
      assert.ok(!message.includes(SECRET))
      assert.ok(!message.includes(HOST))
      keepsQuiet(message, values)
    })
  }

  test('both, each a good address: the refusal names both inputs', () => {
    const message = refusal({ webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE })
    assert.equal(message, 'set one of `webhook` and `sender`, not both')
  })
})

describe('exactly one of message and payload', () => {
  for (const [name, base] of /** @type {[string, Values][]} */ ([
    ['a webhook', { webhook: WEBHOOK }],
    ['a sender', { sender: SENDER, channel: CHANNEL }],
    ['a keyless sender', { sender: KEYLESS, channel: CHANNEL }],
  ])) {
    test(`${name} with a message is taken`, () => {
      assert.deepEqual(read({ ...base, message: MESSAGE }).content, { kind: 'message', text: MESSAGE })
    })

    test(`${name} with a payload is taken`, () => {
      assert.deepEqual(read({ ...base, payload: PAYLOAD }).content, { kind: 'payload', json: PAYLOAD })
    })

    test(`${name} with neither is refused, and the refusal names both`, () => {
      const message = refusal(base)
      assert.equal(message, 'neither `message` nor `payload` is set')
      keepsQuiet(message, base)
    })

    test(`${name} with both is refused, and nothing of either is repeated`, () => {
      const values = { ...base, message: MESSAGE, payload: PAYLOAD }
      const message = refusal(values)
      assert.equal(message, 'set one of `message` and `payload`, not both')
      keepsQuiet(message, values)
      assert.ok(!message.includes('nightly'))
    })
  }

  test('both, the same text twice, is refused', () => {
    refusal(viaWebhook({ message: PAYLOAD, payload: PAYLOAD }))
  })
})

describe('channel', () => {
  /** The one sentence for a channel that is too long, of several lines, or with a control character in it. */
  const NOT_ONE_PLAIN_LINE = '`channel` must be one line of at most 200 characters, with no control character'
  /** A character outside the basic plane: it counts as two. */
  const ROCKET = ch(0x1f680)

  for (const [name, base] of /** @type {[string, Values][]} */ ([
    ['a sender with its credential', { sender: SENDER, message: MESSAGE }],
    ['a keyless sender', { sender: KEYLESS, message: MESSAGE }],
  ])) {
    test(`${name} without a channel is refused`, () => {
      const message = refusal(base)
      assert.equal(message, '`channel` is required with `sender`: the conversation to post in, by `CH-` id or by name')
      keepsQuiet(message, base)
    })

    /** @type {[string, string][]} */
    const channels = [
      ['an id', 'CH-000012'],
      ['a name', 'release-management'],
      ['a short name', 'ci'],
      ['a name of two words', 'ci alerts'],
      ['a name outside ASCII', `${ch(0xe9)}quipe-${ch(0x65e5)}${ch(0x672c)}`],
      ['a name as long as a channel may be', 'c'.repeat(CHANNEL_MAX)],
    ]
    for (const [what, channel] of channels) {
      test(`${name} with ${what} for a channel is taken, and the channel is kept as written`, () => {
        assert.equal(read({ ...base, channel }).channel, channel)
      })
    }

    /** @type {[string, string][]} */
    const badChannels = [
      ['longer than a channel may be', 'c'.repeat(CHANNEL_MAX + 1)],
      ['far longer than a channel may be', 'release-management-'.repeat(1000)],
      ['of two lines', 'release-management\nci-notifications'],
      ['of two lines with a carriage return', 'release-management\r\nci-notifications'],
      ['with a line separator', `release-management${ch(0x2028)}ci-notifications`],
      ['with a paragraph separator', `release-management${ch(0x2029)}ci-notifications`],
    ]
    for (const [what, channel] of badChannels) {
      test(`${name} with a channel ${what} is refused, and the channel is not repeated`, () => {
        const message = refusalOf('channel', channel, base, ['x'.repeat(CHANNEL_MAX + 7)])
        for (const line of channel.split(/[^ -~]+/)) assert.ok(line.length < 8 || !message.includes(line))
      })

      test(`${name} with a channel ${what} is refused in the one sentence about a channel that is not one plain line`, () => {
        assert.equal(refusal({ ...base, channel }), NOT_ONE_PLAIN_LINE)
      })
    }

    test(`${name}: a channel of 200 characters is taken, and one of 201 is refused`, () => {
      assert.equal(read({ ...base, channel: 'c'.repeat(200) }).channel, 'c'.repeat(200))
      assert.equal(refusal({ ...base, channel: 'c'.repeat(201) }), NOT_ONE_PLAIN_LINE)
    })

    // The count is JavaScript's: a character outside the basic plane counts as two.
    /** @type {[string, string, number, number, boolean][]} What it is, the channel, its characters, its count, and whether it is taken. */
    const counted = [
      ['100 characters outside the basic plane', ROCKET.repeat(100), 100, 200, true],
      ['198 letters and one character outside the basic plane', `${'c'.repeat(198)}${ROCKET}`, 199, 200, true],
      ['one character outside the basic plane and 198 letters', `${ROCKET}${'c'.repeat(198)}`, 199, 200, true],
      ['199 letters and one character outside the basic plane', `${'c'.repeat(199)}${ROCKET}`, 200, 201, false],
      ['one character outside the basic plane and 199 letters', `${ROCKET}${'c'.repeat(199)}`, 200, 201, false],
      ['100 characters outside the basic plane and one letter', `${ROCKET.repeat(100)}c`, 101, 201, false],
      ['101 characters outside the basic plane', ROCKET.repeat(101), 101, 202, false],
    ]
    for (const [what, channel, characters, count, taken] of counted) {
      test(`${name} with a channel of ${what}, which counts as ${count}, is ${taken ? 'taken as written' : 'refused'}`, () => {
        assert.equal(Array.from(channel).length, characters, 'the characters of the channel')
        assert.equal(channel.length, count, 'the count of the channel')
        if (taken) assert.equal(read({ ...base, channel }).channel, channel)
        else assert.equal(refusalOf('channel', channel, base, ['x'.repeat(CHANNEL_MAX + 7)]), NOT_ONE_PLAIN_LINE)
      })
    }

    /** @type {[string, number][]} */
    const controls = [
      ['a tab', 0x09],
      ['a null character', 0x00],
      ['a bell', 0x07],
      ['a vertical tab', 0x0b],
      ['a form feed', 0x0c],
      ['an escape character', 0x1b],
      ['the last control character before the blank (U+001F)', 0x1f],
      ['a delete character (U+007F)', 0x7f],
      ['the first control character after ASCII (U+0080)', 0x80],
      ['a next-line character (U+0085)', 0x85],
      ['the last control character after ASCII (U+009F)', 0x9f],
    ]
    for (const [what, code] of controls) {
      test(`${name} with a channel that holds ${what} is refused in the same sentence`, () => {
        assert.equal(refusalOf('channel', `release-management${ch(code)}ci-notifications`, base, ['x'.repeat(CHANNEL_MAX + 7)]), NOT_ONE_PLAIN_LINE)
        assert.equal(refusal({ ...base, channel: `ci${ch(code)}alerts` }), NOT_ONE_PLAIN_LINE)
        assert.equal(refusal({ ...base, channel: `c${ch(code)}` }), NOT_ONE_PLAIN_LINE)
        assert.equal(refusal({ ...base, channel: `${ch(code)}c` }), NOT_ONE_PLAIN_LINE)
      })
    }

    /** @type {[string, number][]} */
    const plain = [
      ['a blank (U+0020), the first character after the control characters', 0x20],
      ['a tilde (U+007E), the last character before the delete character', 0x7e],
      ['a no-break space (U+00A0), the first character after the control characters that follow ASCII', 0xa0],
    ]
    for (const [what, code] of plain) {
      test(`${name} with a channel that holds ${what} is taken as written`, () => {
        const channel = `ci${ch(code)}alerts`
        assert.equal(read({ ...base, channel }).channel, channel)
      })
    }

    test(`${name}, through the logger of the action: a tab inside a channel is refused, and nothing is written`, () => {
      const { core, written } = runnerCore({ ...base, channel: 'ci\talerts' })
      assert.throws(
        () => readInputs(core),
        (error) => error instanceof InputError && error.message === NOT_ONE_PLAIN_LINE,
      )
      assert.deepEqual(written, [])
    })
  }

  for (const channel of ['CH-000012', 'release-management', 'ci', 'sender', 'webhook', 'channel']) {
    test(`a webhook with the channel "${channel}" is refused: its address fixes the channel`, () => {
      refusalOf('channel', channel, viaWebhook(), ['CH-999999', 'another-place'])
    })
  }

  test('a webhook reads with no channel', () => {
    assert.equal(read(viaWebhook()).channel, null)
  })
})

describe('thread', () => {
  /** @type {[string, string][]} */
  const threads = [
    ['MSG-000312', 'MSG-000312'],
    ['MSG-1', 'MSG-1'],
    ['MSG-0', 'MSG-0'],
    ['an id of 24 characters', `MSG-${'0'.repeat(19)}7`],
    ['an id of 39 characters', `MSG-${'8'.repeat(35)}`],
    ['an id of 40 characters', `MSG-${'9'.repeat(36)}`],
  ]
  for (const [name, thread] of threads) {
    test(`${name} is taken`, () => {
      assert.equal(read(viaWebhook({ thread })).thread, thread)
      assert.equal(read(viaSender({ thread })).thread, thread)
      assert.equal(read(viaKeyless({ thread })).thread, thread)
    })
  }

  test('the longest id taken has 40 characters', () => {
    assert.equal(`MSG-${'9'.repeat(36)}`.length, 40)
    assert.equal(`MSG-${'9'.repeat(37)}`.length, 41)
  })

  test('no thread reads as none', () => {
    assert.equal(read(viaWebhook()).thread, null)
    assert.equal(read(viaSender({ thread: '' })).thread, null)
  })

  /** @type {[string, string][]} */
  const badThreads = [
    ['an id of 41 characters', `MSG-${'9'.repeat(37)}`],
    ['an id of 204 characters', `MSG-${'1'.repeat(200)}`],
    ['the letters without digits', 'MSG-'],
    ['the letters alone', 'MSG'],
    ['lower-case letters', 'msg-000312'],
    ['letters of mixed case', 'Msg-000312'],
    ['an underscore for the dash', 'MSG_000312'],
    ['a blank for the dash', 'MSG 000312'],
    ['no dash', 'MSG000312'],
    ['a letter after the digits', 'MSG-12a'],
    ['a letter before the digits', 'MSG-a12'],
    ['a point among the digits', 'MSG-12.5'],
    ['two dashes', 'MSG--12'],
    ['a dash among the digits', 'MSG-12-34'],
    ['a sign', 'MSG-+12'],
    ['a letter before the id', 'XMSG-12'],
    ['a blank in the id', 'MSG-12 34'],
    ['digits alone', '000312'],
    ['the id of a channel', 'CH-000012'],
    ['the id of a webhook', 'WH-0007'],
    ['the id of a sender', 'SN-0001'],
    ['a time stamp', '1700000000.000100'],
    ['digits outside ASCII', `MSG-${ch(0x0661)}${ch(0x0662)}${ch(0x0663)}`],
    ['full-width digits', `MSG-${ch(0xff11)}${ch(0xff12)}${ch(0xff13)}`],
    ['two ids on two lines', 'MSG-000312\nMSG-000645'],
    ['two ids with a blank between them', 'MSG-000312 MSG-000645'],
    ['two ids with a comma between them', 'MSG-000312,MSG-000645'],
    ['an id and a line break and words', 'MSG-000312\nsecond line'],
    ['an id and a zero-width space', `MSG-000312${ch(0x200b)}`],
    ['an address', WEBHOOK],
  ]
  for (const [name, thread] of badThreads) {
    test(`${name} is refused, and not repeated`, () => {
      for (const base of [viaWebhook(), viaSender(), viaKeyless()]) refusalOf('thread', thread, base, ['not-an-id', 'T-1'])
    })
  }
})

describe('allow-mentions', () => {
  test('not set: none', () => {
    assert.equal(read(viaWebhook()).allowMentions, 'none')
    assert.equal(read(viaWebhook({ 'allow-mentions': '' })).allowMentions, 'none')
  })

  for (const mode of ['none', 'users', 'all']) {
    test(`${mode} is taken`, () => {
      assert.equal(read(viaWebhook({ 'allow-mentions': mode })).allowMentions, mode)
      assert.equal(read(viaKeyless({ 'allow-mentions': mode })).allowMentions, mode)
    })
  }

  for (const mode of [
    'None',
    'NONE',
    'Users',
    'USERS',
    'All',
    'ALL',
    'user',
    'everyone',
    'here',
    'channel',
    '@here',
    '<!channel>',
    'true',
    'false',
    'yes',
    'no',
    'on',
    'off',
    '0',
    '1',
    'none,users',
    'users all',
    'users,all',
    'any',
    '*',
    'nobody',
  ]) {
    test(`"${mode}" is refused, and not repeated`, () => {
      refusalOf('allow-mentions', mode, viaWebhook(), ['some-people', 'the-whole-team'])
    })
  }
})

describe('retries', () => {
  test('not set: 3', () => {
    assert.equal(read(viaWebhook()).retries, 3)
    assert.equal(read(viaWebhook({ retries: '' })).retries, 3)
  })

  for (const count of [0, 1, 2, 3, 4, 5]) {
    test(`${count} is taken`, () => {
      const retries = read(viaWebhook({ retries: String(count) })).retries
      assert.equal(retries, count)
      assert.equal(typeof retries, 'number')
    })
  }

  /** @type {[string, string][]} */
  const bad = [
    ['6', '6'],
    ['7', '7'],
    ['9', '9'],
    ['10', '10'],
    ['15', '15'],
    ['50', '50'],
    ['55', '55'],
    ['100', '100'],
    ['1000', '1000'],
    ['99999', '99999'],
    ['a number of 30 digits', '9'.repeat(30)],
    ['a number of 400 digits', '4'.repeat(400)],
    ['-1', '-1'],
    ['-0', '-0'],
    ['+3', '+3'],
    ['3.0', '3.0'],
    ['3.5', '3.5'],
    ['2,5', '2,5'],
    ['1e0', '1e0'],
    ['0x2', '0x2'],
    ['0b11', '0b11'],
    ['0o3', '0o3'],
    ['three', 'three'],
    ['NaN', 'NaN'],
    ['Infinity', 'Infinity'],
    ['true', 'true'],
    ['none', 'none'],
    ['max', 'max'],
    ['3 retries', '3 retries'],
    ['3x', '3x'],
    ['x3', 'x3'],
    ['1 2', '1 2'],
    ['two numbers on two lines', '3\n4'],
    ['a digit outside ASCII', ch(0x0663)],
    ['a full-width digit', ch(0xff13)],
  ]
  for (const [name, value] of bad) {
    test(`${name} is refused, and not repeated`, () => {
      refusalOf('retries', value, viaWebhook(), ['77', 'several'])
    })
  }
})

describe('timeout', () => {
  test('not set: 60 seconds', () => {
    assert.equal(read(viaWebhook()).timeoutMs, 60000)
    assert.equal(read(viaWebhook({ timeout: '' })).timeoutMs, 60000)
  })

  for (const seconds of [15, 16, 30, 59, 60, 61, 100, 179, 180]) {
    test(`${seconds} seconds are taken`, () => {
      const timeoutMs = read(viaWebhook({ timeout: String(seconds) })).timeoutMs
      assert.equal(timeoutMs, seconds * 1000)
      assert.equal(typeof timeoutMs, 'number')
    })
  }

  /** @type {[string, string][]} */
  const bad = [
    ['0', '0'],
    ['1', '1'],
    ['5', '5'],
    ['9', '9'],
    ['14', '14'],
    ['181', '181'],
    ['200', '200'],
    ['999', '999'],
    ['1000', '1000'],
    ['9999', '9999'],
    ['60000', '60000'],
    ['100000', '100000'],
    ['a number of 30 digits', '9'.repeat(30)],
    ['a number of 400 digits', '1'.repeat(400)],
    ['-15', '-15'],
    ['-60', '-60'],
    ['+60', '+60'],
    ['60.0', '60.0'],
    ['60.5', '60.5'],
    ['15.0', '15.0'],
    ['6e1', '6e1'],
    ['1e2', '1e2'],
    ['0x3c', '0x3c'],
    ['0b111100', '0b111100'],
    ['0o74', '0o74'],
    ['sixty', 'sixty'],
    ['60s', '60s'],
    ['60 s', '60 s'],
    ['1m', '1m'],
    ['1min', '1min'],
    ['PT60S', 'PT60S'],
    ['NaN', 'NaN'],
    ['Infinity', 'Infinity'],
    ['true', 'true'],
    ['none', 'none'],
    ['60,000', '60,000'],
    ['1 80', '1 80'],
    ['two numbers on two lines', '60\n60'],
    ['digits outside ASCII', `${ch(0x0666)}${ch(0x0660)}`],
    ['full-width digits', `${ch(0xff16)}${ch(0xff10)}`],
  ]
  for (const [name, value] of bad) {
    test(`${name} is refused, and not repeated`, () => {
      refusalOf('timeout', value, viaWebhook(), ['7', '9999', 'a-minute'])
    })
  }

  test('a number with zeros before it is refused or read in base ten, never in base eight', () => {
    /** @type {[string, string, number][]} */
    const cases = [
      ['retries', '03', 3],
      ['retries', '005', 5],
      ['timeout', '060', 60000],
      ['timeout', '0100', 100000],
      ['timeout', '0017', 17000],
    ]
    for (const [name, value, expected] of cases) {
      let config
      try {
        config = read(viaWebhook({ [name]: value }))
      } catch (error) {
        assert.ok(error instanceof InputError)
        continue
      }
      assert.equal(name === 'retries' ? config.retries : config.timeoutMs, expected)
    }
  })
})

describe('escape-env', () => {
  /** @type {[string, string, string[]][]} */
  const lists = [
    ['nothing', '', []],
    ['one name', 'TITLE', ['TITLE']],
    ['a blank', 'TITLE BRANCH', ['BRANCH', 'TITLE']],
    ['several blanks', 'TITLE    BRANCH', ['BRANCH', 'TITLE']],
    ['a tab', 'TITLE\tBRANCH', ['BRANCH', 'TITLE']],
    ['a comma', 'TITLE,BRANCH', ['BRANCH', 'TITLE']],
    ['a comma and a blank', 'TITLE, BRANCH', ['BRANCH', 'TITLE']],
    ['a line break', 'TITLE\nBRANCH', ['BRANCH', 'TITLE']],
    ['a line break of two characters', 'TITLE\r\nBRANCH', ['BRANCH', 'TITLE']],
    ['an empty line', 'TITLE\n\nBRANCH', ['BRANCH', 'TITLE']],
    ['every separator at once', 'TITLE ,\n BRANCH,\n\n\tAUTHOR ,,', ['AUTHOR', 'BRANCH', 'TITLE']],
    ['commas around one name', ',TITLE,', ['TITLE']],
    ['commas alone', ',,', []],
  ]
  for (const [name, value, expected] of lists) {
    test(`names separated by ${name}`, () => {
      assert.deepEqual(sorted(read(viaWebhook({ 'escape-env': value })).escapeEnv), expected)
    })
  }

  for (const name of ['TITLE', 'PR_TITLE', '_PRIVATE', '_', '__', 'a', 'lower_case_name', 'MixedCase1', 'A1', 'X_1_Y']) {
    test(`${name} is a name`, () => {
      assert.deepEqual(read(viaWebhook({ 'escape-env': name })).escapeEnv, [name])
    })
  }

  /** @type {[string, string, string[]][]} */
  const repeated = [
    ['a name twice', 'TITLE TITLE', ['TITLE']],
    ['a name three times, with other separators', 'TITLE,TITLE\nTITLE', ['TITLE']],
    ['two names, each twice', 'TITLE,BRANCH,TITLE\nBRANCH', ['BRANCH', 'TITLE']],
  ]
  for (const [name, value, expected] of repeated) {
    test(`${name}: each name is listed once`, () => {
      assert.deepEqual(sorted(read(viaWebhook({ 'escape-env': value })).escapeEnv), expected)
    })
  }

  /** @type {[string, string][]} */
  const notNames = [
    ['a digit first', '1TITLE'],
    ['a digit alone', '9'],
    ['a dash', 'PR-TITLE'],
    ['a point', 'PR.TITLE'],
    ['a dollar sign', '$TITLE'],
    ['braces', '${TITLE}'],
    ['a whole placeholder', '${env:TITLE}'],
    ['an expression of a workflow', '${{ env.TITLE }}'],
    ['a colon', 'env:TITLE'],
    ['a value after the name', 'TITLE=value'],
    ['a semicolon between two names', 'TITLE;BRANCH'],
    ['a bar between two names', 'TITLE|BRANCH'],
    ['a slash between two names', 'TITLE/BRANCH'],
    ['double quotes', '"TITLE"'],
    ['single quotes', "'TITLE'"],
    ['square brackets', '[TITLE]'],
    ['an exclamation mark', 'TITLE!'],
    ['a star', 'TITLE*'],
    ['a star alone', '*'],
    ['a percent sign', 'T%49TLE'],
    ['a letter with an accent', `TITL${ch(0xc9)}`],
    ['a letter of another alphabet', `${ch(0x0422)}ITLE`],
    ['a zero-width space between two names', `TITLE${ch(0x200b)}BRANCH`],
    ['the variable of an input with a dash', 'INPUT_ESCAPE-ENV'],
    ['one wrong word among names', 'TITLE,BR-ANCH,AUTHOR'],
    ['one wrong word on a line of its own', 'TITLE\nBRANCH\n2ND'],
  ]
  for (const [name, value] of notNames) {
    test(`a word with ${name} is no name: refused, and not repeated`, () => {
      const message = refusalOf('escape-env', value, viaWebhook(), ['9-lives', 'a.b.c'])
      for (const word of value.split(/[\s,]+/)) assert.ok(word.length < 4 || !message.includes(word), 'a word of the list is repeated')
    })
  }

  for (const name of [
    'INPUT_WEBHOOK',
    'INPUT_SENDER',
    'INPUT_MESSAGE',
    'INPUT_PAYLOAD',
    'INPUT_CHANNEL',
    'INPUT_X',
    'INPUT_',
    'input_webhook',
    'Input_Webhook',
    'iNPUT_wEBHOOK',
    'ACTIONS_ID_TOKEN_REQUEST_TOKEN',
    'ACTIONS_ID_TOKEN_REQUEST_URL',
    'ACTIONS_RUNTIME_TOKEN',
    'ACTIONS_CACHE_URL',
    'ACTIONS_X',
    'ACTIONS_',
    'actions_id_token_request_token',
    'Actions_Runtime_Token',
    'aCTIONS_rUNTIME_tOKEN',
    'GITHUB_TOKEN',
    'github_token',
    'GitHub_Token',
    'gITHUB_tOKEN',
  ]) {
    test(`${name} is never put into a message: refused, and not repeated`, () => {
      refusalOf('escape-env', name, viaWebhook(), ['ACTIONS_RUNTIME_TOKEN', 'INPUT_MESSAGE'])
      assert.equal(expandable(name), false)
    })

    test(`${name} is refused among other names too`, () => {
      refusal(viaWebhook({ 'escape-env': `TITLE ${name} BRANCH` }))
      refusal(viaSender({ 'escape-env': `TITLE,\n${name}` }))
    })
  }

  for (const name of [
    'INPUT',
    'INPUTS',
    'MY_INPUT_TITLE',
    'XINPUT_TITLE',
    'ACTIONS',
    'ACTION_TITLE',
    'REACTIONS_COUNT',
    'GITHUB_REF_NAME',
    'GITHUB_HEAD_REF',
    'GITHUB_ACTOR',
  ]) {
    test(`${name} is a name like any other`, () => {
      assert.deepEqual(read(viaWebhook({ 'escape-env': name })).escapeEnv, [name])
      assert.equal(expandable(name), true)
    })
  }

  /**
   * @param {number} count
   * @returns {string[]}
   */
  const names = (count) => Array.from({ length: count }, (_, at) => `VALUE_${String(at + 1).padStart(3, '0')}`)

  for (const separator of [' ', ',', '\n', ', ']) {
    test(`50 names are taken (separated by ${JSON.stringify(separator)})`, () => {
      assert.deepEqual(sorted(read(viaWebhook({ 'escape-env': names(50).join(separator) })).escapeEnv), names(50))
    })

    test(`51 names are refused (separated by ${JSON.stringify(separator)}), and none is repeated`, () => {
      const message = refusal(viaWebhook({ 'escape-env': names(51).join(separator) }))
      assert.equal(message, '`escape-env` names at most 50 variables')
      for (const name of names(51)) assert.ok(!message.includes(name))
    })
  }

  test('500 names are refused, and none is repeated', () => {
    const message = refusal(viaSender({ 'escape-env': names(500).join('\n') }))
    assert.equal(message, '`escape-env` names at most 50 variables')
    assert.ok(!message.includes('VALUE_'))
  })
})

describe('expandable', () => {
  for (const name of ['TITLE', 'PR_TITLE', '_PRIVATE', 'a', 'lower_case_name', 'A1', 'GITHUB_REF_NAME', 'INPUTS', 'ACTIONS']) {
    test(`${name} may be named`, () => {
      assert.equal(expandable(name), true)
    })
  }

  for (const name of [
    'INPUT_WEBHOOK',
    'input_sender',
    'Input_Message',
    'INPUT_',
    'ACTIONS_ID_TOKEN_REQUEST_TOKEN',
    'actions_runtime_token',
    'Actions_Cache_Url',
    'ACTIONS_',
    'GITHUB_TOKEN',
    'github_token',
    'GitHub_Token',
  ]) {
    test(`${name} may not be named: it is the action's own or the runner's`, () => {
      assert.equal(expandable(name), false)
    })
  }

  for (const [name, word] of /** @type {[string, string][]} */ ([
    ['nothing', ''],
    ['a digit first', '1TITLE'],
    ['a dash', 'PR-TITLE'],
    ['a point', 'PR.TITLE'],
    ['a blank', 'PR TITLE'],
    ['a blank after it', 'TITLE '],
    ['a line break after it', 'TITLE\n'],
    ['a value', 'TITLE=x'],
    ['a dollar sign', '$TITLE'],
    ['a letter with an accent', `TITL${ch(0xc9)}`],
    ['the variable of an input with a dash', 'INPUT_ALLOW-MENTIONS'],
  ])) {
    test(`a word with ${name} may not be named: it is no name`, () => {
      assert.equal(expandable(word), false)
    })
  }
})

describe('fail-on-error', () => {
  /** @type {[string, boolean][]} */
  const spellings = [
    ['true', true],
    ['True', true],
    ['TRUE', true],
    ['false', false],
    ['False', false],
    ['FALSE', false],
  ]
  for (const [spelling, expected] of spellings) {
    test(`${spelling} reads as ${expected}`, () => {
      assert.equal(readFailOnError(fakeCore({ 'fail-on-error': spelling })), expected)
    })

    test(`${spelling} is taken with the other inputs`, () => {
      assert.equal(read(viaWebhook({ 'fail-on-error': spelling })).retries, 3)
      assert.equal(read(viaKeyless({ 'fail-on-error': spelling })).channel, CHANNEL)
    })
  }

  test('not set: true', () => {
    assert.equal(readFailOnError(fakeCore({})), true)
    assert.equal(readFailOnError(fakeCore({ 'fail-on-error': '' })), true)
  })

  const wrong = [
    'yes',
    'no',
    'on',
    'off',
    '1',
    '0',
    'y',
    'n',
    't',
    'f',
    'tRuE',
    'fAlSe',
    'TRUe',
    'FALSe',
    'truee',
    'fals',
    'tru',
    'enabled',
    'disabled',
    'null',
    'undefined',
    '"true"',
    "'false'",
    'true,false',
    'true false',
    '!true',
    'always',
    'never',
    ch(0x2713),
  ]
  for (const spelling of wrong) {
    test(`"${spelling.replace(/[^ -~]/g, '?')}" is no boolean: it reads as null`, () => {
      assert.equal(readFailOnError(fakeCore({ 'fail-on-error': spelling })), null)
    })

    test(`"${spelling.replace(/[^ -~]/g, '?')}" is refused with the other inputs, and not repeated`, () => {
      for (const base of [viaWebhook(), viaSender(), viaKeyless()]) refusalOf('fail-on-error', spelling, base, ['maybe-so', 'perhaps'])
    })
  }

  test('readFailOnError reads fail-on-error and no other input', () => {
    for (const values of [{}, viaWebhook(), viaWebhook({ 'fail-on-error': 'false' }), viaWebhook({ 'fail-on-error': 'maybe' })]) {
      const core = fakeCore(values)
      readFailOnError(core)
      assert.deepEqual([...new Set(core.read)], ['fail-on-error'])
    }
  })

  test('readInputs reads fail-on-error before every other input', () => {
    for (const values of [viaWebhook(), viaSender({ 'fail-on-error': 'false' }), {}, viaWebhook({ 'fail-on-error': 'maybe' })]) {
      const core = fakeCore(values)
      try {
        readInputs(core)
      } catch (error) {
        assert.ok(error instanceof InputError)
      }
      assert.equal(core.read[0], 'fail-on-error')
    }
  })

  /** @type {[string, Values][]} */
  const alsoWrong = [
    ['no other input', {}],
    ['a webhook and a sender', { webhook: WEBHOOK, sender: SENDER, message: MESSAGE }],
    ['an address that is none', { webhook: 'no-address-at-all', message: MESSAGE }],
    ['a channel beside a webhook', viaWebhook({ channel: CHANNEL })],
    ['no channel beside a sender', { sender: SENDER, message: MESSAGE }],
    ['a message and a payload', viaWebhook({ payload: PAYLOAD })],
    ['a wrong thread', viaWebhook({ thread: 'not-an-id' })],
    ['a wrong name in escape-env', viaWebhook({ 'escape-env': 'GITHUB_TOKEN' })],
    ['a wrong allow-mentions', viaWebhook({ 'allow-mentions': 'some-people' })],
    ['wrong retries', viaWebhook({ retries: '77' })],
    ['a wrong timeout', viaWebhook({ timeout: '9999' })],
    ['every input wrong', {
      webhook: 'no-address-at-all',
      sender: 'no-address-either',
      channel: 'x'.repeat(5000),
      message: MESSAGE,
      payload: PAYLOAD,
      thread: 'not-an-id',
      'escape-env': 'GITHUB_TOKEN 9-lives',
      'allow-mentions': 'some-people',
      retries: '77',
      timeout: '9999',
    }],
  ]
  for (const [name, values] of alsoWrong) {
    test(`a wrong fail-on-error is the refusal, also with ${name}`, () => {
      const message = refusal({ ...values, 'fail-on-error': 'maybe-so' })
      assert.equal(message, '`fail-on-error` must be `true` or `false`')
      assert.ok(!message.includes('maybe-so'))
      keepsQuiet(message, values)
    })
  }
})

/**
 * The logger of the action over these inputs, set the way the runner sets
 * them: each in its variable, as it was written. All it writes is kept.
 * @param {Values} values
 */
function runnerCore(values) {
  /** @type {Record<string, string>} */
  const env = {}
  for (const [name, value] of Object.entries(values)) env[`INPUT_${name.toUpperCase()}`] = value
  /** @type {string[]} */
  const written = []
  const core = createCore({
    env,
    write: (text) => {
      written.push(text)
    },
  })
  return { core, written }
}

describe('FALSE_VALUES', () => {
  test('the spellings of false are false, False and FALSE', () => {
    assert.deepEqual([...FALSE_VALUES], ['false', 'False', 'FALSE'])
  })

  test('the list cannot be changed', () => {
    assert.ok(Object.isFrozen(FALSE_VALUES))
    assert.throws(() => /** @type {string[]} */ (/** @type {unknown} */ (FALSE_VALUES)).push('no'), TypeError)
    assert.deepEqual([...FALSE_VALUES], ['false', 'False', 'FALSE'])
  })

  test('each of them reads as false', () => {
    for (const spelling of FALSE_VALUES) assert.equal(readFailOnError(fakeCore({ 'fail-on-error': spelling })), false, spelling)
  })

  test('no spelling that reads as true is among them, nor is an input that is not set', () => {
    for (const spelling of ['true', 'True', 'TRUE', '']) {
      assert.equal(FALSE_VALUES.includes(spelling), false, JSON.stringify(spelling))
      assert.equal(readFailOnError(fakeCore({ 'fail-on-error': spelling })), true, JSON.stringify(spelling))
    }
  })

  test('a spelling that is not among them does not read as false', () => {
    for (const spelling of ['fALSE', 'FALSe', 'fAlSe', 'falsE', 'f', 'F', 'no', 'No', 'NO', 'off', '0', 'falsefalse']) {
      assert.equal(FALSE_VALUES.includes(spelling), false, JSON.stringify(spelling))
      assert.equal(readFailOnError(fakeCore({ 'fail-on-error': spelling })), null, JSON.stringify(spelling))
    }
  })

  test('each of them is the bare word: the blanks around an input are dropped by the one who reads it, not by the list', () => {
    for (const spelling of ['false ', ' false', 'false\n', '\tfalse', ' False ', 'FALSE\r\n']) {
      assert.equal(FALSE_VALUES.includes(spelling), false, JSON.stringify(spelling))
      assert.equal(FALSE_VALUES.includes(spelling.trim()), true, JSON.stringify(spelling))
    }
  })
})

describe('fail-on-error, as the runner hands it over', () => {
  /** @type {[string, boolean][]} */
  const spellings = [
    ['true', true],
    ['True', true],
    ['TRUE', true],
    ['false', false],
    ['False', false],
    ['FALSE', false],
  ]
  /** @type {[string, (spelling: string) => string][]} */
  const paddings = [
    ['nothing around it', (spelling) => spelling],
    ['a blank before it', (spelling) => ` ${spelling}`],
    ['a blank after it', (spelling) => `${spelling} `],
    ['blanks around it', (spelling) => `   ${spelling}  `],
    ['a tab before it and a line break after it', (spelling) => `\t${spelling}\n`],
    ['a line break of two characters after it', (spelling) => `${spelling}\r\n`],
    ['empty lines around it', (spelling) => `\n\n${spelling}\n\n`],
  ]
  for (const [spelling, expected] of spellings) {
    for (const [name, pad] of paddings) {
      test(`${spelling} with ${name} reads as ${expected}`, () => {
        const { core, written } = runnerCore({ 'fail-on-error': pad(spelling) })
        assert.equal(readFailOnError(core), expected)
        assert.deepEqual(written, [])
      })
    }
  }

  for (const [name, value] of /** @type {[string, string][]} */ ([
    ['one blank', ' '],
    ['blanks and a tab', '  \t '],
    ['a line break', '\n'],
    ['line breaks of two characters', '\r\n\r\n'],
  ])) {
    test(`${name} alone is an input that is not set: it reads as true`, () => {
      assert.equal(readFailOnError(runnerCore({ 'fail-on-error': value }).core), true)
    })
  }

  test('a variable that is not there reads as true', () => {
    assert.equal(readFailOnError(runnerCore({}).core), true)
  })

  for (const [name, value] of /** @type {[string, string][]} */ ([
    ['a blank inside true', 'tr ue'],
    ['a blank inside false', 'fal se'],
    ['a line break inside false', 'fal\nse'],
    ['true twice', 'true true'],
    ['true and false on two lines', 'true\nfalse'],
    ['false and a comma', 'false,'],
    ['false in quotes, between blanks', ' "false" '],
    ['another word between blanks', '  maybe  '],
    ['a spelling in mixed case between blanks', ' fAlSe '],
  ])) {
    test(`${name} is neither: it reads as null, and nothing is written`, () => {
      const { core, written } = runnerCore({ 'fail-on-error': value })
      assert.equal(readFailOnError(core), null)
      assert.deepEqual(written, [])
    })
  }

  test('the variable with underscores for the dashes of the name is another one: it is not read', () => {
    /** @type {string[]} */
    const written = []
    const core = createCore({
      env: { INPUT_FAIL_ON_ERROR: 'false' },
      write: (text) => {
        written.push(text)
      },
    })
    assert.equal(readFailOnError(core), true)
    assert.deepEqual(written, [])
  })

  // The input is read through the logger that is handed in, never from the process.
  for (const variable of ['INPUT_FAIL-ON-ERROR', 'INPUT_FAIL_ON_ERROR']) {
    test(`${variable} set for the process, but not in the logger given: it is not read`, () => {
      const before = process.env[variable]
      process.env[variable] = 'false'
      try {
        // A logger that has no value is an input that is not set: true.
        assert.equal(readFailOnError(runnerCore({}).core), true)
        assert.equal(readFailOnError(fakeCore({})), true)
        // A logger that has a value reads as that value.
        assert.equal(readFailOnError(runnerCore({ 'fail-on-error': 'true' }).core), true)
        assert.equal(readFailOnError(runnerCore({ 'fail-on-error': 'maybe' }).core), null)
      } finally {
        if (before === undefined) delete process.env[variable]
        else process.env[variable] = before
      }
    })
  }
})

describe('isEnvName', () => {
  for (const name of ['TITLE', 'PR_TITLE', '_', '__', '_PRIVATE', '_1', 'a', 'z', 'A', 'Z', 'lower_case_name', 'MixedCase1', 'A1', 'X_1_Y', 'a0123456789', 'T_']) {
    test(`${name} is a name`, () => {
      assert.equal(isEnvName(name), true)
    })
  }

  // The grammar says nothing of whose variable it is: `expandable` does.
  for (const name of ['INPUT_WEBHOOK', 'input_sender', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'actions_runtime_token', 'GITHUB_TOKEN', 'github_token']) {
    test(`${name} is a name by its writing, though it is never put into a message`, () => {
      assert.equal(isEnvName(name), true)
      assert.equal(expandable(name), false)
    })
  }

  /** @type {[string, string][]} */
  const notNames = [
    ['nothing', ''],
    ['a digit first', '1TITLE'],
    ['a digit alone', '9'],
    ['digits alone', '2026'],
    ['a digit before an underscore', '1_'],
    ['a dash', 'PR-TITLE'],
    ['a dash first', '-TITLE'],
    ['a dash last', 'TITLE-'],
    ['a dash alone', '-'],
    ['a dot', 'PR.TITLE'],
    ['a dot first', '.TITLE'],
    ['a dot last', 'TITLE.'],
    ['a dot alone', '.'],
    ['a blank inside', 'PR TITLE'],
    ['a blank before it', ' TITLE'],
    ['a blank after it', 'TITLE '],
    ['a blank alone', ' '],
    ['a tab after it', 'TITLE\t'],
    ['a line break after it', 'TITLE\n'],
    ['a line break before it', '\nTITLE'],
    ['a line break of two characters after it', 'TITLE\r\n'],
    ['two names on two lines', 'TITLE\nBRANCH'],
    ['two names with a comma between them', 'TITLE,BRANCH'],
    ['a dollar sign', '$TITLE'],
    ['braces', '${TITLE}'],
    ['a colon', 'env:TITLE'],
    ['a value after it', 'TITLE=x'],
    ['a percent escape', 'T%49TLE'],
    ['a letter with an accent', `TITL${ch(0xc9)}`],
    ['a letter with an accent first', `${ch(0xc9)}TITLE`],
    ['a letter with an accent alone', ch(0xe9)],
    ['a letter of another alphabet', `${ch(0x0422)}ITLE`],
    ['a full-width letter', `${ch(0xff34)}ITLE`],
    ['a digit of another script', `A${ch(0x0661)}`],
    ['a full-width digit', `A${ch(0xff11)}`],
    ['a full-width underscore', `A${ch(0xff3f)}B`],
    ['a zero-width space after it', `TITLE${ch(0x200b)}`],
    ['a no-break space inside', `PR${ch(0xa0)}TITLE`],
    ['a line separator after it', `TITLE${ch(0x2028)}`],
    ['a character outside the basic plane', `TITLE${ch(0x1f600)}`],
    ['a NUL after it', `TITLE${ch(0x00)}`],
  ]
  for (const [name, word] of notNames) {
    test(`a word with ${name} is no name`, () => {
      assert.equal(isEnvName(word), false)
      assert.equal(expandable(word), false)
    })
  }

  test('of the characters of ASCII, a letter or an underscore starts a name, and no other does', () => {
    for (let code = 0; code < 128; code += 1) {
      const c = String.fromCharCode(code)
      const starts = (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x5f
      assert.equal(isEnvName(c), starts, `the character of code ${code}, alone`)
      assert.equal(isEnvName(`${c}TITLE`), starts, `the character of code ${code}, first`)
    }
  })

  test('of the characters of ASCII, a letter, a digit or an underscore goes on a name, and no other does', () => {
    for (let code = 0; code < 128; code += 1) {
      const c = String.fromCharCode(code)
      const goesOn = (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x5f || (code >= 0x30 && code <= 0x39)
      assert.equal(isEnvName(`T${c}`), goesOn, `the character of code ${code}, last`)
      assert.equal(isEnvName(`T${c}E`), goesOn, `the character of code ${code}, inside`)
    }
  })

  test('no character from U+0080 to U+FFFF is part of a name', () => {
    for (let code = 0x80; code <= 0xffff; code += 1) {
      const c = String.fromCharCode(code)
      if (isEnvName(c) || isEnvName(`T${c}`) || isEnvName(`T${c}E`)) assert.fail(`the character of code ${code} was taken for part of a name`)
    }
  })

  test('a very long name is a name', () => {
    assert.equal(isEnvName('A'.repeat(100_000)), true)
    assert.equal(isEnvName(`_${'9'.repeat(100_000)}`), true)
    assert.equal(isEnvName('a_1'.repeat(50_000)), true)
  })

  test('a very long word with one character that is not of a name is no name', () => {
    assert.equal(isEnvName(`${'A'.repeat(100_000)}-`), false)
    assert.equal(isEnvName(`-${'A'.repeat(100_000)}`), false)
    assert.equal(isEnvName(`${'A'.repeat(50_000)}.${'A'.repeat(50_000)}`), false)
    assert.equal(isEnvName(`9${'A'.repeat(100_000)}`), false)
    assert.equal(isEnvName(`${'A'.repeat(100_000)}\n`), false)
  })

  test('the answer is true or false, never anything else', () => {
    for (const word of ['TITLE', '', '9', 'PR-TITLE', '_']) assert.equal(typeof isEnvName(word), 'boolean', JSON.stringify(word))
  })
})

describe('namedAddress', () => {
  /**
   * The address a step is named by. The stand-in it is read through must be
   * asked for `webhook` and `sender` alone, and told nothing.
   * @param {Values} values
   */
  function named(values) {
    const core = fakeCore(values)
    const address = namedAddress(core)
    assert.deepEqual(core.said, [], 'naming the step says nothing')
    assert.deepEqual(sorted([...new Set(core.read)]), ['sender', 'webhook'], 'it asks for webhook and sender, and for no other input')
    return address
  }

  test('a webhook: its kind, its id, and not keyless', () => {
    assert.deepEqual(named({ webhook: WEBHOOK }), {
      kind: 'webhook',
      id: 'WH-0007',
      keyless: false,
      gatewayId: null,
      protocol: 'https:',
      hostname: HOST,
      port: 443,
      hostHeader: HOST,
      path: `/api/hooks/WH-0007/${SECRET}`,
      local: false,
      href: WEBHOOK,
    })
  })

  test('a sender with its credential: its kind, its id, and not keyless', () => {
    assert.deepEqual(named({ sender: SENDER }), {
      kind: 'sender',
      id: 'SN-0001',
      keyless: false,
      gatewayId: null,
      protocol: 'https:',
      hostname: HOST,
      port: 443,
      hostHeader: HOST,
      path: `/api/senders/SN-0001/${SECRET}`,
      local: false,
      href: SENDER,
    })
  })

  test('a sender without a credential: its kind, its id, and keyless', () => {
    assert.deepEqual(named({ sender: KEYLESS }), {
      kind: 'sender',
      id: 'SN-0001',
      keyless: true,
      gatewayId: GATEWAY,
      protocol: 'https:',
      hostname: `${GATEWAY}.gateway.test`,
      port: 443,
      hostHeader: `${GATEWAY}.gateway.test`,
      path: '/api/senders/SN-0001',
      local: false,
      href: KEYLESS,
    })
  })

  for (const [name, values, id] of /** @type {[string, Values, string][]} */ ([
    ['a webhook of nine digits', { webhook: `https://${HOST}/api/hooks/WH-123456789/${SECRET}` }, 'WH-123456789'],
    ['a sender of nine digits', { sender: `https://${HOST}/api/senders/SN-987654321/${SECRET}` }, 'SN-987654321'],
    ['a keyless sender of five digits on this machine', { sender: `http://${GATEWAY}.localhost:4943/api/senders/SN-00042` }, 'SN-00042'],
  ])) {
    test(`${name} is named by the id of its address`, () => {
      assert.equal(named(values)?.id, id)
    })
  }

  for (const [name, values] of /** @type {[string, Values][]} */ ([
    ['a webhook', viaWebhook()],
    ['a sender with its credential', viaSender()],
    ['a keyless sender', viaKeyless()],
  ])) {
    test(`${name}: the address that names the step is the one the inputs read as`, () => {
      assert.deepEqual(named(values), read(values).address)
    })
  }

  test('the empty input beside the one that is set does not count', () => {
    assert.equal(named({ webhook: WEBHOOK, sender: '' })?.id, 'WH-0007')
    assert.equal(named({ webhook: '', sender: SENDER })?.id, 'SN-0001')
    assert.equal(named({ webhook: '', sender: KEYLESS })?.keyless, true)
  })

  /** @type {[string, Values, string][]} */
  const refusedElsewhere = [
    ['a sender with no channel', { sender: SENDER, message: MESSAGE }, 'SN-0001'],
    ['a keyless sender with no channel', { sender: KEYLESS, message: MESSAGE }, 'SN-0001'],
    ['a webhook with a channel', viaWebhook({ channel: CHANNEL }), 'WH-0007'],
    ['no message and no payload', { webhook: WEBHOOK }, 'WH-0007'],
    ['a message and a payload', viaWebhook({ payload: PAYLOAD }), 'WH-0007'],
    ['a wrong thread', viaSender({ thread: 'not-an-id' }), 'SN-0001'],
    ['a wrong name in escape-env', viaWebhook({ 'escape-env': 'GITHUB_TOKEN' }), 'WH-0007'],
    ['a wrong allow-mentions', viaKeyless({ 'allow-mentions': 'some-people' }), 'SN-0001'],
    ['a wrong fail-on-error', viaWebhook({ 'fail-on-error': 'maybe-so' }), 'WH-0007'],
    ['wrong retries', viaWebhook({ retries: '77' }), 'WH-0007'],
    ['a wrong timeout', viaSender({ timeout: '9999' }), 'SN-0001'],
    [
      'every other input wrong',
      {
        webhook: WEBHOOK,
        channel: 'x'.repeat(5000),
        message: MESSAGE,
        payload: PAYLOAD,
        thread: 'not-an-id',
        'escape-env': 'GITHUB_TOKEN 9-lives',
        'allow-mentions': 'some-people',
        'fail-on-error': 'maybe-so',
        retries: '77',
        timeout: '9999',
      },
      'WH-0007',
    ],
  ]
  for (const [name, values, id] of refusedElsewhere) {
    test(`the step is named also where the inputs are refused for ${name}`, () => {
      assert.throws(() => readInputs(fakeCore(values)), InputError)
      assert.equal(named(values)?.id, id)
    })
  }

  /** @type {[string, Values][]} */
  const both = [
    ['a webhook and a sender with its credential', { webhook: WEBHOOK, sender: SENDER }],
    ['a webhook and a keyless sender', { webhook: WEBHOOK, sender: KEYLESS }],
    ['the same address twice', { webhook: WEBHOOK, sender: WEBHOOK }],
    ['a webhook and a sender that is no address', { webhook: WEBHOOK, sender: 'no-address-at-all' }],
    ['a webhook that is no address and a sender', { webhook: 'no-address-at-all', sender: SENDER }],
    ['a webhook and a sender that are no address', { webhook: 'no-address-at-all', sender: 'no-address-either' }],
    ['a webhook and a sender, with every other input', { ...viaSender(), webhook: WEBHOOK }],
  ]
  for (const [name, values] of both) {
    test(`${name}: both are set, and the step is named by neither`, () => {
      assert.equal(named(values), null)
    })
  }

  /** @type {[string, Values][]} */
  const neither = [
    ['no input at all', {}],
    ['both empty', { webhook: '', sender: '' }],
    ['a channel and a message', { channel: CHANNEL, message: MESSAGE }],
    ['every other input', { channel: CHANNEL, payload: PAYLOAD, thread: 'MSG-000312', retries: '2', timeout: '30' }],
  ]
  for (const [name, values] of neither) {
    test(`${name}: neither is set, and the step has no address to be named by`, () => {
      assert.equal(named(values), null)
    })
  }

  /** @type {['webhook' | 'sender', string, string][]} */
  const unread = [
    ['webhook', 'is a word', 'no-address-at-all'],
    ['webhook', 'is the secret alone', SECRET],
    ['webhook', 'is http to another machine', `http://${HOST}/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has another scheme', `ftp://${HOST}/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has no scheme', `${HOST}/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has no host', `/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has a user name and a password', `https://ci:${TOKEN}@${HOST}/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has a query', `${WEBHOOK}?key=${TOKEN}`],
    ['webhook', 'has a fragment', `${WEBHOOK}#${TOKEN}`],
    ['webhook', 'has a raw label in its host', `https://raw.${HOST}/api/hooks/WH-0007/${SECRET}`],
    ['webhook', 'has a blank inside', `https://${HOST}/api/hooks/WH-0007/${SECRET.slice(0, 32)} ${SECRET.slice(32)}`],
    ['webhook', 'ends in a slash', `${WEBHOOK}/`],
    ['webhook', 'ends in /github', `${WEBHOOK}/github`],
    ['webhook', 'is of the older form', `https://${HOST}/webhooks/old_${SECRET}`],
    ['webhook', 'has a secret of 63 digits', `https://${HOST}/api/hooks/WH-0007/${SECRET.slice(1)}`],
    ['webhook', 'has a secret in upper case', `https://${HOST}/api/hooks/WH-0007/${SECRET.toUpperCase()}`],
    ['webhook', 'has an id of three digits', `https://${HOST}/api/hooks/WH-007/${SECRET}`],
    ['webhook', 'has a port that is none', `https://${HOST}:99999/api/hooks/WH-0007/${SECRET}`],
    ['webhook', "is a sender's address", SENDER],
    ['webhook', "is a keyless sender's address", KEYLESS],
    ['webhook', 'is two addresses on two lines', `${WEBHOOK}\n${WEBHOOK}`],
    ['webhook', 'is two addresses with a blank between them', `${WEBHOOK} ${WEBHOOK}`],
    ['sender', 'is a word', 'no-address-at-all'],
    ['sender', 'is the credential alone', SECRET],
    ['sender', 'is http to another machine', `http://${HOST}/api/senders/SN-0001/${SECRET}`],
    ['sender', "is a webhook's address", WEBHOOK],
    ['sender', 'has a word after the credential', `${SENDER}/find`],
    ['sender', 'has a query', `${KEYLESS}?channel=general`],
    ['sender', 'has no credential and no canister id in its host', `https://${HOST}/api/senders/SN-0001`],
    ['sender', 'has no credential and a canister id of a wrong checksum', `https://s${GATEWAY.slice(1)}.gateway.test/api/senders/SN-0001`],
    ['sender', 'has no credential, on this machine', 'http://localhost:4943/api/senders/SN-0001'],
    ['sender', 'has a credential of 63 digits', `https://${HOST}/api/senders/SN-0001/${SECRET.slice(1)}`],
    ['sender', 'has a raw label in its host', `https://${GATEWAY}.raw.gateway.test/api/senders/SN-0001`],
  ]
  for (const [kind, name, text] of unread) {
    test(`a ${kind} that ${name} does not read: the step is not named by it`, () => {
      assert.equal(named({ [kind]: text }), null)
      assert.equal(named({ [kind]: text, channel: CHANNEL, message: MESSAGE }), null)
    })
  }

  /** @type {[string, string][]} */
  const hostile = [
    ['a value of 200 000 characters', 'a1b2c3d4'.repeat(25000)],
    ['a path of 100 000 segments', `https://${HOST}${'/x'.repeat(100000)}`],
    ['a host of 60 000 labels', `https://${'a.'.repeat(60000)}test/api/hooks/WH-0007/${SECRET}`],
    ['a NUL at its end', `${WEBHOOK}${ch(0x00)}`],
    ['control characters alone', `${ch(0x01)}${ch(0x1b)}${ch(0x7f)}`],
    ['half of a surrogate pair', `https://${HOST}/api/hooks/WH-0007/${SECRET.slice(0, 63)}${ch(0xd800)}`],
    ['a percent escape that is none', `https://${HOST}/api/hooks/WH-0007/%zz${SECRET}`],
    ['a bracket that is not closed', `https://[::1/api/hooks/WH-0007/${SECRET}`],
    ['the opener of a command', '::error::forged'],
    ['a line break of two characters inside', `https://${HOST}/api/hooks/WH-0007/\r\n${SECRET}`],
  ]
  for (const [name, text] of hostile) {
    test(`${name}: nothing is thrown, and the step is not named`, () => {
      assert.equal(named({ webhook: text }), null)
      assert.equal(named({ sender: text }), null)
      assert.equal(named({ webhook: text, sender: text }), null)
    })
  }

  test('over generated values, nothing is thrown and nothing is said', () => {
    const random = prng(4242)
    const alphabet = `${MIXED}/:.-_%?#@[] \n`
    let namedCount = 0
    for (let n = 0; n < 400; n += 1) {
      const made = chars(random, alphabet, Math.floor(random() * 80))
      for (const values of /** @type {Values[]} */ ([{ webhook: made }, { sender: made }, { webhook: made, sender: made }, { webhook: WEBHOOK, sender: made }])) {
        const address = named(values)
        if (address === null) continue
        namedCount += 1
        // What names a step is the one input that is set, and it reads.
        assert.equal(values['sender'], '', `case ${n}`)
        assert.equal(address.id, 'WH-0007', `case ${n}`)
      }
    }
    assert.ok(namedCount > 0, 'no generated value was empty beside the good webhook')
  })

  test('through the logger of the action: blanks around the address are dropped, and nothing is written', () => {
    const { core, written } = runnerCore({ webhook: `  ${WEBHOOK}\n` })
    assert.equal(namedAddress(core)?.href, WEBHOOK)
    assert.deepEqual(written, [])
  })

  test('through the logger of the action: an input of blanks alone is not set', () => {
    const one = runnerCore({ webhook: `\t${WEBHOOK}\r\n`, sender: ' \t\n ' })
    assert.equal(namedAddress(one.core)?.id, 'WH-0007')
    const other = runnerCore({ webhook: '   ', sender: KEYLESS })
    assert.deepEqual(
      { kind: namedAddress(other.core)?.kind, id: namedAddress(other.core)?.id, keyless: namedAddress(other.core)?.keyless },
      { kind: 'sender', id: 'SN-0001', keyless: true },
    )
    const none = runnerCore({ webhook: '   ', sender: '\n' })
    assert.equal(namedAddress(none.core), null)
    assert.deepEqual([...one.written, ...other.written, ...none.written], [])
  })

  test('through the logger of the action: nothing is written, whatever the two inputs hold', () => {
    for (const values of /** @type {Values[]} */ ([
      viaWebhook(),
      viaSender(),
      viaKeyless(),
      {},
      { webhook: WEBHOOK, sender: SENDER },
      { webhook: 'no-address-at-all' },
      { sender: `${SENDER}/find`, channel: CHANNEL },
      { webhook: '::error::forged' },
      { webhook: `${WEBHOOK}\n::error::forged` },
    ])) {
      const { core, written } = runnerCore(values)
      namedAddress(core)
      assert.deepEqual(written, [])
    }
  })

  test('asking twice gives the same answer: nothing is kept from one call to the next', () => {
    const core = fakeCore({ sender: KEYLESS })
    assert.deepEqual(namedAddress(core), namedAddress(core))
    assert.equal(namedAddress(fakeCore({ sender: KEYLESS, webhook: WEBHOOK })), null)
    assert.equal(namedAddress(core)?.id, 'SN-0001')
  })

  // The two inputs are read through the logger that is handed in, never from the process.
  for (const [variable, value, input, address] of /** @type {[string, string, string, string][]} */ ([
    ['INPUT_WEBHOOK', WEBHOOK, 'sender', SENDER],
    ['INPUT_SENDER', KEYLESS, 'webhook', WEBHOOK],
  ])) {
    test(`${variable} set for the process, but not in the logger given: the step is not named by it`, () => {
      const before = process.env[variable]
      process.env[variable] = value
      try {
        // A logger that has neither input: no address, whatever the process holds.
        assert.equal(named({}), null)
        assert.equal(namedAddress(runnerCore({}).core), null)
        // A logger that has the other input: that one names the step, and the process adds no second one.
        assert.equal(named({ [input]: address })?.href, address)
        assert.equal(namedAddress(runnerCore({ [input]: address }).core)?.href, address)
      } finally {
        if (before === undefined) delete process.env[variable]
        else process.env[variable] = before
      }
    })
  }
})

// Generated values. The generator is seeded, so a run can be repeated.

const HEX = '0123456789abcdef'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const MIXED = `${LOWER}${LOWER.toUpperCase()}0123456789`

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

describe('an address is checked where the inputs are read', () => {
  /**
   * Addresses that are none of the three, each with the input it is passed as.
   * @param {string} secret 64 lower-case hex digits.
   * @param {string} token Another secret.
   * @returns {['webhook' | 'sender', string, string][]}
   */
  const wrongAddresses = (secret, token) => [
    ['webhook', 'http to another machine', `http://${HOST}/api/hooks/WH-0007/${secret}`],
    ['webhook', 'another scheme', `ftp://${HOST}/api/hooks/WH-0007/${secret}`],
    ['webhook', 'no scheme', `${HOST}/api/hooks/WH-0007/${secret}`],
    ['webhook', 'no host', `/api/hooks/WH-0007/${secret}`],
    ['webhook', 'user-info', `https://ci:${token}@${HOST}/api/hooks/WH-0007/${secret}`],
    ['webhook', 'a query', `https://${HOST}/api/hooks/WH-0007/${secret}?key=${token}`],
    ['webhook', 'a fragment', `https://${HOST}/api/hooks/WH-0007/${secret}#${token}`],
    ['webhook', 'a raw label', `https://raw.${HOST}/api/hooks/WH-0007/${secret}`],
    ['webhook', 'a blank inside', `https://${HOST}/api/hooks/WH-0007/${secret.slice(0, 32)} ${secret.slice(32)}`],
    ['webhook', 'a line break inside', `https://${HOST}/api/hooks/WH-0007/${secret.slice(0, 32)}\n${secret.slice(32)}`],
    ['webhook', 'a trailing slash', `https://${HOST}/api/hooks/WH-0007/${secret}/`],
    ['webhook', '/github at its end', `https://${HOST}/api/hooks/WH-0007/${secret}/github`],
    ['webhook', 'the older form', `https://${HOST}/webhooks/old_${secret}`],
    ['webhook', 'a secret of 63 digits', `https://${HOST}/api/hooks/WH-0007/${secret.slice(1)}`],
    ['webhook', 'a secret of 65 digits', `https://${HOST}/api/hooks/WH-0007/${secret}0`],
    ['webhook', 'a secret with an upper-case letter', `https://${HOST}/api/hooks/WH-0007/A${secret.slice(1)}`],
    ['webhook', 'a secret with another letter', `https://${HOST}/api/hooks/WH-0007/g${secret.slice(1)}`],
    ['webhook', 'an id of 3 digits', `https://${HOST}/api/hooks/WH-007/${secret}`],
    ['webhook', 'an id of 10 digits', `https://${HOST}/api/hooks/WH-1234567890/${secret}`],
    ['webhook', "a sender's address", `https://${HOST}/api/senders/SN-0001/${secret}`],
    ['webhook', "a keyless sender's address", KEYLESS],
    ['webhook', 'a port that is none', `https://${HOST}:99999/api/hooks/WH-0007/${secret}`],
    ['webhook', 'the secret alone', secret],
    ['webhook', 'a token alone', token],
    ['sender', 'http to another machine', `http://${HOST}/api/senders/SN-0001/${secret}`],
    ['sender', 'no host', `/api/senders/SN-0001/${secret}`],
    ['sender', 'user-info', `https://${token}@${HOST}/api/senders/SN-0001/${secret}`],
    ['sender', 'a query', `https://${HOST}/api/senders/SN-0001/${secret}?channel=${token}`],
    ['sender', 'a raw label', `https://${GATEWAY}.raw.gateway.test/api/senders/SN-0001`],
    ['sender', 'a word after the credential', `https://${HOST}/api/senders/SN-0001/${secret}/find`],
    ['sender', 'another word after the credential', `https://${HOST}/api/senders/SN-0001/${secret}/update`],
    ['sender', 'a credential of 63 digits', `https://${HOST}/api/senders/SN-0001/${secret.slice(1)}`],
    ['sender', 'a credential with an upper-case letter', `https://${HOST}/api/senders/SN-0001/${secret.slice(0, 63)}F`],
    ['sender', 'an id of 3 digits', `https://${HOST}/api/senders/SN-001/${secret}`],
    ['sender', "a webhook's address", `https://${HOST}/api/hooks/WH-0007/${secret}`],
    ['sender', 'no credential and no canister id in the host', `https://${HOST}/api/senders/SN-0001`],
    ['sender', 'no credential and a wrong canister id in the host', `https://s${GATEWAY.slice(1)}.gateway.test/api/senders/SN-0001`],
    ['sender', 'no credential, on this machine', 'http://localhost:4943/api/senders/SN-0001'],
    ['sender', 'the credential alone', secret],
  ]

  for (const [kind, name, text] of wrongAddresses(SECRET, TOKEN)) {
    test(`${kind}: an address with ${name} is refused, the refusal names the input and repeats nothing`, () => {
      /** @type {Values} */
      const values = kind === 'webhook' ? { webhook: text, message: MESSAGE } : { sender: text, channel: CHANNEL, message: MESSAGE }
      const message = refusal(values)
      assert.ok(message.includes(kind), `the refusal does not name ${kind}`)
      keepsQuiet(message, values)
      assert.ok(!message.includes(SECRET))
      assert.ok(!message.includes(HOST))
      assert.ok(!message.includes(TOKEN))
    })
  }

  test('over generated secrets, no refusal of an address repeats a piece of it', () => {
    const random = prng(20261207)
    for (let n = 0; n < 60; n += 1) {
      const secret = chars(random, HEX, 64)
      const token = chars(random, MIXED, 32)
      for (const [kind, name, text] of wrongAddresses(secret, token)) {
        const message = refusal(kind === 'webhook' ? { webhook: text, message: MESSAGE } : { sender: text, channel: CHANNEL, message: MESSAGE })
        assert.ok(!message.includes(HOST), `case ${n} (${name}): the host is repeated`)
        for (const piece of [...windows(secret, 10), ...windows(token, 10)]) {
          assert.ok(!message.includes(piece), `case ${n} (${name}): a piece of the address is repeated`)
        }
      }
    }
  })

  test('a good address is taken on a local host too', () => {
    assert.equal(read({ webhook: `http://localhost:8080/api/hooks/WH-0007/${SECRET}`, message: MESSAGE }).address.local, true)
    const keyless = read({ sender: `http://${GATEWAY}.localhost:4943/api/senders/SN-0001`, channel: CHANNEL, message: MESSAGE }).address
    assert.equal(keyless.keyless, true)
    assert.equal(keyless.gatewayId, GATEWAY)
    assert.equal(keyless.port, 4943)
  })
})

describe('over generated values', () => {
  test('a made-up value is refused wherever it is no value, and never repeated', () => {
    const random = prng(7120261)
    /** @type {[Values, string][]} The other inputs, and the input that takes the made-up value. */
    const places = [
      [viaWebhook(), 'webhook'],
      [viaSender(), 'sender'],
      [viaSender(), 'webhook'],
      [viaWebhook(), 'sender'],
      [viaWebhook(), 'channel'],
      [viaWebhook(), 'payload'],
      [viaWebhook(), 'thread'],
      [viaWebhook(), 'escape-env'],
      [viaWebhook(), 'allow-mentions'],
      [viaWebhook(), 'fail-on-error'],
      [viaWebhook(), 'retries'],
      [viaWebhook(), 'timeout'],
      [viaKeyless(), 'thread'],
      [viaKeyless(), 'retries'],
      [viaKeyless(), 'timeout'],
    ]
    for (let n = 0; n < 200; n += 1) {
      const made = `${chars(random, LOWER, 6)}-${chars(random, MIXED, 6 + Math.floor(random() * 30))}!`
      for (const [base, name] of places) {
        const message = refusal({ ...base, [name]: made })
        keepsQuiet(message, base)
        for (const piece of windows(made, 6)) {
          assert.ok(!message.includes(piece), `case ${n}: the refusal of ${name} repeats a piece of its value`)
        }
      }
    }
  })

  test('a made-up message, payload or channel is taken as it is', () => {
    const random = prng(31337)
    for (let n = 0; n < 200; n += 1) {
      const made = `${chars(random, MIXED, 1 + Math.floor(random() * 40))} ${chars(random, '<>&`*_~|!@#$%{}:', 5)}`
      const json = JSON.stringify({ text: made, blocks: [{ type: 'section', text: { type: 'mrkdwn', text: made } }] }, null, n % 3)
      assert.deepEqual(read(viaWebhook({ message: made })).content, { kind: 'message', text: made })
      assert.deepEqual(read(viaWebhook({ message: '', payload: json })).content, { kind: 'payload', json })
      assert.equal(read(viaSender({ channel: made })).channel, made)
    }
  })

  test('every number in its range is taken, and every other number is refused', () => {
    for (let n = 0; n <= 400; n += 1) {
      const text = String(n)
      if (n <= 5) assert.equal(read(viaWebhook({ retries: text })).retries, n)
      else refusal(viaWebhook({ retries: text }))
      if (n >= 15 && n <= 180) assert.equal(read(viaWebhook({ timeout: text })).timeoutMs, n * 1000)
      else refusal(viaWebhook({ timeout: text }))
    }
  })

  test('good values in any combination are taken, and each reads as it does alone', () => {
    const random = prng(5150)
    /**
     * @template T
     * @param {T[]} list
     * @returns {T}
     */
    const pick = (list) => /** @type {T} */ (list[Math.floor(random() * list.length)])
    const digit = '0123456789'
    const names = ['PR_TITLE', 'BRANCH', 'AUTHOR', '_PRIVATE', 'lower_case_name', 'A1', 'GITHUB_REF_NAME']
    const separators = [' ', ',', '\n', ', ', '\r\n', '\t', ' , ', ',\n']
    for (let n = 0; n < 600; n += 1) {
      /** @type {Values} */
      const values = {}
      /**
       * An input that is not set is left out, or arrives empty.
       * @param {string} name
       */
      const notSet = (name) => {
        if (random() < 0.5) values[name] = ''
      }
      /**
       * @param {string} name
       * @param {string | null} value
       */
      const set = (name, value) => {
        if (value === null) notSet(name)
        else values[name] = value
      }

      const form = pick(['webhook', 'sender', 'keyless'])
      const id = `${form === 'webhook' ? 'WH' : 'SN'}-${chars(random, digit, 4 + Math.floor(random() * 6))}`
      const secret = chars(random, HEX, 64)
      const channel = pick([CHANNEL, 'release-management', 'ci', `CH-${chars(random, digit, 6)}`])
      if (form === 'webhook') {
        set('webhook', `https://${HOST}/api/hooks/${id}/${secret}`)
        notSet('sender')
        notSet('channel')
      } else {
        set('sender', form === 'sender' ? `https://${HOST}/api/senders/${id}/${secret}` : `https://${GATEWAY}.gateway.test/api/senders/${id}`)
        set('channel', channel)
        notSet('webhook')
      }

      const text = `${chars(random, MIXED, 1 + Math.floor(random() * 40))} ${chars(random, '<>&`*_~|!@#$%{}:', 5)}`
      const json = JSON.stringify({ text, attachments: [{ title: text }] }, null, n % 3)
      const asPayload = random() < 0.5
      set('message', asPayload ? null : text)
      set('payload', asPayload ? json : null)

      const thread = random() < 0.5 ? `MSG-${chars(random, digit, 1 + Math.floor(random() * 36))}` : null
      set('thread', thread)

      const listed = Array.from({ length: Math.floor(random() * 9) }, () => pick(names))
      set('escape-env', listed.length === 0 ? null : listed.map((name, at) => (at === 0 ? name : `${pick(separators)}${name}`)).join(''))

      const mode = pick([null, 'none', 'users', 'all'])
      set('allow-mentions', mode)
      const failOnError = pick([null, 'true', 'True', 'TRUE', 'false', 'False', 'FALSE'])
      set('fail-on-error', failOnError)
      const retries = random() < 0.5 ? Math.floor(random() * 6) : null
      set('retries', retries === null ? null : String(retries))
      const timeout = random() < 0.5 ? 15 + Math.floor(random() * 166) : null
      set('timeout', timeout === null ? null : String(timeout))

      const { address, ...rest } = read(values)
      assert.deepEqual(
        { ...rest, escapeEnv: sorted(rest.escapeEnv) },
        {
          channel: form === 'webhook' ? null : channel,
          content: asPayload ? { kind: 'payload', json } : { kind: 'message', text },
          thread,
          escapeEnv: sorted([...new Set(listed)]),
          allowMentions: mode ?? 'none',
          retries: retries ?? 3,
          timeoutMs: (timeout ?? 60) * 1000,
        },
        `case ${n}`,
      )
      assert.equal(address.kind, form === 'webhook' ? 'webhook' : 'sender', `case ${n}`)
      assert.equal(address.id, id, `case ${n}`)
      assert.equal(address.keyless, form === 'keyless', `case ${n}`)
      assert.equal(address.gatewayId, form === 'keyless' ? GATEWAY : null, `case ${n}`)
      assert.equal(readFailOnError(fakeCore(values)), failOnError === null || failOnError.toLowerCase() === 'true', `case ${n}`)
    }
  })

  test('wrong values in any combination are refused, and none of them is repeated', () => {
    const random = prng(8675309)
    // A made-up value is no value of these inputs, whatever the others hold.
    const places = ['thread', 'escape-env', 'allow-mentions', 'fail-on-error', 'retries', 'timeout']
    const bases = [viaWebhook(), viaSender(), viaKeyless()]
    for (let n = 0; n < 600; n += 1) {
      const base = bases[n % bases.length] ?? viaWebhook()
      const own = Object.hasOwn(base, 'webhook') ? 'webhook' : 'sender'
      /** @type {Values} */
      const values = { ...base }
      /** @type {string[]} */
      const made = []
      /** @param {string} name */
      const make = (name) => {
        const value = `${chars(random, LOWER, 6)}-${chars(random, MIXED, 6 + Math.floor(random() * 30))}!`
        values[name] = value
        made.push(value)
      }
      for (const name of places) if (random() < 0.35) make(name)
      if (random() < 0.2) make(own) // no address at all
      if (random() < 0.2) make(own === 'webhook' ? 'sender' : 'webhook') // a second address
      if (own === 'webhook' && random() < 0.2) make('channel') // a channel beside a webhook
      if (random() < 0.2) make('payload') // a payload beside the message
      if (made.length === 0) make(places[n % places.length] ?? 'thread')

      const message = refusal(values)
      keepsQuiet(message, values)
      for (const value of made) {
        for (const piece of windows(value, 6)) {
          assert.ok(!message.includes(piece), `case ${n}: the refusal repeats a piece of a value`)
        }
      }
    }
  })
})

describe('action.yml and the inputs agree', () => {
  /**
   * The inputs action.yml declares, each with its default (null when it has
   * none). Read as text: the file is plain enough, and the action has no
   * dependency to read YAML with.
   * @returns {Map<string, string | null>}
   */
  function declared() {
    const lines = readFileSync(new URL('../action.yml', import.meta.url), 'utf8').split(/\r?\n/)
    const start = lines.indexOf('inputs:')
    assert.notEqual(start, -1, 'action.yml has no inputs')
    /** @type {Map<string, string | null>} */
    const inputs = new Map()
    /** @type {string | null} */
    let current = null
    let indent = ''
    for (const line of lines.slice(start + 1)) {
      if (/^\S/.test(line)) break
      if (line.trim() === '') continue
      if (indent === '') indent = /^\s+/.exec(line)?.[0] ?? ''
      const name = /^(\s+)([A-Za-z][A-Za-z0-9_-]*):\s*$/.exec(line)
      if (name && name[1] === indent) {
        current = String(name[2])
        inputs.set(current, null)
        continue
      }
      const value = /^\s+default:\s*(.*?)\s*$/.exec(line)
      if (value && current !== null) inputs.set(current, String(value[1]).replace(/^(['"])(.*)\1$/, '$2'))
    }
    return inputs
  }

  test('action.yml declares the eleven inputs, and no other', () => {
    assert.deepEqual(sorted([...declared().keys()]), sorted(INPUT_NAMES))
  })

  test('action.yml gives the defaults of the interface', () => {
    const defaults = Object.fromEntries([...declared()].filter(([, value]) => value !== null))
    assert.deepEqual(defaults, { 'allow-mentions': 'none', 'fail-on-error': 'true', retries: '3', timeout: '60' })
  })

  test('the defaults of action.yml, written out, read as an input that is not set', () => {
    const defaults = /** @type {Values} */ (Object.fromEntries([...declared()].filter(([, value]) => value !== null)))
    assert.deepEqual(read(viaWebhook(defaults)), read(viaWebhook()))
    assert.deepEqual(read(viaKeyless(defaults)), read(viaKeyless()))
    assert.equal(readFailOnError(fakeCore(defaults)), readFailOnError(fakeCore({})))
  })
})
