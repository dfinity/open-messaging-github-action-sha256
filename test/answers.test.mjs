// What the action makes of an answer: one closed code, one of four classes
// and, for a post that landed, the id of the message.
//
// Every expected value is written out here from the rules the action keeps.
// None is taken from the module under test: its own tables are compared with
// the ones in this file.

import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { describe, it } from 'node:test'

import { OWN_CODES, UNKNOWN_WORD, WORDS, byStatus, classify, explain } from '../src/answers.mjs'

// ---------------------------------------------------------------------------
// The rules, as tables
// ---------------------------------------------------------------------------

/**
 * The door's words for a new post: the word, the one status it comes with,
 * and the class of that answer.
 * @type {ReadonlyArray<readonly [string, number, string]>}
 */
const DOOR_WORDS = [
  ['ok', 200, 'posted'],
  ['invalid_payload', 400, 'final'],
  ['no_text', 400, 'final'],
  ['content_blocked', 400, 'final'],
  ['button_text_too_long', 400, 'final'],
  ['action_id_too_long', 400, 'final'],
  ['button_value_too_long', 400, 'final'],
  ['confirm_too_long', 400, 'final'],
  ['too_many_buttons', 400, 'final'],
  ['duplicate_action_id', 400, 'final'],
  ['invalid_view', 400, 'final'],
  ['view_title_missing', 400, 'final'],
  ['view_text_too_long', 400, 'final'],
  ['view_inputs_not_allowed', 400, 'final'],
  ['input_label_missing', 400, 'final'],
  ['input_text_too_long', 400, 'final'],
  ['invalid_length', 400, 'final'],
  ['invalid_options', 400, 'final'],
  ['duplicate_block_id', 400, 'final'],
  ['forbidden', 403, 'final'],
  ['not_trusted', 403, 'final'],
  ['no_service', 404, 'final'],
  ['channel_not_found', 404, 'final'],
  ['thread_not_found', 404, 'final'],
  ['channel_is_archived', 410, 'final'],
  ['rate_limited', 429, 'wait'],
  ['try_again_later', 503, 'wait'],
]

/** The refusals among them: every word but `ok`. */
const REFUSALS = DOOR_WORDS.filter(([word]) => word !== 'ok')

/** The six words about the buttons of a payload. */
const BUTTON_WORDS = ['button_text_too_long', 'action_id_too_long', 'button_value_too_long', 'confirm_too_long', 'too_many_buttons', 'duplicate_action_id']

/** The nine words about the form that a button of a payload carries. */
const BUTTON_FORM_WORDS = [
  'invalid_view',
  'view_title_missing',
  'view_text_too_long',
  'view_inputs_not_allowed',
  'input_label_missing',
  'input_text_too_long',
  'invalid_length',
  'invalid_options',
  'duplicate_block_id',
]

/** The word that a plain answer may follow with lines of its own. */
const WORDS_WITH_LINES = ['not_trusted']

/** The codes the action gives by itself, as the `result` output lists them. */
const ACTION_CODES = ['refused', 'unexpected', 'redirect', 'tls_error', 'network_error', 'timeout', 'no_token', 'bad_token', 'invalid_input']

/**
 * What a status says by itself, when the body is not the door's: the status,
 * the code and the class.
 * @type {ReadonlyArray<readonly [number, string, string]>}
 */
const STATUS_ROWS = [
  // The refusals of the step in front of the door.
  [400, 'refused', 'final'],
  [404, 'refused', 'final'],
  [405, 'refused', 'final'],
  // Not posted: the same request goes out again after a wait.
  [429, 'platform_429', 'wait'],
  // Posted or not, nobody can tell.
  [500, 'platform_500', 'unknown'],
  [501, 'platform_501', 'unknown'],
  [502, 'platform_502', 'unknown'],
  [503, 'platform_503', 'unknown'],
  [504, 'platform_504', 'unknown'],
  [505, 'platform_505', 'unknown'],
  [507, 'platform_507', 'unknown'],
  [520, 'platform_520', 'unknown'],
  [529, 'platform_529', 'unknown'],
  [599, 'platform_599', 'unknown'],
  // A redirect is never followed.
  [300, 'redirect', 'final'],
  [301, 'redirect', 'final'],
  [302, 'redirect', 'final'],
  [303, 'redirect', 'final'],
  [304, 'redirect', 'final'],
  [305, 'redirect', 'final'],
  [307, 'redirect', 'final'],
  [308, 'redirect', 'final'],
  [399, 'redirect', 'final'],
  // Anything else, a 200 included.
  [100, 'unexpected', 'final'],
  [101, 'unexpected', 'final'],
  [103, 'unexpected', 'final'],
  [199, 'unexpected', 'final'],
  [200, 'unexpected', 'final'],
  [201, 'unexpected', 'final'],
  [202, 'unexpected', 'final'],
  [203, 'unexpected', 'final'],
  [204, 'unexpected', 'final'],
  [205, 'unexpected', 'final'],
  [206, 'unexpected', 'final'],
  [226, 'unexpected', 'final'],
  [299, 'unexpected', 'final'],
  [401, 'unexpected', 'final'],
  [402, 'unexpected', 'final'],
  [403, 'unexpected', 'final'],
  [406, 'unexpected', 'final'],
  [407, 'unexpected', 'final'],
  [408, 'unexpected', 'final'],
  [409, 'unexpected', 'final'],
  [410, 'unexpected', 'final'],
  [411, 'unexpected', 'final'],
  [412, 'unexpected', 'final'],
  [413, 'unexpected', 'final'],
  [414, 'unexpected', 'final'],
  [415, 'unexpected', 'final'],
  [418, 'unexpected', 'final'],
  [421, 'unexpected', 'final'],
  [422, 'unexpected', 'final'],
  [425, 'unexpected', 'final'],
  [426, 'unexpected', 'final'],
  [428, 'unexpected', 'final'],
  [431, 'unexpected', 'final'],
  [451, 'unexpected', 'final'],
  [499, 'unexpected', 'final'],
  [600, 'unexpected', 'final'],
  [999, 'unexpected', 'final'],
]

const CLASSES = ['posted', 'wait', 'unknown', 'final']
const FORMS = ['json', 'plain', 'other']

/** @type {Map<string, { status: number, cls: string }>} */
const WORD_ROWS = new Map(DOOR_WORDS.map(([word, status, cls]) => [word, { status, cls }]))

/** @type {Map<number, { code: string, cls: string }>} */
const ALONE = new Map(STATUS_ROWS.map(([status, code, cls]) => [status, { code, cls }]))

/** The statuses an answer is tried with beside its own. Each has a row above. */
const OTHER_STATUSES = [200, 201, 204, 302, 400, 401, 403, 404, 405, 409, 410, 413, 429, 500, 502, 503, 504]

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const encoder = new TextEncoder()

/**
 * @param {string} text
 * @returns {Uint8Array}
 */
function bytes(text) {
  return encoder.encode(text)
}

/**
 * Read an answer that came whole.
 * @param {number} status
 * @param {string} text
 */
function read(status, text) {
  return classify(status, bytes(text), false)
}

/**
 * A refusal in the door's JSON form.
 * @param {unknown} word
 * @param {Record<string, unknown>} [more]
 * @returns {string}
 */
function refusal(word, more = {}) {
  return JSON.stringify({ ok: false, error: word, ...more })
}

/**
 * @param {unknown} actual
 * @param {unknown} expected
 * @param {string} label
 */
function assertOutcome(actual, expected, label) {
  assert.deepEqual(actual, expected, `${label}: got ${JSON.stringify(actual)}, not ${JSON.stringify(expected)}`)
}

/** The whole outcome of a post that landed and was answered with an id that is not one. */
const ODD_ID = Object.freeze({ code: 'ok', cls: 'posted', messageId: '', form: 'json', oddId: true })

/**
 * The whole outcome of an answer nobody at the door wrote.
 * @param {number} status
 */
function foreign(status) {
  const row = ALONE.get(status)
  assert.ok(row !== undefined, `the table of this file has no row for status ${status}`)
  return { code: row.code, cls: row.cls, messageId: '', form: 'other' }
}

/** A word that no table of this file holds, in the form of a word. */
const WORD_OF_TOMORROW = 'a_word_of_tomorrow'

/**
 * Is the status one of a refusal: from 400 to 499, and neither 405 (which
 * says of itself all that a word could) nor 429 (which is waited out)?
 * @param {number} status
 * @returns {boolean}
 */
function isRefusal(status) {
  return status >= 400 && status <= 499 && status !== 405 && status !== 429
}

/**
 * The whole outcome of a refusal in the door's JSON form whose word this
 * version does not know: what the status gives by itself and, beside it, the
 * mark that a word was there.
 * @param {number} status
 */
function notKnown(status) {
  return { ...foreign(status), unknownWord: true }
}

/**
 * The rule of the mark `unknownWord`, read forwards: must the outcome of
 * this answer carry it? Only a refusal that came whole, as a JSON object
 * whose `ok` is false and whose `error` has the form of a word (a small
 * letter, then at most 63 small letters, digits and underscores) and is no
 * word of this file's table.
 * @param {number} status
 * @param {string} text The body as it was sent.
 * @param {boolean} truncated
 * @returns {boolean}
 */
function mustBeMarked(status, text, truncated) {
  if (truncated || !isRefusal(status)) return false
  /** @type {unknown} */
  let doc
  try {
    doc = JSON.parse(text)
  } catch {
    return false
  }
  if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return false
  const { ok, error } = /** @type {Record<string, unknown>} */ (doc)
  return ok === false && typeof error === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(error) && !WORD_ROWS.has(error)
}

/**
 * The outcome is what the status gives by itself: its code, its class and no
 * message id.
 * @param {{ code: string, cls: string, messageId: string }} outcome
 * @param {number} status
 * @param {string} label
 */
function assertCodedByStatus(outcome, status, label) {
  const row = ALONE.get(status)
  assert.ok(row !== undefined, `the table of this file has no row for status ${status}`)
  assert.equal(outcome.code, row.code, `${label}, with ${status}: the code`)
  assert.equal(outcome.cls, row.cls, `${label}, with ${status}: the class`)
  assert.equal(outcome.messageId, '', `${label}, with ${status}: the message id`)
}

/**
 * Whatever the answer was, the outcome holds a closed code, a class, a form
 * and a well-formed message id or none. Beside them it holds at most one
 * mark: `oddId`, only for a post that landed and was answered in JSON with an
 * id that is not one; or `unknownWord`, only for a refusal that the status
 * alone coded as `refused` or `unexpected`.
 * @param {{ code: string, cls: string, messageId: string, form: string, oddId?: boolean, unknownWord?: boolean }} outcome
 * @param {string} label
 */
function assertClosed(outcome, label) {
  if (Object.hasOwn(outcome, 'oddId')) {
    assert.deepEqual({ ...outcome }, ODD_ID, `${label}: an outcome with the mark of an id that is not one`)
  }
  if (Object.hasOwn(outcome, 'unknownWord')) {
    assert.ok(outcome.code === 'refused' || outcome.code === 'unexpected', `${label}: the mark of a word that is not known, beside the code ${outcome.code}`)
    assert.deepEqual(
      { ...outcome },
      { code: outcome.code, cls: 'final', messageId: '', form: 'other', unknownWord: true },
      `${label}: an outcome with the mark of a word that is not known`,
    )
  }
  assert.deepEqual(
    Object.keys(outcome)
      .filter((key) => key !== 'oddId' && key !== 'unknownWord')
      .sort(),
    ['cls', 'code', 'form', 'messageId'],
    `${label}: the keys of the outcome`,
  )
  assert.equal(typeof outcome.code, 'string', `${label}: the code is a text`)
  assert.ok(
    WORD_ROWS.has(outcome.code) || ACTION_CODES.includes(outcome.code) || /^platform_[0-9]{3}$/.test(outcome.code),
    `${label}: the code is not one of the closed ones`,
  )
  assert.ok(CLASSES.includes(outcome.cls), `${label}: the class`)
  assert.ok(FORMS.includes(outcome.form), `${label}: the form`)
  assert.equal(typeof outcome.messageId, 'string', `${label}: the message id is a text`)
  assert.match(outcome.messageId, /^(?:MSG-[0-9]+)?$/, `${label}: the message id`)
}

/**
 * The rules read backwards: from the outcome to what the answer must have
 * been.
 * @param {{ code: string, cls: string, messageId: string, form: string, oddId?: boolean, unknownWord?: boolean }} outcome
 * @param {number} status
 * @param {string} text The body as it was sent.
 * @param {boolean} truncated
 * @param {string} label
 */
function assertKeepsTheRules(outcome, status, text, truncated, label) {
  assertClosed(outcome, label)
  // The mark of a word that is not known: only where the rule of this file asks for it.
  if (Object.hasOwn(outcome, 'unknownWord')) {
    assert.ok(mustBeMarked(status, text, truncated), `${label}: the mark of a word that is not known, on an answer that is no refusal with such a word`)
  }
  const word = WORD_ROWS.get(outcome.code)
  if (word !== undefined) {
    // A word of the door: with its own status only, read from a body that came whole and holds it.
    assert.equal(status, word.status, `${label}: ${outcome.code} with status ${status}`)
    assert.equal(outcome.cls, word.cls, `${label}: the class of ${outcome.code}`)
    assert.notEqual(outcome.form, 'other', `${label}: the form of ${outcome.code}`)
    assert.equal(truncated, false, `${label}: ${outcome.code} read from a body that was cut`)
    assert.ok(text.includes(outcome.code), `${label}: ${outcome.code} is not in the body`)
  } else if (outcome.code === 'refused') {
    assert.ok([400, 404, 405].includes(status), `${label}: refused with status ${status}`)
    assert.equal(outcome.cls, 'final', `${label}: the class of refused`)
  } else if (outcome.code === 'redirect') {
    assert.ok(status >= 300 && status <= 399, `${label}: redirect with status ${status}`)
    assert.equal(outcome.cls, 'final', `${label}: the class of redirect`)
  } else if (outcome.code.startsWith('platform_')) {
    assert.equal(outcome.code, `platform_${status}`, `${label}: the status in the code`)
    assert.ok(status === 429 || (status >= 500 && status <= 599), `${label}: a platform code with status ${status}`)
    assert.equal(outcome.cls, status === 429 ? 'wait' : 'unknown', `${label}: the class of ${outcome.code}`)
  } else {
    assert.equal(outcome.code, 'unexpected', `${label}: a code that no answer has`)
    assert.ok(
      ![400, 404, 405, 429].includes(status) && !(status >= 300 && status <= 399) && !(status >= 500 && status <= 599),
      `${label}: unexpected with status ${status}`,
    )
    assert.equal(outcome.cls, 'final', `${label}: the class of unexpected`)
  }
  // Posted is ok, and ok is posted; only a post that landed has an id.
  assert.equal(outcome.cls === 'posted', outcome.code === 'ok', `${label}: posted and ok go together`)
  if (outcome.messageId !== '') {
    assert.equal(outcome.cls, 'posted', `${label}: an id without a post`)
    assert.equal(outcome.form, 'json', `${label}: an id from an answer that is not JSON`)
    assert.ok(text.includes(`"${outcome.messageId}"`), `${label}: the id is not in the body`)
  }
}

/**
 * The mark of a word that is not known stands on the outcome exactly where
 * the rule asks for it, and nowhere else.
 * @param {object} outcome
 * @param {number} status
 * @param {string} text The body as it was sent.
 * @param {boolean} truncated
 * @param {string} label
 */
function assertMarkedByTheRule(outcome, status, text, truncated, label) {
  assert.equal(Object.hasOwn(outcome, 'unknownWord'), mustBeMarked(status, text, truncated), `${label}: the mark of a word that is not known`)
}

/**
 * A source of draws with a fixed seed: the same cases at every run, on every
 * machine.
 * @param {number} seed
 * @returns {() => number} In [0, 1).
 */
function seeded(seed) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

// ---------------------------------------------------------------------------
// The module's own tables
// ---------------------------------------------------------------------------

describe('the tables of codes', () => {
  it("the door's words are these twenty-seven and no others", () => {
    assert.equal(DOOR_WORDS.length, 27, 'the table of this file')
    assert.equal(new Set(DOOR_WORDS.map(([word]) => word)).size, 27, 'the table of this file names a word twice')
    assert.deepEqual(Object.keys(WORDS).sort(), DOOR_WORDS.map(([word]) => word).sort())
  })

  it('nine of them are about the form that a button carries, each with 400 and final, beside the six about the buttons', () => {
    assert.equal(BUTTON_FORM_WORDS.length, 9)
    assert.equal(BUTTON_WORDS.length, 6)
    for (const word of [...BUTTON_FORM_WORDS, ...BUTTON_WORDS]) {
      assert.ok(Object.hasOwn(WORDS, word), `${word} is not in the table`)
      assert.deepEqual(WORDS[word], { status: 400, cls: 'final' }, word)
      assert.deepEqual(WORD_ROWS.get(word), { status: 400, cls: 'final' }, `${word}, in the table of this file`)
    }
    assert.equal(new Set([...BUTTON_FORM_WORDS, ...BUTTON_WORDS]).size, 15, 'a word stands in both lists')
  })

  for (const [word, status, cls] of DOOR_WORDS) {
    it(`${word} comes with ${status} and is ${cls}`, () => {
      assert.ok(Object.hasOwn(WORDS, word), `${word} is not in the table`)
      assert.deepEqual(WORDS[word], { status, cls })
    })
  }

  it("the action's own codes are the nine the result output names", () => {
    assert.deepEqual([...OWN_CODES].sort(), [...ACTION_CODES].sort())
  })

  it('no code stands in both tables, and none reads as a platform code', () => {
    for (const code of OWN_CODES) assert.ok(!Object.hasOwn(WORDS, code), code)
    for (const code of [...Object.keys(WORDS), ...OWN_CODES]) assert.doesNotMatch(code, /^platform_/, code)
  })

  it('every code is small letters, digits and underscores', () => {
    for (const code of [...Object.keys(WORDS), ...OWN_CODES]) assert.match(code, /^[a-z][a-z0-9_]*$/)
  })

  it('the tables cannot be changed', () => {
    assert.ok(Object.isFrozen(WORDS), 'the words')
    assert.ok(Object.isFrozen(OWN_CODES), "the action's own codes")
    assert.throws(() => {
      /** @type {any} */ (WORDS)['posted_anyway'] = { status: 200, cls: 'posted' }
    }, TypeError)
    assert.throws(() => {
      /** @type {any} */ (OWN_CODES).push('one_more')
    }, TypeError)
  })
})

// ---------------------------------------------------------------------------
// A status by itself
// ---------------------------------------------------------------------------

describe('a status by itself', () => {
  for (const [status, code, cls] of STATUS_ROWS) {
    it(`${status} is ${code}, ${cls}`, () => {
      assertOutcome(byStatus(status), { code, cls, messageId: '', form: 'other' }, String(status))
    })
  }

  it('every status from 500 to 599 is platform_<status>, delivery unknown', () => {
    for (let status = 500; status <= 599; status += 1) {
      assertOutcome(byStatus(status), { code: `platform_${status}`, cls: 'unknown', messageId: '', form: 'other' }, String(status))
    }
  })

  it('every status from 300 to 399 is a redirect, final', () => {
    for (let status = 300; status <= 399; status += 1) {
      assertOutcome(byStatus(status), { code: 'redirect', cls: 'final', messageId: '', form: 'other' }, String(status))
    }
  })

  it('every other status from 100 to 999, but for 400, 404, 405 and 429, is unexpected, final', () => {
    for (let status = 100; status <= 999; status += 1) {
      if ((status >= 300 && status <= 399) || (status >= 500 && status <= 599)) continue
      if ([400, 404, 405, 429].includes(status)) continue
      assertOutcome(byStatus(status), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, String(status))
    }
  })

  it('a number that is no status is unexpected, final', () => {
    for (const status of [0, 1, 99, 1000, 5000, -1, -503, Number.NaN]) {
      assertOutcome(byStatus(status), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, String(status))
    }
  })

  it('only 429 waits, only a 5xx is delivery unknown, and no status is posted', () => {
    for (let status = 100; status <= 999; status += 1) {
      const { cls } = byStatus(status)
      assert.equal(cls === 'wait', status === 429, `${status}: wait`)
      assert.equal(cls === 'unknown', status >= 500 && status <= 599, `${status}: unknown`)
      assert.notEqual(cls, 'posted', `${status}: posted`)
    }
  })
})

// ---------------------------------------------------------------------------
// The door's answer as JSON
// ---------------------------------------------------------------------------

/**
 * Ids that are not `MSG-` and digits: a name for the test, and the value of `id`.
 * @type {ReadonlyArray<readonly [string, unknown]>}
 */
const BAD_IDS = [
  ['without its prefix', '000312'],
  ['with its prefix in small letters', 'msg-000312'],
  ['with no digits', 'MSG-'],
  ['with a letter among its digits', 'MSG-12a4'],
  ['with a blank before it', ' MSG-000312'],
  ['with a blank after it', 'MSG-000312 '],
  ['with a line break after it', 'MSG-000312\n'],
  ['with a second line that reads as a command', 'MSG-000312\n::error::x'],
  ['with a command of the colon form before it', '::set-output name=message-id::MSG-000312'],
  ['with a command of the hash form before it', '##[set-output name=message-id]MSG-000312'],
  ['with a sign', 'MSG--1'],
  ['with a fraction', 'MSG-1.5'],
  ['with another prefix', 'CH-000012'],
  ['that is two ids', 'MSG-000312,MSG-000313'],
  ['with digits of another script', `MSG-${String.fromCharCode(0x0661, 0x0662, 0x0663)}`],
  ['that is an empty text', ''],
  ['that is a number', 123],
  ['that is true', true],
  ['that is null', null],
  ['that is a list', ['MSG-000312']],
  ['that is an object', { id: 'MSG-000312' }],
]

/**
 * Texts that are nearly a word and are not it.
 * @param {string} word
 * @returns {string[]}
 */
function nearly(word) {
  return [
    word.toUpperCase(),
    `${word.slice(0, 1).toUpperCase()}${word.slice(1)}`,
    word.replace(/_/g, ' '),
    word.replace(/_/g, '-'),
    word.slice(0, -1),
    `${word}s`,
    `${word}.`,
    `"${word}"`,
    `${word} ${word}`,
  ].filter((text) => text !== word)
}

/** Names every object has. None is a word of the door. */
const INHERITED_NAMES = ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf']

describe("the door's answer as JSON", () => {
  describe('a refusal, each word with its own status', () => {
    for (const [word, status, cls] of REFUSALS) {
      it(`${status} ${word} is ${word}, ${cls}`, () => {
        assertOutcome(read(status, refusal(word)), { code: word, cls, messageId: '', form: 'json' }, word)
      })
    }
  })

  describe("the nine words about a button's form", () => {
    /** What may stand beside the word. The action reads none of it. */
    const DETAILS = ['a line about the form: 4100 of 4200', ['a line about the form', 4100, 4200], { line: 'about the form', of: 4100, in: 4200 }]

    for (const word of BUTTON_FORM_WORDS) {
      it(`400 ${word}, with the answer written out, is ${word}, final`, () => {
        assertOutcome(read(400, `{"ok":false,"error":"${word}"}`), { code: word, cls: 'final', messageId: '', form: 'json' }, word)
      })

      it(`400 ${word} with a detail beside it is ${word}, and nothing of the detail is in the outcome`, () => {
        assertOutcome(
          read(400, `{"ok":false,"error":"${word}","detail":"a line about the form: 4100 of 4200"}`),
          { code: word, cls: 'final', messageId: '', form: 'json' },
          'written out',
        )
        for (const detail of DETAILS) {
          const outcome = read(400, refusal(word, { detail }))
          assertOutcome(outcome, { code: word, cls: 'final', messageId: '', form: 'json' }, `the detail ${JSON.stringify(detail)}`)
          assert.doesNotMatch(JSON.stringify(outcome), /detail|about|4100|4200/, `the detail ${JSON.stringify(detail)}`)
        }
      })

      it(`${word} under another status than 400: the status alone decides, and nothing says that a word was not known`, () => {
        for (const status of OTHER_STATUSES) {
          if (status === 400) continue
          assertOutcome(read(status, refusal(word)), foreign(status), `with ${status}`)
          for (const detail of DETAILS) assertOutcome(read(status, refusal(word, { detail })), foreign(status), `with ${status} and a detail`)
        }
      })
    }

    it('with every status from 100 to 999, each comes back with 400 and with no other', () => {
      for (const word of BUTTON_FORM_WORDS) {
        for (let status = 100; status <= 999; status += 1) {
          const outcome = read(status, refusal(word, { detail: 'a line about the form' }))
          assert.equal(outcome.code === word, status === 400, `${word} with ${status}`)
          assert.equal(Object.hasOwn(outcome, 'unknownWord'), false, `${word} with ${status}: the mark of a word that is not known`)
        }
      }
    })
  })

  describe('a post that landed', () => {
    it('200 and ok true with an id: posted, and the id is the message id', () => {
      assertOutcome(read(200, '{"ok":true,"id":"MSG-000312"}'), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'with an id')
    })

    it('200 and ok true without an id: posted, with no message id', () => {
      assertOutcome(read(200, '{"ok":true}'), { code: 'ok', cls: 'posted', messageId: '', form: 'json' }, 'without an id')
    })

    it('200 and ok true with more keys beside the id: posted, with the id', () => {
      const text = '{"ok":true,"id":"MSG-000312","more":true,"count":2,"list":[1,2],"nested":{"ok":false}}'
      assertOutcome(read(200, text), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'more keys')
    })

    it('200 and ok true beside a word: ok true decides', () => {
      assertOutcome(
        read(200, '{"ok":true,"id":"MSG-000312","error":"no_service"}'),
        { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' },
        'ok true and a word',
      )
    })

    it('the same answer laid out over lines reads the same', () => {
      const text = JSON.stringify({ ok: true, id: 'MSG-000312' }, null, 2)
      assert.ok(text.includes('\n'), 'the layout has line breaks')
      assertOutcome(read(200, text), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'over lines')
    })

    it('text outside ASCII elsewhere in the answer does no harm', () => {
      const text = JSON.stringify({ ok: true, id: 'MSG-000312', note: String.fromCodePoint(0xe9, 0x4e16, 0x1f600) })
      assertOutcome(read(200, text), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'outside ASCII')
    })

    it('the answer to a repeat of a post that landed reads as the first did', () => {
      const first = read(200, '{"ok":true,"id":"MSG-000312"}')
      const repeat = read(200, '{"ok":true,"id":"MSG-000312"}')
      assert.deepEqual(repeat, first)
      assert.equal(repeat.cls, 'posted')
    })

    it('the four answers of a post that landed are told apart', () => {
      const withId = read(200, '{"ok":true,"id":"MSG-000312"}')
      const withoutId = read(200, '{"ok":true}')
      const withAnotherId = read(200, '{"ok":true,"id":"M-123"}')
      const plain = read(200, 'ok')
      assert.deepEqual([withId.cls, withId.messageId, withId.form, withId.oddId], ['posted', 'MSG-000312', 'json', undefined])
      assert.deepEqual([withoutId.cls, withoutId.messageId, withoutId.form, withoutId.oddId], ['posted', '', 'json', undefined])
      assert.deepEqual([withAnotherId.cls, withAnotherId.messageId, withAnotherId.form, withAnotherId.oddId], ['posted', '', 'json', true])
      assert.deepEqual([plain.cls, plain.messageId, plain.form, plain.oddId], ['posted', '', 'plain', undefined])
    })
  })

  describe('the id of the posted message', () => {
    for (const id of ['MSG-1', 'MSG-42', 'MSG-000312', 'MSG-000000', 'MSG-1234567890', `MSG-${'7'.repeat(36)}`]) {
      it(`${id} is given as it stands`, () => {
        assertOutcome(read(200, JSON.stringify({ ok: true, id })), { code: 'ok', cls: 'posted', messageId: id, form: 'json' }, id)
      })
    }

    for (const [name, id] of BAD_IDS) {
      it(`an id ${name} is dropped and marked, and the post still counts`, () => {
        assertOutcome(read(200, JSON.stringify({ ok: true, id })), { ...ODD_ID }, name)
      })
    }

    it('an id longer than the thread input takes is dropped or given whole, never cut', () => {
      for (const digits of [37, 40, 41, 100, 1000]) {
        const id = `MSG-${'9'.repeat(digits)}`
        const outcome = read(200, JSON.stringify({ ok: true, id }))
        assert.equal(outcome.code, 'ok', `${digits} digits: the code`)
        assert.equal(outcome.cls, 'posted', `${digits} digits: the class`)
        assert.ok(outcome.messageId === '' || outcome.messageId === id, `${digits} digits: a part of the id was given`)
      }
    })

    it('an id on a refusal is not taken', () => {
      for (const [word, status] of REFUSALS) {
        const outcome = read(status, refusal(word, { id: 'MSG-000312' }))
        assert.equal(outcome.code, word)
        assert.equal(outcome.messageId, '', word)
      }
    })
  })

  describe('ok true with a status other than 200 is not a post', () => {
    for (const status of OTHER_STATUSES.filter((s) => s !== 200)) {
      it(`${status} and ok true: the status alone decides, and no id is given`, () => {
        assertCodedByStatus(read(status, '{"ok":true,"id":"MSG-000312"}'), status, 'ok true with an id')
        assertCodedByStatus(read(status, '{"ok":true}'), status, 'ok true without an id')
      })
    }

    it('no status but 200 makes ok true a post', () => {
      for (let status = 100; status <= 999; status += 1) {
        if (status === 200) continue
        const outcome = read(status, '{"ok":true,"id":"MSG-000312"}')
        assert.notEqual(outcome.cls, 'posted', String(status))
        assert.notEqual(outcome.code, 'ok', String(status))
        assert.equal(outcome.messageId, '', String(status))
      }
    })
  })

  describe('ok false', () => {
    it('without a word, the status alone decides', () => {
      for (const status of OTHER_STATUSES) assertCodedByStatus(read(status, '{"ok":false}'), status, 'ok false')
    })

    it('with a word that is no text, the status alone decides', () => {
      for (const word of [null, true, false, 404, 0, ['no_service'], { word: 'no_service' }, {}]) {
        for (const status of OTHER_STATUSES) {
          assertCodedByStatus(read(status, refusal(word)), status, `the word ${JSON.stringify(word)}`)
        }
      }
    })

    it('with the word ok and 200, nothing was posted', () => {
      const outcome = read(200, refusal('ok'))
      assertCodedByStatus(outcome, 200, 'ok false with the word ok')
      assert.notEqual(outcome.cls, 'posted')
    })

    it('with the word ok and any other status, the status alone decides', () => {
      for (const status of OTHER_STATUSES) assertCodedByStatus(read(status, refusal('ok')), status, 'ok false with the word ok')
    })

    it('with an id and 200, nothing was posted and no id is given', () => {
      assertCodedByStatus(read(200, '{"ok":false,"id":"MSG-000312"}'), 200, 'ok false with an id')
    })

    it('with a known word, what else the object holds is not read', () => {
      const text = refusal('not_trusted', { lines: 'first fact: 4100\nsecond fact: 4200', more: [1, 2, 3] })
      const outcome = read(403, text)
      assertOutcome(outcome, { code: 'not_trusted', cls: 'final', messageId: '', form: 'json' }, 'not_trusted with more')
      assert.doesNotMatch(JSON.stringify(outcome), /fact|4100|4200/)
    })
  })

  describe('an ok that is no boolean is not the door\'s answer', () => {
    for (const value of ['true', 'false', 'ok', 1, 0, null, [], [true], {}]) {
      it(`ok as ${JSON.stringify(value)}: the status alone decides`, () => {
        const text = JSON.stringify({ ok: value, id: 'MSG-000312', error: 'no_service' })
        assertOutcome(read(200, text), foreign(200), 'with 200')
        assertOutcome(read(404, text), foreign(404), 'with 404')
        assertOutcome(read(503, text), foreign(503), 'with 503')
      })
    }

    it('an object without ok: the status alone decides, whatever word it holds', () => {
      assertOutcome(read(200, '{}'), foreign(200), 'an empty object')
      assertOutcome(read(200, '{"id":"MSG-000312"}'), foreign(200), 'an id alone')
      assertOutcome(read(404, '{"error":"no_service"}'), foreign(404), 'a word alone, 404')
      assertOutcome(read(403, '{"error":"not_trusted"}'), foreign(403), 'a word alone, 403')
      assertOutcome(read(429, '{"error":"rate_limited"}'), foreign(429), 'a word alone, 429')
      assertOutcome(read(503, '{"error":"try_again_later"}'), foreign(503), 'a word alone, 503')
    })

    it('ok under another name is not ok', () => {
      for (const text of ['{"OK":true,"id":"MSG-000312"}', '{"Ok":true}', '{" ok":true}', '{"okay":true}', '{"answer":{"ok":true,"id":"MSG-000312"}}']) {
        assertOutcome(read(200, text), foreign(200), 'with 200')
      }
    })

    it('an ok that the object only inherits is not ok', () => {
      assertOutcome(read(200, '{"__proto__":{"ok":true,"id":"MSG-000312"}}'), foreign(200), 'with 200')
      assertOutcome(read(404, '{"__proto__":{"ok":false,"error":"no_service"}}'), foreign(404), 'with 404')
    })
  })

  describe('a known word with another status is coded by the status alone', () => {
    for (const [word, own] of REFUSALS) {
      it(`${word} without its ${own}`, () => {
        for (const status of OTHER_STATUSES) {
          if (status === own) continue
          assertCodedByStatus(read(status, refusal(word)), status, word)
        }
      })
    }

    it('rate_limited with 503 is delivery unknown, not a wait', () => {
      const outcome = read(503, refusal('rate_limited'))
      assert.equal(outcome.code, 'platform_503')
      assert.equal(outcome.cls, 'unknown')
    })

    it('try_again_later with 429 waits as any 429 does, under the code of the status', () => {
      const outcome = read(429, refusal('try_again_later'))
      assert.equal(outcome.code, 'platform_429')
      assert.equal(outcome.cls, 'wait')
    })

    it('try_again_later with another 5xx is delivery unknown', () => {
      for (const status of [500, 502, 504]) {
        const outcome = read(status, refusal('try_again_later'))
        assert.equal(outcome.code, `platform_${status}`)
        assert.equal(outcome.cls, 'unknown')
      }
    })

    it('no word with 200 is a post', () => {
      for (const [word] of REFUSALS) {
        const outcome = read(200, refusal(word))
        assert.equal(outcome.code, 'unexpected', word)
        assert.equal(outcome.cls, 'final', word)
      }
    })

    it('a word comes back with its own status and with no other from 100 to 599', () => {
      for (const [word, own] of REFUSALS) {
        for (let status = 100; status <= 599; status += 1) {
          const outcome = read(status, refusal(word))
          assert.equal(outcome.code === word, status === own, `${word} with ${status}`)
          assertKeepsTheRules(outcome, status, refusal(word), false, `${word} with ${status}`)
        }
      }
    })
  })

  describe('a word this version does not know is coded by the status alone', () => {
    it('of the statuses an answer is tried with, seven are those of a refusal', () => {
      assert.deepEqual(OTHER_STATUSES.filter(isRefusal), [400, 401, 403, 404, 409, 410, 413])
    })

    for (const word of [WORD_OF_TOMORROW, 'quota_exceeded', 'posted', 'error', 'refused', 'unexpected', 'timeout', 'platform_503']) {
      it(`the word ${JSON.stringify(word)}: the code of the status and, under the status of a refusal, the mark that a word was there`, () => {
        for (const status of OTHER_STATUSES) {
          assertCodedByStatus(read(status, refusal(word)), status, 'an unknown word')
          assertOutcome(read(status, refusal(word)), isRefusal(status) ? notKnown(status) : foreign(status), `with ${status}`)
        }
      })
    }

    it('the empty text is no word: the code of the status, and no mark', () => {
      for (const status of OTHER_STATUSES) assertOutcome(read(status, refusal('')), foreign(status), `with ${status}`)
    })

    it('with 400, 404 and 405 it is refused; with 429 it waits; with a 5xx delivery is unknown', () => {
      const text = refusal(WORD_OF_TOMORROW)
      for (const status of [400, 404, 405]) assert.deepEqual([read(status, text).code, read(status, text).cls], ['refused', 'final'])
      assert.deepEqual([read(429, text).code, read(429, text).cls], ['platform_429', 'wait'])
      assert.deepEqual([read(503, text).code, read(503, text).cls], ['platform_503', 'unknown'])
      assert.deepEqual([read(403, text).code, read(403, text).cls], ['unexpected', 'final'])
    })
  })

  describe('a refusal with a word this version does not know carries a mark, and nothing else does', () => {
    /**
     * The statuses of a refusal that are tried one by one, each with the code
     * it gives by itself.
     * @type {ReadonlyArray<readonly [number, string]>}
     */
    const MARKED = [
      [400, 'refused'],
      [404, 'refused'],
      [401, 'unexpected'],
      [403, 'unexpected'],
      [410, 'unexpected'],
      [422, 'unexpected'],
      [499, 'unexpected'],
    ]

    for (const [status, code] of MARKED) {
      it(`${status}: ${code}, final, and the mark`, () => {
        assertOutcome(read(status, '{"ok":false,"error":"a_word_of_tomorrow"}'), { code, cls: 'final', messageId: '', form: 'other', unknownWord: true }, `with ${status}`)
      })
    }

    for (const status of [405, 429, 399, 500, 503, 200, 300, 301, 302, 307, 308]) {
      it(`${status}: what the status gives by itself, and no mark`, () => {
        assertOutcome(read(status, '{"ok":false,"error":"a_word_of_tomorrow"}'), foreign(status), `with ${status}`)
      })
    }

    it('every status from 400 to 499 but 405 and 429 carries the mark, and no other status from 100 to 999 does', () => {
      let marked = 0
      for (let status = 100; status <= 999; status += 1) {
        const outcome = read(status, refusal(WORD_OF_TOMORROW))
        const withoutWord = read(status, '{"ok":false}')
        if (status >= 400 && status <= 499 && status !== 405 && status !== 429) {
          const code = status === 400 || status === 404 ? 'refused' : 'unexpected'
          assert.deepEqual(outcome, { code, cls: 'final', messageId: '', form: 'other', unknownWord: true }, String(status))
          assert.deepEqual(outcome, { ...withoutWord, unknownWord: true }, `${status}: beside the mark, what the status gives by itself`)
          marked += 1
        } else {
          assert.equal(Object.hasOwn(outcome, 'unknownWord'), false, String(status))
          assert.deepEqual(outcome, withoutWord, `${status}: what the status gives by itself`)
        }
      }
      assert.equal(marked, 98)
    })

    it('the mark is the boolean true, one key beside the four of every outcome', () => {
      const outcome = read(400, refusal(WORD_OF_TOMORROW))
      assert.deepEqual(Object.keys(outcome).sort(), ['cls', 'code', 'form', 'messageId', 'unknownWord'])
      assert.equal(outcome.unknownWord, true)
    })

    it('the word itself is in no member of the outcome', () => {
      for (const word of [WORD_OF_TOMORROW, 'quota_exceeded', 'z9_z9_z9', 'q'.repeat(64)]) {
        for (const [status] of MARKED) {
          const outcome = read(status, refusal(word, { detail: `more about ${word}` }))
          assert.equal(outcome.unknownWord, true, `${word} with ${status}: the mark`)
          for (const [key, value] of Object.entries(outcome)) {
            assert.ok(!key.includes(word) && !String(value).includes(word), `${word} with ${status}: the word is in the member ${key}`)
          }
          assert.ok(!JSON.stringify(outcome).includes(word), `${word} with ${status}: the word is in the outcome`)
        }
      }
    })

    it('what stands beside the word is not read: a detail, an id or more keys change nothing', () => {
      for (const more of [{ detail: 'a line about the reason: 4100' }, { detail: ['a line', 4100] }, { id: 'MSG-000312' }, { more: [1, 2, 3], nested: { ok: true, error: 'no_service' } }]) {
        for (const [status, code] of MARKED) {
          const outcome = read(status, refusal(WORD_OF_TOMORROW, more))
          assertOutcome(outcome, { code, cls: 'final', messageId: '', form: 'other', unknownWord: true }, `with ${status} and ${JSON.stringify(more)}`)
        }
      }
    })

    it('laid out over lines, or with blanks and line breaks around it, the refusal reads the same', () => {
      const laidOut = JSON.stringify({ ok: false, error: WORD_OF_TOMORROW }, null, 2)
      assert.ok(laidOut.includes('\n'), 'the layout has line breaks')
      for (const text of [laidOut, `  ${refusal(WORD_OF_TOMORROW)}`, `\n${refusal(WORD_OF_TOMORROW)}\n`, `\r\n\t${refusal(WORD_OF_TOMORROW)} \r\n`]) {
        assertOutcome(read(404, text), { code: 'refused', cls: 'final', messageId: '', form: 'other', unknownWord: true }, JSON.stringify(text))
      }
    })

    describe('what has the form of a word', () => {
      /** @type {ReadonlyArray<readonly [string, string]>} */
      const WORDS_BY_FORM = [
        ['one small letter', 'q'],
        ['small letters alone', 'tomorrow'],
        ['small letters, digits and underscores', 'a1_b2__c3_'],
        ['64 small letters', 'w'.repeat(64)],
        ['a small letter and 63 digits and underscores', `w${'9_'.repeat(31)}9`],
        ['a code of the action that is no word of the door (refused)', 'refused'],
        ['a code of the action that is no word of the door (invalid_input)', 'invalid_input'],
        ['the form of a platform code', 'platform_503'],
        ['a name every object has, in small letters', 'constructor'],
      ]

      it('the longest two of them have 64 characters', () => {
        assert.deepEqual(
          WORDS_BY_FORM.map(([, word]) => word.length).filter((length) => length >= 64),
          [64, 64],
        )
      })

      for (const [name, word] of WORDS_BY_FORM) {
        it(`${name}: a word that is not known, with the mark`, () => {
          for (const [status, code] of MARKED) {
            assertOutcome(read(status, refusal(word)), { code, cls: 'final', messageId: '', form: 'other', unknownWord: true }, `with ${status}`)
          }
        })
      }
    })

    describe('what has not the form of a word carries no mark', () => {
      /** @type {ReadonlyArray<readonly [string, string]>} */
      const NO_WORDS = [
        ['with a capital letter at its start', 'A_word_of_tomorrow'],
        ['with a capital letter inside', 'a_Word_of_tomorrow'],
        ['in capital letters', 'A_WORD_OF_TOMORROW'],
        ['with a blank inside', 'a word of tomorrow'],
        ['with a blank before it', ' a_word_of_tomorrow'],
        ['with a blank after it', 'a_word_of_tomorrow '],
        ['with a hyphen', 'a-word-of-tomorrow'],
        ['that begins with a digit', '1_word_of_tomorrow'],
        ['that begins with an underscore', '_word_of_tomorrow'],
        ['that is the empty text', ''],
        ['of 65 characters', 'w'.repeat(65)],
        ['of 1 000 characters', 'w'.repeat(1000)],
        ['with a line break after it', 'a_word_of_tomorrow\n'],
        ['with a line break before it', '\na_word_of_tomorrow'],
        ['with a second line', 'a_word_of_tomorrow\nmore'],
        ['with a dot', 'a.word'],
        ['with a colon', 'a_word:of_tomorrow'],
        ['with a letter outside ASCII', `caf${String.fromCodePoint(0xe9)}`],
        ['with a digit of another script', `a${String.fromCodePoint(0x0661)}`],
        ['that reads as a command to the runner', '::error::x'],
      ]

      for (const [name, word] of NO_WORDS) {
        it(`an error ${name}`, () => {
          for (const [status] of MARKED) assertOutcome(read(status, refusal(word)), foreign(status), `with ${status}`)
        })
      }

      it('an error that is no text', () => {
        for (const word of [null, true, false, 404, 0, [WORD_OF_TOMORROW], { word: WORD_OF_TOMORROW }, {}]) {
          for (const [status] of MARKED) assertOutcome(read(status, refusal(word)), foreign(status), `${JSON.stringify(word)} with ${status}`)
        }
      })

      it('no error at all, or one under another name', () => {
        const texts = [
          '{"ok":false}',
          '{"ok":false,"Error":"a_word_of_tomorrow"}',
          '{"ok":false,"errors":["a_word_of_tomorrow"]}',
          '{"ok":false,"reason":"a_word_of_tomorrow"}',
          '{"ok":false,"detail":"a_word_of_tomorrow"}',
          '{"ok":false,"answer":{"error":"a_word_of_tomorrow"}}',
        ]
        for (const text of texts) {
          for (const [status] of MARKED) assertOutcome(read(status, text), foreign(status), `${text} with ${status}`)
        }
      })
    })

    it('a word the action knows carries no mark under a status that is not its own', () => {
      for (const [word, own] of REFUSALS) {
        for (let status = 400; status <= 499; status += 1) {
          if (status === own) continue
          const outcome = read(status, refusal(word))
          assert.equal(Object.hasOwn(outcome, 'unknownWord'), false, `${word} with ${status}`)
          assert.deepEqual(outcome, read(status, '{"ok":false}'), `${word} with ${status}: what the status gives by itself`)
        }
        for (const status of OTHER_STATUSES) {
          if (status !== own) assertOutcome(read(status, refusal(word)), foreign(status), `${word} with ${status}`)
        }
      }
    })

    it('the word ok carries no mark and is no post, under any status', () => {
      for (let status = 100; status <= 999; status += 1) {
        const outcome = read(status, refusal('ok'))
        assert.equal(Object.hasOwn(outcome, 'unknownWord'), false, String(status))
        assert.deepEqual(outcome, read(status, '{"ok":false}'), `${status}: what the status gives by itself`)
      }
      for (const status of OTHER_STATUSES) assertOutcome(read(status, refusal('ok')), foreign(status), `with ${status}`)
    })

    it('without ok, or with an ok that is true or no boolean, there is no mark', () => {
      const texts = [
        '{"error":"a_word_of_tomorrow"}',
        '{"ok":true,"error":"a_word_of_tomorrow"}',
        '{"ok":"false","error":"a_word_of_tomorrow"}',
        '{"ok":0,"error":"a_word_of_tomorrow"}',
        '{"ok":null,"error":"a_word_of_tomorrow"}',
        '{"OK":false,"error":"a_word_of_tomorrow"}',
        '{"answer":{"ok":false,"error":"a_word_of_tomorrow"}}',
      ]
      for (const text of texts) {
        for (const [status] of MARKED) assertOutcome(read(status, text), foreign(status), `${text} with ${status}`)
      }
      assertOutcome(read(200, '{"ok":true,"error":"a_word_of_tomorrow"}'), { code: 'ok', cls: 'posted', messageId: '', form: 'json' }, 'ok true with 200')
    })

    it('in the plain form there is no mark: the word alone, with lines of its own, or as a JSON text or a list', () => {
      const texts = [
        'a_word_of_tomorrow',
        'a_word_of_tomorrow\n',
        'a_word_of_tomorrow\na line of its own',
        'a_word_of_tomorrow\r\na line of its own\r\nand another',
        '"a_word_of_tomorrow"',
        '[{"ok":false,"error":"a_word_of_tomorrow"}]',
      ]
      for (const text of texts) {
        for (const [status] of MARKED) assertOutcome(read(status, text), foreign(status), `${JSON.stringify(text)} with ${status}`)
      }
    })

    it('a refusal that was cut carries no mark', () => {
      for (const [status] of MARKED) {
        assertOutcome(classify(status, bytes(refusal(WORD_OF_TOMORROW)), true), foreign(status), `with ${status}`)
      }
    })

    it('a refusal that is not UTF-8, or that stands behind a byte-order mark, carries no mark', () => {
      const latin1 = Buffer.from(`{"ok":false,"error":"a_word_of_tomorrow","note":"caf${String.fromCharCode(0xe9)}"}`, 'latin1')
      const behindMark = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(refusal(WORD_OF_TOMORROW), 'utf8')])
      const utf16 = Buffer.from(refusal(WORD_OF_TOMORROW), 'utf16le')
      for (const [status] of MARKED) {
        assertOutcome(classify(status, latin1, false), foreign(status), `Latin-1, with ${status}`)
        assertOutcome(classify(status, behindMark, false), foreign(status), `behind a byte-order mark, with ${status}`)
        assertOutcome(classify(status, utf16, false), foreign(status), `UTF-16, with ${status}`)
      }
    })
  })

  describe('a text that is nearly a word is not the word', () => {
    for (const [word, status] of REFUSALS) {
      it(`nearly ${word}, with ${status}`, () => {
        for (const text of [...nearly(word), ` ${word}`, `${word} `, `${word}\n`, `\n${word}`, `${word}\nmore`]) {
          assertCodedByStatus(read(status, refusal(text)), status, `a text that is nearly ${word}`)
        }
      })
    }
  })

  it('a name every object has is not a word', () => {
    for (const name of INHERITED_NAMES) {
      for (const status of OTHER_STATUSES) assertCodedByStatus(read(status, refusal(name)), status, name)
    }
  })
})

// ---------------------------------------------------------------------------
// JSON that is not the door's
// ---------------------------------------------------------------------------

const NO_OBJECT = [
  ['an empty list', '[]'],
  ["a list that holds the door's answer", '[{"ok":true,"id":"MSG-000312"}]'],
  ['a list of words', '["ok"]'],
  ['the word ok as a JSON text', '"ok"'],
  ['a known word as a JSON text', '"no_service"'],
  ['true', 'true'],
  ['false', 'false'],
  ['null', 'null'],
  ['a number', '200'],
  ['zero', '0'],
]

const BROKEN = [
  ['cut before its end', '{"ok":true,"id":"MSG-000312"'],
  ['cut inside the id', '{"ok":true,"id":"MSG-0001'],
  ['cut after ok', '{"ok":true'],
  ['with a comma too many', '{"ok":true,}'],
  ['with a key that has no quotes', '{ok:true}'],
  ['with single quotes', "{'ok':true}"],
  ['with a brace too many', '{"ok":true}}'],
  ['that is two documents', '{"ok":true}{"ok":true}'],
  ['with words after the document', '{"ok":true} and more'],
  ['with True written with a capital', '{"ok":True}'],
  ['with a line break inside the id', '{"ok":true,"id":"MSG-0001\n23"}'],
  ['with a comment', '{"ok":true /* posted */}'],
  ['that is one brace', '{'],
  ['that is a brace and a known word', '{no_service'],
  ['that is a brace and ok', '{ok'],
]

describe('JSON that is not the door\'s answer', () => {
  describe('JSON that is no object', () => {
    for (const [name, text] of NO_OBJECT) {
      it(`${name}: the status alone decides`, () => {
        for (const status of [200, 400, 403, 404, 429, 503]) assertOutcome(read(status, text), foreign(status), `with ${status}`)
      })
    }
  })

  describe('a body that does not parse', () => {
    for (const [name, text] of BROKEN) {
      it(`a document ${name}: the status alone decides`, () => {
        for (const status of [200, 400, 403, 404, 429, 503]) assertOutcome(read(status, text), foreign(status), `with ${status}`)
      })
    }

    it('nesting as deep as 4 KB allows is read without a failure', () => {
      const depth = 682
      const objects = `${'{"a":'.repeat(depth)}1${'}'.repeat(depth)}`
      assert.ok(objects.length > 4000 && objects.length <= 4096, 'the objects fill 4 KB')
      assertOutcome(read(200, objects), foreign(200), 'objects, with 200')
      const lists = `{"ok":${'['.repeat(2000)}${']'.repeat(2000)}}`
      assert.ok(lists.length > 4000 && lists.length <= 4096, 'the lists fill 4 KB')
      assertOutcome(read(200, lists), foreign(200), 'lists, with 200')
    })

    it("the door's answer in UTF-16, with no byte-order mark, is not read", () => {
      const body = Buffer.from('{"ok":true,"id":"MSG-000312"}', 'utf16le')
      assertOutcome(classify(200, body, false), foreign(200), 'with 200')
    })
  })

  it('a 503 with a JSON body of the platform is delivery unknown', () => {
    const text = '{"code":"unavailable","message":"the service is restarting"}'
    assertOutcome(read(503, text), { code: 'platform_503', cls: 'unknown', messageId: '', form: 'other' }, 'with 503')
  })

  it('a 503 that holds the word but not the boolean ok is delivery unknown too', () => {
    assertOutcome(read(503, '{"error":"try_again_later"}'), { code: 'platform_503', cls: 'unknown', messageId: '', form: 'other' }, 'with 503')
  })

  it('a 400, 404 or 405 with a JSON body that has an error and no ok is refused', () => {
    const text = '{"error":"a sentence the action does not read"}'
    for (const status of [400, 404, 405]) {
      assertOutcome(read(status, text), { code: 'refused', cls: 'final', messageId: '', form: 'other' }, `with ${status}`)
    }
  })
})

// ---------------------------------------------------------------------------
// The door's answer as plain text
// ---------------------------------------------------------------------------

/** Lines of the kind that come with a word. The action reads none of them. */
const FACTS = ['first fact: 4100', 'second fact: 4200', 'third fact: a/b.yml', 'fourth fact: push', 'fifth fact: ']

describe("the door's answer as plain text", () => {
  describe('each word with its own status', () => {
    for (const [word, status, cls] of DOOR_WORDS) {
      it(`${status} ${word} is ${word}, ${cls}`, () => {
        assertOutcome(read(status, word), { code: word, cls, messageId: '', form: 'plain' }, word)
      })
    }
  })

  describe('not_trusted and its lines', () => {
    it('with the lines that come with it, it is not_trusted', () => {
      const text = ['not_trusted', ...FACTS].join('\n')
      assertOutcome(read(403, text), { code: 'not_trusted', cls: 'final', messageId: '', form: 'plain' }, 'with five lines')
    })

    it('with one line after it, it is not_trusted', () => {
      assertOutcome(read(403, 'not_trusted\nfirst fact: 4100'), { code: 'not_trusted', cls: 'final', messageId: '', form: 'plain' }, 'with one line')
    })

    it('the lines are in no part of the outcome', () => {
      const outcome = read(403, ['not_trusted', ...FACTS].join('\n'))
      assert.deepEqual(Object.keys(outcome).sort(), ['cls', 'code', 'form', 'messageId'])
      assert.doesNotMatch(JSON.stringify(outcome), /fact|4100|4200|push|yml/)
    })

    it('with its lines and another status, the status alone decides', () => {
      const text = ['not_trusted', ...FACTS].join('\n')
      for (const status of OTHER_STATUSES) {
        if (status === 403) continue
        assertCodedByStatus(read(status, text), status, 'not_trusted and its lines')
      }
    })

    it('with more on its own line, it is not the word', () => {
      assertCodedByStatus(read(403, 'not_trusted first fact: 4100'), 403, 'more on the first line')
      assertCodedByStatus(read(403, 'not_trusted: first fact'), 403, 'a colon on the first line')
      assertCodedByStatus(read(403, `first fact: 4100\nnot_trusted`), 403, 'the word on the second line')
    })
  })

  describe('the word that comes with lines of its own', () => {
    it('it is not_trusted', () => {
      assert.deepEqual(WORDS_WITH_LINES, ['not_trusted'])
      for (const word of WORDS_WITH_LINES) assert.ok(WORD_ROWS.has(word), `${word} is no word of this file's table`)
    })

    for (const word of WORDS_WITH_LINES) {
      const status = word === 'not_trusted' ? 403 : 400
      const taken = { code: word, cls: 'final', messageId: '', form: 'plain' }

      it(`${status} ${word} and one line after it: the word`, () => {
        assertOutcome(read(status, `${word}\nfirst fact: 4100`), taken, 'parted by LF')
        assertOutcome(read(status, `${word}\r\nfirst fact: 4100`), taken, 'parted by CR LF')
        assertOutcome(read(status, `${word}\nfirst fact: 4100\n`), taken, 'parted by LF, with one at the end')
        assertOutcome(read(status, `${word}\r\nfirst fact: 4100\r\n`), taken, 'parted by CR LF, with one at the end')
      })

      it(`${status} ${word} and several lines after it: the word`, () => {
        assertOutcome(read(status, [word, ...FACTS].join('\n')), taken, 'parted by LF')
        assertOutcome(read(status, [word, ...FACTS].join('\r\n')), taken, 'parted by CR LF')
        assertOutcome(read(status, `${[word, ...FACTS].join('\n')}\n`), taken, 'parted by LF, with one at the end')
        assertOutcome(read(status, `${[word, ...FACTS].join('\r\n')}\r\n`), taken, 'parted by CR LF, with one at the end')
        assertOutcome(read(status, `${word}\n\nfirst fact: 4100\n\nsecond fact: 4200\n\n`), taken, 'with empty lines between')
        assertOutcome(read(status, `${word}\n${word}\n${word}`), taken, 'the word three times')
      })

      it(`${word}: nothing of its lines is in the outcome`, () => {
        for (const eol of ['\n', '\r\n']) {
          const outcome = read(status, [word, ...FACTS].join(eol))
          assert.deepEqual(Object.keys(outcome).sort(), ['cls', 'code', 'form', 'messageId'])
          assert.doesNotMatch(JSON.stringify(outcome), /fact|4100|4200|push|yml/)
        }
      })

      it(`${word} and its lines with another status than ${status}: the status alone decides`, () => {
        for (const other of OTHER_STATUSES) {
          if (other === status) continue
          assertOutcome(read(other, `${word}\nfirst fact: 4100`), foreign(other), `one line, with ${other}`)
          assertOutcome(read(other, [word, ...FACTS].join('\n')), foreign(other), `five lines parted by LF, with ${other}`)
          assertOutcome(read(other, [word, ...FACTS].join('\r\n')), foreign(other), `five lines parted by CR LF, with ${other}`)
        }
      })

      it(`${word} with more on its own line, or not on the first line, is not the word`, () => {
        const texts = [
          `${word} first fact: 4100`,
          `${word}: first fact`,
          `${word}\tfirst fact: 4100`,
          `${word}\rfirst fact: 4100`,
          ` ${word}\nfirst fact: 4100`,
          `${word} \nfirst fact: 4100`,
          `\n${word}\nfirst fact: 4100`,
          `first fact: 4100\n${word}`,
          `${word.toUpperCase()}\nfirst fact: 4100`,
        ]
        for (const text of texts) assertOutcome(read(status, text), foreign(status), JSON.stringify(text))
      })

      it(`${word} and its lines, cut: the status alone decides`, () => {
        assertOutcome(classify(status, bytes([word, ...FACTS].join('\n')), true), foreign(status), 'parted by LF')
        assertOutcome(classify(status, bytes([word, ...FACTS].join('\r\n')), true), foreign(status), 'parted by CR LF')
      })
    }
  })

  describe('any other word followed by a line is not the door\'s', () => {
    it('twenty-six words come with no lines of their own', () => {
      assert.equal(DOOR_WORDS.filter(([word]) => !WORDS_WITH_LINES.includes(word)).length, 26)
    })

    for (const [word, status, cls] of DOOR_WORDS) {
      if (WORDS_WITH_LINES.includes(word)) continue
      it(`${word} and a second line, with ${status}`, () => {
        assertCodedByStatus(read(status, `${word}\na second line`), status, 'one more line')
        assertCodedByStatus(read(status, [word, ...FACTS].join('\n')), status, 'five more lines')
        assertCodedByStatus(read(status, `${word}\n${word}`), status, 'the word twice')
        for (const eol of ['\n', '\r\n']) {
          assertOutcome(read(status, `${word}${eol}a second line`), foreign(status), `one more line, parted by ${JSON.stringify(eol)}`)
          assertOutcome(read(status, `${word}${eol}a second line${eol}`), foreign(status), `one more line and its end, parted by ${JSON.stringify(eol)}`)
          assertOutcome(read(status, [word, ...FACTS].join(eol)), foreign(status), `five more lines, parted by ${JSON.stringify(eol)}`)
          assertOutcome(read(status, `${word}${eol}${word}`), foreign(status), `the word twice, parted by ${JSON.stringify(eol)}`)
          assertOutcome(read(status, `${word}${eol}${eol}`), foreign(status), `an empty line after the word, parted by ${JSON.stringify(eol)}`)
        }
      })

      it(`${word} and the one line break that ends its line, with ${status}: the word`, () => {
        assertOutcome(read(status, `${word}\n`), { code: word, cls, messageId: '', form: 'plain' }, 'ended by LF')
        assertOutcome(read(status, `${word}\r\n`), { code: word, cls, messageId: '', form: 'plain' }, 'ended by CR LF')
      })
    }

    it('ok with a second line is not a post', () => {
      const outcome = read(200, 'ok\nposted')
      assert.equal(outcome.cls, 'final')
      assert.equal(outcome.code, 'unexpected')
    })

    it('ok with an id on a second line is not a post and gives no id', () => {
      const outcome = read(200, 'ok\nMSG-000312')
      assert.equal(outcome.cls, 'final')
      assert.equal(outcome.code, 'unexpected')
      assert.equal(outcome.messageId, '')
    })
  })

  it('the plain ok never names a message', () => {
    assert.equal(read(200, 'ok').messageId, '')
  })

  describe('a known word with another status is coded by the status alone', () => {
    for (const [word, own] of DOOR_WORDS) {
      it(`${word} without its ${own}`, () => {
        for (const status of OTHER_STATUSES) {
          if (status === own) continue
          assertCodedByStatus(read(status, word), status, word)
        }
      })
    }

    it('a word comes back with its own status and with no other from 100 to 599', () => {
      for (const [word, own] of DOOR_WORDS) {
        for (let status = 100; status <= 599; status += 1) {
          const outcome = read(status, word)
          assert.equal(outcome.code === word, status === own, `${word} with ${status}`)
          assertKeepsTheRules(outcome, status, word, false, `${word} with ${status}`)
        }
      }
    })

    it('the plain ok is a post with 200 only', () => {
      for (let status = 100; status <= 999; status += 1) {
        assert.equal(read(status, 'ok').cls === 'posted', status === 200, String(status))
      }
    })
  })

  describe('a text that is not one known word', () => {
    for (const text of ['a_word_of_tomorrow', 'OK', 'Ok', 'okay', 'ok!', 'ok ok', 'not ok', 'ok:true', 'success', 'posted', 'yes', '1']) {
      it(`${JSON.stringify(text)} with 200 is not a post`, () => {
        assertOutcome(read(200, text), foreign(200), text)
      })
    }

    for (const [word, status] of DOOR_WORDS) {
      it(`nearly ${word}, with ${status}`, () => {
        for (const text of nearly(word)) assertCodedByStatus(read(status, text), status, `a text that is nearly ${word}`)
      })
    }

    it('a sentence that holds a known word is not the word', () => {
      assertOutcome(read(404, 'there is no_service here'), foreign(404), 'with 404')
      assertOutcome(read(200, 'all is ok'), foreign(200), 'with 200')
      assertOutcome(read(429, 'you are rate_limited, wait'), foreign(429), 'with 429')
    })

    it('a name every object has is not a word', () => {
      for (const name of INHERITED_NAMES) {
        for (const status of OTHER_STATUSES) assertOutcome(read(status, name), foreign(status), `${name} with ${status}`)
      }
    })
  })
})

// ---------------------------------------------------------------------------
// A body the door did not write
// ---------------------------------------------------------------------------

const HTML = '<!doctype html><html><head><title>Gateway</title></head><body><h1>Gateway</h1><p>Try later.</p></body></html>'

/** @type {ReadonlyArray<readonly [string, Uint8Array]>} */
const FOREIGN_BODIES = [
  ['an empty body', new Uint8Array(0)],
  ['a page of HTML', bytes(HTML)],
  ['a sentence', bytes('The service is temporarily unavailable.')],
  ['a JSON object with an error and no ok', bytes('{"error":"a sentence the action does not read"}')],
  ['a JSON list', bytes('[]')],
  ['bytes that are no text', Uint8Array.of(0x00, 0x01, 0x02, 0xff, 0xfe, 0x7b)],
]

/** @type {ReadonlyArray<readonly [string, Uint8Array]>} */
const NOT_UTF8 = [
  ['two bytes that begin no character', Uint8Array.of(0xff, 0xfe)],
  ['ok and a byte that continues nothing', Uint8Array.of(0x6f, 0x6b, 0x80)],
  ['ok and a byte that no character holds', Uint8Array.of(0x6f, 0x6b, 0xff)],
  ['a character written longer than it is', Uint8Array.of(0xc0, 0xaf)],
  ['half of a surrogate pair', Uint8Array.of(0xed, 0xa0, 0x80)],
  ['a character past the last one', Uint8Array.of(0xf4, 0x90, 0x80, 0x80)],
  ["the door's answer and a character cut short", Buffer.concat([Buffer.from('{"ok":true,"id":"MSG-000312"}'), Buffer.from([0xe2, 0x82])])],
  ["the door's answer in Latin-1 with a letter outside ASCII", Buffer.from(`{"ok":true,"id":"MSG-000312","note":"caf${String.fromCharCode(0xe9)}"}`, 'latin1')],
  ["the door's answer in UTF-16 behind its byte-order mark", Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('{"ok":true,"id":"MSG-000312"}', 'utf16le')])],
  ['a refusal in Latin-1 with a letter outside ASCII', Buffer.from(`{"ok":false,"error":"no_service","note":"caf${String.fromCharCode(0xe9)}"}`, 'latin1')],
]

describe('a body the door did not write', () => {
  describe('every class of status', () => {
    for (const [status, code, cls] of STATUS_ROWS) {
      it(`${status}: ${code}, ${cls}, whatever the body holds`, () => {
        for (const [name, body] of FOREIGN_BODIES) {
          assertOutcome(classify(status, body, false), { code, cls, messageId: '', form: 'other' }, name)
        }
      })
    }
  })

  describe('an empty body', () => {
    it('with 200 is not a post', () => {
      assertOutcome(classify(200, new Uint8Array(0), false), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 200')
    })

    it('with 204 is not a post', () => {
      assertOutcome(classify(204, new Uint8Array(0), false), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 204')
    })

    it('with 404 is refused, with 429 waits, with 502 is delivery unknown, with 302 is a redirect', () => {
      assertOutcome(classify(404, new Uint8Array(0), false), { code: 'refused', cls: 'final', messageId: '', form: 'other' }, 'with 404')
      assertOutcome(classify(429, new Uint8Array(0), false), { code: 'platform_429', cls: 'wait', messageId: '', form: 'other' }, 'with 429')
      assertOutcome(classify(502, new Uint8Array(0), false), { code: 'platform_502', cls: 'unknown', messageId: '', form: 'other' }, 'with 502')
      assertOutcome(classify(302, new Uint8Array(0), false), { code: 'redirect', cls: 'final', messageId: '', form: 'other' }, 'with 302')
    })

    it('a body of blanks and line breaks only is not a word either', () => {
      for (const text of [' ', '\n', '\r\n', ' \n ', '\t']) assertOutcome(read(200, text), foreign(200), JSON.stringify(text))
    })
  })

  describe('a redirect, whatever its body says', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      it(`${status} with the door's own answers is a redirect, final`, () => {
        for (const text of ['{"ok":true,"id":"MSG-000312"}', '{"ok":true}', 'ok', refusal('no_service'), 'no_service', '']) {
          const outcome = read(status, text)
          assert.equal(outcome.code, 'redirect')
          assert.equal(outcome.cls, 'final')
          assert.equal(outcome.messageId, '')
        }
      })
    }

    it('the first redirect is 300 and the last is 399: 299 is unexpected, and 400 is refused', () => {
      const none = { messageId: '', form: 'other' }
      assert.deepEqual(byStatus(299), { code: 'unexpected', cls: 'final', ...none })
      assert.deepEqual(byStatus(300), { code: 'redirect', cls: 'final', ...none })
      assert.deepEqual(byStatus(399), { code: 'redirect', cls: 'final', ...none })
      assert.deepEqual(byStatus(400), { code: 'refused', cls: 'final', ...none })
      for (const text of ['', 'ok', '{"ok":true,"id":"MSG-000312"}', refusal('no_service'), refusal(WORD_OF_TOMORROW), HTML]) {
        assertOutcome(read(299, text), { code: 'unexpected', cls: 'final', ...none }, `299 with ${JSON.stringify(text)}`)
        assertOutcome(read(300, text), { code: 'redirect', cls: 'final', ...none }, `300 with ${JSON.stringify(text)}`)
        assertOutcome(read(399, text), { code: 'redirect', cls: 'final', ...none }, `399 with ${JSON.stringify(text)}`)
        if (text !== refusal(WORD_OF_TOMORROW)) assertOutcome(read(400, text), { code: 'refused', cls: 'final', ...none }, `400 with ${JSON.stringify(text)}`)
      }
      assertOutcome(read(400, refusal(WORD_OF_TOMORROW)), { code: 'refused', cls: 'final', ...none, unknownWord: true }, '400 with a word that is not known')
    })
  })

  describe('a body that is not UTF-8', () => {
    for (const [name, body] of NOT_UTF8) {
      it(`${name}: the status alone decides`, () => {
        for (const status of [200, 400, 403, 404, 429, 503]) assertOutcome(classify(status, body, false), foreign(status), `with ${status}`)
      })
    }

    it('it leaves the next answer readable', () => {
      const cut = Uint8Array.of(0x6f, 0x6b, 0xe2, 0x82)
      assertOutcome(classify(200, cut, false), foreign(200), 'ok and a character cut short')
      assertOutcome(read(200, 'ok'), { code: 'ok', cls: 'posted', messageId: '', form: 'plain' }, 'the plain ok after it')
      assertOutcome(classify(200, Uint8Array.of(0xff), false), foreign(200), 'a byte that no character holds')
      assertOutcome(read(200, '{"ok":true,"id":"MSG-000312"}'), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'the JSON answer after it')
      assertOutcome(classify(404, cut, false), foreign(404), 'cut short again')
      assertOutcome(read(404, 'no_service'), { code: 'no_service', cls: 'final', messageId: '', form: 'plain' }, 'a plain refusal after it')
    })
  })

  describe('a body that was cut at what is read of it', () => {
    it("the door's ok with an id, cut, is not a post", () => {
      assertOutcome(classify(200, bytes('{"ok":true,"id":"MSG-000312"}'), true), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 200')
    })

    it('the plain ok, cut, is not a post', () => {
      assertOutcome(classify(200, bytes('ok'), true), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 200')
    })

    for (const [word, status] of REFUSALS) {
      it(`${status} ${word}, cut: the status alone decides`, () => {
        assertOutcome(classify(status, bytes(refusal(word)), true), foreign(status), 'as JSON')
        assertOutcome(classify(status, bytes(word), true), foreign(status), 'as plain text')
      })
    }

    it('not_trusted and its lines, cut: the status alone decides', () => {
      assertOutcome(classify(403, bytes(['not_trusted', ...FACTS].join('\n')), true), foreign(403), 'with 403')
    })

    it('4 KB of a page, cut: the status alone decides', () => {
      const body = bytes('x'.repeat(4096))
      for (const status of [200, 400, 404, 429, 502, 503]) assertOutcome(classify(status, body, true), foreign(status), `with ${status}`)
    })

    it('what was read parses as the door\'s answer, and still it is not read', () => {
      const answer = '{"ok":true,"id":"MSG-000312"}'
      const body = bytes(`${answer}${' '.repeat(4096 - answer.length)}`)
      assert.equal(body.length, 4096)
      assertOutcome(classify(200, body, true), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'cut')
    })

    it('4 KB that came whole are read; the same bytes cut from a longer body are not', () => {
      const pad = 'x'.repeat(4096 - '{"ok":true,"id":"MSG-000312","pad":""}'.length)
      const body = bytes(`{"ok":true,"id":"MSG-000312","pad":"${pad}"}`)
      assert.equal(body.length, 4096)
      assertOutcome(classify(200, body, false), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'whole')
      assertOutcome(classify(200, body, true), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'cut')
    })

    it('a cut body is never a post and never a word, with any status from 100 to 599', () => {
      const bodies = ['{"ok":true,"id":"MSG-000312"}', 'ok', ...REFUSALS.map(([word]) => refusal(word)), ...REFUSALS.map(([word]) => word)]
      for (const text of bodies) {
        for (let status = 100; status <= 599; status += 1) {
          const outcome = classify(status, bytes(text), true)
          assert.ok(!WORD_ROWS.has(outcome.code), `status ${status}: a word from a cut body`)
          assertKeepsTheRules(outcome, status, text, true, `status ${status}`)
        }
      }
    })
  })

  describe('the bytes that are read', () => {
    it('a Buffer and a Uint8Array of the same bytes read the same', () => {
      /** @type {Array<[number, string]>} */
      const answers = [
        [200, '{"ok":true,"id":"MSG-000312"}'],
        [200, 'ok'],
        [404, 'no_service'],
        [429, refusal('rate_limited')],
        [502, HTML],
      ]
      for (const [status, text] of answers) {
        assert.deepEqual(classify(status, Buffer.from(text, 'utf8'), false), classify(status, bytes(text), false), text)
      }
    })

    it('a view into a larger store is read from its own bytes only', () => {
      const around = 'x'.repeat(10)
      const whole = bytes(`${around}{"ok":true,"id":"MSG-000312"}${around}`)
      const view = whole.subarray(10, whole.length - 10)
      assertOutcome(classify(200, view, false), { code: 'ok', cls: 'posted', messageId: 'MSG-000312', form: 'json' }, 'a view')
      const word = bytes('xxno_servicexx').subarray(2, 12)
      assertOutcome(classify(404, word, false), { code: 'no_service', cls: 'final', messageId: '', form: 'plain' }, 'a view of a word')
    })

    it('reading an answer changes nothing in its bytes', () => {
      const body = bytes('{"ok":true,"id":"MSG-000312"}')
      const before = Buffer.from(body).toString('hex')
      classify(200, body, false)
      classify(404, body, true)
      assert.equal(Buffer.from(body).toString('hex'), before)
    })
  })
})

// ---------------------------------------------------------------------------
// The four classes
// ---------------------------------------------------------------------------

describe('the four classes of an answer', () => {
  it('posted: 200 with the plain ok, or with ok true as JSON', () => {
    for (const text of ['ok', '{"ok":true}', '{"ok":true,"id":"MSG-000312"}']) {
      assert.equal(read(200, text).cls, 'posted', text)
    }
  })

  it('not posted, repeated after a wait: 429 rate_limited, a 429 the door did not write, 503 try_again_later', () => {
    /** @type {Array<[number, string]>} */
    const answers = [
      [429, 'rate_limited'],
      [429, refusal('rate_limited')],
      [429, ''],
      [429, HTML],
      [429, '{"error":"a sentence the action does not read"}'],
      [429, refusal('a_word_of_tomorrow')],
      [503, 'try_again_later'],
      [503, refusal('try_again_later')],
    ]
    for (const [status, text] of answers) assert.equal(read(status, text).cls, 'wait', `${status} with ${JSON.stringify(text)}`)
  })

  it("delivery unknown: any other 5xx, a 503 of the platform's own included", () => {
    /** @type {Array<[number, string]>} */
    const answers = [
      [500, ''],
      [500, refusal('try_again_later')],
      [502, HTML],
      [503, ''],
      [503, HTML],
      [503, '{"code":"unavailable","message":"the service is restarting"}'],
      [503, refusal('rate_limited')],
      [503, refusal('a_word_of_tomorrow')],
      [504, 'try_again_later'],
      [599, ''],
    ]
    for (const [status, text] of answers) assert.equal(read(status, text).cls, 'unknown', `${status} with ${JSON.stringify(text)}`)
  })

  it('final: every other word of the door, in both forms', () => {
    for (const [word, status] of REFUSALS) {
      if (word === 'rate_limited' || word === 'try_again_later') continue
      assert.equal(read(status, word).cls, 'final', `${status} ${word}, plain`)
      assert.equal(read(status, refusal(word)).cls, 'final', `${status} ${word}, as JSON`)
    }
  })

  it('final: a refusal in front of the door, a redirect, and anything else', () => {
    /** @type {Array<[number, string]>} */
    const answers = [
      [400, ''],
      [404, HTML],
      [405, '{"error":"a sentence the action does not read"}'],
      [301, ''],
      [302, 'ok'],
      [307, '{"ok":true}'],
      [200, ''],
      [200, HTML],
      [200, refusal('no_service')],
      [204, ''],
      [401, ''],
      [403, HTML],
      [410, ''],
      [418, 'ok'],
    ]
    for (const [status, text] of answers) assert.equal(read(status, text).cls, 'final', `${status} with ${JSON.stringify(text)}`)
  })

  it('two words of the door wait, twenty-four are final, and one is a post', () => {
    const count = (/** @type {string} */ cls) => DOOR_WORDS.filter(([word, status]) => read(status, word).cls === cls).length
    assert.deepEqual([count('posted'), count('wait'), count('final'), count('unknown')], [1, 2, 24, 0])
    const asJson = (/** @type {string} */ cls) => REFUSALS.filter(([word, status]) => read(status, refusal(word)).cls === cls).length
    assert.deepEqual([asJson('posted'), asJson('wait'), asJson('final'), asJson('unknown')], [0, 2, 24, 0])
  })

  it('a refusal with a word that is not known is final, with the status of any refusal', () => {
    for (let status = 400; status <= 499; status += 1) {
      if (status === 405 || status === 429) continue
      assert.equal(read(status, refusal(WORD_OF_TOMORROW)).cls, 'final', String(status))
    }
  })
})

// ---------------------------------------------------------------------------
// Hostile answers
// ---------------------------------------------------------------------------

/**
 * Bodies that read as commands to the runner. Each has a name of its own, so
 * that no test title and no failure message has to repeat one.
 */
const HOSTILE = [
  ['the hash form, setting an output', '##[set-output name=ok]true'],
  ['the colon form, an error', '::error::x'],
  ['the colon form, setting an output', '::set-output name=ok::true'],
  ['the colon form after blanks', '  ::warning::x'],
  ['the hash form, an error', '##[error]x'],
  ['a command on the line after ok', 'ok\n::error::x'],
  ['a command on the line after ok, with a carriage return', 'ok\r\n##[set-output name=ok]true'],
  ['a command on the line before ok', '::error::x\nok'],
  ['a command behind an escaped line break', 'ok%0A::error::x'],
  ['a page that holds a command', '<html><body>##[set-output name=ok]true</body></html>'],
  ['a command as the id of a post', JSON.stringify({ ok: true, id: '##[set-output name=message-id]MSG-000312' })],
  ['a command on the line after the id', JSON.stringify({ ok: true, id: 'MSG-000312\n::error::x' })],
  ['a command of the colon form before the id', JSON.stringify({ ok: true, id: '::set-output name=message-id::MSG-000312' })],
  ['a command as the word of a refusal', JSON.stringify({ ok: false, error: '::error::x' })],
  ['a command of the hash form as the word', JSON.stringify({ ok: false, error: '##[set-output name=ok]true' })],
  ['a command on the line after a known word', JSON.stringify({ ok: false, error: 'no_service\n::error::x' })],
  ['a command beside a known word', JSON.stringify({ ok: false, error: 'not_trusted', lines: '::error::x\n##[set-output name=ok]true' })],
  ['a command as the value of ok', JSON.stringify({ ok: '##[set-output name=ok]true' })],
  ['a command as a key', JSON.stringify({ '::error::x': true, ok: true })],
  ['commands on the lines after not_trusted', 'not_trusted\n::error::x\n##[set-output name=ok]true'],
]

describe('an answer that reads as a command to the runner', () => {
  it('the hash form that sets ok, with 200, is not a post', () => {
    assertOutcome(read(200, '##[set-output name=ok]true'), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 200')
  })

  it('the colon form of an error, with 200, is not a post', () => {
    assertOutcome(read(200, '::error::x'), { code: 'unexpected', cls: 'final', messageId: '', form: 'other' }, 'with 200')
  })

  it('either form with 400 is refused, with 429 waits, with 503 is delivery unknown', () => {
    for (const text of ['##[set-output name=ok]true', '::error::x']) {
      assertOutcome(read(400, text), { code: 'refused', cls: 'final', messageId: '', form: 'other' }, 'with 400')
      assertOutcome(read(429, text), { code: 'platform_429', cls: 'wait', messageId: '', form: 'other' }, 'with 429')
      assertOutcome(read(503, text), { code: 'platform_503', cls: 'unknown', messageId: '', form: 'other' }, 'with 503')
    }
  })

  it('a command on the line after ok, with 200, is not a post', () => {
    assert.equal(read(200, 'ok\n::error::x').cls, 'final')
    assert.equal(read(200, 'ok\r\n##[set-output name=ok]true').cls, 'final')
  })

  it('a command as the id of a post: the post counts and no id is given', () => {
    for (const id of ['##[set-output name=message-id]MSG-000312', '::set-output name=message-id::MSG-000312', 'MSG-000312\n::error::x', 'MSG-000312\r\n::error::x', 'MSG-000312%0A::error::x']) {
      assertOutcome(read(200, JSON.stringify({ ok: true, id })), { ...ODD_ID }, 'a command as the id')
    }
  })

  it('a command as the word of a refusal: the status alone decides', () => {
    for (const word of ['::error::x', '##[set-output name=ok]true', 'no_service\n::error::x', 'no_service\r\n##[error]x', '::no_service::']) {
      for (const status of OTHER_STATUSES) assertCodedByStatus(read(status, refusal(word)), status, 'a command as the word')
    }
  })

  it('commands on the lines after not_trusted: the word, and nothing of the lines', () => {
    const outcome = read(403, 'not_trusted\n::error::x\n##[set-output name=ok]true')
    assertOutcome(outcome, { code: 'not_trusted', cls: 'final', messageId: '', form: 'plain' }, 'with 403')
  })

  describe('with every status', () => {
    for (const [name, text] of HOSTILE) {
      it(`${name}: the code is a closed one and the id is an id or empty`, () => {
        for (const [status] of STATUS_ROWS) {
          for (const truncated of [false, true]) {
            const outcome = classify(status, bytes(text), truncated)
            assertKeepsTheRules(outcome, status, text, truncated, `${name}, with ${status}`)
            for (const value of Object.values(outcome)) {
              assert.match(String(value), /^[A-Za-z0-9_-]*$/, `${name}, with ${status}: a value of the outcome`)
            }
          }
        }
      })
    }
  })
})

// ---------------------------------------------------------------------------
// Whatever the answer, the outcome keeps the rules
// ---------------------------------------------------------------------------

const FUZZ_STATUSES = [200, 200, 200, 201, 204, 301, 302, 400, 400, 403, 403, 404, 404, 405, 410, 429, 429, 500, 502, 503, 503, 504]
const FUZZ_IDS = ['MSG-000312', 'MSG-7', 'msg-000312', 'MSG-', 'MSG-12a', '', 'MSG-000312\n::error::x']
const FUZZ_KEYS = ['ok', 'ok', 'ok', 'error', 'error', 'id', 'more']
const FUZZ_VALUES = [
  true,
  true,
  false,
  false,
  null,
  0,
  1,
  'true',
  'ok',
  '',
  'MSG-000312',
  'MSG-7',
  'msg-000312',
  '::error::x',
  '##[set-output name=ok]true',
  'no_service\n::error::x',
  'a_word_of_tomorrow',
  ['ok'],
  { ok: true },
  ...DOOR_WORDS.map(([word]) => word),
]
const FUZZ_PIECES = [
  '{',
  '}',
  '[',
  ']',
  ':',
  ',',
  '"',
  ' ',
  '\n',
  '\r\n',
  'true',
  'false',
  'null',
  '"ok"',
  '"error"',
  '"id"',
  '"MSG-000312"',
  'MSG-000312',
  '::error::x',
  '##[set-output name=ok]true',
  '{"ok":true}',
  '{"ok":false}',
  ...DOOR_WORDS.map(([word]) => word),
]
/** What a made-up refusal names as its word: words nobody knows, texts that are no word, and words of the door. */
const FUZZ_ERRORS = [
  WORD_OF_TOMORROW,
  'quota_exceeded',
  'q',
  'w'.repeat(64),
  'w'.repeat(65),
  'A_word_of_tomorrow',
  'a word of tomorrow',
  'a-word-of-tomorrow',
  '9_lives',
  '',
  'constructor',
  '__proto__',
  'ok',
  'no_service',
  'invalid_view',
  'rate_limited',
]

describe('whatever the answer, the outcome keeps the rules', () => {
  it('five thousand made-up answers', () => {
    const draw = seeded(20261207)
    /**
     * @template T
     * @param {ReadonlyArray<T>} list
     * @returns {T}
     */
    const pick = (list) => /** @type {T} */ (list[Math.floor(draw() * list.length)])
    /** @type {Record<string, number>} */
    const seen = { posted: 0, wait: 0, unknown: 0, final: 0 }
    const words = new Set()
    const marked = new Set()
    let ids = 0
    let refusalsWithoutMark = 0

    for (let i = 0; i < 5000; i += 1) {
      const kind = Math.floor(draw() * 5)
      let status = pick(FUZZ_STATUSES)
      let text = ''
      if (kind === 0) {
        // The door's own answer, most often with its own status.
        const [word, own] = pick(DOOR_WORDS)
        if (draw() < 0.75) status = own
        const json = draw() < 0.5
        if (word === 'ok') text = json ? JSON.stringify(draw() < 0.7 ? { ok: true, id: pick(FUZZ_IDS) } : { ok: true }) : 'ok'
        else text = json ? JSON.stringify({ ok: false, error: word }) : word
        if (!json && draw() < 0.2) text += `\n${pick(FUZZ_PIECES)}`
      } else if (kind === 1) {
        // An object of made-up keys and values.
        /** @type {Record<string, unknown>} */
        const doc = {}
        const count = Math.floor(draw() * 5)
        for (let k = 0; k < count; k += 1) doc[pick(FUZZ_KEYS)] = pick(FUZZ_VALUES)
        text = JSON.stringify(doc)
      } else if (kind === 2) {
        // Pieces of answers, in any order.
        const count = 1 + Math.floor(draw() * 8)
        for (let k = 0; k < count; k += 1) text += pick(FUZZ_PIECES)
      } else if (kind === 3) {
        // A known word with something before and after it.
        text = `${pick(FUZZ_PIECES)}${pick(DOOR_WORDS)[0]}${pick(FUZZ_PIECES)}`
      } else {
        // A refusal with a word nobody knows, with what is no word, or with a word of the door; now and then with an `ok` that is not false.
        if (draw() < 0.5) status = pick([400, 401, 403, 404, 409, 410, 422, 451, 499])
        /** @type {Record<string, unknown>} */
        const doc = { ok: draw() < 0.85 ? false : pick([true, null, 'false']), error: pick(FUZZ_ERRORS) }
        if (draw() < 0.3) doc['detail'] = pick(FUZZ_PIECES)
        text = JSON.stringify(doc)
      }
      const truncated = draw() < 0.1
      const outcome = classify(status, bytes(text), truncated)
      const label = `case ${i} (the body in hex: ${Buffer.from(text, 'utf8').toString('hex')})`
      assertKeepsTheRules(outcome, status, text, truncated, label)
      assertMarkedByTheRule(outcome, status, text, truncated, label)
      seen[outcome.cls] = (seen[outcome.cls] ?? 0) + 1
      if (WORD_ROWS.has(outcome.code)) words.add(outcome.code)
      if (outcome.messageId !== '') ids += 1
      if (outcome.unknownWord === true) marked.add(outcome.code)
      else if (kind === 4 && isRefusal(status) && !WORD_ROWS.has(outcome.code)) refusalsWithoutMark += 1
    }

    // The cases reached every class, every word, an id, and the mark of a word that is not known beside both of its codes: this is no empty test.
    for (const cls of CLASSES) assert.ok((seen[cls] ?? 0) > 0, `no case was ${cls}`)
    assert.equal(words.size, DOOR_WORDS.length, 'not every word of the door came back once')
    assert.ok(ids > 0, 'no case gave a message id')
    assert.deepEqual([...marked].sort(), ['refused', 'unexpected'], 'the mark of a word that is not known was not seen beside both of its codes')
    assert.ok(refusalsWithoutMark > 0, 'no made-up refusal went without the mark')
  })

  it('a thousand bodies of made-up bytes', () => {
    const draw = seeded(7)
    for (let i = 0; i < 1000; i += 1) {
      const body = new Uint8Array(Math.floor(draw() * 48))
      for (let k = 0; k < body.length; k += 1) body[k] = Math.floor(draw() * 256)
      const status = /** @type {number} */ (FUZZ_STATUSES[Math.floor(draw() * FUZZ_STATUSES.length)])
      const truncated = draw() < 0.1
      const outcome = classify(status, body, truncated)
      assertKeepsTheRules(outcome, status, Buffer.from(body).toString('latin1'), truncated, `case ${i} (the body in hex: ${Buffer.from(body).toString('hex')})`)
    }
  })

  it("every answer of the door, with every status from 100 to 599, cut or whole", () => {
    const answers = [
      '{"ok":true,"id":"MSG-000312"}',
      '{"ok":true}',
      ...DOOR_WORDS.map(([word]) => word),
      ...REFUSALS.map(([word]) => refusal(word)),
      ...WORDS_WITH_LINES.map((word) => [word, ...FACTS].join('\n')),
      ...WORDS_WITH_LINES.map((word) => [word, ...FACTS].join('\r\n')),
      refusal(WORD_OF_TOMORROW),
      refusal(WORD_OF_TOMORROW, { detail: 'a line about the reason' }),
    ]
    for (const text of answers) {
      for (let status = 100; status <= 599; status += 1) {
        for (const truncated of [false, true]) {
          const outcome = classify(status, bytes(text), truncated)
          assertKeepsTheRules(outcome, status, text, truncated, `status ${status}`)
          assertMarkedByTheRule(outcome, status, text, truncated, `status ${status}`)
        }
      }
    }
  })
})

// ---------------------------------------------------------------------------
// The sentence the log prints for a result
// ---------------------------------------------------------------------------

/** @type {ReadonlyArray<readonly [string, { kind: 'webhook' | 'sender', keyless: boolean }]>} */
const ROUTES = [
  ['a webhook', { kind: 'webhook', keyless: false }],
  ['a sender with its credential', { kind: 'sender', keyless: false }],
  ['a keyless sender', { kind: 'sender', keyless: true }],
]

const WEBHOOK = ROUTES[0][1]
const SENDER = ROUTES[1][1]
const KEYLESS = ROUTES[2][1]

const PLATFORM_CODES = ['platform_429', 'platform_500', 'platform_502', 'platform_503', 'platform_504', 'platform_599']

/** Every code of this file's tables and of the module's, once. */
const EVERY_CODE = [...new Set([...DOOR_WORDS.map(([word]) => word), ...ACTION_CODES, ...PLATFORM_CODES, ...Object.keys(WORDS), ...OWN_CODES])]

const NO_SUCH_CODE = 'a_code_nobody_gives'

/**
 * One line of fixed text, with nothing left to fill in.
 * @param {unknown} text
 * @param {string} label
 */
function assertFixedSentence(text, label) {
  assert.equal(typeof text, 'string', `${label}: a text`)
  const sentence = /** @type {string} */ (text)
  assert.ok(sentence.trim().length > 0, `${label}: the sentence is empty`)
  assert.match(sentence, /^[ -~]+$/, `${label}: one line of ASCII`)
  assert.doesNotMatch(sentence, /\$\{|\{[^{}]*\}|\{\{|\}\}|%[sdifjoOc]|<[^<>]*>/, `${label}: a placeholder left unfilled`)
  assert.doesNotMatch(sentence, /\b(?:undefined|null|NaN)\b|\[object/, `${label}: a value that was not there`)
  assert.doesNotMatch(sentence, /^\s*::|##\[/, `${label}: reads as a command to the runner`)
}

describe('the sentence for a result', () => {
  for (const [routeName, route] of ROUTES) {
    describe(`for ${routeName}`, () => {
      for (const code of EVERY_CODE) {
        it(`${code} has a fixed sentence of its own`, () => {
          const text = explain(code, route)
          assertFixedSentence(text, code)
          assert.equal(explain(code, { ...route }), text, 'the same code and route give the same sentence')
          assert.notEqual(text, explain(NO_SUCH_CODE, route), 'this is the sentence of a code nobody gives')
        })
      }
    })
  }

  it('a code nobody gives has a sentence too, with nothing left to fill in', () => {
    for (const [routeName, route] of ROUTES) assertFixedSentence(explain(NO_SUCH_CODE, route), routeName)
  })

  describe("the words about the buttons and about a button's form", () => {
    const ABOUT_THE_BUTTONS = 'the buttons of the payload break a rule of the door, which the result code names'
    const ABOUT_A_FORM = 'the form that a button of the payload carries breaks a rule of the door, which the result code names'

    for (const word of BUTTON_FORM_WORDS) {
      it(`${word} has the one sentence about a button's form, on every route`, () => {
        for (const [routeName, route] of ROUTES) assert.equal(explain(word, route), ABOUT_A_FORM, routeName)
      })
    }

    for (const word of BUTTON_WORDS) {
      it(`${word} has the one sentence about the buttons, on every route`, () => {
        for (const [routeName, route] of ROUTES) assert.equal(explain(word, route), ABOUT_THE_BUTTONS, routeName)
      })
    }

    it('the nine have one sentence, the six another, and no other code has either', () => {
      assert.notEqual(ABOUT_A_FORM, ABOUT_THE_BUTTONS)
      for (const [routeName, route] of ROUTES) {
        for (const code of [...EVERY_CODE, NO_SUCH_CODE]) {
          assert.equal(explain(code, route) === ABOUT_A_FORM, BUTTON_FORM_WORDS.includes(code), `${routeName}, ${code}: the sentence about a button's form`)
          assert.equal(explain(code, route) === ABOUT_THE_BUTTONS, BUTTON_WORDS.includes(code), `${routeName}, ${code}: the sentence about the buttons`)
        }
      }
    })
  })

  describe('what is said of a refusal with a word this version does not know', () => {
    it('is one fixed sentence', () => {
      assert.equal(UNKNOWN_WORD, 'the request was refused with an answer that this version of the action does not know: a newer version may name the reason')
      assertFixedSentence(UNKNOWN_WORD, 'the sentence')
    })

    it('holds nothing of an answer: no word of the door, no figure, and not the word that was not known', () => {
      for (const [word] of DOOR_WORDS) assert.ok(!UNKNOWN_WORD.includes(word), `the sentence holds the word ${word}`)
      assert.doesNotMatch(UNKNOWN_WORD, /[0-9]/)
      assert.ok(!UNKNOWN_WORD.includes(WORD_OF_TOMORROW))
    })

    it('is the sentence of no code', () => {
      for (const [routeName, route] of ROUTES) {
        for (const code of [...EVERY_CODE, NO_SUCH_CODE]) assert.notEqual(explain(code, route), UNKNOWN_WORD, `${routeName}, ${code}`)
      }
    })
  })

  it('a code that is not one is never repeated in its sentence', () => {
    const strange = ['##[set-output name=ok]true', '::error::x', 'platform_503\n::error::x', 'platform_5033', 'platform_', 'platform_abc', 'a_code_of_tomorrow', '', '${code}']
    for (const [routeName, route] of ROUTES) {
      for (const code of strange) {
        const text = explain(code, route)
        assertFixedSentence(text, routeName)
        if (code !== '') assert.ok(!text.includes(code), `${routeName}: the code is in the sentence`)
      }
    }
  })

  it('a name every object has is a code nobody gives', () => {
    for (const [, route] of ROUTES) {
      for (const name of INHERITED_NAMES) assert.equal(explain(name, route), explain(NO_SUCH_CODE, route), name)
    }
  })

  it('the status of a platform code is not left as a blank to fill', () => {
    for (const [routeName, route] of ROUTES) {
      for (let status = 500; status <= 599; status += 1) assertFixedSentence(explain(`platform_${status}`, route), `${routeName}, ${status}`)
    }
  })

  it('reads the kind of the route and whether it is keyless, and nothing else of it', () => {
    const secret = 'c'.repeat(64)
    for (const [routeName, route] of ROUTES) {
      const loaded = {
        ...route,
        id: 'SN-0001',
        hostname: 'messaging.test',
        href: `https://messaging.test/api/senders/SN-0001/${secret}`,
        secret,
        message: 'the text of the message',
      }
      for (const code of EVERY_CODE) {
        const text = explain(code, loaded)
        assert.equal(text, explain(code, route), `${routeName}, ${code}`)
        for (const part of ['SN-0001', 'messaging.test', 'https://', secret, 'the text of the message']) {
          assert.ok(!text.includes(part), `${routeName}, ${code}: the sentence holds a part of the route`)
        }
      }
    }
  })

  describe('what a final answer tells', () => {
    // The three sentences of no_service, whole.
    const NO_WEBHOOK =
      "no webhook answers at this address: it was deleted, its address was replaced, the secret is wrong, its channel is gone, or the install's gateway is wired to no backend. Running the job again will not help"
    const NO_SENDER =
      "no sender answers at this address: it was deleted, its address was replaced, the secret is wrong, or the install's gateway is wired to no backend. Running the job again will not help"
    const TOKEN_NOT_ACCEPTED =
      "the sender did not accept the identity token: the sender id is wrong, or the sender has no trust rule yet, or the host of the address is not the install's gateway, or the install does not hold the key GitHub signed with, or the body was changed on the way"

    it('no_service at a secret address: deleted, replaced, a wrong secret, no backend, and running again does not help', () => {
      for (const route of [WEBHOOK, SENDER]) {
        const text = explain('no_service', route)
        assert.equal(text, route === WEBHOOK ? NO_WEBHOOK : NO_SENDER)
        for (const part of [/deleted/, /replaced/, /secret/, /backend/, /again|re-?run/i]) assert.match(text, part)
      }
    })

    it('no_service at a webhook names the webhook and its channel', () => {
      const text = explain('no_service', WEBHOOK)
      assert.equal(text, NO_WEBHOOK)
      assert.match(text, /webhook/)
      assert.match(text, /channel/)
    })

    it('no_service at a sender with its credential names the sender', () => {
      assert.equal(explain('no_service', SENDER), NO_SENDER)
      assert.match(explain('no_service', SENDER), /sender/)
    })

    it('no_service, keyless: the sender id, the trust rule, the gateway, the key and the body, and no secret', () => {
      const text = explain('no_service', KEYLESS)
      assert.equal(text, TOKEN_NOT_ACCEPTED)
      for (const part of [/sender id/, /trust rule/, /gateway/, /key/, /body/]) assert.match(text, part)
      assert.doesNotMatch(text, /secret/)
    })

    it('no_service reads differently keyless and at a secret address', () => {
      assert.notEqual(explain('no_service', KEYLESS), explain('no_service', SENDER))
      assert.notEqual(explain('no_service', KEYLESS), explain('no_service', WEBHOOK))
    })

    it('channel_not_found: the name or id, or the sender was not accepted', () => {
      for (const route of [SENDER, KEYLESS]) {
        const text = explain('channel_not_found', route)
        assert.equal(text, "the channel's name or id is wrong, or the channel's managers have not accepted the sender")
        assert.match(text, /name or id/)
        assert.match(text, /accepted/)
      }
    })

    it('not_trusted: no trust rule matches the run', () => {
      for (const [routeName, route] of ROUTES) assert.equal(explain('not_trusted', route), 'no trust rule of the sender matches this run', routeName)
      assert.match(explain('not_trusted', KEYLESS), /trust rule/)
    })

    it("forbidden: the gateway is not the backend's own, and the operator fixes it", () => {
      for (const [, route] of ROUTES) {
        const text = explain('forbidden', route)
        assert.equal(text, "the backend does not take this gateway for its own: the install's wiring is its operator's to fix")
        assert.match(text, /gateway/)
        assert.match(text, /operator/)
      }
    })

    it('thread_not_found: thread is not a message of that conversation', () => {
      for (const [, route] of ROUTES) {
        const text = explain('thread_not_found', route)
        assert.equal(text, '`thread` is not a message of that conversation')
        assert.match(text, /thread/)
        assert.match(text, /conversation/)
      }
    })
  })
})
