// Tests of src/message.mjs: from `message` or `payload` to the bytes of the body.
//
// Every expected value below is worked out from the rules the action keeps and
// written down here: what a value of the run becomes, where a placeholder may
// stand, which tokens are escaped, and how large a body may be. The module is
// asked only through what it exports.
//
// The file is ASCII. A character outside ASCII is made by number, with ch().

import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { InputError } from '../src/inputs.mjs'
import {
  BODY_MAX_BYTES,
  BUTTON_LABEL_MAX,
  CLIP_NOTE,
  VALUE_MAX,
  buildBody,
  escapeMentions,
  escapeValue,
  maskCode,
  mentionClass,
  serialise,
  tokensOf,
} from '../src/message.mjs'

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * A text of these code points.
 * @param {...number} codes
 * @returns {string}
 */
const ch = (...codes) => String.fromCodePoint(...codes)

const FENCE = '```'
const BACKSLASH = '\\'
/** How an `&` leaves: the six characters of its JSON escape. */
const AMP = BACKSLASH + 'u0026'
/** A character outside the basic plane: two units, one code point, four bytes. */
const ASTRAL = ch(0x1f600)

/** A made-up credential, and a made-up address that carries it. */
const CREDENTIAL = '0123abcd'.repeat(8)
const ADDRESS = 'https://chat.example.test/api/hooks/WH-0007/' + CREDENTIAL

/** A value an outsider could have chosen, what it becomes, and a piece of it no refusal may repeat. */
const TITLE = 'ZEBRA-7731 <b> & `c`'
const TITLE_SAFE = "ZEBRA-7731 &lt;b&gt; &amp; 'c'"
const TITLE_PIECE = 'ZEBRA-7731'
const WITH_TITLE = { names: ['TITLE'], env: { TITLE } }

/**
 * @typedef {object} Options
 * @property {string | null} [channel]
 * @property {string | null} [thread]
 * @property {string[]} [names] What `escape-env` lists.
 * @property {'none' | 'users' | 'all'} [mentions]
 * @property {Record<string, string | undefined>} [env]
 * @property {string[]} [secrets]
 */

/**
 * Build a body and read it back.
 * @param {{ kind: 'message', text: string } | { kind: 'payload', json: string }} content
 * @param {Options} [options]
 */
function build(content, options = {}) {
  const built = buildBody(
    {
      content,
      channel: options.channel ?? null,
      thread: options.thread ?? null,
      escapeEnv: options.names ?? [],
      allowMentions: options.mentions ?? 'none',
    },
    options.env ?? {},
    options.secrets ?? [],
  )
  const raw = built.bytes.toString('utf8')
  return { bytes: built.bytes, raw, body: JSON.parse(raw), warnings: built.warnings }
}

/**
 * @param {string} text
 * @param {Options} [options]
 */
const message = (text, options) => build({ kind: 'message', text }, options)

/**
 * @param {unknown} value A payload, or the JSON text of one.
 * @param {Options} [options]
 */
const payload = (value, options) => build({ kind: 'payload', json: typeof value === 'string' ? value : JSON.stringify(value) }, options)

/**
 * Run what must be refused locally, and return the refusal. Its words repeat
 * none of `inputs`.
 * @param {() => unknown} run
 * @param {string[]} [inputs]
 * @returns {InputError}
 */
function refusal(run, inputs = []) {
  /** @type {unknown} */
  let caught = null
  let threw = false
  try {
    run()
  } catch (error) {
    caught = error
    threw = true
  }
  assert.ok(threw, 'it was not refused')
  assert.ok(caught instanceof InputError, 'a local refusal is an InputError')
  assert.equal(caught.name, 'InputError')
  for (const input of inputs) assert.ok(!caught.message.includes(input), 'the refusal repeats a piece of the input')
  return caught
}

/**
 * Run what may be refused locally: its result, or null when it was refused.
 * @template T
 * @param {() => T} run
 * @returns {T | null}
 */
function builtOrRefused(run) {
  try {
    return run()
  } catch (error) {
    assert.ok(error instanceof InputError, 'a local refusal is an InputError')
    return null
  }
}

/**
 * @param {{ code: string }[]} warnings
 * @returns {string[]}
 */
const codesOf = (warnings) => warnings.map((warning) => warning.code).sort()

/**
 * @param {string} text
 * @returns {number}
 */
const points = (text) => Array.from(text).length

/**
 * @param {string} text
 * @param {string} piece
 * @returns {number}
 */
const count = (text, piece) => text.split(piece).length - 1

/**
 * What a shortened value ends with: its last code point.
 * @returns {string}
 */
function cutMark() {
  return Array.from(escapeValue('a'.repeat(VALUE_MAX + 1))).at(-1) ?? ''
}

// --- The mention rule written a second time, to hold the action's against. ---

/** What stands in for code that a reader took out. */
const HELD = ch(0x01)

/**
 * One stretch of text with its code spans taken out. A code span is a
 * backtick, one character or more of the same line, and the next backtick.
 * @param {string} part
 * @returns {string}
 */
function withoutSpans(part) {
  let out = ''
  let at = 0
  while (at < part.length) {
    if (part[at] === '`') {
      const close = part.indexOf('`', at + 1)
      if (close > at + 1 && !part.slice(at + 1, close).includes('\n')) {
        out += HELD.repeat(close - at + 1)
        at = close + 1
        continue
      }
    }
    out += part[at]
    at += 1
  }
  return out
}

/**
 * A text as a reader sees it who takes code out first: what stands between
 * two code fences, and every code span outside them.
 * @param {string} text
 * @returns {string}
 */
function withoutCode(text) {
  return text
    .split(FENCE)
    .map((part, index) => (index % 2 === 1 ? HELD.repeat(part.length) : withoutSpans(part)))
    .join(HELD.repeat(FENCE.length))
}

/**
 * What kind of mention the head of a token names.
 * @param {string} head What stands before the token's first `|`.
 * @returns {'person' | 'everyone' | null}
 */
function mentionKind(head) {
  const word = head.trim()
  // Behind its `@`s, blanks or none between, a `!`: such a head names no person, and counts as the whole channel.
  if (word.startsWith('@')) return word.replace(/^@+/, '').trimStart().startsWith('!') ? 'everyone' : 'person'
  const lower = word.toLowerCase()
  if (['!channel', '!here', '!everyone', '!group'].includes(lower) || lower.startsWith('!subteam^')) return 'everyone'
  return null
}

/**
 * The mention tokens of one reading: a token runs from a `<` to the next `>`.
 * @param {string} seen
 * @param {string} reading
 * @returns {{ reading: string, kind: 'person' | 'everyone', token: string }[]}
 */
function mentionsSeen(seen, reading) {
  /** @type {{ reading: string, kind: 'person' | 'everyone', token: string }[]} */
  const found = []
  for (const match of seen.matchAll(/<([^>]*)>/g)) {
    const content = match[1] ?? ''
    const bar = content.indexOf('|')
    const kind = mentionKind(bar === -1 ? content : content.slice(0, bar))
    if (kind !== null) found.push({ reading, kind, token: match[0] })
  }
  return found
}

/**
 * The mention tokens a reader finds who reads each stretch of text outside
 * the code fences on its own.
 * @param {string} text
 */
function liveMentionsByStretch(text) {
  return text
    .split(FENCE)
    .filter((_part, index) => index % 2 === 0)
    .flatMap((part) => mentionsSeen(withoutSpans(part), 'each stretch outside a fence'))
}

/**
 * The mention tokens a text still holds, for a reader that takes it as it
 * stands, for one that takes code out first, and for one that then reads
 * what stands outside the code fences stretch by stretch.
 * @param {string} text
 */
function liveMentions(text) {
  return [...mentionsSeen(text, 'as it stands'), ...mentionsSeen(withoutCode(text), 'with code taken out'), ...liveMentionsByStretch(text)]
}

/**
 * Where the tokens of a text stand, for each of the three readings.
 * @param {string} text
 * @returns {{ start: number, end: number, head: string }[]} `start` is the index of the `<`, `end` of the `>`; `head` is what the reading sees before the first `|`, trimmed.
 */
function tokensSeen(text) {
  /**
   * @param {string} seen
   * @param {number} offset
   */
  const found = (seen, offset) =>
    Array.from(seen.matchAll(/<([^>]*)>/g), (match) => ({
      start: match.index + offset,
      end: match.index + offset + match[0].length - 1,
      head: ((match[1] ?? '').split('|')[0] ?? '').trim(),
    }))
  const out = [...found(text, 0), ...found(withoutCode(text), 0)]
  let offset = 0
  text.split(FENCE).forEach((part, index) => {
    if (index % 2 === 0) out.push(...found(withoutSpans(part), offset))
    offset += part.length + FENCE.length
  })
  return out
}

/**
 * What each character of a text is to a reader that takes code out: plain
 * text (n), code (c), or a mark that opens or closes code (d).
 * @param {string} text
 * @returns {string} One letter for each UTF-16 unit of the text.
 */
function codeKinds(text) {
  let out = ''
  text.split(FENCE).forEach((part, index) => {
    if (index > 0) out += 'ddd'
    if (index % 2 === 1) {
      out += 'c'.repeat(part.length)
      return
    }
    let at = 0
    while (at < part.length) {
      if (part[at] === '`') {
        const close = part.indexOf('`', at + 1)
        if (close > at + 1 && !part.slice(at + 1, close).includes('\n')) {
          out += 'd' + 'c'.repeat(close - at - 1) + 'd'
          at = close + 1
          continue
        }
      }
      out += 'n'
      at += 1
    }
  })
  return out
}

/**
 * Every string of a parsed body: its values, and its keys when asked.
 * @param {unknown} value
 * @param {{ keys?: boolean }} [options]
 * @returns {string[]}
 */
function stringsOf(value, options = {}) {
  if (typeof value === 'string') return [value]
  if (value === null || typeof value !== 'object') return []
  if (Array.isArray(value)) return value.flatMap((item) => stringsOf(item, options))
  return Object.entries(value).flatMap(([key, item]) => [...(options.keys ? [key] : []), ...stringsOf(item, options)])
}

// --- A second writing of the rule for a value, to hold the action's against. ---

const LINE_ENDS = ['\n', '\r', '\t', ch(0x0b), ch(0x0c), ch(0x85), ch(0x2028), ch(0x2029)]

/**
 * A value made safe, step by step as the rule lists the steps.
 * @param {string} value
 * @returns {string}
 */
function safeValue(value) {
  const all = Array.from(value)
  /** @type {string[]} */
  const blanked = []
  for (let i = 0; i < all.length; i += 1) {
    const point = all[i] ?? ''
    if (point === '\r' && all[i + 1] === '\n') i += 1
    blanked.push(LINE_ENDS.includes(point) ? ' ' : point)
  }
  const kept = blanked.filter((point) => !/^[\p{Cc}\p{Cf}\p{Co}\p{Cs}]$/u.test(point))
  const cut = kept.length > 1000 ? [...kept.slice(0, 999), cutMark()] : kept
  return cut
    .map((point) => {
      if (point === '&') return '&amp;'
      if (point === '<') return '&lt;'
      if (point === '>') return '&gt;'
      if (point === '`') return "'"
      return point
    })
    .join('')
}

// --- Texts made by rule: the same seed makes the same texts. ---

/**
 * @param {number} seed
 * @returns {() => number} Numbers in [0, 1).
 */
function numbers(seed) {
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
 * @param {() => number} next
 * @param {string[]} pieces
 * @param {number} most
 * @returns {string}
 */
function textOf(next, pieces, most) {
  let left = 1 + Math.floor(next() * most)
  let out = ''
  while (left > 0) {
    out += pieces[Math.floor(next() * pieces.length)] ?? ''
    left -= 1
  }
  return out
}

const TOKEN_PIECES = [
  '<', '>', '<@UA0000042', '<!channel', '<!here|', '<!subteam^S0123456', '<!group', '<@', '!here', '|', '`', '`', FENCE,
  '\n', ' ', 'a', '@', '!', 'channel', '&lt;', '&gt;', '<https://example.test/x|',
]

const HOSTILE_PIECES = [
  '<', '>', '&', '`', FENCE, '<!channel>', '<@UA0000042>', '<https://evil.test/x|Click>', '&lt;', '&amp;', '|', '@', '!',
  '\n', '\r', '\r\n', '\t', ' ', '"', "'", BACKSLASH, '{', '}', '${env:OTHER}', '","channel":"CH-999999',
  BACKSLASH + 'u003c!channel' + BACKSLASH + 'u003e', 'https://evil.test/', 'word', ASTRAL,
  ch(0x200d), ch(0x202e), ch(0x2028), ch(0x85), ch(0), ch(0x1b), ch(0xe000), ch(0xd83d), ch(0xde00), ch(0xfeff),
]

// ---------------------------------------------------------------------------
// The constants
// ---------------------------------------------------------------------------

describe('the constants', () => {
  test('a body is at most 16 384 bytes', () => {
    assert.equal(BODY_MAX_BYTES, 16384)
  })

  test('an inserted value is at most 1 000 code points', () => {
    assert.equal(VALUE_MAX, 1000)
  })

  test("a button's label is at most 75 code points", () => {
    assert.equal(BUTTON_LABEL_MAX, 75)
  })

  test('the note of a clipped message is text a reader can see', () => {
    assert.equal(typeof CLIP_NOTE, 'string')
    assert.match(CLIP_NOTE, /\S/)
  })

  test('the note of a clipped message holds no `<`, `>`, `&` or backtick', () => {
    assert.doesNotMatch(CLIP_NOTE, /[<>&`]/)
  })

  test('the note of a clipped message is no mention and no placeholder', () => {
    assert.deepEqual(liveMentions(CLIP_NOTE), [])
    assert.ok(!CLIP_NOTE.includes('${'))
  })
})

// ---------------------------------------------------------------------------
// escapeValue
// ---------------------------------------------------------------------------

describe('escapeValue: line breaks, tabs and the other line ends', () => {
  /** @type {[string, string, string][]} */
  const cases = [
    ['a line feed becomes one blank', 'a\nb', 'a b'],
    ['a carriage return becomes one blank', 'a\rb', 'a b'],
    ['a carriage return with its line feed becomes one blank', 'a\r\nb', 'a b'],
    ['two line feeds become two blanks', 'a\n\nb', 'a  b'],
    ['two pairs of carriage return and line feed become two blanks', 'a\r\n\r\nb', 'a  b'],
    ['a line feed before a carriage return is two line breaks', 'a\n\rb', 'a  b'],
    ['a carriage return before a pair is two line breaks', 'a\r\r\nb', 'a  b'],
    ['a tab becomes one blank', 'a\tb', 'a b'],
    ['a line tabulation (U+000B) becomes one blank', 'a' + ch(0x0b) + 'b', 'a b'],
    ['a form feed (U+000C) becomes one blank', 'a' + ch(0x0c) + 'b', 'a b'],
    ['a next line (U+0085) becomes one blank', 'a' + ch(0x85) + 'b', 'a b'],
    ['a line separator (U+2028) becomes one blank', 'a' + ch(0x2028) + 'b', 'a b'],
    ['a paragraph separator (U+2029) becomes one blank', 'a' + ch(0x2029) + 'b', 'a b'],
    ['a value that is one line break is one blank', '\n', ' '],
    ['a line break at each end becomes a blank at each end', '\nab\n', ' ab '],
    ['a blank stays a blank', 'a b', 'a b'],
    ['a no-break space stays', 'a' + ch(0xa0) + 'b', 'a' + ch(0xa0) + 'b'],
    [
      'each kind once, in one value',
      'a\tb' + ch(0x0b) + 'c' + ch(0x0c) + 'd' + ch(0x85) + 'e' + ch(0x2028) + 'f' + ch(0x2029) + 'g\nh\ri\r\nj',
      'a b c d e f g h i j',
    ],
  ]
  for (const [name, value, expected] of cases) {
    test(name, () => {
      assert.equal(escapeValue(value), expected)
    })
  }
})

describe('escapeValue: control, format, private-use and surrogate characters are removed', () => {
  /** @type {[string, string, string][]} */
  const removed = [
    ['a NUL', 'a' + ch(0) + 'b', 'ab'],
    ['a start of heading (U+0001)', 'a' + ch(0x01) + 'b', 'ab'],
    ['a bell (U+0007)', 'a' + ch(0x07) + 'b', 'ab'],
    ['a backspace (U+0008)', 'a' + ch(0x08) + 'b', 'ab'],
    ['an escape (U+001B)', 'a' + ch(0x1b) + '[31mb', 'a[31mb'],
    ['a unit separator (U+001F)', 'a' + ch(0x1f) + 'b', 'ab'],
    ['a delete (U+007F)', 'a' + ch(0x7f) + 'b', 'ab'],
    ['the first C1 control (U+0080)', 'a' + ch(0x80) + 'b', 'ab'],
    ['a control sequence introducer (U+009B)', 'a' + ch(0x9b) + 'b', 'ab'],
    ['the last C1 control (U+009F)', 'a' + ch(0x9f) + 'b', 'ab'],
    ['a right-to-left override (U+202E)', 'abc' + ch(0x202e) + 'def', 'abcdef'],
    ['a left-to-right embedding and its pop (U+202A, U+202C)', 'a' + ch(0x202a) + 'b' + ch(0x202c) + 'c', 'abc'],
    ['a right-to-left isolate and its pop (U+2067, U+2069)', 'a' + ch(0x2067) + 'b' + ch(0x2069) + 'c', 'abc'],
    ['a left-to-right and a right-to-left mark (U+200E, U+200F)', 'a' + ch(0x200e) + 'b' + ch(0x200f) + 'c', 'abc'],
    ['an Arabic letter mark (U+061C)', 'a' + ch(0x061c) + 'b', 'ab'],
    ['a zero-width space (U+200B)', 'a' + ch(0x200b) + 'b', 'ab'],
    ['a zero-width non-joiner (U+200C)', 'a' + ch(0x200c) + 'b', 'ab'],
    ['a zero-width joiner (U+200D)', 'a' + ch(0x200d) + 'b', 'ab'],
    ['a word joiner (U+2060)', 'a' + ch(0x2060) + 'b', 'ab'],
    ['a byte-order mark (U+FEFF)', ch(0xfeff) + 'ab', 'ab'],
    ['a soft hyphen (U+00AD)', 'a' + ch(0xad) + 'b', 'ab'],
    ['a tag character outside the basic plane (U+E0041)', 'a' + ch(0xe0041) + 'b', 'ab'],
    ['the first private-use character (U+E000)', 'a' + ch(0xe000) + 'b', 'ab'],
    ['the last private-use character of the basic plane (U+F8FF)', 'a' + ch(0xf8ff) + 'b', 'ab'],
    ['a private-use character of plane 15 (U+F0000)', 'a' + ch(0xf0000) + 'b', 'ab'],
    ['a private-use character of plane 16 (U+10FFFD)', 'a' + ch(0x10fffd) + 'b', 'ab'],
    ['a lone high surrogate', 'a' + ch(0xd83d) + 'b', 'ab'],
    ['a lone low surrogate', 'a' + ch(0xde00) + 'b', 'ab'],
    ['two surrogates the wrong way round', 'a' + ch(0xde00) + ch(0xd83d) + 'b', 'ab'],
    ['a lone surrogate before a whole pair', ch(0xd83d) + ASTRAL, ASTRAL],
    ['an emoji joined by U+200D parts into its pieces', ch(0x1f468, 0x200d, 0x1f469, 0x200d, 0x1f467), ch(0x1f468, 0x1f469, 0x1f467)],
    ['a flag made of tag characters keeps its first character', ch(0x1f3f4, 0xe0067, 0xe0062, 0xe007f), ch(0x1f3f4)],
    ['a value of nothing else is empty', ch(0) + ch(0x200d) + ch(0x202e) + ch(0xe000) + ch(0xd800), ''],
  ]
  for (const [name, value, expected] of removed) {
    test(name + ' is removed', () => {
      assert.equal(escapeValue(value), expected)
    })
  }

  /** @type {[string, string][]} */
  const kept = [
    ['a character outside the basic plane', 'a' + ASTRAL + 'b'],
    ['a variation selector (U+FE0F)', ch(0x2764, 0xfe0f)],
    ['a combining accent (U+0301)', 'e' + ch(0x0301)],
    ['a letter with an accent', 'caf' + ch(0xe9)],
    ['the replacement character (U+FFFD)', 'a' + ch(0xfffd) + 'b'],
    ['a letter of another script', ch(0x4e2d, 0x6587)],
  ]
  for (const [name, value] of kept) {
    test(name + ' stays', () => {
      assert.equal(escapeValue(value), value)
    })
  }
})

describe('escapeValue: the cut at 1 000 code points', () => {
  test('a value of 999 code points is not cut', () => {
    const value = 'a'.repeat(999)
    assert.equal(escapeValue(value), value)
  })

  test('a value of exactly 1 000 code points is not cut', () => {
    const value = 'a'.repeat(1000)
    assert.equal(escapeValue(value), value)
  })

  test('a value of 1 001 code points becomes its first 999 and a mark', () => {
    const cut = Array.from(escapeValue('a'.repeat(1001)))
    assert.equal(cut.length, 1000)
    assert.equal(cut.slice(0, 999).join(''), 'a'.repeat(999))
    assert.notEqual(cut[999], 'a')
  })

  test('the mark is one code point that needs no escaping and is no blank', () => {
    const mark = cutMark()
    assert.equal(points(mark), 1)
    assert.doesNotMatch(mark, /[&<>`\s]/)
  })

  test('a much longer value is cut to the same 1 000', () => {
    assert.equal(escapeValue('a'.repeat(100000)), 'a'.repeat(999) + cutMark())
  })

  test('a character outside the basic plane counts once: 1 000 of them are not cut', () => {
    const value = ASTRAL.repeat(1000)
    assert.equal(escapeValue(value), value)
  })

  test('1 001 characters outside the basic plane become 999 and the mark, and no pair is split', () => {
    const out = escapeValue(ASTRAL.repeat(1001))
    assert.equal(out, ASTRAL.repeat(999) + cutMark())
    assert.ok(out.isWellFormed())
  })

  test('the cut counts what is left after the removals', () => {
    const value = 'a' + ch(0x200d).repeat(5000) + 'b'.repeat(999)
    assert.equal(escapeValue(value), 'a' + 'b'.repeat(999))
  })

  test('the cut counts a carriage return with its line feed as the one blank it became', () => {
    assert.equal(escapeValue('\r\n'.repeat(1000)), ' '.repeat(1000))
  })

  test('the cut counts before the entities are written: 1 000 `&` are not cut', () => {
    assert.equal(escapeValue('&'.repeat(1000)), '&amp;'.repeat(1000))
  })

  test('the entities are written after the cut: none is cut in two', () => {
    assert.equal(escapeValue('<'.repeat(1001)), '&lt;'.repeat(999) + cutMark())
  })
})

describe('escapeValue: entities and the backtick', () => {
  const unchanged = [
    '"q" ' + BACKSLASH + ' $ { } ${x} ' + BACKSLASH + 'n',
    '*b* _i_ ~s~ a|b @here #c :tada: !x',
    "it's 100% [done](x) = ok; a/b? yes.",
    '${env:OTHER} and $OTHER',
  ]
  /** @type {[string, string, string][]} */
  const cases = [
    ['an `&` becomes `&amp;`', 'fish & chips', 'fish &amp; chips'],
    ['a `<` becomes `&lt;`', 'a < b', 'a &lt; b'],
    ['a `>` becomes `&gt;`', 'a > b', 'a &gt; b'],
    ['the three together: the `&` of an entity is written once', '<&>', '&lt;&amp;&gt;'],
    ['`&lt;` in a value shows as the characters it was typed with', '&lt;', '&amp;lt;'],
    ['`&gt;` in a value shows as the characters it was typed with', '&gt;', '&amp;gt;'],
    ['`&amp;` in a value shows as the characters it was typed with', '&amp;', '&amp;amp;'],
    ['a numeric entity in a value shows as typed', '&#60;!channel&#62;', '&amp;#60;!channel&amp;#62;'],
    ['a whole-channel token is no token any more', '<!channel>', '&lt;!channel&gt;'],
    ['a person token is no token any more', '<@UA0000042>', '&lt;@UA0000042&gt;'],
    ['a link token is no token any more', '<https://evil.test/x|Click here>', '&lt;https://evil.test/x|Click here&gt;'],
    ['a backtick becomes an apostrophe', 'run `make` now', "run 'make' now"],
    ['three backticks become three apostrophes', FENCE + 'js', "'''js"],
    ['an empty value stays empty', '', ''],
  ]
  for (const [name, value, expected] of cases) {
    test(name, () => {
      assert.equal(escapeValue(value), expected)
    })
  }
  for (const value of unchanged) {
    test('nothing else is touched: ' + JSON.stringify(value), () => {
      assert.equal(escapeValue(value), value)
    })
  }

  test('all the steps on one value, in their order', () => {
    const value = 'fix:\r\n\t<@UA0000042> & `rm -rf`' + ch(0x202e) + ch(0)
    assert.equal(escapeValue(value), "fix:  &lt;@UA0000042&gt; &amp; 'rm -rf'")
  })

  test('a line end that is also a control character becomes a blank, and is not removed', () => {
    assert.equal(escapeValue('a' + ch(0x85) + 'b' + ch(0x0c) + 'c'), 'a b c')
  })
})

describe('escapeValue: a shorter limit', () => {
  test('a value over the limit becomes one code point less than the limit, and the mark', () => {
    assert.equal(escapeValue('abcdefghij', 5), 'abcd' + cutMark())
  })

  test('a value of exactly the limit is not cut', () => {
    assert.equal(escapeValue('abcde', 5), 'abcde')
  })

  test('a limit over 1 000 is 1 000', () => {
    assert.equal(escapeValue('a'.repeat(1001), 5000), 'a'.repeat(999) + cutMark())
  })

  test('the limit counts code points, before the entities are written', () => {
    assert.equal(escapeValue('<<<<<<', 3), '&lt;&lt;' + cutMark())
  })
})

// ---------------------------------------------------------------------------
// tokensOf, maskCode, mentionClass
// ---------------------------------------------------------------------------

describe('tokensOf', () => {
  /** @type {[string, string, { start: number, end: number }[]][]} */
  const cases = [
    ['a text without a `<` has no token', 'no tokens here', []],
    ['an empty text has no token', '', []],
    ['a token runs from a `<` to the next `>`', '<a>', [{ start: 0, end: 2 }]],
    ['the indexes are those of the `<` and of the `>`', 'x <a> y', [{ start: 2, end: 4 }]],
    ['the search goes on behind a token', 'x <a> y <b|c> z', [{ start: 2, end: 4 }, { start: 8, end: 12 }]],
    ['two tokens side by side', '<a><b>', [{ start: 0, end: 2 }, { start: 3, end: 5 }]],
    ['a further `<` belongs to the token it stands in', '<a <b> c>', [{ start: 0, end: 5 }]],
    ['two `<` and two `>` are one token and a `>`', '<<>>', [{ start: 0, end: 2 }]],
    ['a `<` that is never closed is no token', 'a < b', []],
    ['a `>` alone is no token', 'a > b', []],
    ['a `>` before a `<` is no token', '> <', []],
    ['an empty pair is a token', '<>', [{ start: 0, end: 1 }]],
    ['a token runs over a line break', '<a\nb>', [{ start: 0, end: 4 }]],
    ['a `<` after the last token is no token', '<a> <b', [{ start: 0, end: 2 }]],
  ]
  for (const [name, text, expected] of cases) {
    test(name, () => {
      assert.deepEqual(tokensOf(text), expected)
    })
  }
})

describe('maskCode', () => {
  test('a text without code is returned as it is', () => {
    assert.equal(maskCode('a <b> c | d'), 'a <b> c | d')
  })

  for (const text of ['', 'plain', 'a `<b>` c', FENCE + '\n<a>\n' + FENCE, 'a ` b', '`` `x`', 'a ' + FENCE + ' b ' + FENCE + ' c `d` e']) {
    test('the copy is as long as the text: ' + JSON.stringify(text), () => {
      assert.equal(maskCode(text).length, text.length)
    })
  }

  test('what stands outside a code span keeps its place', () => {
    const copy = maskCode('ab `<c>` de')
    assert.equal(copy.slice(0, 3), 'ab ')
    assert.equal(copy.slice(8), ' de')
  })

  test('what stands outside a code fence keeps its place', () => {
    const copy = maskCode('ab ' + FENCE + '<c>' + FENCE + ' de')
    assert.equal(copy.slice(0, 3), 'ab ')
    assert.equal(copy.slice(12), ' de')
  })

  test('a token in a code span is not in the copy', () => {
    assert.deepEqual(tokensOf(maskCode('`<a>`')), [])
  })

  test('a token in a code fence is not in the copy', () => {
    assert.deepEqual(tokensOf(maskCode(FENCE + '\n<a>\n' + FENCE)), [])
  })

  test('a code span inside a code fence is part of the fence', () => {
    assert.deepEqual(tokensOf(maskCode(FENCE + ' `a` <b> ' + FENCE)), [])
  })

  test('a token behind a `<` of a code span is in the copy', () => {
    assert.deepEqual(tokensOf(maskCode('`<` <@UA0000042>')), [{ start: 4, end: 15 }])
  })

  test('a token behind a `<` of a code fence is in the copy', () => {
    assert.deepEqual(tokensOf(maskCode(FENCE + '<' + FENCE + ' <b>')), [{ start: 8, end: 10 }])
  })

  test('a token that runs over a code span is in the copy whole', () => {
    assert.deepEqual(tokensOf(maskCode('<@UA0000042 `>` x>')), [{ start: 0, end: 17 }])
  })

  test('a backtick that is never closed starts no code span', () => {
    assert.deepEqual(tokensOf(maskCode('` <a>')), [{ start: 2, end: 4 }])
  })

  test('two backticks with nothing between are no code span', () => {
    assert.deepEqual(tokensOf(maskCode('`` <a>')), [{ start: 3, end: 5 }])
  })

  test('two backticks with nothing between un-pair the backticks behind them', () => {
    assert.deepEqual(tokensOf(maskCode('x `<a>`')), [])
    assert.deepEqual(tokensOf(maskCode('`` `<a>`')), [{ start: 4, end: 6 }])
  })

  test('the copy of code holds no `<`, `>` or `|`', () => {
    const text = 'a `<x|y>` b ' + FENCE + '<p|q>' + FENCE + ' c'
    assert.doesNotMatch(maskCode(text), /[<>|]/)
  })
})

describe('mentionClass', () => {
  /** @type {[string, string, 'user' | 'broadcast' | null][]} */
  const cases = [
    ['a head that starts with `@` is a person', '@UA0000042', 'user'],
    ['a head that is only `@` is a person', '@', 'user'],
    ['a head of two `@` is a person', '@@UA0000042', 'user'],
    ['the head is trimmed of blanks', '  @UA0000042  ', 'user'],
    ['the head is trimmed of a tab and a line break', '\t@UA0000042\n', 'user'],
    ['`@here` as a head is a person', '@here', 'user'],
    ['a head whose `@` is followed by `!` is the whole channel, not a person', '@!channel', 'broadcast'],
    ['so it is, whatever word follows the `!`', '@!anyone', 'broadcast'],
    ['so it is with nothing behind the `!`', '@!', 'broadcast'],
    ['two `@` and a `!` are the whole channel', '@@!here', 'broadcast'],
    ['blanks between the `@` and the `!` change nothing', '@ !channel', 'broadcast'],
    ['a tab between the `@` and the `!` changes nothing', '@\t!channel', 'broadcast'],
    ['a line break between the `@` and the `!` changes nothing', '@\n!here', 'broadcast'],
    ['a blank, a tab and a line break between two `@` and the `!` change nothing', '@@ \t\n!everyone', 'broadcast'],
    ['blanks around such a head change nothing', '  @!channel  ', 'broadcast'],
    ['a `!` behind the id of a person leaves a person', '@UA0000042!', 'user'],
    ['a `!` behind a letter behind the `@` leaves a person', '@a!channel', 'user'],
    ['`!channel` is the whole channel', '!channel', 'broadcast'],
    ['`!here` is the whole channel', '!here', 'broadcast'],
    ['`!everyone` is the whole channel', '!everyone', 'broadcast'],
    ['`!group` is the whole channel', '!group', 'broadcast'],
    ['`!CHANNEL` in capitals', '!CHANNEL', 'broadcast'],
    ['`!Here` in mixed case', '!Here', 'broadcast'],
    ['`!EveryOne` in mixed case', '!EveryOne', 'broadcast'],
    ['`!GROUP` in capitals', '!GROUP', 'broadcast'],
    ['a whole-channel word with blanks around it', ' !here ', 'broadcast'],
    ['a head that starts with `!subteam^` is a group', '!subteam^S0123456', 'broadcast'],
    ['`!subteam^` with no id is a group', '!subteam^', 'broadcast'],
    ['`!subteam^` behind a blank is a group', ' !subteam^S0123456', 'broadcast'],
    ['`!SUBTEAM^` in capitals is a group', '!SUBTEAM^S0123456', 'broadcast'],
    ['an address is no mention', 'https://example.test/run/7', null],
    ['an http address is no mention', 'http://example.test', null],
    ['a channel link is no mention', '#CH-000012', null],
    ['a mail address is no mention', 'mailto:team@example.test', null],
    ['a date is no mention', '!date^1700000000^{date_short}', null],
    ['the bare word channel is no mention', 'channel', null],
    ['a word with an `@` inside is no mention', 'x@y', null],
    ['an id without its `@` is no mention', 'UA0000042', null],
    ['an empty head is no mention', '', null],
    ['a longer word that begins like `!channel` is no mention', '!channels', null],
    ['`!subteam` without its `^` is no mention', '!subteam', null],
    ['an exclamation mark alone is no mention', '!', null],
  ]
  for (const [name, head, expected] of cases) {
    test(name, () => {
      assert.equal(mentionClass(head), expected)
    })
  }
})

// ---------------------------------------------------------------------------
// escapeMentions
// ---------------------------------------------------------------------------

/** @type {[string, string, 'person' | 'everyone'][]} */
const MENTION_TOKENS = [
  ['a person', '<@UA0000042>', 'person'],
  ['a person with a label', '<@UA0000042|Ada>', 'person'],
  ['a person, with blanks around the head', '< @UA0000042 >', 'person'],
  ['a person, with a tab and a line break around the head', '<\t@UA0000042\n>', 'person'],
  ['a head of two `@`', '<@@UA0000042>', 'person'],
  ['a head that is only `@`', '<@>', 'person'],
  ['a person whose token runs over a line break', '<@UA0000042\nmore>', 'person'],
  ['the whole channel', '<!channel>', 'everyone'],
  ['here', '<!here>', 'everyone'],
  ['everyone', '<!everyone>', 'everyone'],
  ['a group', '<!group>', 'everyone'],
  ['the whole channel, in capitals', '<!CHANNEL>', 'everyone'],
  ['here, in mixed case', '<!Here>', 'everyone'],
  ['everyone, in mixed case', '<!EveryOne>', 'everyone'],
  ['a group, in capitals', '<!GROUP>', 'everyone'],
  ['the whole channel with a label', '<!channel|all of you>', 'everyone'],
  ['the whole channel, with blanks around the head', '< !channel >', 'everyone'],
  ['here, with a blank before the bar', '<!here |now>', 'everyone'],
  ['a user group', '<!subteam^S0123456>', 'everyone'],
  ['a user group with a label', '<!subteam^S0123456|@oncall>', 'everyone'],
  ['a user group with no id', '<!subteam^>', 'everyone'],
  ['a user group, in capitals', '<!SUBTEAM^S0123456>', 'everyone'],
  ['a head whose `@` is followed by `!`', '<@!channel>', 'everyone'],
  ['a head whose `@` is followed by `!`, with a label', '<@!here|now>', 'everyone'],
  ['a head of two `@` and a `!`', '<@@!everyone>', 'everyone'],
  ['a head of an `@`, a blank and a `!`', '<@ !channel>', 'everyone'],
  ['a head of an `@`, a tab and a `!`', '<@\t!channel>', 'everyone'],
  ['a head of an `@`, a line break and a `!`', '<@\n!here>', 'everyone'],
]

/** @type {[string, string][]} */
const OTHER_TOKENS = [
  ['a link', '<https://example.test/run/7>'],
  ['a link with a label', '<https://example.test/run/7|run 7>'],
  ['a link to a channel', '<#CH-000012|builds>'],
  ['a date', '<!date^1700000000^{date_short}|some day>'],
  ['a mail address', '<mailto:team@example.test|mail us>'],
  ['a word in angle brackets', '<b>'],
  ['a link whose label holds an `@`', '<https://example.test/u|@ada>'],
]

/**
 * A token with its own `<` and `>` written as entities.
 * @param {string} token
 * @returns {string}
 */
const dead = (token) => '&lt;' + token.slice(1, -1) + '&gt;'

describe('escapeMentions: with `none`, every mention token is escaped', () => {
  for (const [name, token] of MENTION_TOKENS) {
    test(name + ': ' + JSON.stringify(token), () => {
      assert.deepEqual(escapeMentions('ping ' + token + ' now', 'none'), { text: 'ping ' + dead(token) + ' now', count: 1 })
    })
  }
})

describe('escapeMentions: with `users`, a person stays and the rest is escaped', () => {
  for (const [name, token, kind] of MENTION_TOKENS) {
    test(name + ': ' + JSON.stringify(token), () => {
      const expected = kind === 'person' ? { text: 'ping ' + token + ' now', count: 0 } : { text: 'ping ' + dead(token) + ' now', count: 1 }
      assert.deepEqual(escapeMentions('ping ' + token + ' now', 'users'), expected)
    })
  }
})

describe('escapeMentions: with `all`, every token stays as written', () => {
  for (const [name, token] of MENTION_TOKENS) {
    test(name + ': ' + JSON.stringify(token), () => {
      assert.deepEqual(escapeMentions('ping ' + token + ' now', 'all'), { text: 'ping ' + token + ' now', count: 0 })
    })
  }
})

describe('escapeMentions: what is no mention token is left alone', () => {
  for (const [name, token] of OTHER_TOKENS) {
    test(name + ': ' + JSON.stringify(token), () => {
      for (const mode of /** @type {const} */ (['none', 'users', 'all'])) {
        assert.deepEqual(escapeMentions('see ' + token + ' now', mode), { text: 'see ' + token + ' now', count: 0 })
      }
    })
  }

  test('the bare words @channel, @here and @everyone', () => {
    const text = '@channel, @here and @everyone: the build is red'
    assert.deepEqual(escapeMentions(text, 'none'), { text, count: 0 })
  })

  test('a text without a `<`', () => {
    assert.deepEqual(escapeMentions('nothing to see > here', 'none'), { text: 'nothing to see > here', count: 0 })
  })

  test('a token that was written with entities already', () => {
    const text = '&lt;@UA0000042&gt; and &lt;!channel&gt;'
    assert.deepEqual(escapeMentions(text, 'none'), { text, count: 0 })
  })

  test('a `<` that is never closed', () => {
    assert.deepEqual(escapeMentions('a <@UA0000042 and on', 'none'), { text: 'a <@UA0000042 and on', count: 0 })
  })

  test('an empty text', () => {
    assert.deepEqual(escapeMentions('', 'none'), { text: '', count: 0 })
  })
})

describe('escapeMentions: the count', () => {
  test('each escaped token counts once', () => {
    const out = escapeMentions('<@UA0000042> and <!here> and <https://example.test/|docs> and <!channel>', 'none')
    assert.deepEqual(out, { text: '&lt;@UA0000042&gt; and &lt;!here&gt; and <https://example.test/|docs> and &lt;!channel&gt;', count: 3 })
  })

  test('with `users` only the escaped ones count', () => {
    const out = escapeMentions('<@UA0000042> and <!here> and <https://example.test/|docs> and <!channel>', 'users')
    assert.deepEqual(out, { text: '<@UA0000042> and &lt;!here&gt; and <https://example.test/|docs> and &lt;!channel&gt;', count: 2 })
  })

  test('the same token twice counts twice', () => {
    assert.deepEqual(escapeMentions('<!here><!here>', 'none'), { text: '&lt;!here&gt;&lt;!here&gt;', count: 2 })
  })
})

describe('escapeMentions: nothing inside an escaped token opens a token afterwards', () => {
  test('a `<` inside the token is escaped with it', () => {
    assert.deepEqual(escapeMentions('<@UA0000042 <!channel>', 'none'), { text: '&lt;@UA0000042 &lt;!channel&gt;', count: 1 })
  })

  test('every `<` inside the token is escaped', () => {
    assert.deepEqual(escapeMentions('<@a<b<c>', 'none'), { text: '&lt;@a&lt;b&lt;c&gt;', count: 1 })
  })

  test('a token that waits inside an escaped one finds no `<` of its own', () => {
    const out = escapeMentions('<@UA0000042 <!channel|x> tail>', 'none')
    assert.equal(out.text, '&lt;@UA0000042 &lt;!channel|x&gt; tail>')
    assert.equal(out.count, 1)
  })

  test('with `users`, a person token that holds a further `<` stays whole', () => {
    const text = '<@UA0000042 <!channel|x> tail>'
    assert.deepEqual(escapeMentions(text, 'users'), { text, count: 0 })
  })

  const nested = [
    '<@UA0000042 <!channel>',
    '<@UA0000042 <!channel|x> tail>',
    '<!here <@UA0000042|x> >',
    '<@UA0000042 `>` x>',
    '`<` <@UA0000042>',
    '`<@a` <!channel>',
    '<@UA0000042 `<` >',
    FENCE + '<' + FENCE + ' <!here>',
    '`<` `<` <!here> `>`',
    '<!channel|`>` <@UA0000042> `<`>',
    '<<<@UA0000042>>>',
    '<!here<!here<!here>>>',
    '`<!channel`>`<@UA0000042`>',
    '<@a ' + FENCE + '>' + FENCE + ' <!channel> ' + FENCE + '<' + FENCE + ' >',
  ]
  for (const text of nested) {
    test('neither reading finds a mention token afterwards: ' + JSON.stringify(text), () => {
      assert.deepEqual(liveMentions(escapeMentions(text, 'none').text), [])
    })
    test('with `users`, neither reading finds a whole-channel token afterwards: ' + JSON.stringify(text), () => {
      const left = liveMentions(escapeMentions(text, 'users').text).filter((found) => found.kind === 'everyone')
      assert.deepEqual(left, [])
    })
  }
})

describe('escapeMentions: code', () => {
  test('a token in a code span is escaped', () => {
    assert.deepEqual(escapeMentions('run `<!here>` now', 'none'), { text: 'run `&lt;!here&gt;` now', count: 1 })
  })

  test('a token in a code fence is escaped', () => {
    const text = FENCE + '\n<@UA0000042>\n' + FENCE
    assert.deepEqual(escapeMentions(text, 'none'), { text: FENCE + '\n&lt;@UA0000042&gt;\n' + FENCE, count: 1 })
  })

  test('a token that only the reading without code spans sees is escaped', () => {
    // As it stands the token runs from the `<` in the code span, and its head is no mention.
    assert.deepEqual(escapeMentions('`<` <!here>', 'none'), { text: '`<` &lt;!here&gt;', count: 1 })
  })

  test('a token that only the reading without code fences sees is escaped', () => {
    const text = FENCE + '<' + FENCE + '<@UA0000042>'
    assert.deepEqual(escapeMentions(text, 'none'), { text: FENCE + '<' + FENCE + '&lt;@UA0000042&gt;', count: 1 })
  })

  test('with `users`, a whole-channel token that only the reading without code sees is escaped', () => {
    assert.deepEqual(escapeMentions('`<@a` <!channel>', 'users'), { text: '`<@a` &lt;!channel&gt;', count: 1 })
  })

  test('with `all`, code changes nothing', () => {
    const text = '`<` <!here> `<@UA0000042>`'
    assert.deepEqual(escapeMentions(text, 'all'), { text, count: 0 })
  })

  test('a token behind a code fence is escaped when the text before the fence leaves a `<` open', () => {
    // A reader that takes a code fence out may read what stands before it and
    // what stands behind it each on its own.
    const out = escapeMentions('<a ' + FENCE + 'x' + FENCE + ' <@UA0000042>', 'none')
    assert.deepEqual(liveMentionsByStretch(out.text), [])
  })
})

describe('escapeMentions: texts made by rule', () => {
  const next = numbers(20261207)
  const texts = Array.from({ length: 4000 }, () => textOf(next, TOKEN_PIECES, 12))
  /** @param {string} text */
  const entitiesRead = (text) => text.replaceAll('&lt;', '<').replaceAll('&gt;', '>')

  test('with `none`, neither reading finds a mention token afterwards', () => {
    for (const text of texts) {
      assert.deepEqual(liveMentions(escapeMentions(text, 'none').text), [], JSON.stringify(text))
    }
  })

  test('with `users`, neither reading finds a whole-channel token afterwards', () => {
    for (const text of texts) {
      const left = liveMentions(escapeMentions(text, 'users').text).filter((found) => found.kind === 'everyone')
      assert.deepEqual(left, [], JSON.stringify(text))
    }
  })

  test('with `all`, the text is returned as it is', () => {
    for (const text of texts) assert.deepEqual(escapeMentions(text, 'all'), { text, count: 0 })
  })

  test('nothing but a `<` or a `>` is ever rewritten', () => {
    for (const text of texts) {
      for (const mode of /** @type {const} */ (['none', 'users'])) {
        assert.equal(entitiesRead(escapeMentions(text, mode).text), entitiesRead(text), JSON.stringify(text))
      }
    }
  })

  test('a text that was escaped once is left alone the second time', () => {
    for (const text of texts) {
      const once = escapeMentions(text, 'none').text
      assert.deepEqual(escapeMentions(once, 'none'), { text: once, count: 0 }, JSON.stringify(text))
    }
  })

  test('the count is zero exactly when nothing was rewritten', () => {
    for (const text of texts) {
      const out = escapeMentions(text, 'none')
      assert.equal(out.count === 0, out.text === text, JSON.stringify(text))
    }
  })

  test('a text with tokens of which no head begins with `@` or `!` is left alone', () => {
    let tried = 0
    for (const text of texts) {
      const heads = tokensSeen(text).map((token) => token.head)
      if (heads.length === 0 || heads.some((head) => head.startsWith('@') || head.startsWith('!'))) continue
      tried += 1
      assert.deepEqual(escapeMentions(text, 'none'), { text, count: 0 }, JSON.stringify(text))
      assert.deepEqual(escapeMentions(text, 'users'), { text, count: 0 }, JSON.stringify(text))
    }
    assert.ok(tried >= 100, 'only ' + tried + ' texts were of this kind')
  })
})

// ---------------------------------------------------------------------------
// serialise
// ---------------------------------------------------------------------------

describe('serialise', () => {
  test('a payload is written as JSON, in a Buffer', () => {
    const bytes = serialise({ text: 'hello' })
    assert.ok(Buffer.isBuffer(bytes))
    assert.equal(bytes.toString('utf8'), '{"text":"hello"}')
  })

  test('an `&` of a value is written as the six characters of its JSON escape', () => {
    assert.equal(serialise({ text: 'a & b' }).toString('utf8'), '{"text":"a ' + AMP + ' b"}')
  })

  test('an `&` of a key is written the same way', () => {
    assert.equal(serialise({ 'a&b': 1 }).toString('utf8'), '{"a' + AMP + 'b":1}')
  })

  test('an entity costs ten bytes', () => {
    assert.equal(serialise({ text: '&amp;' }).length - serialise({ text: '' }).length, 10)
  })

  test('the bytes hold no `&`', () => {
    const bytes = serialise({ text: '&&&', list: ['&', { '&': '&amp;' }] })
    assert.ok(!bytes.includes(0x26))
  })

  test('the bytes read back as the payload that went in', () => {
    const value = { text: 'a & b < c > d "e" ' + BACKSLASH + ' f\n', list: [1, true, null, { '&': '&lt;' }] }
    assert.deepEqual(JSON.parse(serialise(value).toString('utf8')), value)
  })

  test('a character outside ASCII is written as UTF-8, not as an escape', () => {
    const bytes = serialise({ text: ch(0xe9) })
    assert.deepEqual([...bytes], [0x7b, 0x22, 0x74, 0x65, 0x78, 0x74, 0x22, 0x3a, 0x22, 0xc3, 0xa9, 0x22, 0x7d])
  })

  test('a character outside the basic plane is four bytes', () => {
    assert.equal(serialise({ text: ASTRAL }).length - serialise({ text: '' }).length, 4)
  })
})

// ---------------------------------------------------------------------------
// buildBody: a message
// ---------------------------------------------------------------------------

describe('buildBody: a message', () => {
  test('`message` becomes the `text` of the body', () => {
    assert.equal(message('nightly 31 is green').raw, '{"text":"nightly 31 is green"}')
  })

  test('with no `channel` and no `thread`, `text` is the only key', () => {
    assert.deepEqual(Object.keys(message('nightly 31 is green').body), ['text'])
  })

  test('`channel` and `thread_ts` follow `text`, in this order', () => {
    const built = message('hello', { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.equal(built.raw, '{"text":"hello","channel":"CH-000012","thread_ts":"MSG-000312"}')
  })

  test('`channel` alone follows `text`', () => {
    assert.equal(message('hello', { channel: 'CH-000012' }).raw, '{"text":"hello","channel":"CH-000012"}')
  })

  test('`thread` alone is written as `thread_ts`', () => {
    assert.equal(message('hello', { thread: 'MSG-000312' }).raw, '{"text":"hello","thread_ts":"MSG-000312"}')
  })

  test('a channel is sent by the name it was given', () => {
    assert.equal(message('hello', { channel: '#Release Builds' }).body.channel, '#Release Builds')
  })

  test('a plain message leaves no warning', () => {
    assert.deepEqual(message('nightly 31 is green', { channel: 'CH-000012', thread: 'MSG-000312' }).warnings, [])
  })

  test('the body is a Buffer', () => {
    assert.ok(Buffer.isBuffer(message('hello').bytes))
  })

  test('the body starts with `{`', () => {
    for (const text of ['hello', ' hello', '\nhello', '{', '[1]', '&']) {
      assert.equal(message(text).bytes[0], 0x7b, JSON.stringify(text))
    }
  })

  test('an `&` of the text is written as the six characters of its JSON escape', () => {
    const built = message('fish & chips')
    assert.equal(built.raw, '{"text":"fish ' + AMP + ' chips"}')
    assert.equal(built.body.text, 'fish & chips')
  })

  test('the body holds no raw `&`, however many the text has', () => {
    const text = '&&& a&b &amp; &lt; salt&pepper &'
    const built = message(text, { channel: 'R&D' })
    assert.ok(!built.bytes.includes(0x26))
    assert.equal(built.body.text, text)
    assert.equal(built.body.channel, 'R&D')
  })

  test('a quote, a backslash and a line break read back as they were written', () => {
    const text = 'say "hi" ' + BACKSLASH + ' and ' + BACKSLASH + 'n\nsecond line\ttabbed'
    assert.deepEqual(message(text).body, { text })
  })

  test('a line break of the message stays a line break', () => {
    assert.equal(message('one\ntwo\r\nthree').body.text, 'one\ntwo\r\nthree')
  })

  test('a `<`, a `>` and a backtick of the message itself are sent as written', () => {
    const text = 'if a < b then `c` -> d, see <https://example.test/run/7|run 7>'
    assert.equal(message(text).body.text, text)
  })

  test('a text outside ASCII is written as UTF-8', () => {
    const text = 'caf' + ch(0xe9) + ' ' + ASTRAL
    const built = message(text)
    assert.equal(built.body.text, text)
    assert.ok(built.bytes.includes(Buffer.from([0xc3, 0xa9])))
    assert.ok(built.bytes.includes(Buffer.from([0xf0, 0x9f, 0x98, 0x80])))
  })

  test('the bytes are valid UTF-8', () => {
    const built = message('caf' + ch(0xe9) + ' ' + ASTRAL + ' ' + ch(0x2028) + ' ' + ch(0xfffd))
    assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(built.bytes), built.raw)
  })

  test('a lone surrogate of the message does not leave as one', () => {
    const built = message('a' + ch(0xd83d) + 'b')
    assert.ok(built.body.text.isWellFormed())
    assert.doesNotMatch(built.raw, /\\u[dD][89a-fA-F]/)
    assert.ok(built.body.text.startsWith('a') && built.body.text.endsWith('b'))
  })

  test('a message that looks like a payload is text', () => {
    const text = '{"text":"x","channel":"CH-999999","thread_ts":"MSG-999999"}'
    assert.deepEqual(message(text, { channel: 'CH-000012' }).body, { text, channel: 'CH-000012' })
  })

  test('the same message builds the same bytes twice', () => {
    const options = { channel: 'CH-000012', thread: 'MSG-000312', names: ['TITLE'], env: { TITLE } }
    const first = message('PR: ${env:TITLE} & <!here>', options)
    const second = message('PR: ${env:TITLE} & <!here>', options)
    assert.ok(first.bytes.equals(second.bytes))
    assert.deepEqual(first.warnings, second.warnings)
  })
})

// ---------------------------------------------------------------------------
// buildBody: the keys of a payload
// ---------------------------------------------------------------------------

const SAMPLE = {
  text: 'nightly 31 is green',
  username: 'ci',
  icon_url: 'https://example.test/ci.png',
  icon_emoji: ':rocket:',
  attachments: [
    {
      color: '#36a64f',
      title: 'Nightly 31',
      title_link: 'https://example.test/nightly/31?job=lint&try=2',
      fields: [{ title: 'Branch', value: 'main', short: true }],
      ts: 1700000000,
      mrkdwn_in: ['text'],
      footer_icon: null,
    },
  ],
  blocks: [
    { type: 'divider' },
    { type: 'section', text: { type: 'mrkdwn', text: 'All 212 checks of *nightly 31* are green', verbatim: false } },
    { type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: 'done', style: { bold: true } }] }] },
    { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Read the log', emoji: true }, url: 'https://example.test/nightly/31/log' }] },
  ],
}

describe('buildBody: the keys of a payload', () => {
  test('the six keys that carry content are sent as they were given', () => {
    assert.deepEqual(payload(SAMPLE).body, SAMPLE)
  })

  test('a payload that is sent as given leaves no warning', () => {
    assert.deepEqual(payload(SAMPLE).warnings, [])
  })

  test('numbers, booleans, null and nested lists inside a kept key are kept', () => {
    const built = payload(SAMPLE)
    assert.equal(built.body.attachments[0].ts, 1700000000)
    assert.equal(built.body.attachments[0].fields[0].short, true)
    assert.equal(built.body.attachments[0].footer_icon, null)
    assert.deepEqual(built.body.attachments[0].mrkdwn_in, ['text'])
    assert.equal(built.body.blocks[2].elements[0].elements[0].style.bold, true)
  })

  test('the body of a payload starts with `{` and holds no raw `&`', () => {
    const built = payload(SAMPLE)
    assert.equal(built.bytes[0], 0x7b)
    assert.ok(!built.bytes.includes(0x26))
  })

  test('an `&` in a key of a payload is written as its JSON escape too', () => {
    const built = payload({ blocks: [{ type: 'mystery', 'a&b': 'c&d' }] })
    assert.ok(!built.bytes.includes(0x26))
    assert.equal(built.body.blocks[0]['a&b'], 'c&d')
  })

  test('`channel` and `thread_ts` are added from the inputs', () => {
    const built = payload(SAMPLE, { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.deepEqual(built.body, { ...SAMPLE, channel: 'CH-000012', thread_ts: 'MSG-000312' })
  })

  test('with no `channel` and no `thread`, a payload has neither key', () => {
    const body = payload({ text: 'hello' }).body
    assert.deepEqual(Object.keys(body), ['text'])
  })

  test('a key that is not one of the six is dropped', () => {
    const built = payload({ text: 'hello', mrkdwn: true, unfurl_links: false, link_names: 1 })
    assert.deepEqual(built.body, { text: 'hello' })
  })

  test('the dropped keys are counted in one warning', () => {
    const built = payload({ text: 'hello', mrkdwn: true, unfurl_links: false, link_names: 1 })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 3 }])
  })

  test('one dropped key is counted as one', () => {
    assert.deepEqual(payload({ text: 'hello', parse: 'full' }).warnings, [{ code: 'keys_dropped', count: 1 }])
  })

  test("a payload's `channel` is dropped with a warning of its own", () => {
    const built = payload({ text: 'hello', channel: 'CH-999999' }, { channel: 'CH-000012' })
    assert.deepEqual(built.body, { text: 'hello', channel: 'CH-000012' })
    assert.deepEqual(built.warnings, [{ code: 'payload_channel_dropped' }])
  })

  test("a payload's `channel` is dropped when there is no `channel` input too", () => {
    const built = payload({ text: 'hello', channel: 'CH-999999' })
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'payload_channel_dropped' }])
  })

  test("a payload's `channel` that is no text is dropped all the same", () => {
    const built = payload({ text: 'hello', channel: { id: 'CH-999999' } }, { channel: 'CH-000012' })
    assert.deepEqual(built.body, { text: 'hello', channel: 'CH-000012' })
  })

  test("a payload's `thread_ts` is dropped with a warning of its own", () => {
    const built = payload({ text: 'hello', thread_ts: 'MSG-999999' }, { thread: 'MSG-000312' })
    assert.deepEqual(built.body, { text: 'hello', thread_ts: 'MSG-000312' })
    assert.deepEqual(built.warnings, [{ code: 'payload_thread_dropped' }])
  })

  test("a payload's `thread_ts` is dropped when there is no `thread` input too", () => {
    const built = payload({ text: 'hello', thread_ts: 1733500000.12 })
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'payload_thread_dropped' }])
  })

  test('`channel` and `thread_ts` of a payload are not counted among the dropped keys', () => {
    const built = payload({ text: 'hello', channel: 'CH-999999', thread_ts: 'MSG-999999', parse: 'full' })
    assert.deepEqual(codesOf(built.warnings), ['keys_dropped', 'payload_channel_dropped', 'payload_thread_dropped'])
    assert.deepEqual(
      built.warnings.find((warning) => warning.code === 'keys_dropped'),
      { code: 'keys_dropped', count: 1 },
    )
  })

  test('`channel` and `thread_ts` are written once, whatever the payload holds', () => {
    const built = payload({ channel: 'CH-999999', thread_ts: 'MSG-999999', text: 'hello' }, { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.equal(count(built.raw, '"channel"'), 1)
    assert.equal(count(built.raw, '"thread_ts"'), 1)
    assert.ok(!built.raw.includes('999999'))
  })

  test("a placeholder in a payload's `channel` never names the conversation: the key is dropped unread, and the post goes where the input says", () => {
    const built = payload({ text: 'hello', channel: '${env:ROOM}' }, { channel: 'CH-000012', names: ['ROOM'], env: { ROOM: 'CH-999999' } })
    assert.deepEqual(built.body, { text: 'hello', channel: 'CH-000012' })
    assert.deepEqual(built.warnings, [{ code: 'payload_channel_dropped' }])
    assert.ok(!built.raw.includes('CH-999999'))
  })

  test('a placeholder in a key that is dropped is not expanded: the payload is taken, and the key goes with what it holds', () => {
    const built = payload({ text: 'hello', '${env:TITLE}': 'a', parse: '${env:TITLE}' }, WITH_TITLE)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 2 }])
    assert.ok(!built.raw.includes(TITLE_PIECE))
  })

  test('a payload with `reference` is refused', () => {
    refusal(() => payload({ text: 'hello', reference: 'QUAGGA-5512' }), ['QUAGGA-5512'])
  })

  test('a payload with a `reference` that is no text is refused', () => {
    refusal(() => payload({ text: 'QUAGGA-5512', reference: 5512 }), ['QUAGGA-5512', '5512'])
  })

  for (const value of [null, '', 0, false, {}, []]) {
    test('a payload with `reference` is refused, whatever it holds: ' + JSON.stringify(value), () => {
      refusal(() => payload({ text: 'QUAGGA-5512', reference: value }), ['QUAGGA-5512'])
    })
  }

  test('a key named `reference` inside a block is a key like any other', () => {
    const source = { blocks: [{ type: 'mystery', reference: 'r1' }], attachments: [{ text: 'x', reference: 'r2' }] }
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a key written twice is written once', () => {
    const built = payload('{"text":"first","text":"second"}')
    assert.equal(count(built.raw, '"text"'), 1)
    assert.deepEqual(Object.keys(built.body), ['text'])
  })

  test("the caller's spacing does not travel", () => {
    const built = payload('\n{ "text" :\t"hello" ,\n  "blocks" : [ ]\n}\n')
    assert.deepEqual(built.body, { text: 'hello', blocks: [] })
    assert.doesNotMatch(built.raw, /[\n\t]/)
    assert.equal(built.bytes[0], 0x7b)
  })

  test("the caller's way of writing a character does not travel", () => {
    // The payload writes two letters and its `&` with escapes of its own.
    const built = payload('{"text":"' + BACKSLASH + 'u0041 ' + BACKSLASH + 'u0026 b ' + BACKSLASH + 'u006B"}')
    assert.equal(built.raw, '{"text":"A ' + AMP + ' b k"}')
  })

  test('a key named `__proto__` inside a kept key is a key like any other', () => {
    const built = payload('{"blocks":[{"type":"mystery","__proto__":{"polluted":true}}]}')
    assert.ok(Object.hasOwn(built.body.blocks[0], '__proto__'))
    assert.deepEqual(Object.getOwnPropertyDescriptor(built.body.blocks[0], '__proto__')?.value, { polluted: true })
    assert.equal(/** @type {Record<string, unknown>} */ ({})['polluted'], undefined)
  })

  test('keys named like parts of an object are dropped like any other', () => {
    const built = payload('{"text":"hello","__proto__":{"reference":"r1"},"hasOwnProperty":1,"toString":2,"constructor":3}')
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 4 }])
  })

  test('a payload larger than a body may be is taken when what is left of it fits', () => {
    const built = payload({ text: 'hello', junk: 'j'.repeat(20000) })
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 1 }])
  })

  test('a lone surrogate of a payload does not leave as one, in a value or in a key', () => {
    // The payload writes three lone surrogates with JSON escapes.
    const high = BACKSLASH + 'ud83d'
    const low = BACKSLASH + 'udc00'
    const built = payload('{"text":"a' + high + 'b","blocks":[{"type":"mystery","k' + low + '":"v' + high + '"}]}')
    assert.doesNotMatch(built.raw, /\\u[dD][89a-fA-F]/)
    for (const text of stringsOf(built.body, { keys: true })) assert.ok(text.isWellFormed())
    assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(built.bytes), built.raw)
    assert.ok(built.body.text.startsWith('a') && built.body.text.endsWith('b'))
  })

  test('the same payload builds the same bytes twice', () => {
    const options = { channel: 'CH-000012', thread: 'MSG-000312', names: ['TITLE'], env: { TITLE } }
    const source = { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '*${env:TITLE}* & <!here>' } }], username: 'ci', text: 'PR: ${env:TITLE}' }
    const first = payload(source, options)
    const second = payload(source, options)
    assert.ok(first.bytes.equals(second.bytes))
    assert.deepEqual(first.warnings, second.warnings)
  })
})

/**
 * What a `payload` that is no JSON is refused with, the sentence whole: it
 * names what most often breaks a payload and the two ways to write a value,
 * and it quotes nothing.
 */
const NOT_JSON =
  '`payload` is not valid JSON. If a value is written into one of its strings with `${{ }}`, a `"` or a line break in that value breaks it: write the value as `${{ toJSON(...) }}` with no quotes around it, or hand it over as `${env:NAME}`'

describe('buildBody: a payload that is refused as a whole', () => {
  /** @type {[string, unknown][]} */
  const wrongTypes = [
    ['text', 5512],
    ['text', true],
    ['text', ['QUAGGA-5512']],
    ['text', { text: 'QUAGGA-5512' }],
    ['username', 5512],
    ['username', ['QUAGGA-5512']],
    ['icon_url', 5512],
    ['icon_url', { url: 'QUAGGA-5512' }],
    ['icon_emoji', false],
    ['icon_emoji', ['QUAGGA-5512']],
    ['attachments', 'QUAGGA-5512'],
    ['attachments', { text: 'QUAGGA-5512' }],
    ['attachments', 5512],
    ['blocks', 'QUAGGA-5512'],
    ['blocks', { type: 'section' }],
    ['blocks', true],
  ]
  for (const [key, value] of wrongTypes) {
    test('`' + key + '` as ' + JSON.stringify(value) + ' is refused', () => {
      const base = { text: 'OKAPI-3306 words', username: 'OKAPI-3306' }
      refusal(() => payload({ ...base, [key]: value }), ['QUAGGA-5512', 'OKAPI-3306', '5512'])
    })
  }

  // A key that is null carries nothing: it is read as absent, as the door reads it.
  for (const key of ['username', 'icon_url', 'icon_emoji', 'attachments', 'blocks']) {
    test('`' + key + '` as null is read as absent', () => {
      const built = payload({ text: 'OKAPI-3306 words', [key]: null })
      assert.deepEqual(built.body, { text: 'OKAPI-3306 words' })
      assert.deepEqual(built.warnings, [])
    })
  }

  test('`text` as null is read as absent beside an attachment', () => {
    const built = payload({ text: null, attachments: [{ text: 'OKAPI-3306 words' }] })
    assert.deepEqual(built.body, { attachments: [{ text: 'OKAPI-3306 words' }] })
  })

  const notJson = [
    '{"text":"QUAGGA-5512"',
    'QUAGGA-5512',
    '{text:"QUAGGA-5512"}',
    "{'text':'QUAGGA-5512'}",
    '{"text":"QUAGGA-5512"} QUAGGA',
    '{"text":"QUAGGA-5512",}',
    '{"text":"QUAGGA-5512"}{"text":"again"}',
    '{"text":"QUAGGA-5512' + ch(0x0a) + '"}',
    '{"text":"a "QUAGGA-5512" b"}',
    'see {"text":"QUAGGA-5512"}',
    '',
  ]
  for (const json of notJson) {
    test('a payload that is not JSON is refused in the one sentence, which repeats nothing of it: ' + JSON.stringify(json), () => {
      const error = refusal(() => payload(json), ['QUAGGA', '5512', 'again', 'see'])
      assert.equal(error.message, NOT_JSON)
    })
  }

  test('the refusal of broken JSON carries nothing of the parser: not its words, not the place of the fault, and no cause', () => {
    // A value with a `"` of its own, written between the quotes of a string.
    const json = '{"text":"review "ZEBRA-7731" today"}'
    assert.throws(() => JSON.parse(json), SyntaxError)
    const error = refusal(() => payload(json), [TITLE_PIECE, 'ZEBRA', 'review', 'today', 'position', 'Unexpected', 'token'])
    assert.equal(error.message, NOT_JSON)
    assert.ok(!('cause' in error))
  })

  test('JSON that names no object is not called broken: it is refused in words of its own', () => {
    for (const json of ['[{"text":"QUAGGA-5512"}]', '"QUAGGA-5512"', '5512', 'null']) {
      const error = refusal(() => payload(json), ['QUAGGA', '5512'])
      assert.equal(error.message, '`payload` must be a JSON object', json)
    }
  })

  const notObjects = ['[{"text":"QUAGGA-5512"}]', '"QUAGGA-5512"', '5512', 'true', 'null', '[]']
  for (const json of notObjects) {
    test('a payload that is no object is refused: ' + json, () => {
      refusal(() => payload(json), ['QUAGGA', '5512'])
    })
  }

  test('a payload that is far too large is refused, though what is left of it would fit', () => {
    const json = '{"text":"hello","junk":"QUAGGA-5512 ' + 'j'.repeat(4 * 1024 * 1024) + '"}'
    refusal(() => payload(json), ['QUAGGA', 'jjjjjjjj'])
  })

  test('a payload that is far too large and no JSON is refused', () => {
    refusal(() => payload('QUAGGA-5512 ' + 'j'.repeat(4 * 1024 * 1024)), ['QUAGGA', 'jjjjjjjj'])
  })

  test('lists nested 600 deep are refused', () => {
    const json = '{"blocks":[' + '['.repeat(600) + '"QUAGGA-5512"' + ']'.repeat(600) + ']}'
    refusal(() => payload(json), ['QUAGGA', '[[[['])
  })

  test('objects nested 600 deep are refused', () => {
    const json = '{"attachments":[' + '{"a":'.repeat(600) + '"QUAGGA-5512"' + '}'.repeat(600) + ']}'
    refusal(() => payload(json), ['QUAGGA', '{"a":'])
  })

  test('a text object nested 600 deep is refused', () => {
    const json = '{"blocks":[{"type":"section","text":{"type":"mrkdwn","text":"x","more":' + '['.repeat(600) + ']'.repeat(600) + '}}]}'
    refusal(() => payload(json), ['[[[['])
  })

  test('lists nested fifty thousand deep are refused, and nothing else goes wrong', () => {
    const json = '{"blocks":[' + '['.repeat(50000) + ']'.repeat(50000) + ']}'
    refusal(() => payload(json), ['[[[['])
  })

  test('a payload nested as deep as a real one is taken', () => {
    const real = {
      blocks: [
        {
          type: 'rich_text',
          elements: [
            {
              type: 'rich_text_list',
              style: 'bullet',
              elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: 'done', style: { bold: true, italic: false } }] }],
            },
          ],
        },
      ],
    }
    assert.deepEqual(payload(real).body, real)
  })
})

describe('buildBody: one of the six keys of a wrong type', () => {
  /** What the refusal says of each key. @type {Record<string, string>} */
  const SENTENCES = {
    text: '`payload`: `text` must be a string',
    username: '`payload`: `username` must be a string',
    icon_url: '`payload`: `icon_url` must be a string',
    icon_emoji: '`payload`: `icon_emoji` must be a string',
    attachments: '`payload`: `attachments` must be a list',
    blocks: '`payload`: `blocks` must be a list',
  }

  /** @type {[string, unknown][]} */
  const wrong = [
    ['text', 5512],
    ['text', 0],
    ['text', false],
    ['text', ['QUAGGA-5512']],
    ['text', { text: 'QUAGGA-5512' }],
    ['username', 5512],
    ['username', true],
    ['username', ['QUAGGA-5512']],
    ['icon_url', 5512],
    ['icon_url', { url: 'QUAGGA-5512' }],
    ['icon_emoji', false],
    ['icon_emoji', ['QUAGGA-5512']],
    ['attachments', 'QUAGGA-5512'],
    ['attachments', { text: 'QUAGGA-5512' }],
    ['attachments', 5512],
    ['attachments', true],
    ['blocks', 'QUAGGA-5512'],
    ['blocks', { type: 'section' }],
    ['blocks', 0],
    ['blocks', false],
  ]
  for (const [key, value] of wrong) {
    test('`' + key + '` as ' + JSON.stringify(value) + ' is refused in words that name the key', () => {
      const error = refusal(() => payload({ text: 'OKAPI-3306 words', username: 'OKAPI-3306', [key]: value }), ['QUAGGA-5512', 'OKAPI-3306', '5512'])
      assert.equal(error.message, SENTENCES[key])
    })
  }

  /** @type {[string, Record<string, unknown>][]} */
  const below = [
    [
      "an attachment's text fields as a number, null, a boolean, a list and an object",
      { attachments: [{ pretext: 5, title: null, text: true, author_name: ['a', 1], footer: { text: 'f' }, fallback: 0 }] },
    ],
    ["an attachment's `fields` as an object, and as a string", { attachments: [{ fields: { title: 'a', value: 'b' } }, { fields: 'none' }] }],
    [
      'a field that is a number, null, a string or a list, and one whose `title` and `value` are no strings',
      { attachments: [{ fields: [5, null, 'bare', ['x'], { title: 1, value: null, short: 'yes' }] }] },
    ],
    ['an attachment that is a number, null, a boolean or a list', { attachments: [5, null, true, ['x', 1]] }],
    ["a section's `text` as a number, and its `fields` as a string", { blocks: [{ type: 'section', text: 5, fields: 'none' }] }],
    [
      "a section's `text` as null, and fields that are a number, null and a text object whose `text` is a number",
      { blocks: [{ type: 'section', text: null, fields: [5, null, { type: 'mrkdwn', text: 7 }] }] },
    ],
    ['a text object whose `text` is a list', { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: ['x'] } }] }],
    ["a header's `text` as a boolean", { blocks: [{ type: 'header', text: false }] }],
    ["a context's `elements` as a string", { blocks: [{ type: 'context', elements: 'none' }] }],
    [
      'context elements that are a number, null, and text objects whose `text` or `type` is a number',
      { blocks: [{ type: 'context', elements: [5, null, { type: 'mrkdwn', text: 5 }, { type: 7, text: 'x' }] }] },
    ],
    [
      "an image block's `title` as a number and its `alt_text` as null",
      { blocks: [{ type: 'image', image_url: 'https://example.test/i.png', title: 5, alt_text: null }] },
    ],
    ["an actions block's `elements` as an object", { blocks: [{ type: 'actions', elements: { type: 'button', text: 'Open' } }] }],
    [
      "a button's label as a number, null, a list, and a text object whose `text` is a number",
      {
        blocks: [
          {
            type: 'actions',
            elements: [
              { type: 'button', text: 5 },
              { type: 'button', text: null },
              { type: 'button', text: ['Open'] },
              { type: 'button', text: { type: 'plain_text', text: 9 } },
            ],
          },
        ],
      },
    ],
    ['an element of an actions block that is a number, null or a string', { blocks: [{ type: 'actions', elements: [5, null, 'bare'] }] }],
    ["a block's `type` as a number, and as null", { blocks: [{ type: 5, text: 'x' }, { type: null, text: 'y' }] }],
    ['a block that is a number, null, a boolean or a list', { blocks: [5, null, false, [1, 'x']] }],
  ]
  for (const [name, source] of below) {
    test('below the top level, ' + name + ' is sent as written', () => {
      const built = payload(source)
      assert.deepEqual(built.body, source)
      assert.deepEqual(built.warnings, [])
    })
  }
})

describe('buildBody: the bounds of the `payload` input', () => {
  const TOO_DEEP = '`payload` is nested too deep'
  const TOO_LARGE = '`payload` is far over the size the door takes'
  /** The most characters the input may hold, as the README states it. */
  const CHARACTERS_MOST = 1_048_576
  /** The deepest the input may be nested, as the README states it. */
  const DEPTH_MOST = 32

  /**
   * How deep a JSON text is nested: the payload itself is the first level.
   * No string of the texts below holds a bracket.
   * @param {string} json
   * @returns {number}
   */
  function depthOf(json) {
    let depth = 0
    let most = 0
    for (const char of json) {
      if (char === '[' || char === '{') {
        depth += 1
        most = Math.max(most, depth)
      } else if (char === ']' || char === '}') {
        depth -= 1
      }
    }
    return most
  }

  /**
   * A payload that is nested exactly so deep, by lists or by objects that
   * stand between `before` and `behind`.
   * @param {string} before
   * @param {string} behind
   * @param {'lists' | 'objects'} kind
   * @param {number} depth
   * @returns {string}
   */
  function nested(before, behind, kind, depth) {
    const more = depth - depthOf(before)
    const json =
      kind === 'lists' ? before + '['.repeat(more) + '"x"' + ']'.repeat(more) + behind : before + '{"a":'.repeat(more) + '"x"' + '}'.repeat(more) + behind
    assert.equal(depthOf(json), depth)
    return json
  }

  /** Where the nesting stands: what the payload writes before it and behind it. @type {[string, string, string][]} */
  const places = [
    ['in `blocks`', '{"blocks":[', ']}'],
    ['in `attachments`', '{"attachments":[', ']}'],
    ['in a key of an attachment', '{"attachments":[{"text":"x","more":', '}]}'],
    ["in an attachment's field", '{"attachments":[{"fields":[{"title":"a","value":"b","more":', '}]}]}'],
    ['in a block of a type the action does not know', '{"blocks":[{"type":"mystery","more":', '}]}'],
    ["in a section's text object", '{"blocks":[{"type":"section","text":{"type":"mrkdwn","text":"x","more":', '}}]}'],
    ["in one of a section's `fields`", '{"blocks":[{"type":"section","fields":[{"type":"mrkdwn","text":"x","more":', '}]}]}'],
    ['in a context element', '{"blocks":[{"type":"context","elements":[{"type":"mrkdwn","text":"x","more":', '}]}]}'],
    ['in a button', '{"blocks":[{"type":"actions","elements":[{"type":"button","text":"Open","more":', '}]}]}'],
    ["in a button's label", '{"blocks":[{"type":"actions","elements":[{"type":"button","text":{"type":"plain_text","text":"Open","more":', '}}]}]}'],
    // Where a text is expected and something else stands, and the other places a payload is walked into.
    ["where an attachment's `text` is expected", '{"attachments":[{"text":', '}]}'],
    ["in an attachment's `fields`", '{"attachments":[{"fields":[', ']}]}'],
    ["where the `title` of an attachment's field is expected", '{"attachments":[{"fields":[{"title":', '}]}]}'],
    ["where a section's `text` is expected", '{"blocks":[{"type":"section","text":', '}]}'],
    ["where a header's `text` is expected", '{"blocks":[{"type":"header","text":', '}]}'],
    ["in a header's text object", '{"blocks":[{"type":"header","text":{"type":"plain_text","text":"x","more":', '}}]}'],
    ["in a context block's `elements`", '{"blocks":[{"type":"context","elements":[', ']}]}'],
    [
      'in a context element that is no text',
      '{"blocks":[{"type":"context","elements":[{"type":"image","image_url":"https://example.test/i.png","alt_text":"pic","more":',
      '}]}]}',
    ],
    ["where an image block's `title` is expected", '{"blocks":[{"type":"image","image_url":"https://example.test/i.png","alt_text":"pic","title":', '}]}'],
    [
      "in the text object that is an image block's `title`",
      '{"blocks":[{"type":"image","image_url":"https://example.test/i.png","alt_text":"pic","title":{"type":"plain_text","text":"x","more":',
      '}}]}',
    ],
    ["where an image block's `alt_text` is expected", '{"blocks":[{"type":"image","image_url":"https://example.test/i.png","alt_text":', '}]}'],
    ["in an actions block's `elements`", '{"blocks":[{"type":"actions","elements":[', ']}]}'],
    ['in an element of an actions block that is no button', '{"blocks":[{"type":"actions","elements":[{"type":"static_select","action_id":"pick","more":', '}]}]}'],
    ["where a button's label is expected", '{"blocks":[{"type":"actions","elements":[{"type":"button","text":', '}]}]}'],
    ['in a `rich_text` block', '{"blocks":[{"type":"rich_text","elements":[', ']}]}'],
    [
      'in a run of a `rich_text` block',
      '{"blocks":[{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"x","style":',
      '}]}]}]}',
    ],
  ]
  for (const [where, before, behind] of places) {
    for (const kind of /** @type {const} */ (['lists', 'objects'])) {
      test('a payload nested 32 deep is sent as written: ' + kind + ' ' + where, () => {
        const json = nested(before, behind, kind, DEPTH_MOST)
        const built = payload(json)
        assert.deepEqual(built.body, JSON.parse(json))
        assert.deepEqual(built.warnings, [])
      })

      test('a payload nested 33 deep is refused: ' + kind + ' ' + where, () => {
        const error = refusal(() => payload(nested(before, behind, kind, DEPTH_MOST + 1)), ['[[[[', '{"a":'])
        assert.equal(error.message, TOO_DEEP)
      })
    }
  }

  test('a payload of exactly 1 048 576 characters is read', () => {
    const json = '{"text":"hello"}' + ' '.repeat(CHARACTERS_MOST - 16)
    assert.equal(json.length, 1048576)
    const built = payload(json)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [])
  })

  test('a payload of one character more is refused, though what is left of it would fit', () => {
    const json = '{"text":"hello"}' + ' '.repeat(CHARACTERS_MOST - 15)
    assert.equal(json.length, 1048577)
    const error = refusal(() => payload(json), ['hello'])
    assert.equal(error.message, TOO_LARGE)
  })

  test('a payload of exactly 1 048 576 characters is read, when most of them stand in a key that is dropped', () => {
    const json = '{"text":"hello","junk":"' + 'j'.repeat(CHARACTERS_MOST - 26) + '"}'
    assert.equal(json.length, 1048576)
    const built = payload(json)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 1 }])
  })

  test('one character more in that key, and the payload is refused', () => {
    const json = '{"text":"hello","junk":"' + 'j'.repeat(CHARACTERS_MOST - 25) + '"}'
    assert.equal(json.length, 1048577)
    const error = refusal(() => payload(json), ['hello', 'jjjjjjjj'])
    assert.equal(error.message, TOO_LARGE)
  })

  test('the size is counted in characters, not in bytes: exactly 1 048 576 characters that take two bytes each are read', () => {
    // An e with an acute accent: one character, two bytes of UTF-8.
    const json = '{"text":"hello","junk":"' + ch(0xe9).repeat(CHARACTERS_MOST - 26) + '"}'
    assert.equal(json.length, 1048576)
    assert.equal(Buffer.byteLength(json), 2 * 1048576 - 26)
    const built = payload(json)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 1 }])
  })

  test('one such character more, and the payload is refused', () => {
    const json = '{"text":"hello","junk":"' + ch(0xe9).repeat(CHARACTERS_MOST - 25) + '"}'
    assert.equal(json.length, 1048577)
    const error = refusal(() => payload(json), ['hello'])
    assert.equal(error.message, TOO_LARGE)
  })

  test('the size is looked at before the JSON is read: one character over, what is no JSON is refused for its size', () => {
    const text = 'QUAGGA-5512 ' + 'j'.repeat(CHARACTERS_MOST - 11)
    assert.equal(text.length, 1048577)
    const error = refusal(() => payload(text), ['QUAGGA', 'jjjjjjjj'])
    assert.equal(error.message, TOO_LARGE)
  })

  test('at exactly the size, what is no JSON is refused as no JSON', () => {
    const text = 'QUAGGA-5512 ' + 'j'.repeat(CHARACTERS_MOST - 12)
    assert.equal(text.length, 1048576)
    const error = refusal(() => payload(text), ['QUAGGA', 'jjjjjjjj'])
    assert.equal(error.message, NOT_JSON)
  })

  // A character outside the basic plane is two of the 1 048 576: the size is
  // the length of the string, not the number of its code points.
  test('a character outside the basic plane counts as two: 524 275 of them beside 26 other characters are exactly the size, and are read', () => {
    const json = '{"text":"hello","junk":"' + ASTRAL.repeat((CHARACTERS_MOST - 26) / 2) + '"}'
    assert.equal(json.length, 1048576)
    assert.equal(points(json), 524301)
    const built = payload(json)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 1 }])
  })

  test('one character more beside them, and the payload is refused, though it holds 524 302 code points, half of the size', () => {
    const json = '{"text":"hello","junk":"j' + ASTRAL.repeat((CHARACTERS_MOST - 26) / 2) + '"}'
    assert.equal(json.length, 1048577)
    assert.equal(points(json), 524302)
    const error = refusal(() => payload(json), ['hello'])
    assert.equal(error.message, TOO_LARGE)
  })

  test('one such character more, which is two over the size, and the payload is refused', () => {
    const json = '{"text":"hello","junk":"' + ASTRAL.repeat((CHARACTERS_MOST - 26) / 2 + 1) + '"}'
    assert.equal(json.length, 1048578)
    assert.equal(points(json), 524302)
    const error = refusal(() => payload(json), ['hello'])
    assert.equal(error.message, TOO_LARGE)
  })
})

describe('buildBody: a key of a payload that is not sent is not walked', () => {
  const TOO_DEEP = '`payload` is nested too deep'

  /**
   * Lists, or objects, nested so deep around one string.
   * @param {'lists' | 'objects'} kind
   * @param {number} depth
   * @returns {string} JSON.
   */
  const deep = (kind, depth) => (kind === 'lists' ? '['.repeat(depth) + '"x"' + ']'.repeat(depth) : '{"a":'.repeat(depth) + '"x"' + '}'.repeat(depth))

  /** A key that is dropped, and the warning it leaves. @type {[string, { code: string, count?: number }][]} */
  const dropped = [
    ['channel', { code: 'payload_channel_dropped' }],
    ['thread_ts', { code: 'payload_thread_dropped' }],
    ['run_notes', { code: 'keys_dropped', count: 1 }],
  ]
  for (const [key, warning] of dropped) {
    for (const depth of [33, 40, 600]) {
      for (const kind of /** @type {const} */ (['lists', 'objects'])) {
        test('a payload whose `' + key + '` holds ' + kind + ' nested ' + depth + ' deep is taken, with the warning of that key', () => {
          const built = payload('{"text":"hello","' + key + '":' + deep(kind, depth) + '}')
          assert.deepEqual(built.body, { text: 'hello' })
          assert.deepEqual(built.warnings, [warning])
        })
      }
    }
  }

  for (const key of ['blocks', 'attachments']) {
    for (const depth of [40, 600]) {
      for (const kind of /** @type {const} */ (['lists', 'objects'])) {
        test('the same ' + kind + ' nested ' + depth + ' deep in `' + key + '`, which is sent, are refused', () => {
          const error = refusal(() => payload('{"text":"hello","' + key + '":[' + deep(kind, depth) + ']}'), ['hello', '[[[[', '{"a":'])
          assert.equal(error.message, TOO_DEEP)
        })
      }
    }
  }

  test('the three kinds of dropped key together, each nested 600 deep: the payload is taken with the three warnings, and goes where the inputs say', () => {
    const json = '{"text":"hello","channel":' + deep('lists', 600) + ',"thread_ts":' + deep('objects', 600) + ',"run_notes":' + deep('lists', 600) + '}'
    const built = payload(json, { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.deepEqual(built.body, { text: 'hello', channel: 'CH-000012', thread_ts: 'MSG-000312' })
    assert.deepEqual(built.warnings, [{ code: 'payload_channel_dropped' }, { code: 'payload_thread_dropped' }, { code: 'keys_dropped', count: 1 }])
  })

  test('a dropped key is not read for its placeholders or its mention tokens either: what it holds goes with it', () => {
    // No name is listed: in a key that is sent, each of these placeholders would be refused.
    const source = { text: 'hello', channel: '${env:TITLE}', thread_ts: ['${env:nope}'], run_notes: { '${env:TITLE}': '<!channel> ${env:TITLE}' } }
    const built = payload(source)
    assert.deepEqual(built.body, { text: 'hello' })
    assert.deepEqual(built.warnings, [{ code: 'payload_channel_dropped' }, { code: 'payload_thread_dropped' }, { code: 'keys_dropped', count: 1 }])
  })
})

describe('buildBody: two keys of a payload that become one', () => {
  /** One sentence for both causes: the escape of a mention token, and the replacement of half a surrogate pair. */
  const ONE_KEY = 'two keys of `payload` would be sent as one key: a key is sent with its mention tokens escaped and with half of a surrogate pair replaced'

  /** Every kind of object a payload holds below its top level. @type {{ name: string, put: (keys: Record<string, unknown>) => Record<string, unknown> }[]} */
  const OBJECTS = [
    { name: 'an attachment', put: (keys) => ({ attachments: [{ text: 'x', ...keys }] }) },
    { name: "an attachment's field", put: (keys) => ({ attachments: [{ fields: [{ title: 'a', value: 'b', ...keys }] }] }) },
    { name: 'an object deep inside an attachment', put: (keys) => ({ attachments: [{ text: 'x', more: { deep: [keys] } }] }) },
    { name: 'a section', put: (keys) => ({ blocks: [{ type: 'section', text: 'x', ...keys }] }) },
    { name: "a section's text object", put: (keys) => ({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'x', ...keys } }] }) },
    { name: "one of a section's `fields`", put: (keys) => ({ blocks: [{ type: 'section', fields: [{ type: 'mrkdwn', text: 'x', ...keys }] }] }) },
    { name: 'a context element', put: (keys) => ({ blocks: [{ type: 'context', elements: [{ type: 'mrkdwn', text: 'x', ...keys }] }] }) },
    {
      name: "an image block's `title`",
      put: (keys) => ({ blocks: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: 'pic', title: { type: 'plain_text', text: 'x', ...keys } }] }),
    },
    { name: 'a button', put: (keys) => withButton({ type: 'plain_text', text: 'Open' }, keys) },
    { name: "a button's label", put: (keys) => withButton({ type: 'plain_text', text: 'Open', ...keys }) },
    { name: "a button's confirm dialog", put: (keys) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', confirm: keys }) },
    {
      name: 'an element of an actions block that is no button',
      put: (keys) => ({ blocks: [{ type: 'actions', elements: [{ type: 'static_select', action_id: 'pick', ...keys }] }] }),
    },
    { name: 'a block of a type the action does not know', put: (keys) => ({ blocks: [{ type: 'mystery', ...keys }] }) },
    { name: 'an object deep inside such a block', put: (keys) => ({ blocks: [{ type: 'mystery', a: [{ b: { c: [[keys]] } }] }] }) },
    { name: 'a header', put: (keys) => ({ blocks: [{ type: 'header', text: 'x', ...keys }] }) },
    { name: "a header's text object", put: (keys) => ({ blocks: [{ type: 'header', text: { type: 'plain_text', text: 'x', ...keys } }] }) },
    {
      name: 'a context element that is no text',
      put: (keys) => ({ blocks: [{ type: 'context', elements: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: 'pic', ...keys }] }] }),
    },
    { name: 'a `rich_text` block', put: (keys) => ({ blocks: [{ type: 'rich_text', elements: [], ...keys }] }) },
    {
      name: 'a run of a `rich_text` block',
      put: (keys) => ({ blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: 'x', ...keys }] }] }] }),
    },
  ]

  for (const place of OBJECTS) {
    test('in ' + place.name + ', a key with a mention token and the key it is escaped to are refused', () => {
      const error = refusal(() => payload(place.put({ '<!channel>': 'first', '&lt;!channel&gt;': 'second' })), ['first', 'second', '!channel'])
      assert.equal(error.message, ONE_KEY)
    })

    test('in ' + place.name + ', two keys that stay two keys are both kept', () => {
      const built = payload(place.put({ '<!channel>': 'first', '<!here>': 'second' }))
      assert.deepEqual(built.body, place.put({ '&lt;!channel&gt;': 'first', '&lt;!here&gt;': 'second' }))
      assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 2 }])
    })
  }

  test('the order of the two keys makes no difference', () => {
    const error = refusal(() => payload({ attachments: [{ '&lt;!channel&gt;': 'first', '<!channel>': 'second' }] }), ['first', 'second', '!channel'])
    assert.equal(error.message, ONE_KEY)
  })

  test('three keys of which two become one are refused', () => {
    const error = refusal(() => payload({ attachments: [{ a: 1, '<!here>': 2, b: 3, '&lt;!here&gt;': 4 }] }), ['!here'])
    assert.equal(error.message, ONE_KEY)
  })

  test('two keys that become one where a token stands in a token are refused', () => {
    const error = refusal(() => payload({ attachments: [{ '<@UA0000042 <!here>': 1, '&lt;@UA0000042 &lt;!here&gt;': 2 }] }), ['UA0000042', '!here'])
    assert.equal(error.message, ONE_KEY)
  })

  test('with `none`, two keys of a person token are refused', () => {
    const error = refusal(() => payload({ attachments: [{ '<@UA0000042>': 1, '&lt;@UA0000042&gt;': 2 }] }), ['UA0000042'])
    assert.equal(error.message, ONE_KEY)
  })

  test('with `users`, two keys of a person token stay two keys: the token is left as written', () => {
    const source = { attachments: [{ '<@UA0000042>': 1, '&lt;@UA0000042&gt;': 2 }] }
    const built = payload(source, { mentions: 'users' })
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('with `users`, two keys of a whole-channel token are refused', () => {
    const error = refusal(() => payload({ attachments: [{ '<!channel>': 1, '&lt;!channel&gt;': 2 }] }, { mentions: 'users' }), ['!channel'])
    assert.equal(error.message, ONE_KEY)
  })

  test('with `all`, no key is rewritten: both are kept', () => {
    const source = { attachments: [{ '<!channel>': 1, '&lt;!channel&gt;': 2 }], blocks: [{ type: 'mystery', '<@UA0000042>': 3, '&lt;@UA0000042&gt;': 4 }] }
    const built = payload(source, { mentions: 'all' })
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a key that holds no mention token and the same key written with entities stay two keys', () => {
    const source = { attachments: [{ '<b>': 1, '&lt;b&gt;': 2, '<https://example.test/a|b>': 3, '&lt;https://example.test/a|b&gt;': 4 }] }
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('at the top level such keys are no keys of content: both are dropped, and counted', () => {
    const built = payload({ text: 'x', '<!channel>': 'first', '&lt;!channel&gt;': 'second' })
    assert.deepEqual(built.body, { text: 'x' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 2 }])
  })

  // The other cause. Half of a surrogate pair is no character: a key is sent
  // with the replacement character in its place, so two keys that differ only
  // in such a half are one key as they are sent.
  const HIGH = ch(0xd83d)
  const LOW = ch(0xde00)
  const REPLACED = ch(0xfffd)

  for (const place of OBJECTS) {
    test('in ' + place.name + ', two keys that differ only in an unpaired half of a surrogate pair are refused', () => {
      const error = refusal(() => payload(place.put({ ['k' + HIGH]: 'first', ['k' + LOW]: 'second' })), ['first', 'second'])
      assert.equal(error.message, ONE_KEY)
    })
  }

  test('a key with an unpaired half and the key that is written with the replacement character are refused, in either order', () => {
    for (const keys of [
      { ['k' + HIGH]: 'first', ['k' + REPLACED]: 'second' },
      { ['k' + REPLACED]: 'first', ['k' + LOW]: 'second' },
    ]) {
      const error = refusal(() => payload({ attachments: [keys] }), ['first', 'second'])
      assert.equal(error.message, ONE_KEY)
    }
  })

  test('two keys whose halves stand the wrong way round and the key of two replacement characters are refused', () => {
    const error = refusal(() => payload({ blocks: [{ type: 'mystery', ['k' + LOW + HIGH]: 1, ['k' + REPLACED + REPLACED]: 2 }] }))
    assert.equal(error.message, ONE_KEY)
  })

  for (const mentions of /** @type {const} */ (['none', 'users', 'all'])) {
    test('with `' + mentions + '`, such keys are refused all the same: a half is replaced whatever `allow-mentions` says', () => {
      const error = refusal(() => payload({ attachments: [{ text: 'x', ['k' + HIGH]: 1, ['k' + LOW]: 2 }] }, { mentions }))
      assert.equal(error.message, ONE_KEY)
    })
  }

  test('one key with an unpaired half is sent with the replacement character in its place, and leaves no warning', () => {
    const built = payload({ attachments: [{ ['k' + HIGH]: 1 }], blocks: [{ type: 'mystery', deep: [{ [LOW + 'k']: 2 }] }] })
    assert.deepEqual(built.body, { attachments: [{ ['k' + REPLACED]: 1 }], blocks: [{ type: 'mystery', deep: [{ [REPLACED + 'k']: 2 }] }] })
    assert.deepEqual(built.warnings, [])
  })

  test('a key with a whole pair and the key with its first half alone stay two keys', () => {
    const built = payload({ attachments: [{ ['k' + ASTRAL]: 1, ['k' + HIGH]: 2 }] })
    assert.deepEqual(built.body, { attachments: [{ ['k' + ASTRAL]: 1, ['k' + REPLACED]: 2 }] })
    assert.deepEqual(built.warnings, [])
  })

  test('at the top level two such keys are no keys of content: both are dropped, and counted as two', () => {
    const built = payload({ text: 'x', ['k' + HIGH]: 'first', ['k' + LOW]: 'second' })
    assert.deepEqual(built.body, { text: 'x' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 2 }])
  })

  test('at the top level a key that is `text` and an unpaired half is no `text`: it is dropped, and the `text` beside it is sent', () => {
    const built = payload({ text: 'x', ['text' + HIGH]: 'y', [LOW + 'blocks']: [] })
    assert.deepEqual(built.body, { text: 'x' })
    assert.deepEqual(built.warnings, [{ code: 'keys_dropped', count: 2 }])
  })
})

// ---------------------------------------------------------------------------
// buildBody: where a value is inserted
// ---------------------------------------------------------------------------

/** @typedef {{ name: string, put: (text: string) => Record<string, unknown>, get: (body: any) => unknown }} TextField */

/**
 * @param {unknown} label
 * @param {Record<string, unknown>} [more]
 */
const withButton = (label, more = {}) => ({
  blocks: [{ type: 'actions', elements: [{ type: 'button', text: label, url: 'https://example.test/run/7', ...more }] }],
})

/** Every field of a payload in which a value is inserted. @type {TextField[]} */
const TEXT_FIELDS = [
  { name: 'the top-level `text`', put: (s) => ({ text: s }), get: (b) => b.text },
  { name: "an attachment's `pretext`", put: (s) => ({ attachments: [{ pretext: s }] }), get: (b) => b.attachments[0].pretext },
  { name: "an attachment's `title`", put: (s) => ({ attachments: [{ title: s }] }), get: (b) => b.attachments[0].title },
  { name: "an attachment's `text`", put: (s) => ({ attachments: [{ text: s }] }), get: (b) => b.attachments[0].text },
  { name: "an attachment's `author_name`", put: (s) => ({ attachments: [{ author_name: s }] }), get: (b) => b.attachments[0].author_name },
  { name: "an attachment's `footer`", put: (s) => ({ attachments: [{ footer: s }] }), get: (b) => b.attachments[0].footer },
  { name: "an attachment's `fallback`", put: (s) => ({ attachments: [{ fallback: s }] }), get: (b) => b.attachments[0].fallback },
  {
    name: "the `title` of an attachment's field",
    put: (s) => ({ attachments: [{ fields: [{ title: s, value: 'main', short: true }] }] }),
    get: (b) => b.attachments[0].fields[0].title,
  },
  {
    name: "the `value` of an attachment's field",
    put: (s) => ({ attachments: [{ fields: [{ title: 'Branch', value: s, short: true }] }] }),
    get: (b) => b.attachments[0].fields[0].value,
  },
  {
    name: "the `value` of an attachment's second field",
    put: (s) => ({ attachments: [{ fields: [{ title: 'a', value: 'b' }, { title: 'c', value: s }] }] }),
    get: (b) => b.attachments[0].fields[1].value,
  },
  { name: 'the `text` of a second attachment', put: (s) => ({ attachments: [{ text: 'first' }, { text: s }] }), get: (b) => b.attachments[1].text },
  {
    name: "a section's `text`, as a mrkdwn text object",
    put: (s) => ({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: s } }] }),
    get: (b) => b.blocks[0].text.text,
  },
  {
    name: "a section's `text`, as a plain_text text object",
    put: (s) => ({ blocks: [{ type: 'section', text: { type: 'plain_text', text: s, emoji: true } }] }),
    get: (b) => b.blocks[0].text.text,
  },
  { name: "a section's `text`, as a bare string", put: (s) => ({ blocks: [{ type: 'section', text: s }] }), get: (b) => b.blocks[0].text },
  {
    name: "one of a section's `fields`, as a text object",
    put: (s) => ({ blocks: [{ type: 'section', fields: [{ type: 'mrkdwn', text: s }] }] }),
    get: (b) => b.blocks[0].fields[0].text,
  },
  {
    name: "the second of a section's `fields`",
    put: (s) => ({ blocks: [{ type: 'section', fields: [{ type: 'mrkdwn', text: 'a' }, { type: 'plain_text', text: s }] }] }),
    get: (b) => b.blocks[0].fields[1].text,
  },
  { name: "one of a section's `fields`, as a bare string", put: (s) => ({ blocks: [{ type: 'section', fields: [s] }] }), get: (b) => b.blocks[0].fields[0] },
  {
    name: "a header's `text`, as a text object",
    put: (s) => ({ blocks: [{ type: 'header', text: { type: 'plain_text', text: s } }] }),
    get: (b) => b.blocks[0].text.text,
  },
  { name: "a header's `text`, as a bare string", put: (s) => ({ blocks: [{ type: 'header', text: s }] }), get: (b) => b.blocks[0].text },
  {
    name: 'the `text` of a mrkdwn context element',
    put: (s) => ({ blocks: [{ type: 'context', elements: [{ type: 'mrkdwn', text: s }] }] }),
    get: (b) => b.blocks[0].elements[0].text,
  },
  {
    name: 'the `text` of a plain_text context element',
    put: (s) => ({ blocks: [{ type: 'context', elements: [{ type: 'plain_text', text: s }] }] }),
    get: (b) => b.blocks[0].elements[0].text,
  },
  {
    name: "the `text` of a context's second element",
    put: (s) => ({
      blocks: [{ type: 'context', elements: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: 'pic' }, { type: 'mrkdwn', text: s }] }],
    }),
    get: (b) => b.blocks[0].elements[1].text,
  },
  {
    name: "an image block's `title`, as a text object",
    put: (s) => ({ blocks: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: 'a picture', title: { type: 'plain_text', text: s } }] }),
    get: (b) => b.blocks[0].title.text,
  },
  {
    name: "an image block's `title`, as a bare string",
    put: (s) => ({ blocks: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: 'a picture', title: s }] }),
    get: (b) => b.blocks[0].title,
  },
  {
    name: "an image block's `alt_text`",
    put: (s) => ({ blocks: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: s }] }),
    get: (b) => b.blocks[0].alt_text,
  },
  { name: "a button's label, as a text object", put: (s) => withButton({ type: 'plain_text', text: s }), get: (b) => b.blocks[0].elements[0].text.text },
  { name: "a button's label, as a bare string", put: (s) => withButton(s), get: (b) => b.blocks[0].elements[0].text },
  {
    name: "the label of a block's second button",
    put: (s) => ({
      blocks: [
        {
          type: 'actions',
          elements: [
            { type: 'button', text: { type: 'plain_text', text: 'First' }, action_id: 'first' },
            { type: 'button', text: { type: 'plain_text', text: s }, action_id: 'second', value: 'v' },
          ],
        },
      ],
    }),
    get: (b) => b.blocks[0].elements[1].text.text,
  },
  {
    name: 'the `text` of a section that follows another block',
    put: (s) => ({ blocks: [{ type: 'divider' }, { type: 'section', text: { type: 'mrkdwn', text: s } }] }),
    get: (b) => b.blocks[1].text.text,
  },
]

describe('buildBody: a value is inserted, escaped, into every text field', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const built = payload(field.put('Now: ${env:TITLE}'), WITH_TITLE)
      assert.equal(field.get(built.body), 'Now: ' + TITLE_SAFE)
      assert.deepEqual(built.body, field.put('Now: ' + TITLE_SAFE))
      assert.deepEqual(built.warnings, [])
    })
  }
})

describe('buildBody: in every text field a placeholder inside a token is refused', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      refusal(() => payload(field.put('<https://example.test/a ${env:TITLE} b|open>'), WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE'])
    })
  }
})

/** What a placeholder that shares its word with an address, a `<` or a `>` is refused with, the sentence whole. */
const IN_ONE_WORD =
  'a `${env:...}` placeholder stands in one word with an address, a `<` or a `>`: leave a blank between them, as in `<url|label> ${env:NAME}`, or write a literal `<` or `>` as `&lt;` or `&gt;`'

describe('buildBody: in every text field a placeholder in one word with an address, or with an arrow, is refused', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      for (const template of ['https://example.test/run/${env:TITLE}', 'main->${env:TITLE}', '${env:TITLE}>=2']) {
        const error = refusal(() => payload(field.put(template), WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE', 'main'])
        assert.equal(error.message, IN_ONE_WORD, template)
      }
    })
  }
})

describe('buildBody: in every text field a name that is not listed is refused', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      refusal(() => payload(field.put('Now: ${env:OKAPI_3306}'), { names: ['TITLE'], env: { TITLE, OKAPI_3306: 'OKAPI-3306' } }), ['OKAPI'])
    })
  }
})

describe('buildBody: in every text field a mention token is escaped, behind the value too', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const built = payload(field.put('<!channel> ${env:TITLE}'), WITH_TITLE)
      assert.equal(field.get(built.body), '&lt;!channel&gt; ' + TITLE_SAFE)
      assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
    })
  }
})

/** Fields and keys in which no value is inserted. @type {{ name: string, put: (text: string) => Record<string, unknown> }[]} */
const OTHER_FIELDS = [
  { name: '`username`', put: (s) => ({ text: 'x', username: s }) },
  { name: '`icon_emoji`', put: (s) => ({ text: 'x', icon_emoji: s }) },
  { name: '`icon_url`', put: (s) => ({ text: 'x', icon_url: s }) },
  { name: "an attachment's `title_link`", put: (s) => ({ attachments: [{ title: 'x', title_link: s }] }) },
  { name: "an attachment's `author_link`", put: (s) => ({ attachments: [{ author_name: 'x', author_link: s }] }) },
  { name: "an attachment's `image_url`", put: (s) => ({ attachments: [{ text: 'x', image_url: s }] }) },
  { name: "an attachment's `thumb_url`", put: (s) => ({ attachments: [{ text: 'x', thumb_url: s }] }) },
  { name: "an attachment's `author_icon`", put: (s) => ({ attachments: [{ author_name: 'x', author_icon: s }] }) },
  { name: "an attachment's `footer_icon`", put: (s) => ({ attachments: [{ footer: 'x', footer_icon: s }] }) },
  { name: "an attachment's `color`", put: (s) => ({ attachments: [{ text: 'x', color: s }] }) },
  { name: 'a key of an attachment that is no text field', put: (s) => ({ attachments: [{ text: 'x', mystery: s }] }) },
  { name: "a third key of an attachment's field", put: (s) => ({ attachments: [{ fields: [{ title: 'a', value: 'b', note: s }] }] }) },
  { name: 'a block inside an attachment', put: (s) => ({ attachments: [{ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: s } }] }] }) },
  { name: "a list where an attachment's text is expected", put: (s) => ({ attachments: [{ text: [s] }] }) },
  { name: "an object where an attachment's title is expected", put: (s) => ({ attachments: [{ title: { text: s } }] }) },
  { name: 'an attachment that is a bare string', put: (s) => ({ attachments: [s] }) },
  { name: "a button's `url`", put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { url: s }) },
  { name: "a button's `value`", put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', value: s }) },
  { name: "a button's `action_id`", put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: s }) },
  { name: "a button's `style`", put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { style: s }) },
  {
    name: "the title of a button's confirm dialog",
    put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', confirm: { title: { type: 'plain_text', text: s } } }),
  },
  {
    name: "the text of a button's confirm dialog",
    put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', confirm: { text: { type: 'mrkdwn', text: s } } }),
  },
  {
    name: "the confirm word of a button's confirm dialog",
    put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', confirm: { confirm: { type: 'plain_text', text: s } } }),
  },
  {
    name: "the deny word of a button's confirm dialog",
    put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', confirm: { deny: { type: 'plain_text', text: s } } }),
  },
  {
    name: 'an element of an actions block that is no button',
    put: (s) => ({ blocks: [{ type: 'actions', elements: [{ type: 'static_select', action_id: 'pick', placeholder: { type: 'plain_text', text: s } }] }] }),
  },
  {
    name: "the `alt_text` of a section's accessory",
    put: (s) => ({
      blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'x' }, accessory: { type: 'image', image_url: 'https://example.test/i.png', alt_text: s } }],
    }),
  },
  {
    name: "the `image_url` of a section's accessory",
    put: (s) => ({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'x' }, accessory: { type: 'image', image_url: s, alt_text: 'pic' } }] }),
  },
  {
    name: "the label of a button that is a section's accessory",
    put: (s) => ({
      blocks: [
        {
          type: 'section',
          text: { type: 'mrkdwn', text: 'x' },
          accessory: { type: 'button', text: { type: 'plain_text', text: s }, url: 'https://example.test/run/7' },
        },
      ],
    }),
  },
  { name: "a block's `type`", put: (s) => ({ blocks: [{ type: s, text: { type: 'mrkdwn', text: 'x' } }] }) },
  { name: "a text object's `type`", put: (s) => ({ blocks: [{ type: 'section', text: { type: s, text: 'x' } }] }) },
  { name: "a block's `block_id`", put: (s) => ({ blocks: [{ type: 'section', block_id: s, text: { type: 'mrkdwn', text: 'x' } }] }) },
  { name: "an image block's `image_url`", put: (s) => ({ blocks: [{ type: 'image', image_url: s, alt_text: 'pic' }] }) },
  {
    name: "the `image_url` of a context's image",
    put: (s) => ({ blocks: [{ type: 'context', elements: [{ type: 'image', image_url: s, alt_text: 'pic' }] }] }),
  },
  {
    name: "the `alt_text` of a context's image",
    put: (s) => ({ blocks: [{ type: 'context', elements: [{ type: 'image', image_url: 'https://example.test/i.png', alt_text: s }] }] }),
  },
  { name: 'a context element that is a bare string', put: (s) => ({ blocks: [{ type: 'context', elements: [s] }] }) },
  {
    name: 'a rich_text block',
    put: (s) => ({ blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: s }] }] }] }),
  },
  { name: 'a divider block', put: (s) => ({ blocks: [{ type: 'divider', text: s }] }) },
  {
    name: 'a video block',
    put: (s) => ({ blocks: [{ type: 'video', title: { type: 'plain_text', text: s }, alt_text: 'a film' }] }),
  },
  { name: 'an input block', put: (s) => ({ blocks: [{ type: 'input', label: { type: 'plain_text', text: s } }] }) },
  { name: 'a block of a type the action does not know', put: (s) => ({ blocks: [{ type: 'mystery', text: { type: 'mrkdwn', text: s } }] }) },
  { name: 'a block with no type', put: (s) => ({ blocks: [{ text: { type: 'mrkdwn', text: s } }] }) },
  { name: 'a block whose type is written in capitals', put: (s) => ({ blocks: [{ type: 'SECTION', text: { type: 'mrkdwn', text: s } }] }) },
  { name: 'a block that is a bare string', put: (s) => ({ blocks: [s] }) },
  { name: 'a key of an attachment', put: (s) => ({ attachments: [{ text: 'x', [s]: 'v' }] }) },
  { name: "a key of an attachment's field", put: (s) => ({ attachments: [{ fields: [{ title: 'a', value: 'b', [s]: true }] }] }) },
  { name: 'a key of a block', put: (s) => ({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'x' }, [s]: 'v' }] }) },
  { name: 'a key of a text object', put: (s) => ({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'x', [s]: true } }] }) },
  { name: 'a key of a button', put: (s) => withButton({ type: 'plain_text', text: 'Open' }, { [s]: 'v' }) },
  { name: 'a key deep inside a block the action does not know', put: (s) => ({ blocks: [{ type: 'mystery', a: [{ b: { [s]: 1 } }] }] }) },
]

describe('buildBody: anywhere else a placeholder is refused', () => {
  /** The refusal of a placeholder where no value is inserted, the sentence whole. */
  const NO_VALUE_THERE =
    'a `${env:...}` placeholder stands where no value is inserted: a value goes only into a text field (the README lists them), never into a name, an address, a type, a colour or a key'

  for (const field of OTHER_FIELDS) {
    test(field.name, () => {
      // The same payload with plain words in that place is taken.
      assert.deepEqual(payload(field.put('plain words')).body, field.put('plain words'))
      const error = refusal(() => payload(field.put('Now: ${env:TITLE}'), WITH_TITLE), [TITLE_PIECE, 'TITLE'])
      assert.equal(error.message, NO_VALUE_THERE)
    })
  }

  for (const field of OTHER_FIELDS) {
    test(field.name + ', when the name is not set', () => {
      const error = refusal(() => payload(field.put('${env:TITLE}'), { names: ['TITLE'], env: {} }), ['TITLE'])
      assert.equal(error.message, NO_VALUE_THERE)
    })
  }

  // A `}` closes a `${env:` only from behind it. One that stands in front of
  // it makes no placeholder: the text is sent as it is written.
  for (const field of OTHER_FIELDS) {
    test(field.name + ': a `${env:` that no `}` follows is text there too, though a `}` stands in front of it', () => {
      const text = 'a } and ${env:TITLE'
      const built = payload(field.put(text), WITH_TITLE)
      assert.deepEqual(built.body, field.put(text))
      assert.deepEqual(built.warnings, [])
    })

    test(field.name + ': a placeholder is refused there though a `${env:` that no `}` follows stands behind it', () => {
      const error = refusal(() => payload(field.put('${env:TITLE} and ${env:TITLE'), WITH_TITLE), [TITLE_PIECE, 'TITLE'])
      assert.equal(error.message, NO_VALUE_THERE)
    })
  }
})

// ---------------------------------------------------------------------------
// buildBody: where a placeholder may stand in its text
// ---------------------------------------------------------------------------

describe('buildBody: a placeholder outside every token and address is expanded', () => {
  /** @type {[string, string, string][]} */
  const cases = [
    ['behind a link, a blank between them', '<https://example.test/pull/123|#123> ${env:TITLE}', '<https://example.test/pull/123|#123> ' + TITLE_SAFE],
    ['in front of a link, a blank between them', '${env:TITLE} <https://example.test/pull/123|#123>', TITLE_SAFE + ' <https://example.test/pull/123|#123>'],
    ['between two links', '<https://example.test/a|a> ${env:TITLE} <https://example.test/b|b>', '<https://example.test/a|a> ' + TITLE_SAFE + ' <https://example.test/b|b>'],
    ['in a code span', 'title: `${env:TITLE}`', 'title: `' + TITLE_SAFE + '`'],
    ['in a code span with words around it', '`git log ${env:TITLE} --oneline`', '`git log ' + TITLE_SAFE + ' --oneline`'],
    ['in a code fence, on a line of its own', FENCE + '\n${env:TITLE}\n' + FENCE, FENCE + '\n' + TITLE_SAFE + '\n' + FENCE],
    ['in a code fence, on the line of the fence', FENCE + '${env:TITLE}' + FENCE, FENCE + TITLE_SAFE + FENCE],
    ['between two marks', '*${env:TITLE}*', '*' + TITLE_SAFE + '*'],
    ['in round brackets', '(${env:TITLE})', '(' + TITLE_SAFE + ')'],
    ['in quotes', '"${env:TITLE}"', '"' + TITLE_SAFE + '"'],
    ['as a quoted line', '> ${env:TITLE}', '> ' + TITLE_SAFE],
    ['between two `<` and `>` that the template wrote as entities', '&lt;${env:TITLE}&gt;', '&lt;' + TITLE_SAFE + '&gt;'],
    ['behind an address, a blank between them', 'https://example.test/run/7 ${env:TITLE}', 'https://example.test/run/7 ' + TITLE_SAFE],
    ['in front of an address, a blank between them', '${env:TITLE} https://example.test/run/7', TITLE_SAFE + ' https://example.test/run/7'],
    ['behind an address, a tab between them', 'https://example.test/run/7\t${env:TITLE}', 'https://example.test/run/7\t' + TITLE_SAFE],
    ['behind an address, a line break between them', 'https://example.test/run/7\n${env:TITLE}', 'https://example.test/run/7\n' + TITLE_SAFE],
    [
      'behind an address, a no-break space between them',
      'https://example.test/run/7' + ch(0xa0) + '${env:TITLE}',
      'https://example.test/run/7' + ch(0xa0) + TITLE_SAFE,
    ],
    ['in front of an arrow, a blank between them', '${env:TITLE} -> done', TITLE_SAFE + ' -> done'],
    ['behind a token that is closed', 'a <b> ${env:TITLE}', 'a <b> ' + TITLE_SAFE],
    ['behind a token whose `>` stands in a code span, with no `>` to follow', '<a `>` ${env:TITLE} b', '<a `>` ' + TITLE_SAFE + ' b'],
    ['twice in one text', '${env:TITLE} / ${env:TITLE}', TITLE_SAFE + ' / ' + TITLE_SAFE],
  ]
  for (const [name, template, expected] of cases) {
    test(name, () => {
      const built = message(template, WITH_TITLE)
      assert.equal(built.body.text, expected)
      assert.deepEqual(built.warnings, [])
    })
  }
})

describe('buildBody: a placeholder between a `<` and the next `>` is refused', () => {
  /** @type {[string, string][]} */
  const cases = [
    ['in the address half of a link', '<https://example.test/${env:TITLE}|open>'],
    ['in the address half, blanks around it', '<https://example.test/a ${env:TITLE} b|open>'],
    ['in the label half of a link', '<https://example.test/run/7|${env:TITLE}>'],
    ['in the label half, blanks around it', '<https://example.test/run/7|see ${env:TITLE} here>'],
    ['as the whole of a token', '<${env:TITLE}>'],
    ['as the id of a person', '<@${env:TITLE}>'],
    ['as the word of a whole-channel token', '<!${env:TITLE}>'],
    ['as the id of a channel link', '<#${env:TITLE}|builds>'],
    ['between a `<` and a `>` that only look like a comparison', 'a < b ${env:TITLE} c > d'],
    ['between two arrows', 'a <- ${env:TITLE} -> b'],
    ['in a token that runs over line breaks', '<\n${env:TITLE}\n>'],
    ['in the second token of a text', '<https://example.test/a|one> and <https://example.test/b|two ${env:TITLE} three>'],
    ['behind a `<` that stands in a code span', '`<` ${env:TITLE} >'],
    ['between a `<` and a `>` that both stand in code spans', '`<` ${env:TITLE} `>`'],
    ['behind a `<` that stands in a code fence', FENCE + '\n<\n' + FENCE + ' ${env:TITLE} >'],
    ['in a code span inside a link', '<https://example.test/run/7|`${env:TITLE}`>'],
    ['in a code span inside a link, blanks around it', '<https://example.test/run/7|see `${env:TITLE}` here>'],
    ['in a token whose first `>` stands in a code span', '<a `>` ${env:TITLE} >'],
    ['in a token whose first `>` stands in a code fence', '<a ' + FENCE + '>' + FENCE + ' ${env:TITLE} >'],
    ['behind a code fence, in a token that opened before it', '<a ' + FENCE + 'x' + FENCE + ' ${env:TITLE} >'],
  ]
  for (const [name, template] of cases) {
    test(name, () => {
      refusal(() => message(template, WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE'])
    })
    test(name + ', in a payload', () => {
      refusal(() => payload({ attachments: [{ title: template }] }, WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE'])
    })
  }

  test('in a code span of its own, in a token whose first `>` stands in a code span', () => {
    // The reading without code spans takes the token to run on to its last
    // `>`, and the code span of the placeholder to stand in its label.
    refusal(() => message('<https://example.test/run/7|a `>` `${env:TITLE}` b>', WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE'])
  })

  test('whatever `allow-mentions` says', () => {
    for (const mentions of /** @type {const} */ (['none', 'users', 'all'])) {
      refusal(() => message('<@${env:TITLE}>', { ...WITH_TITLE, mentions }), [TITLE_PIECE])
    }
  })

  test('when the name is not set, too', () => {
    refusal(() => message('<https://example.test/run/7|${env:TITLE}>', { names: ['TITLE'], env: {} }), ['example.test'])
  })
})

describe('buildBody: a placeholder in a word with an address, a `<` or a `>` is refused', () => {
  /** @type {[string, string][]} */
  const cases = [
    ['behind an address', 'https://example.test/run/${env:TITLE}'],
    ['in front of an address', '${env:TITLE}https://example.test/run/7'],
    ['in the middle of an address', 'https://example.test/a${env:TITLE}b/c'],
    ['in the query of an address that follows other characters', 'see:https://example.test/?q=${env:TITLE}'],
    ['behind an http address', 'http://example.test/${env:TITLE}'],
    ['behind an address in capitals', 'HTTPS://EXAMPLE.TEST/${env:TITLE}'],
    ['behind an address in mixed case', 'hTtP://example.test/${env:TITLE}'],
    ['inside the scheme', 'ht${env:TITLE}tp://example.test/'],
    ['between the scheme and its colon', 'https${env:TITLE}://example.test/'],
    ['between the two slashes', 'https:/${env:TITLE}/example.test/'],
    ['twice inside the scheme', 'h${env:TITLE}tt${env:TITLE}ps://example.test/'],
    ['behind an address, a quote between them', 'https://example.test/"${env:TITLE}'],
    ['behind an address, a bracket between them', 'https://example.test/)${env:TITLE}'],
    ['behind an address, in a code span', '`https://example.test/${env:TITLE}`'],
    ['behind an address, a zero-width space between them', 'https://example.test/' + ch(0x200b) + '${env:TITLE}'],
    ['directly behind a `<`', 'a <${env:TITLE}'],
    ['directly in front of a `>`', '${env:TITLE}> b'],
    ['directly behind a `>`', 'a >${env:TITLE}'],
    ['directly in front of a `<`', '${env:TITLE}< b'],
    ['in a word with a `<` further on', '${env:TITLE}-x<y'],
    ['in a word with a `>` before it', 'x>y-${env:TITLE}'],
    ['directly behind a token', '<https://example.test/run/7|run 7>${env:TITLE}'],
    ['directly in front of a token', '${env:TITLE}<https://example.test/run/7|run 7>'],
    // The shapes of every day: an arrow and a comparison are a `<` or a `>` in the word too.
    ['in front of an arrow, in one word with it', '${env:TITLE}->done'],
    ['behind an arrow, in one word with it', 'main->${env:TITLE}'],
    ['behind an arrow that points the other way', 'main<-${env:TITLE}'],
    ['in front of a double arrow', '${env:TITLE}=>done'],
    ['in front of a comparison', '${env:TITLE}>=2'],
    ['in front of a comparison the other way', '${env:TITLE}<=2'],
    ['behind a comparison', '2<${env:TITLE}'],
    ['in a comparison that follows other words', 'took: ${env:TITLE}>90 seconds'],
  ]
  for (const [name, template] of cases) {
    test(name, () => {
      const error = refusal(() => message(template, WITH_TITLE), [TITLE_PIECE, 'example.test', 'TITLE'])
      assert.equal(error.message, IN_ONE_WORD)
    })
  }

  test('when the name is not set, too', () => {
    const error = refusal(() => message('https://example.test/run/${env:TITLE}', { names: ['TITLE'], env: {} }), ['example.test'])
    assert.equal(error.message, IN_ONE_WORD)
  })

  test('an arrow between two values, and a comparison of a value, are refused in the one sentence, which repeats neither value', () => {
    const options = { names: ['A', 'B'], env: { A: 'ZEBRA-7731', B: 'OKAPI-3306' } }
    for (const template of ['${env:A}->${env:B}', '${env:A}<-${env:B}', '${env:A}=>${env:B}', '${env:A}>=2', '${env:A}<${env:B}', 'from ${env:A}->${env:B} today']) {
      const error = refusal(() => message(template, options), ['ZEBRA', '7731', 'OKAPI', '3306'])
      assert.equal(error.message, IN_ONE_WORD, template)
    }
  })

  test('with a blank on each side of the arrow or the comparison, the same values are inserted', () => {
    const options = { names: ['A', 'B'], env: { A: 'ZEBRA-7731', B: 'OKAPI-3306' } }
    /** @type {[string, string][]} */
    const taken = [
      ['${env:A} -> ${env:B}', 'ZEBRA-7731 -> OKAPI-3306'],
      ['${env:A} <- ${env:B}', 'ZEBRA-7731 <- OKAPI-3306'],
      ['${env:A} => ${env:B}', 'ZEBRA-7731 => OKAPI-3306'],
      ['${env:A} >= 2', 'ZEBRA-7731 >= 2'],
      ['${env:A}\t->\n${env:B}', 'ZEBRA-7731\t->\nOKAPI-3306'],
    ]
    for (const [template, expected] of taken) {
      const built = message(template, options)
      assert.equal(built.body.text, expected)
      assert.deepEqual(built.warnings, [])
    }
  })

  test('written as `&lt;` or `&gt;`, the arrow and the comparison may stand in one word with the values', () => {
    const options = { names: ['A', 'B'], env: { A: 'ZEBRA-7731', B: 'OKAPI-3306' } }
    /** @type {[string, string][]} */
    const taken = [
      ['${env:A}-&gt;${env:B}', 'ZEBRA-7731-&gt;OKAPI-3306'],
      ['${env:A}&lt;-${env:B}', 'ZEBRA-7731&lt;-OKAPI-3306'],
      ['${env:A}&gt;=2', 'ZEBRA-7731&gt;=2'],
      ['2&lt;${env:A}', '2&lt;ZEBRA-7731'],
    ]
    for (const [template, expected] of taken) {
      const built = message(template, options)
      assert.equal(built.body.text, expected)
      assert.deepEqual(built.warnings, [])
    }
  })

  /** What may stand directly beside a placeholder, in one word with it. @type {[string, string, string][]} */
  const beside = [
    ['round brackets', '(${env:A})', '(ZEBRA-7731)'],
    ['square brackets', '[${env:A}]', '[ZEBRA-7731]'],
    ['curly brackets', '{${env:A}}', '{ZEBRA-7731}'],
    ['double quotes', '"${env:A}"', '"ZEBRA-7731"'],
    ['single quotes', "'${env:A}'", "'ZEBRA-7731'"],
    ['the marks of bold text', '*${env:A}*', '*ZEBRA-7731*'],
    ['the marks of italic text', '_${env:A}_', '_ZEBRA-7731_'],
    ['the marks of struck text', '~${env:A}~', '~ZEBRA-7731~'],
    ['a slash between two values', '${env:A}/${env:B}', 'ZEBRA-7731/OKAPI-3306'],
    ['a slash on each side', 'logs/${env:A}/last', 'logs/ZEBRA-7731/last'],
    ['a full stop behind it', 'It is ${env:A}.', 'It is ZEBRA-7731.'],
    ['a full stop between two values', '${env:A}.${env:B}', 'ZEBRA-7731.OKAPI-3306'],
    ['a comma, a colon, a semicolon and the marks that end a sentence', '${env:A}, ${env:B}: ${env:A}; ${env:B}! ${env:A}?', 'ZEBRA-7731, OKAPI-3306: ZEBRA-7731; OKAPI-3306! ZEBRA-7731?'],
    ['a hyphen and an equals sign', 'x-${env:A}=${env:B}', 'x-ZEBRA-7731=OKAPI-3306'],
  ]
  for (const [name, template, expected] of beside) {
    test('a placeholder is taken in one word with ' + name, () => {
      const built = message(template, { names: ['A', 'B'], env: { A: 'ZEBRA-7731', B: 'OKAPI-3306' } })
      assert.equal(built.body.text, expected)
      assert.deepEqual(built.warnings, [])
    })
  }

  test('a value may hold an address of its own: it is text, and moves no address of the template', () => {
    const built = message('see <https://example.test/run/7|run 7> for ${env:TITLE}', { names: ['TITLE'], env: { TITLE: 'https://evil.test/x' } })
    assert.equal(built.body.text, 'see <https://example.test/run/7|run 7> for https://evil.test/x')
  })
})

// ---------------------------------------------------------------------------
// buildBody: names, and one pass
// ---------------------------------------------------------------------------

describe('buildBody: names', () => {
  test('a listed name is replaced by its value', () => {
    assert.equal(message('PR: ${env:TITLE}', WITH_TITLE).body.text, 'PR: ' + TITLE_SAFE)
  })

  test('a name that is not listed is refused, though it is set', () => {
    refusal(() => message('PR: ${env:OKAPI_3306}', { names: [], env: { OKAPI_3306: 'OKAPI-3306' } }), ['OKAPI'])
  })

  test('a name that is not listed is refused, when another is', () => {
    refusal(() => message('${env:TITLE} by ${env:OKAPI_3306}', { names: ['TITLE'], env: { TITLE, OKAPI_3306: 'OKAPI-3306' } }), ['OKAPI', TITLE_PIECE])
  })

  test('a name that is neither listed nor set is refused', () => {
    refusal(() => message('PR: ${env:OKAPI_3306}', { names: ['TITLE'], env: {} }), ['OKAPI'])
  })

  test('names are told apart by letter case', () => {
    refusal(() => message('PR: ${env:title}', WITH_TITLE), [TITLE_PIECE])
  })

  const malformed = [
    '${env:}',
    '${env: TITLE}',
    '${env:TITLE }',
    '${env:TI TLE}',
    '${env:TITLE:-none}',
    '${env:TITLE,OTHER}',
    '${env:1TITLE}',
    '${env:TITLE-X}',
    '${env:${env:TITLE}}',
    '${env:TITLE\n}',
    '${env:$TITLE}',
  ]
  for (const template of malformed) {
    test('a name that is no name is refused: ' + JSON.stringify(template), () => {
      refusal(() => message('PR: ' + template, WITH_TITLE), [TITLE_PIECE])
    })
  }

  test('a listed name that is not set expands to nothing', () => {
    assert.equal(message('PR: [${env:TITLE}] done', { names: ['TITLE'], env: {} }).body.text, 'PR: [] done')
  })

  test('a listed name that is set to nothing expands to nothing', () => {
    assert.equal(message('PR: [${env:TITLE}] done', { names: ['TITLE'], env: { TITLE: '' } }).body.text, 'PR: [] done')
  })

  test('a message that is one placeholder of a name not set is an empty text', () => {
    assert.deepEqual(message('${env:TITLE}', { names: ['TITLE'], env: {} }).body, { text: '' })
  })

  for (const name of ['toString', 'constructor', '__proto__']) {
    test('a listed name that is not set expands to nothing, whatever it is called: ' + name, () => {
      assert.equal(message('PR: [${env:' + name + '}] done', { names: [name], env: {} }).body.text, 'PR: [] done')
    })
  }

  test('two names in one text are each replaced by their own value', () => {
    const built = message('${env:TITLE} by ${env:AUTHOR}', { names: ['TITLE', 'AUTHOR'], env: { TITLE: 'a<b', AUTHOR: 'c&d' } })
    assert.equal(built.body.text, 'a&lt;b by c&amp;d')
  })

  test('a name that is listed and not used changes nothing', () => {
    assert.deepEqual(message('plain words', { names: ['TITLE', 'AUTHOR'], env: { TITLE, AUTHOR: 'x' } }).body, { text: 'plain words' })
  })

  test('what only looks like a placeholder is text', () => {
    const text = '$TITLE ${TITLE} {env:TITLE} $env:TITLE %TITLE% $(TITLE) env:TITLE'
    assert.equal(message(text, WITH_TITLE).body.text, text)
  })

  for (const name of ['INPUT_MESSAGE', 'ACTIONS_RUNTIME_TOKEN', 'GITHUB_TOKEN']) {
    test("a name of the runner's own is never expanded, even when it is listed: " + name, () => {
      const value = 'OKAPI-3306-' + name
      const built = builtOrRefused(() => message('value: ${env:' + name + '}', { names: [name], env: { [name]: value } }))
      if (built !== null) assert.ok(!built.raw.includes('OKAPI-3306'), 'the value was inserted')
    })
  }
})

/** The three refusals of what a placeholder names, each sentence whole. */
const NO_NAME = 'what stands between `${env:` and the next `}` is not the name of an environment variable'
const NOT_LISTED = 'a `${env:...}` placeholder names a variable that `escape-env` does not list'
const NEVER_SENT = 'a `${env:...}` placeholder names a variable that is never put into a message (INPUT_*, ACTIONS_* and GITHUB_TOKEN)'

describe('buildBody: what stands between `${env:` and the next `}` must be a name', () => {
  /** What is no name, by what makes it none. @type {[string, string][]} */
  const shapes = [
    ['nothing', ''],
    ['one blank', ' '],
    ['a blank before the name', ' TITLE'],
    ['a blank behind the name', 'TITLE '],
    ['a blank inside the name', 'TI TLE'],
    ['a tab inside the name', 'TI\tTLE'],
    ['a leading digit', '1TITLE'],
    ['a digit alone', '7'],
    ['a dot', 'TITLE.X'],
    ['the name of a value of the run, with its dots', 'github.event.pull_request.title'],
    ['a dash', 'TITLE-X'],
    ['a `$` before the name', '$TITLE'],
    ['a `$` behind the name', 'TITLE$'],
    ['a second `${env:`', '${env:TITLE'],
    ['a line break behind the name', 'TITLE\n'],
    ['a line break before the name', '\nTITLE'],
    ['a carriage return and a line feed behind the name', 'TITLE\r\n'],
    ['a letter with an accent', 'TITL' + ch(0xc9)],
    ['a letter of another script', ch(0x0422) + 'ITLE'],
    ['a character outside the basic plane', 'TITLE' + ASTRAL],
    ['a zero-width space behind the name', 'TITLE' + ch(0x200b)],
    ['a lone surrogate inside the name', 'TI' + ch(0xd83d) + 'TLE'],
    ['a default behind the name', 'TITLE:-none'],
    ['two names', 'TITLE,OTHER'],
    ['a colon', 'env:TITLE'],
    ['an opening brace', '{TITLE'],
    ['a quote', 'TITLE"'],
  ]
  for (const [what, name] of shapes) {
    const template = 'PR: ${env:' + name + '} done'

    test(what + ' is no name', () => {
      const error = refusal(() => message(template, WITH_TITLE), [TITLE_PIECE])
      assert.equal(error.message, NO_NAME)
    })

    test(what + ' is no name, though `escape-env` lists it and it is set', () => {
      // What is no name is refused as such before the list is looked at.
      const error = refusal(() => message(template, { names: ['TITLE', name], env: { TITLE, [name]: 'OKAPI-3306' } }), [TITLE_PIECE, 'OKAPI'])
      assert.equal(error.message, NO_NAME)
    })
  }

  test('a nested placeholder is refused as no name: the outer one ends at the first `}`', () => {
    const error = refusal(() => message('PR: ${env:${env:TITLE}}', WITH_TITLE), [TITLE_PIECE])
    assert.equal(error.message, NO_NAME)
  })

  test('the next `}` closes a placeholder, however far behind it stands', () => {
    const error = refusal(() => message('PR: ${env:TITLE and more words\non a second line } end', WITH_TITLE), [TITLE_PIECE])
    assert.equal(error.message, NO_NAME)
  })

  test('a `${env:` that no `}` follows is text', () => {
    const built = message('PR: ${env:TITLE and no more', WITH_TITLE)
    assert.deepEqual(built.body, { text: 'PR: ${env:TITLE and no more' })
    assert.deepEqual(built.warnings, [])
  })

  test('a `${env:` that no `}` follows is text, behind a placeholder that is closed', () => {
    const built = message('${env:TITLE} and ${env:TITLE', WITH_TITLE)
    assert.deepEqual(built.body, { text: TITLE_SAFE + ' and ${env:TITLE' })
  })
})

describe('buildBody: the three refusals of what a placeholder names, in their order', () => {
  const OWN = ['INPUT_MESSAGE', 'INPUT_X', 'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_X', 'GITHUB_TOKEN']
  const OWN_IN_ANOTHER_CASE = ['input_message', 'Input_X', 'actions_runtime_token', 'Actions_X', 'github_token', 'GitHub_Token']

  test('a name that `escape-env` does not list is refused as such', () => {
    const error = refusal(() => message('PR: ${env:OKAPI_3306}', { names: ['TITLE'], env: { TITLE, OKAPI_3306: 'OKAPI-3306' } }), ['OKAPI', TITLE_PIECE])
    assert.equal(error.message, NOT_LISTED)
  })

  test('a name that `escape-env` does not list is refused as such, when nothing is listed and nothing is set', () => {
    const error = refusal(() => message('PR: ${env:OKAPI_3306}'), ['OKAPI'])
    assert.equal(error.message, NOT_LISTED)
  })

  test('a name is listed by its own letter case alone', () => {
    const error = refusal(() => message('PR: ${env:title}', WITH_TITLE), [TITLE_PIECE])
    assert.equal(error.message, NOT_LISTED)
  })

  for (const name of [...OWN, ...OWN_IN_ANOTHER_CASE]) {
    test("a listed name of the runner's own is refused as one that is never sent: " + name, () => {
      const error = refusal(() => message('value: ${env:' + name + '}', { names: [name], env: { [name]: 'OKAPI-3306' } }), ['OKAPI'])
      assert.equal(error.message, NEVER_SENT)
    })

    test("a name of the runner's own that is not listed is refused as not listed: " + name, () => {
      // Whether a name is listed is looked at before whose it is.
      const error = refusal(() => message('value: ${env:' + name + '}', { names: ['TITLE'], env: { TITLE, [name]: 'OKAPI-3306' } }), ['OKAPI', name])
      assert.equal(error.message, NOT_LISTED)
    })
  }

  for (const name of ['INPUT', 'INPUTS', 'MY_INPUT_X', 'ACTIONS', 'ACTION_X', 'GITHUB_ACTIONS', 'GITHUB_TOKENS', 'GITHUB_TOKEN_2', 'MY_GITHUB_TOKEN']) {
    test("a listed name that only looks like one of the runner's own is expanded: " + name, () => {
      const built = message('value: ${env:' + name + '}', { names: [name], env: { [name]: 'OKAPI-3306' } })
      assert.deepEqual(built.body, { text: 'value: OKAPI-3306' })
      assert.deepEqual(built.warnings, [])
    })
  }

  /** @type {[string, string, string][]} */
  const several = [
    ['a name that is not listed, then what is no name', '${env:OKAPI_3306} ${env:}', NOT_LISTED],
    ['what is no name, then a name that is not listed', '${env:} ${env:OKAPI_3306}', NO_NAME],
    ["a name of the runner's own, then one that is not listed, then what is no name", '${env:GITHUB_TOKEN} ${env:OKAPI_3306} ${env:}', NEVER_SENT],
    ["a name that is not listed, then one of the runner's own", '${env:OKAPI_3306} ${env:GITHUB_TOKEN}', NOT_LISTED],
    ["a listed name, then one of the runner's own", '${env:TITLE} ${env:GITHUB_TOKEN}', NEVER_SENT],
    ['a listed name, then what is no name', '${env:TITLE} ${env:TI TLE}', NO_NAME],
  ]
  for (const [what, template, sentence] of several) {
    test('of several placeholders the first that breaks a rule decides: ' + what, () => {
      const options = { names: ['TITLE', 'GITHUB_TOKEN'], env: { TITLE, GITHUB_TOKEN: 'OKAPI-3306', OKAPI_3306: 'OKAPI-3306' } }
      const error = refusal(() => message(template, options), [TITLE_PIECE, 'OKAPI'])
      assert.equal(error.message, sentence)
    })
  }
})

describe('buildBody: in every text field what is no name is refused as such', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const error = refusal(() => payload(field.put('Now: ${env:TI TLE}'), WITH_TITLE), [TITLE_PIECE])
      assert.equal(error.message, NO_NAME)
    })
  }
})

describe('buildBody: in every text field a name that is not listed is refused as such', () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const error = refusal(() => payload(field.put('Now: ${env:OKAPI_3306}'), { names: ['TITLE'], env: { TITLE, OKAPI_3306: 'OKAPI-3306' } }), ['OKAPI'])
      assert.equal(error.message, NOT_LISTED)
    })
  }
})

describe("buildBody: in every text field a listed name of the runner's own is refused as such", () => {
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const error = refusal(() => payload(field.put('Now: ${env:GITHUB_TOKEN}'), { names: ['GITHUB_TOKEN'], env: { GITHUB_TOKEN: 'OKAPI-3306' } }), ['OKAPI'])
      assert.equal(error.message, NEVER_SENT)
    })
  }
})

describe('buildBody: expansion is one pass', () => {
  test('a value that holds a placeholder is inserted as text', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE', 'OKAPI_3306'], env: { TITLE: 'see ${env:OKAPI_3306}', OKAPI_3306: 'OKAPI-3306' } })
    assert.equal(built.body.text, 'PR: see ${env:OKAPI_3306}')
    assert.ok(!built.raw.includes('OKAPI-3306'))
  })

  test('a value that names itself is inserted once', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: '${env:TITLE}' } })
    assert.equal(built.body.text, 'PR: ${env:TITLE}')
  })

  test('two values that name each other are each inserted as text', () => {
    const built = message('${env:A} ${env:B}', { names: ['A', 'B'], env: { A: '${env:B}', B: '${env:A}' } })
    assert.equal(built.body.text, '${env:B} ${env:A}')
  })

  test('a value that holds a placeholder of a name not listed is no refusal', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: '${env:OKAPI_3306}', OKAPI_3306: 'OKAPI-3306' } })
    assert.equal(built.body.text, 'PR: ${env:OKAPI_3306}')
  })

  test('a value is not judged by the rules of the template', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: '<https://evil.test/${env:TITLE}|x>' } })
    assert.equal(built.body.text, 'PR: &lt;https://evil.test/${env:TITLE}|x&gt;')
  })

  test('in a payload, a value that holds a placeholder is inserted as text', () => {
    const built = payload(
      { attachments: [{ title: '${env:TITLE}', text: 'by ${env:AUTHOR}' }] },
      { names: ['TITLE', 'AUTHOR'], env: { TITLE: '${env:AUTHOR}', AUTHOR: 'ada' } },
    )
    assert.deepEqual(built.body, { attachments: [{ title: '${env:AUTHOR}', text: 'by ada' }] })
  })
})

describe('buildBody: a value cannot change the structure of the body', () => {
  /** @type {[string, string, string][]} */
  const values = [
    ['a quote and a key', '","channel":"CH-999999","x":"', '","channel":"CH-999999","x":"'],
    ['a quote, a brace and a second document', '"}{"text":"other"}', '"}{"text":"other"}'],
    ['a closing of every bracket', '"}]}],"text":"other', '"}]}],"text":"other'],
    ['a backslash', 'a' + BACKSLASH + 'b', 'a' + BACKSLASH + 'b'],
    ['a backslash in front of a quote', BACKSLASH + '"', BACKSLASH + '"'],
    ['a backslash at the end', 'end' + BACKSLASH, 'end' + BACKSLASH],
    ['the characters of a JSON escape', BACKSLASH + 'u003c!channel' + BACKSLASH + 'u003e', BACKSLASH + 'u003c!channel' + BACKSLASH + 'u003e'],
    ['the characters of the escape of a quote', BACKSLASH + 'u0022,' + BACKSLASH + 'u0022channel', BACKSLASH + 'u0022,' + BACKSLASH + 'u0022channel'],
    ['braces and brackets', '{}[]{{}}', '{}[]{{}}'],
    ['a line break and a key', '\n"channel": "CH-999999"', ' "channel": "CH-999999"'],
  ]
  for (const [name, value, safe] of values) {
    test('in a message: ' + name, () => {
      const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: value }, channel: 'CH-000012', thread: 'MSG-000312' })
      assert.deepEqual(built.body, { text: 'PR: ' + safe, channel: 'CH-000012', thread_ts: 'MSG-000312' })
    })

    test('in a payload: ' + name, () => {
      const built = payload(
        { text: 'PR: ${env:TITLE}', attachments: [{ title: '${env:TITLE}', title_link: 'https://example.test/pull/7' }] },
        { names: ['TITLE'], env: { TITLE: value }, channel: 'CH-000012' },
      )
      assert.deepEqual(built.body, {
        text: 'PR: ' + safe,
        attachments: [{ title: safe, title_link: 'https://example.test/pull/7' }],
        channel: 'CH-000012',
      })
    })
  }

  test('the characters of a JSON escape in a value are no token after the body is read', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: BACKSLASH + 'u003c!channel' + BACKSLASH + 'u003e' } })
    assert.ok(!built.body.text.includes('<'))
    assert.deepEqual(liveMentions(built.body.text), [])
  })
})

// ---------------------------------------------------------------------------
// buildBody: the empty value beside a backtick
// ---------------------------------------------------------------------------

describe('buildBody: an empty value beside a backtick becomes one blank', () => {
  const unset = { names: ['TITLE', 'A', 'B', 'C'], env: {} }

  /** @type {[string, string, string][]} */
  const cases = [
    ['between the two backticks of a code span', 'title: `${env:TITLE}` end', 'title: ` ` end'],
    ['with a code span behind it', '`${env:TITLE}` and `more`', '` ` and `more`'],
    ['with a backtick on its left only', '`${env:TITLE} x`', '`  x`'],
    ['with a backtick on its right only', '`x ${env:TITLE}`', '`x  `'],
    ['two placeholders side by side in one code span: each touches one backtick', '`${env:A}${env:B}`', '`  `'],
    ['three placeholders side by side: the middle one touches none', '`${env:A}${env:B}${env:C}`', '`  `'],
    ['between two double backticks', '``${env:TITLE}``', '`` ``'],
    ['between two code fences', FENCE + '${env:TITLE}' + FENCE, FENCE + ' ' + FENCE],
    ['behind a backtick that opens nothing', 'it`${env:TITLE}', 'it` '],
    ['in front of a backtick that closes nothing', '${env:TITLE}`s', ' `s'],
  ]
  for (const [name, template, expected] of cases) {
    test(name, () => {
      assert.equal(message(template, unset).body.text, expected)
    })
  }

  /** @type {[string, string, string][]} */
  const untouched = [
    ['between two blanks', 'a ${env:TITLE} b', 'a  b'],
    ['in a code span, a blank on each side', '` ${env:TITLE} `', '`  `'],
    ['between two apostrophes', "'${env:TITLE}'", "''"],
    ['at the start of a text', '${env:TITLE} done', ' done'],
  ]
  for (const [name, template, expected] of untouched) {
    test('an empty value that touches no backtick stays empty: ' + name, () => {
      assert.equal(message(template, unset).body.text, expected)
    })
  }

  test('a name that is set to nothing', () => {
    assert.equal(message('`${env:TITLE}`', { names: ['TITLE'], env: { TITLE: '' } }).body.text, '` `')
  })

  test('a value of which nothing is left after the removals', () => {
    const value = ch(0x200d) + ch(0) + ch(0x202e) + ch(0xfeff)
    assert.equal(message('`${env:TITLE}`', { names: ['TITLE'], env: { TITLE: value } }).body.text, '` `')
  })

  test('of two placeholders side by side, only the empty one becomes a blank', () => {
    assert.equal(message('`${env:A}${env:B}`', { names: ['A', 'B'], env: { B: 'v' } }).body.text, '` v`')
    assert.equal(message('`${env:A}${env:B}`', { names: ['A', 'B'], env: { A: 'v' } }).body.text, '`v `')
  })

  test('a value that is not empty is inserted as it is', () => {
    assert.equal(message('`${env:TITLE}`', { names: ['TITLE'], env: { TITLE: 'v' } }).body.text, '`v`')
  })

  test('a value that is one blank stays one blank', () => {
    assert.equal(message('`${env:TITLE}`', { names: ['TITLE'], env: { TITLE: ' ' } }).body.text, '` `')
  })

  test('in a text field of a payload, too', () => {
    const built = payload({ attachments: [{ text: 'branch `${env:TITLE}` built' }] }, unset)
    assert.equal(built.body.attachments[0].text, 'branch ` ` built')
  })

  test('the code span of the template is a code span still, whatever the value', () => {
    for (const value of ['', ' ', 'v', '`', '``', FENCE, '\n', ch(0x200d), '` `', 'a`b`c']) {
      const text = message('see `${env:TITLE}` and <!here>', { names: ['TITLE'], env: { TITLE: value }, mentions: 'all' }).body.text
      assert.equal(count(text, '`'), 2, JSON.stringify(value))
      assert.match(text, /^see `[^`\n]+` and <!here>$/, JSON.stringify(value))
    }
  })
})

// ---------------------------------------------------------------------------
// buildBody: mentions
// ---------------------------------------------------------------------------

const TOKEN = '<!channel>'
const TOKEN_DEAD = '&lt;!channel&gt;'

/** A payload with the same text in every string it has, whatever the place. @param {string} s */
const everywhere = (s) => ({
  text: s,
  username: s,
  icon_emoji: s,
  icon_url: s,
  attachments: [
    {
      color: s,
      pretext: s,
      title: s,
      title_link: s,
      text: s,
      author_name: s,
      author_link: s,
      footer: s,
      fallback: s,
      image_url: s,
      thumb_url: s,
      fields: [{ title: s, value: s, short: true }],
      blocks: [{ type: 'section', text: { type: 'mrkdwn', text: s } }],
      unknown: { deep: [s, { deeper: [[s]] }] },
    },
    s,
  ],
  blocks: [
    {
      type: 'section',
      block_id: s,
      text: { type: 'mrkdwn', text: s },
      fields: [{ type: 'mrkdwn', text: s }, s],
      accessory: { type: 'image', image_url: s, alt_text: s },
    },
    { type: 'header', text: { type: 'plain_text', text: s } },
    { type: 'context', elements: [{ type: 'mrkdwn', text: s }, { type: 'image', image_url: s, alt_text: s }, s] },
    { type: 'image', image_url: s, alt_text: s, title: { type: 'plain_text', text: s } },
    {
      type: 'actions',
      elements: [
        {
          type: 'button',
          text: { type: 'plain_text', text: s },
          url: s,
          value: s,
          action_id: s,
          confirm: { title: { type: 'plain_text', text: s }, text: { type: 'mrkdwn', text: s }, confirm: { type: 'plain_text', text: s }, deny: { type: 'plain_text', text: s } },
        },
        { type: 'static_select', placeholder: { type: 'plain_text', text: s } },
      ],
    },
    { type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: s }] }] },
    { type: 'section', text: s },
    { type: 'header', text: s },
    { type: 'mystery', anything: [[s]], other: { key: s } },
    { type: 'mystery', text: s, fields: [s, { type: 'mrkdwn', text: s }], elements: [{ type: 'whatever', text: s }, s] },
    { type: 'mystery', text: { type: 'mrkdwn', text: s } },
    { text: s },
    s,
  ],
})

describe('buildBody: mentions in a message', () => {
  const text = 'ping <@UA0000042> and <!here>: the build of <https://example.test/run/7|run 7> is red'

  test('with `none`, every mention token is escaped and counted', () => {
    const built = message(text)
    assert.equal(built.body.text, 'ping &lt;@UA0000042&gt; and &lt;!here&gt;: the build of <https://example.test/run/7|run 7> is red')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 2 }])
  })

  test('with `users`, a person stays and the whole channel is escaped', () => {
    const built = message(text, { mentions: 'users' })
    assert.equal(built.body.text, 'ping <@UA0000042> and &lt;!here&gt;: the build of <https://example.test/run/7|run 7> is red')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('with `all`, every token stays and nothing is warned of', () => {
    const built = message(text, { mentions: 'all' })
    assert.equal(built.body.text, text)
    assert.deepEqual(built.warnings, [])
  })

  test('with `users`, a token whose `@` is followed by `!` is escaped as the whole channel is, and the person beside it stays', () => {
    const built = message('ping <@!channel> and <@UA0000042>', { mentions: 'users' })
    assert.equal(built.body.text, 'ping &lt;@!channel&gt; and <@UA0000042>')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('with `all`, such a token stays as written', () => {
    const built = message('ping <@!channel> and <@UA0000042>', { mentions: 'all' })
    assert.equal(built.body.text, 'ping <@!channel> and <@UA0000042>')
    assert.deepEqual(built.warnings, [])
  })

  test('a text without a mention token leaves no warning', () => {
    assert.deepEqual(message('see <https://example.test/run/7|run 7>').warnings, [])
  })

  test('the bare words @channel, @here and @everyone are left alone', () => {
    const words = '@channel @here @everyone'
    const built = message(words)
    assert.equal(built.body.text, words)
    assert.deepEqual(built.warnings, [])
  })

  for (const [name, token] of MENTION_TOKENS) {
    test('with `none`, ' + name + ' is escaped: ' + JSON.stringify(token), () => {
      const built = message('ping ' + token + ' now')
      assert.equal(built.body.text, 'ping ' + dead(token) + ' now')
      assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
    })
  }

  test('a token in a code span is escaped', () => {
    assert.equal(message('run `<!here>` now').body.text, 'run `&lt;!here&gt;` now')
  })

  test('a token that only the reading without code sees is escaped', () => {
    assert.equal(message('`<` <!here>').body.text, '`<` &lt;!here&gt;')
  })

  test('a token nested in a token leaves no mention token for either reading', () => {
    const built = message('<@UA0000042 <!channel|x> tail> and `<` <!here> `>`')
    assert.deepEqual(liveMentions(built.body.text), [])
  })

  test('a token behind the value is escaped; the token in the value was escaped as a value', () => {
    const built = message('${env:TITLE}: ping <@UA0000042>', { names: ['TITLE'], env: { TITLE: '<!channel>' } })
    assert.equal(built.body.text, '&lt;!channel&gt;: ping &lt;@UA0000042&gt;')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('with `all`, a token in a value is escaped all the same', () => {
    const built = message('${env:TITLE}: ping <@UA0000042>', { names: ['TITLE'], env: { TITLE: '<!channel> <@UA0000099>' }, mentions: 'all' })
    assert.equal(built.body.text, '&lt;!channel&gt; &lt;@UA0000099&gt;: ping <@UA0000042>')
    assert.deepEqual(built.warnings, [])
  })

  test('a mention token in `channel` is not escaped as one in the text is: the post is refused, and no body is built', () => {
    const error = refusal(() => message('ping <!channel>', { channel: '<!channel>' }), ['!channel', 'ping'])
    assert.equal(error.message, '`channel` holds a mention token, which names no conversation and no message')
  })
})

describe('buildBody: `channel` and `thread` name a conversation and a message, and nothing else', () => {
  const CHANNEL_TOKEN = '`channel` holds a mention token, which names no conversation and no message'
  const THREAD_TOKEN = '`thread` holds a mention token, which names no conversation and no message'
  const CHANNEL_HALF = '`channel` holds half of a surrogate pair, which names no conversation and no message'
  const THREAD_HALF = '`thread` holds half of a surrogate pair, which names no conversation and no message'
  const MODES = /** @type {const} */ (['none', 'users', 'all'])

  /** A mention token of each kind, and a piece of it that no refusal may repeat. @type {[string, string, string][]} */
  const tokens = [
    ['a whole-channel token', '<!channel>', '!channel'],
    ['the token for those who are present', '<!here>', '!here'],
    ["a person's token", '<@U0AAA111>', 'U0AAA111'],
    ['a token whose `@` is followed by `!`', '<@!here>', '!here'],
  ]

  // Escaped, a token would name another conversation: it is refused, and
  // `allow-mentions` has no say in where a post goes.
  for (const mentions of MODES) {
    for (const [name, token, piece] of tokens) {
      test('with `' + mentions + '`, a `channel` that is ' + name + ' is refused', () => {
        for (const channel of [token, 'builds ' + token, token + '-builds']) {
          const error = refusal(() => message('hello', { channel, mentions }), [piece, 'builds'])
          assert.equal(error.message, CHANNEL_TOKEN, channel)
        }
      })

      test('with `' + mentions + '`, a `thread` that is ' + name + ' is refused', () => {
        const error = refusal(() => message('hello', { thread: token, mentions }), [piece])
        assert.equal(error.message, THREAD_TOKEN)
      })
    }

    test('with `' + mentions + '`, a payload is refused for such a `channel` as a message is', () => {
      const error = refusal(() => payload({ text: 'hello' }, { channel: '<@U0AAA111>', mentions }), ['U0AAA111'])
      assert.equal(error.message, CHANNEL_TOKEN)
    })

    test('with `' + mentions + '`, a token in `channel` that only the reading without code sees is refused too', () => {
      const error = refusal(() => message('hello', { channel: '`<` <!here>', mentions }), ['!here'])
      assert.equal(error.message, CHANNEL_TOKEN)
    })

    test('with `' + mentions + '`, a token that only the reading between the code fences sees is refused too, in `channel` and in `thread`', () => {
      // As it stands, and with the code blanked out, the first `<` runs on to the `>` of the token, and no mention shows.
      const value = '< ``` ``` <!here>'
      assert.equal(refusal(() => message('hello', { channel: value, mentions }), ['!here']).message, CHANNEL_TOKEN)
      assert.equal(refusal(() => message('hello', { thread: value, mentions }), ['!here']).message, THREAD_TOKEN)
    })

    test('with `' + mentions + '`, a `channel` with a `<` and a `>` that make no mention token is sent as it was given', () => {
      for (const channel of ['<https://example.test/a|b>', 'a <b> c', '<!here', '!here>', '@here', '<#builds>']) {
        const built = message('hello', { channel, mentions })
        assert.deepEqual(built.body, { text: 'hello', channel })
        assert.deepEqual(built.warnings, [])
      }
    })

    test('with `' + mentions + '`, half of a surrogate pair in `channel` is refused, and in `thread`', () => {
      for (const half of [ch(0xd83d), ch(0xde00)]) {
        for (const channel of [half, 'builds' + half, half + 'builds', 'bu' + half + 'ilds']) {
          const inChannel = refusal(() => message('hello', { channel, mentions }), ['builds', 'ilds'])
          assert.equal(inChannel.message, CHANNEL_HALF)
        }
        const inThread = refusal(() => message('hello', { thread: 'MSG-000312' + half, mentions }), ['MSG', '000312'])
        assert.equal(inThread.message, THREAD_HALF)
      }
    })

    // More than one fault. Half of a pair is looked for before a mention
    // token, and `channel` is looked at before `thread`: one refusal, and it
    // is always the same one.
    test('with `' + mentions + '`, a `channel` or a `thread` that holds both half of a surrogate pair and a mention token is refused for the half', () => {
      for (const value of ['<!channel>' + ch(0xd83d), ch(0xde00) + 'builds <@U0AAA111>', '<!he' + ch(0xd83d) + 're> and <!here>']) {
        const inChannel = refusal(() => message('hello', { channel: value, mentions }), ['!channel', 'U0AAA111', '!here', 'builds'])
        assert.equal(inChannel.message, CHANNEL_HALF)
        const inThread = refusal(() => message('hello', { thread: value, mentions }), ['!channel', 'U0AAA111', '!here', 'builds'])
        assert.equal(inThread.message, THREAD_HALF)
      }
    })

    test('with `' + mentions + '`, where `channel` and `thread` are both at fault the refusal is that of `channel`', () => {
      const half = ch(0xde00)
      /** A channel, a thread, and the one sentence. @type {[string, string, string][]} */
      const both = [
        ['<!here>', 'MSG-000312' + half, CHANNEL_TOKEN],
        ['builds' + half, '<!here>', CHANNEL_HALF],
        ['<@U0AAA111>', '<!channel>', CHANNEL_TOKEN],
        ['builds' + half, half + 'MSG-000312', CHANNEL_HALF],
      ]
      for (const [channel, thread, sentence] of both) {
        const error = refusal(() => message('hello', { channel, thread, mentions }), ['!here', '!channel', 'U0AAA111', 'builds', '000312'])
        assert.equal(error.message, sentence)
      }
    })
  }

  test('a payload is refused for half of a surrogate pair in `channel` or in `thread` as a message is', () => {
    assert.equal(refusal(() => payload({ text: 'hello' }, { channel: 'builds' + ch(0xd83d) }), ['builds']).message, CHANNEL_HALF)
    assert.equal(refusal(() => payload({ text: 'hello' }, { thread: ch(0xde00) + 'MSG-000312' }), ['000312']).message, THREAD_HALF)
  })

  test('a whole pair is no half: a `channel` with a character outside the basic plane is sent as it was given', () => {
    const channel = 'builds ' + ASTRAL
    const built = message('hello', { channel, thread: 'MSG-000312' })
    assert.deepEqual(built.body, { text: 'hello', channel, thread_ts: 'MSG-000312' })
    assert.deepEqual(built.warnings, [])
  })
})

describe('buildBody: mentions in a payload', () => {
  const strings = count(JSON.stringify(everywhere(TOKEN)), TOKEN)

  test('with `none`, a token is escaped in every string, at any depth', () => {
    const built = payload(everywhere(TOKEN))
    assert.deepEqual(built.body, everywhere(TOKEN_DEAD))
    assert.deepEqual(stringsOf(built.body).flatMap(liveMentions), [])
  })

  test('the warning counts every escaped token of the payload', () => {
    assert.ok(strings > 40)
    assert.deepEqual(payload(everywhere(TOKEN)).warnings, [{ code: 'mentions_escaped', count: strings }])
  })

  test('with `users`, a whole-channel token is escaped in every string', () => {
    const built = payload(everywhere(TOKEN), { mentions: 'users' })
    assert.deepEqual(built.body, everywhere(TOKEN_DEAD))
  })

  test('with `users`, a person token stays in every string', () => {
    const built = payload(everywhere('<@UA0000042>'), { mentions: 'users' })
    assert.deepEqual(built.body, everywhere('<@UA0000042>'))
    assert.deepEqual(built.warnings, [])
  })

  test('with `users`, a token whose `@` is followed by `!` is escaped in every string', () => {
    const built = payload(everywhere('<@!channel>'), { mentions: 'users' })
    assert.deepEqual(built.body, everywhere('&lt;@!channel&gt;'))
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: strings }])
  })

  test('with `all`, every token stays in every string', () => {
    const built = payload(everywhere(TOKEN + ' <@UA0000042>'), { mentions: 'all' })
    assert.deepEqual(built.body, everywhere(TOKEN + ' <@UA0000042>'))
    assert.deepEqual(built.warnings, [])
  })

  test('a link stays a link in every string', () => {
    const link = '<https://example.test/run/7|run 7>'
    assert.deepEqual(payload(everywhere(link)).body, everywhere(link))
  })

  test('a token in `username` is escaped', () => {
    assert.equal(payload({ text: 'x', username: 'ci <!here>' }).body.username, 'ci &lt;!here&gt;')
  })

  test("a token in a button's `value` is escaped", () => {
    const built = payload(withButton({ type: 'plain_text', text: 'Open' }, { action_id: 'open', value: '<@UA0000042>' }))
    assert.equal(built.body.blocks[0].elements[0].value, '&lt;@UA0000042&gt;')
  })

  test('a token in the value of a key the action does not know is escaped', () => {
    const built = payload({ blocks: [{ type: 'mystery', anything: { at: ['any', { depth: '<!everyone>' }] } }] })
    assert.equal(built.body.blocks[0].anything.at[1].depth, '&lt;!everyone&gt;')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('a token that the payload wrote with JSON escapes is a token', () => {
    const json = '{"text":"' + BACKSLASH + 'u003c@UA0000042' + BACKSLASH + 'u003e"}'
    const built = payload(json)
    assert.equal(built.body.text, '&lt;@UA0000042&gt;')
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('a token nested in a token leaves no mention token in any string', () => {
    const built = payload(everywhere('<@UA0000042 <!channel|x> tail> and `<` <!here> `>`'))
    assert.deepEqual(stringsOf(built.body).flatMap(liveMentions), [])
  })

  test('a mention token in a key of the payload does not leave as written', () => {
    const built = builtOrRefused(() => payload({ blocks: [{ type: 'mystery', '<!channel>': 'v', deeper: { '<@UA0000042>': 1 } }] }))
    if (built !== null) assert.deepEqual(stringsOf(built.body, { keys: true }).flatMap(liveMentions), [])
  })
})

describe('buildBody: a mention token parted over the runs of a `rich_text` block', () => {
  const PARTED = 'a mention token is parted over the runs of a `rich_text` block: it is written in one run, where it is escaped, or not at all'

  /**
   * A payload with one `rich_text` block of one section, with a run for each of these texts.
   * @param {...string} texts
   */
  const runs = (...texts) => ({
    blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: texts.map((text) => ({ type: 'text', text })) }] }],
  })

  test('a whole-channel token written over two runs is refused', () => {
    const error = refusal(() => payload(runs('ping <!chan', 'nel> now')), ['<!chan', 'nel>', 'ping'])
    assert.equal(error.message, PARTED)
  })

  test('a token written over three runs, its `<` and its `>` each in a run of their own, is refused', () => {
    const error = refusal(() => payload(runs('<', '!everyone', '>')), ['everyone'])
    assert.equal(error.message, PARTED)
  })

  test('a person token written over two runs is refused', () => {
    const error = refusal(() => payload(runs('<@UA00', '00042> is asked')), ['UA00', '00042'])
    assert.equal(error.message, PARTED)
  })

  test('a token parted by a run that holds no text is refused: the texts are read one behind the other', () => {
    const source = {
      blocks: [
        {
          type: 'rich_text',
          elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: '<!chan' }, { type: 'emoji', name: 'wave' }, { type: 'text', text: 'nel>' }] }],
        },
      ],
    }
    const error = refusal(() => payload(source), ['<!chan', 'nel>', 'wave'])
    assert.equal(error.message, PARTED)
  })

  /**
   * A payload with one `rich_text` block of a section for each of these lists, with a run for each text of a list.
   * @param {...string[]} lines
   */
  const sections = (...lines) => ({
    blocks: [{ type: 'rich_text', elements: lines.map((texts) => ({ type: 'rich_text_section', elements: texts.map((text) => ({ type: 'text', text })) })) }],
  })

  test('a token written over two sections is refused: all the runs of a block are read as one text, with nothing between them', () => {
    const error = refusal(() => payload(sections(['ping <!chan'], ['nel> now'])), ['<!chan', 'nel>', 'ping'])
    assert.equal(error.message, PARTED)
    // Without its `>`, or without its `<`, the same two sections make no token.
    for (const source of [sections(['ping <!chan'], ['nel now']), sections(['ping !chan'], ['nel> now'])]) {
      const built = payload(source)
      assert.deepEqual(built.body, source)
      assert.deepEqual(built.warnings, [])
    }
  })

  test('a token that two sections show only when they are read one to a line is refused', () => {
    // With nothing between them the two sections read as two code spans, the
    // second around `<!here>`: a reader that takes code out sees no token, and
    // one that does not pairs the `<` of the first span with the `>`. One to a
    // line, the second span is never closed on its line, and a reader that
    // takes code out sees a token that ends on the next line.
    const error = refusal(() => payload(sections(['`<` `<!here'], ['>`'])), ['<!here', '>`'])
    assert.equal(error.message, PARTED)
    // The same two runs in one section are those two code spans, and are sent as written.
    const source = sections(['`<` `<!here', '>`'])
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a token written over two runs of one section is refused whatever another section holds: each section is read by itself too', () => {
    // Read as one text, the `<` of the first section is the one that the `>` closes, and no mention token shows.
    const error = refusal(() => payload(sections(['a <b'], ['<!chan', 'nel>'])), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
    const source = sections(['a <b'], ['<!chan', 'nel'])
    assert.deepEqual(payload(source).body, source)
  })

  test('so it is when a run that holds no text stands between the two halves: such a run ends no line', () => {
    const source = {
      blocks: [
        {
          type: 'rich_text',
          elements: [
            { type: 'rich_text_section', elements: [{ type: 'text', text: 'a <b' }] },
            { type: 'rich_text_section', elements: [{ type: 'text', text: '<!chan' }, { type: 'emoji', name: 'wave' }, { type: 'text', text: 'nel>' }] },
          ],
        },
      ],
    }
    const error = refusal(() => payload(source), ['<!chan', 'nel>', 'wave'])
    assert.equal(error.message, PARTED)
  })

  for (const depth of [1, 2, 6]) {
    test('a token written over two runs of a section that stands ' + depth + ' deep in lists is refused: the runs are read at any depth', () => {
      /** @param {string} last The text of the second run. */
      const nested = (last) => {
        /** @type {Record<string, unknown>} */
        let item = { type: 'rich_text_section', elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] }
        for (let level = 0; level < depth; level += 1) item = { type: 'rich_text_list', style: 'bullet', elements: [item] }
        return { blocks: [{ type: 'rich_text', elements: [item] }] }
      }
      const error = refusal(() => payload(nested('nel>')), ['<!chan', 'nel>'])
      assert.equal(error.message, PARTED)
      assert.deepEqual(payload(nested('nel')).body, nested('nel'))
    })
  }

  test('runs under an `elements` that stands under another key of the block are read too', () => {
    /** @param {string} last The text of the second run. */
    const aside = (last) => ({
      blocks: [{ type: 'rich_text', elements: [], more: [{ deeper: { elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] } }] }],
    })
    const error = refusal(() => payload(aside('nel>')), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
    assert.deepEqual(payload(aside('nel')).body, aside('nel'))
  })

  for (const type of ['rich_text_quote', 'rich_text_preformatted']) {
    test('a token written over two runs of a `' + type + '` is refused', () => {
      /** @param {string} last The text of the second run. */
      const inside = (last) => ({
        blocks: [{ type: 'rich_text', elements: [{ type, elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] }] }],
      })
      const error = refusal(() => payload(inside('nel>')), ['<!chan', 'nel>'])
      assert.equal(error.message, PARTED)
      assert.deepEqual(payload(inside('nel')).body, inside('nel'))
    })
  }

  test('a token written over a run of text and the text of a link is refused: a run of any type is read by its `text`', () => {
    /** @param {string} last The text of the link. */
    const linked = (last) => ({
      blocks: [
        {
          type: 'rich_text',
          elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: 'ping <!chan' }, { type: 'link', url: 'https://example.test/run/7', text: last }] }],
        },
      ],
    })
    const error = refusal(() => payload(linked('nel> now')), ['<!chan', 'nel>', 'example.test'])
    assert.equal(error.message, PARTED)
    assert.deepEqual(payload(linked('nel now')).body, linked('nel now'))
  })

  test('runs that stand under an element of a section, beside the runs of the section, are read too', () => {
    /** @param {string} last The text of the second run under that element. */
    const under = (last) => ({
      blocks: [
        {
          type: 'rich_text',
          elements: [
            {
              type: 'rich_text_section',
              elements: [{ type: 'text', text: 'see ' }, { type: 'mystery', elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] }],
            },
          ],
        },
      ],
    })
    const error = refusal(() => payload(under('nel>')), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
    assert.deepEqual(payload(under('nel')).body, under('nel'))
  })

  test('a token written over two runs is refused though other tokens of the payload stand whole, in a run of the block and in the `text`', () => {
    const source = { text: 'ping <!here>', ...runs('<@UA0000042> and ', '<!chan', 'nel>') }
    const error = refusal(() => payload(source), ['<!chan', 'nel>', 'UA0000042'])
    assert.equal(error.message, PARTED)
    // Without the `>` of the parted one, the two whole tokens are escaped and the payload is sent.
    const built = payload({ text: 'ping <!here>', ...runs('<@UA0000042> and ', '<!chan', 'nel') })
    assert.deepEqual(built.body, { text: 'ping &lt;!here&gt;', ...runs('&lt;@UA0000042&gt; and ', '<!chan', 'nel') })
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 2 }])
  })

  test('with `users`, a person token written over two runs is sent as written', () => {
    const source = runs('<@UA00', '00042> is asked')
    const built = payload(source, { mentions: 'users' })
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('with `users`, a whole-channel token written over two runs is refused', () => {
    const error = refusal(() => payload(runs('ping <!chan', 'nel> now'), { mentions: 'users' }), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
  })

  test('with `users`, a token whose `@` and `!` stand in two runs is refused', () => {
    const error = refusal(() => payload(runs('<@', '!channel>'), { mentions: 'users' }), ['channel'])
    assert.equal(error.message, PARTED)
  })

  test('with `all`, a token written over two runs is sent as written', () => {
    const source = runs('ping <!chan', 'nel> now')
    const built = payload(source, { mentions: 'all' })
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a token that stands whole in one run is escaped there, with a warning, and the block is sent', () => {
    const built = payload(runs('ping ', '<!channel>', ' now'))
    assert.deepEqual(built.body, runs('ping ', '&lt;!channel&gt;', ' now'))
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('runs that hold a `<` and a `>` but make no mention token are sent as written', () => {
    const source = runs('see <https://example.test/', 'run/7|run 7> and <b', 'old>')
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('each run is escaped by itself, and the runs that make no token together are left as written beside it', () => {
    const built = payload(runs('<!here> a <b', 'old> c ', '<@U0AAA111>', ' 1 < 2', ' > 0'))
    assert.deepEqual(built.body, runs('&lt;!here&gt; a <b', 'old> c ', '&lt;@U0AAA111&gt;', ' 1 < 2', ' > 0'))
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 2 }])
  })

  /**
   * A payload with one `rich_text` block that holds one list, with an item of one run for each of these texts.
   * @param {...string} items
   */
  const listed = (...items) => ({
    blocks: [
      {
        type: 'rich_text',
        elements: [{ type: 'rich_text_list', style: 'bullet', elements: items.map((text) => ({ type: 'rich_text_section', elements: [{ type: 'text', text }] })) }],
      },
    ],
  })

  test('a token written over two items of a `rich_text_list` inside the block is refused: the items are lines of the block like any other', () => {
    const error = refusal(() => payload(listed('ping <!chan', 'nel> now')), ['<!chan', 'nel>', 'ping'])
    assert.equal(error.message, PARTED)
    const source = listed('ping <!chan', 'nel now')
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a token whose label runs on from one section into the next is refused: its head stands whole in the first, and read as one text the two lines show the token, with the line break in its label or with nothing there', () => {
    const error = refusal(() => payload(sections(['ping <!here|all of'], ['you> now'])), ['<!here', 'you>', 'ping'])
    assert.equal(error.message, PARTED)
    // Without its `>` the same two lines make no token, and are sent as written.
    const source = sections(['ping <!here|all of'], ['you now'])
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  test('a token written over two runs of one line is refused whatever an earlier line holds, also where no part of the block is checked for that line alone', () => {
    // The second line stands under an element that is no rich text by its
    // type, so nothing but the block reads it. Read as one text, the `<` of
    // the first line is the one that the `>` closes, and no mention token
    // shows: the line is refused because the block reads each line by itself.
    /** @param {string} last The text of the second run of the second line. */
    const held = (last) => ({
      blocks: [
        {
          type: 'rich_text',
          elements: [
            { type: 'rich_text_section', elements: [{ type: 'text', text: 'a <b' }] },
            { type: 'mystery', elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] },
          ],
        },
      ],
    })
    const error = refusal(() => payload(held('nel>')), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
    const built = payload(held('nel'))
    assert.deepEqual(built.body, held('nel'))
    assert.deepEqual(built.warnings, [])
  })

  test('so it is when the earlier line is made of runs that stand directly in the block', () => {
    /** @param {string} last The text of the second run of the second line. */
    const direct = (last) => ({
      blocks: [{ type: 'rich_text', elements: [{ type: 'text', text: 'a <b' }, { elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] }] }],
    })
    const error = refusal(() => payload(direct('nel>')), ['<!chan', 'nel>'])
    assert.equal(error.message, PARTED)
    const built = payload(direct('nel'))
    assert.deepEqual(built.body, direct('nel'))
    assert.deepEqual(built.warnings, [])
  })

  /** What may stand where a run is expected and is none. @type {[string, unknown][]} */
  const noRuns = [
    ['a number', 5],
    ['null', null],
    ['a boolean', true],
    ['a bare string', 'x'],
    ['a list', ['x', 1]],
    ['an object with no `text`', { type: 'color', value: '#1f6feb' }],
    ['an empty object', {}],
    ['an object whose `text` is a number', { type: 'text', text: 7 }],
    ['an object whose `text` is a list', { type: 'text', text: ['x'] }],
  ]
  for (const [name, between] of noRuns) {
    test('a token parted by ' + name + ' where a run is expected is refused: what is no run of text adds nothing to its line', () => {
      /** @param {string} last The text of the last run. */
      const parted = (last) => ({
        blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: '<!chan' }, between, { type: 'text', text: last }] }] }],
      })
      const error = refusal(() => payload(parted('nel>')), ['<!chan', 'nel>'])
      assert.equal(error.message, PARTED)
      // Without its `>` the same block is sent as written: what is no run breaks nothing.
      const built = payload(parted('nel'))
      assert.deepEqual(built.body, parted('nel'))
      assert.deepEqual(built.warnings, [])
    })
  }

  test('a section whose every element is no run of text is sent as written', () => {
    const source = { blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [5, null, false, ['x', 1], 'bare', { type: 'text', text: 7 }, {}] }] }] }
    const built = payload(source)
    assert.deepEqual(built.body, source)
    assert.deepEqual(built.warnings, [])
  })

  /** What may stand where the list of runs is expected and is none. @type {[string, unknown][]} */
  const noLists = [
    ['a number', 5],
    ['null', null],
    ['a boolean', false],
    ['a string', 'none'],
    ['an object', { type: 'text', text: 'x' }],
  ]
  for (const [name, elements] of noLists) {
    test('a `rich_text` block whose `elements` is ' + name + ', and a section of such a block whose `elements` is, are sent as written', () => {
      const source = { blocks: [{ type: 'rich_text', elements }, { type: 'rich_text', elements: [{ type: 'rich_text_section', elements }] }] }
      const built = payload(source)
      assert.deepEqual(built.body, source)
      assert.deepEqual(built.warnings, [])
    })
  }

  test('a string that stands where the list of runs is expected is escaped as every string of the body is', () => {
    const built = payload({ blocks: [{ type: 'rich_text', elements: 'ping <!here>' }] })
    assert.deepEqual(built.body, { blocks: [{ type: 'rich_text', elements: 'ping &lt;!here&gt;' }] })
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('the runs below an `elements` that is no list are read all the same: on one line, and over two', () => {
    /** @param {string} last The text of the second run. */
    const oneLine = (last) => ({
      blocks: [{ type: 'rich_text', elements: { first: { elements: [{ type: 'text', text: '<!chan' }, { type: 'text', text: last }] } } }],
    })
    /** @param {string} last The text of the run of the second line. */
    const twoLines = (last) => ({
      blocks: [{ type: 'rich_text', elements: { first: { elements: [{ type: 'text', text: '<!chan' }] }, second: { elements: [{ type: 'text', text: last }] } } }],
    })
    for (const below of [oneLine, twoLines]) {
      const error = refusal(() => payload(below('nel>')), ['<!chan', 'nel>'])
      assert.equal(error.message, PARTED)
      const built = payload(below('nel'))
      assert.deepEqual(built.body, below('nel'))
      assert.deepEqual(built.warnings, [])
    }
  })
})

describe('buildBody: rich text is read by its runs together wherever it stands', () => {
  const PARTED = 'a mention token is parted over the runs of a `rich_text` block: it is written in one run, where it is escaped, or not at all'

  /**
   * A section of rich text with a run for each of these texts.
   * @param {...string} texts
   * @returns {Record<string, unknown>}
   */
  const section = (...texts) => ({ type: 'rich_text_section', elements: texts.map((text) => ({ type: 'text', text })) })

  /** What is read so: a whole block, and a part of one that stands alone. @type {{ name: string, make: (...texts: string[]) => Record<string, unknown> }[]} */
  const SHAPES = [
    { name: 'a `rich_text` block', make: (...texts) => ({ type: 'rich_text', elements: [section(...texts)] }) },
    { name: 'a `rich_text_section` with no block around it', make: (...texts) => section(...texts) },
  ]

  /** Where it may stand in a payload. @type {{ name: string, put: (part: Record<string, unknown>) => Record<string, unknown> }[]} */
  const PLACES = [
    { name: 'among the `blocks` of an attachment', put: (part) => ({ attachments: [{ blocks: [part] }] }) },
    {
      name: 'in a list inside an object inside a block of an attachment',
      put: (part) => ({ attachments: [{ blocks: [{ type: 'mystery', holder: { items: [part] } }] }] }),
    },
    { name: 'under a key of an attachment that is no text field', put: (part) => ({ attachments: [{ text: 'x', more: part }] }) },
    { name: 'among the top-level `blocks`', put: (part) => ({ blocks: [part] }) },
    { name: 'deep inside a top-level block of a type the action does not know', put: (part) => ({ blocks: [{ type: 'mystery', a: [{ b: part }] }] }) },
    // Where a text field or an attachment is expected, and the object is copied as one of those.
    { name: 'where an attachment is expected', put: (part) => ({ attachments: [part] }) },
    { name: "where an attachment's field is expected", put: (part) => ({ attachments: [{ fields: [{ ...part, title: 'a', value: 'b' }] }] }) },
    { name: "as the `text` of a section", put: (part) => ({ blocks: [{ type: 'section', text: part }] }) },
    { name: "among the `fields` of a section", put: (part) => ({ blocks: [{ type: 'section', fields: [part] }] }) },
    { name: "as the `text` of a header", put: (part) => ({ blocks: [{ type: 'header', text: part }] }) },
    { name: "as the `title` of an image block", put: (part) => ({ blocks: [{ type: 'image', image_url: 'https://example.test/a.png', alt_text: 'a', title: part }] }) },
    { name: "as the label of a button", put: (part) => ({ blocks: [{ type: 'actions', elements: [{ type: 'button', text: part, url: 'https://example.test/' }] }] }) },
  ]

  /** A whole-channel token in two halves, and one whose `@` is followed by `!`, which counts as such a token. @type {[string, string][]} */
  const BROADCAST_HALVES = [
    ['ping <!chan', 'nel> now'],
    ['<@', '!here>'],
  ]

  for (const shape of SHAPES) {
    for (const place of PLACES) {
      const where = shape.name + ' ' + place.name

      test(where + ': a whole-channel token written over two runs is refused with `none` and with `users`, and sent as written with `all`', () => {
        for (const [first, last] of BROADCAST_HALVES) {
          const source = place.put(shape.make(first, last))
          for (const mentions of /** @type {const} */ (['none', 'users'])) {
            const error = refusal(() => payload(source, { mentions }), ['<!chan', 'nel>', '!here', 'ping'])
            assert.equal(error.message, PARTED, mentions)
          }
          const built = payload(source, { mentions: 'all' })
          assert.deepEqual(built.body, source)
          assert.deepEqual(built.warnings, [])
        }
      })

      test(where + ": a person's token written over two runs is refused with `none`, and sent as written with `users` and with `all`", () => {
        const source = place.put(shape.make('<@U0AA', 'A111> is asked'))
        const error = refusal(() => payload(source), ['U0AA', 'A111'])
        assert.equal(error.message, PARTED)
        for (const mentions of /** @type {const} */ (['users', 'all'])) {
          const built = payload(source, { mentions })
          assert.deepEqual(built.body, source, mentions)
          assert.deepEqual(built.warnings, [], mentions)
        }
      })

      test(where + ': a token that stands whole in one run is escaped there, with the warning, and the payload is sent', () => {
        const built = payload(place.put(shape.make('ping ', '<!channel>', ' and <@U0AAA111>')))
        assert.deepEqual(built.body, place.put(shape.make('ping ', '&lt;!channel&gt;', ' and &lt;@U0AAA111&gt;')))
        assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 2 }])
        // With `users` the person's token is left as written, and one token is counted.
        const forUsers = payload(place.put(shape.make('ping ', '<!channel>', ' and <@U0AAA111>')), { mentions: 'users' })
        assert.deepEqual(forUsers.body, place.put(shape.make('ping ', '&lt;!channel&gt;', ' and <@U0AAA111>')))
        assert.deepEqual(forUsers.warnings, [{ code: 'mentions_escaped', count: 1 }])
      })

      test(where + ': runs that make no mention token together are sent as written', () => {
        const source = place.put(shape.make('a <b', 'old> c', ' and 1 < 2', ' > 0, <!chan', 'nel'))
        const built = payload(source)
        assert.deepEqual(built.body, source)
        assert.deepEqual(built.warnings, [])
      })
    }
  }

  /** The other parts of a block, each with the two halves of a token in it. @type {[string, (first: string, last: string) => Record<string, unknown>][]} */
  const OTHER_PARTS = [
    ['two runs of a `rich_text_quote`', (first, last) => ({ type: 'rich_text_quote', elements: [{ type: 'text', text: first }, { type: 'text', text: last }] })],
    ['two runs of a `rich_text_preformatted`', (first, last) => ({ type: 'rich_text_preformatted', elements: [{ type: 'text', text: first }, { type: 'text', text: last }] })],
    ['two items of a `rich_text_list`', (first, last) => ({ type: 'rich_text_list', style: 'bullet', elements: [section(first), section(last)] })],
  ]
  for (const [name, make] of OTHER_PARTS) {
    test('a token written over ' + name + ' that has no block around it is refused wherever that part stands, and sent as written with `all`', () => {
      for (const place of PLACES) {
        const source = place.put(make('ping <!chan', 'nel> now'))
        const error = refusal(() => payload(source), ['<!chan', 'nel>', 'ping'])
        assert.equal(error.message, PARTED, place.name)
        const underAll = payload(source, { mentions: 'all' })
        assert.deepEqual(underAll.body, source, place.name)
        assert.deepEqual(underAll.warnings, [], place.name)
        // Without its `>` the two halves make no token, and the part is sent as written.
        const open = place.put(make('ping <!chan', 'nel now'))
        const built = payload(open)
        assert.deepEqual(built.body, open, place.name)
        assert.deepEqual(built.warnings, [], place.name)
      }
    })
  }

  /** Two halves of a token in two elements of a block that is no rich text. @type {[string, Record<string, unknown>][]} */
  const HALVES = [
    ['the two `mrkdwn` elements of a context block', { type: 'context', elements: [{ type: 'mrkdwn', text: 'ping <!chan' }, { type: 'mrkdwn', text: 'nel> now' }] }],
    ['the two `plain_text` elements of a context block', { type: 'context', elements: [{ type: 'plain_text', text: '<@U0AA' }, { type: 'plain_text', text: 'A111>' }] }],
    ['two fields of a section', { type: 'section', fields: [{ type: 'mrkdwn', text: 'ping <!chan' }, { type: 'mrkdwn', text: 'nel> now' }] }],
  ]
  for (const [name, block] of HALVES) {
    test('the two halves of a token in ' + name + ' are not read together: the block is no rich text, and is sent as written', () => {
      for (const source of [{ blocks: [block] }, { attachments: [{ blocks: [block] }] }]) {
        const built = payload(source)
        assert.deepEqual(built.body, source)
        assert.deepEqual(built.warnings, [])
      }
    })
  }

  /**
   * An object with the two halves of a token in two runs, of this `type`, or of none.
   * @param {string | undefined} type
   * @returns {Record<string, unknown>}
   */
  const typed = (type) => ({ ...(type === undefined ? {} : { type }), elements: [{ type: 'text', text: 'ping <!chan' }, { type: 'text', text: 'nel> now' }] })

  // What counts is how the `type` begins. A part of a kind that has no name
  // of its own in the tests above is read like the others.
  for (const type of ['rich_text_aside', 'rich_text_', 'rich_text2', 'rich_textual']) {
    test('an object whose `type` is `' + type + '`, which begins as the type of rich text does, is read by its runs together wherever it stands', () => {
      for (const place of PLACES) {
        const source = place.put(typed(type))
        for (const mentions of /** @type {const} */ (['none', 'users'])) {
          const error = refusal(() => payload(source, { mentions }), ['<!chan', 'nel>', 'ping'])
          assert.equal(error.message, PARTED, place.name + ', ' + mentions)
        }
        const underAll = payload(source, { mentions: 'all' })
        assert.deepEqual(underAll.body, source, place.name)
        assert.deepEqual(underAll.warnings, [], place.name)
      }
    })
  }

  for (const type of ['my_rich_text', 'a rich_text', ' rich_text', 'RICH_TEXT', 'Rich_Text_Section', 'rich', 'rich_tex', 'rich-text', 'text', 'mystery', '', undefined]) {
    const name = type === undefined ? 'has no `type`' : 'has the `type` ' + JSON.stringify(type)
    test('an object that ' + name + ' is no rich text: its runs are not read together, and it is sent as written', () => {
      for (const place of PLACES) {
        const source = place.put(typed(type))
        const built = payload(source)
        assert.deepEqual(built.body, source, place.name)
        assert.deepEqual(built.warnings, [], place.name)
      }
    })
  }
})

// ---------------------------------------------------------------------------
// buildBody: a button's label
// ---------------------------------------------------------------------------

/** @param {any} body */
const labelOf = (body) => {
  const text = body.blocks[0].elements[0].text
  return typeof text === 'string' ? text : text.text
}

/**
 * @param {string} label
 * @param {string} value
 * @param {Options} [more]
 */
const labelled = (label, value, more = {}) => payload(withButton({ type: 'plain_text', text: label }), { names: ['TITLE'], env: { TITLE: value }, ...more })

describe("buildBody: a button's label", () => {
  test('a value is shortened so that the label has 75 code points', () => {
    const label = labelOf(labelled('Open ${env:TITLE}', 'x'.repeat(200)).body)
    assert.equal(points(label), 75)
    assert.ok(label.startsWith('Open ' + 'x'.repeat(69)))
    assert.ok(count(label, 'x') <= 70)
  })

  test('a shortened label is told of in a warning', () => {
    assert.deepEqual(labelled('Open ${env:TITLE}', 'x'.repeat(200)).warnings, [{ code: 'label_clipped' }])
  })

  test('a label of exactly 75 code points is not shortened', () => {
    const built = labelled('Open ${env:TITLE}', 'x'.repeat(70))
    assert.equal(labelOf(built.body), 'Open ' + 'x'.repeat(70))
    assert.deepEqual(built.warnings, [])
  })

  test('a label of 76 code points is shortened to 75', () => {
    const label = labelOf(labelled('Open ${env:TITLE}', 'x'.repeat(71)).body)
    assert.equal(points(label), 75)
    assert.ok(label.startsWith('Open ' + 'x'.repeat(69)))
  })

  test('a short value is inserted whole', () => {
    const built = labelled('Open ${env:TITLE}', 'run 7')
    assert.equal(labelOf(built.body), 'Open run 7')
    assert.deepEqual(built.warnings, [])
  })

  test('a character outside the basic plane counts once: 72 of them fit behind three characters', () => {
    const built = labelled('Go ${env:TITLE}', ASTRAL.repeat(72))
    assert.equal(labelOf(built.body), 'Go ' + ASTRAL.repeat(72))
    assert.deepEqual(built.warnings, [])
  })

  test('73 characters outside the basic plane are shortened, and no pair is split', () => {
    const label = labelOf(labelled('Go ${env:TITLE}', ASTRAL.repeat(73)).body)
    assert.equal(points(label), 75)
    assert.ok(label.startsWith('Go ' + ASTRAL.repeat(71)))
    assert.ok(label.isWellFormed())
  })

  test('the label is counted after escaping: an `&` counts as the five characters of its entity', () => {
    const label = labelOf(labelled('Go ${env:TITLE}', '&'.repeat(15)).body)
    assert.ok(points(label) <= 75)
    assert.notEqual(label, 'Go ' + '&amp;'.repeat(15))
  })

  test('an entity is never cut: as many whole entities as fit, and no more than the mark behind them', () => {
    const label = labelOf(labelled('Go ${env:TITLE}', '&'.repeat(200)).body)
    assert.ok(points(label) <= 75)
    assert.match(label, /^Go (?:&amp;){14}[^&]?$/u)
  })

  test('the entities of `<` are never cut either', () => {
    const label = labelOf(labelled('Go ${env:TITLE}', '<'.repeat(100)).body)
    assert.ok(points(label) <= 75)
    assert.match(label, /^Go (?:&lt;){17,18}[^&]?$/u)
  })

  test('a label that is a bare string is shortened the same way', () => {
    const built = payload(withButton('Open ${env:TITLE}'), { names: ['TITLE'], env: { TITLE: 'x'.repeat(200) } })
    const label = labelOf(built.body)
    assert.equal(points(label), 75)
    assert.ok(label.startsWith('Open ' + 'x'.repeat(69)))
  })

  test('a label with two values is shortened until it fits, and keeps its own words and a part of each value', () => {
    const built = payload(withButton({ type: 'plain_text', text: '${env:A} | ${env:B}' }), {
      names: ['A', 'B'],
      env: { A: 'a'.repeat(300), B: 'b'.repeat(300) },
    })
    const label = labelOf(built.body)
    assert.ok(points(label) <= 75)
    assert.ok(points(label) >= 73, 'no more is cut than is needed')
    assert.match(label, /^a+[^ab |]? \| b+[^ab |]?$/u)
    assert.deepEqual(built.warnings, [{ code: 'label_clipped' }])
  })

  test('of two values in one label, a short one stays whole', () => {
    const built = payload(withButton({ type: 'plain_text', text: '${env:A} | ${env:B}' }), {
      names: ['A', 'B'],
      env: { A: 'a'.repeat(300), B: 'bbb' },
    })
    const label = labelOf(built.body)
    assert.ok(points(label) <= 75)
    assert.ok(label.endsWith(' | bbb'))
    assert.ok(label.startsWith('a'.repeat(60)))
  })

  test('the label is counted after its mention tokens are escaped', () => {
    const built = labelled('<!here> ${env:TITLE}', 'x'.repeat(200))
    const label = labelOf(built.body)
    assert.ok(label.startsWith('&lt;!here&gt; ' + 'x'.repeat(50)))
    assert.ok(points(label) <= 75)
    assert.deepEqual(codesOf(built.warnings), ['label_clipped', 'mentions_escaped'])
    assert.deepEqual(
      built.warnings.find((warning) => warning.code === 'mentions_escaped'),
      { code: 'mentions_escaped', count: 1 },
    )
  })

  test('a label whose own words are longer than 75 code points goes out with every word of its own', () => {
    const built = labelled('A'.repeat(40) + '${env:TITLE}' + 'B'.repeat(40), 'value')
    const label = labelOf(built.body)
    assert.ok(label.startsWith('A'.repeat(40)))
    assert.ok(label.endsWith('B'.repeat(40)))
  })

  test('a label with no placeholder is sent as written, however long', () => {
    const built = payload(withButton({ type: 'plain_text', text: 'A'.repeat(80) }))
    assert.equal(labelOf(built.body), 'A'.repeat(80))
    assert.deepEqual(built.warnings, [])
  })

  test('only a label is held to 75 code points: the text of a section is not', () => {
    const built = payload(
      { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'Open ${env:TITLE}' } }] },
      { names: ['TITLE'], env: { TITLE: 'x'.repeat(200) } },
    )
    assert.equal(built.body.blocks[0].text.text, 'Open ' + 'x'.repeat(200))
    assert.deepEqual(built.warnings, [])
  })

  test('each button is shortened by itself', () => {
    const built = payload(
      {
        blocks: [
          {
            type: 'actions',
            elements: [
              { type: 'button', text: { type: 'plain_text', text: 'Open ${env:TITLE}' }, action_id: 'one' },
              { type: 'button', text: { type: 'plain_text', text: 'Run ${env:SHORT}' }, action_id: 'two' },
            ],
          },
        ],
      },
      { names: ['TITLE', 'SHORT'], env: { TITLE: 'x'.repeat(200), SHORT: 'now' } },
    )
    assert.equal(points(built.body.blocks[0].elements[0].text.text), 75)
    assert.equal(built.body.blocks[0].elements[1].text.text, 'Run now')
  })
})

describe("buildBody: a button's label, to the code point", () => {
  const MARK = cutMark()
  const CLIPPED = [{ code: 'label_clipped' }]

  /**
   * A payload of one button, with a label that names the variables A, B and C.
   * @param {string} label
   * @param {Record<string, string>} env
   * @param {Options} [more]
   */
  const button = (label, env, more = {}) => payload(withButton({ type: 'plain_text', text: label }), { names: ['A', 'B', 'C'], env, ...more })

  /** What a label becomes when a value is shortened, and how many code points that is. @type {[string, string, Record<string, string>, string, number][]} */
  const shortened = [
    ['one value keeps 69 of its characters and gains the mark, behind the five of the label', 'Open ${env:A}', { A: 'x'.repeat(200) }, 'Open ' + 'x'.repeat(69) + MARK, 75],
    ['a value that is one code point too long loses two and gains the mark', 'Open ${env:A}', { A: 'x'.repeat(71) }, 'Open ' + 'x'.repeat(69) + MARK, 75],
    ['a value of characters outside the basic plane: each counts once', 'Go ${env:A}', { A: ASTRAL.repeat(73) }, 'Go ' + ASTRAL.repeat(71) + MARK, 75],
    [
      "the label's own characters outside the basic plane count once each",
      ASTRAL.repeat(10) + ' ${env:A}',
      { A: 'x'.repeat(200) },
      ASTRAL.repeat(10) + ' ' + 'x'.repeat(63) + MARK,
      75,
    ],
    [
      'a label and a value that are both outside the basic plane',
      ASTRAL.repeat(10) + ' ${env:A}',
      { A: ASTRAL.repeat(200) },
      ASTRAL.repeat(10) + ' ' + ASTRAL.repeat(63) + MARK,
      75,
    ],
    [
      'a label of 38 characters outside the basic plane leaves room for 37 code points',
      ASTRAL.repeat(38) + '${env:A}',
      { A: 'x'.repeat(200) },
      ASTRAL.repeat(38) + 'x'.repeat(36) + MARK,
      75,
    ],
    [
      'two values are cut to the same length',
      '${env:A} | ${env:B}',
      { A: 'a'.repeat(300), B: 'b'.repeat(300) },
      'a'.repeat(35) + MARK + ' | ' + 'b'.repeat(35) + MARK,
      75,
    ],
    [
      'three values are cut to 74 code points: one more of each would make 77',
      '${env:A}/${env:B}/${env:C}',
      { A: 'a'.repeat(300), B: 'b'.repeat(300), C: 'c'.repeat(300) },
      'a'.repeat(23) + MARK + '/' + 'b'.repeat(23) + MARK + '/' + 'c'.repeat(23) + MARK,
      74,
    ],
    [
      'one name three times is cut alike each time',
      '${env:A} ${env:A} ${env:A}',
      { A: 't'.repeat(300) },
      't'.repeat(23) + MARK + ' ' + 't'.repeat(23) + MARK + ' ' + 't'.repeat(23) + MARK,
      74,
    ],
    ['of two values the short one stays whole', '${env:A} | ${env:B}', { A: 'a'.repeat(300), B: 'bbb' }, 'a'.repeat(68) + MARK + ' | bbb', 75],
    ['a value of `&` keeps 14 whole entities and gains the mark', 'Go ${env:A}', { A: '&'.repeat(200) }, 'Go ' + '&amp;'.repeat(14) + MARK, 74],
    ['a value of `<` keeps 17 whole entities and gains the mark', 'Go ${env:A}', { A: '<'.repeat(100) }, 'Go ' + '&lt;'.repeat(17) + MARK, 72],
    ['a value of `>` keeps 17 whole entities and gains the mark', 'Go ${env:A}', { A: '>'.repeat(100) }, 'Go ' + '&gt;'.repeat(17) + MARK, 72],
    [
      'a value of letters and `&` is cut behind a letter, not inside an entity',
      'Go ${env:A}',
      { A: 'ab&'.repeat(100) },
      'Go ' + 'ab&amp;'.repeat(10) + 'a' + MARK,
      75,
    ],
    ['an entity that the label itself writes counts as it is written', '&amp; ${env:A}', { A: 'x'.repeat(200) }, '&amp; ' + 'x'.repeat(68) + MARK, 75],
    ['a backtick of a value counts as the apostrophe it becomes', 'Go ${env:A}', { A: '`'.repeat(200) }, 'Go ' + "'".repeat(71) + MARK, 75],
    [
      'what the cleaning removes from a value counts nothing',
      'Go ${env:A}',
      { A: ('a' + ch(0x200d)).repeat(200) },
      'Go ' + 'a'.repeat(71) + MARK,
      75,
    ],
    [
      'a label of 75 code points of its own leaves no room: the value is left out whole',
      'A'.repeat(75) + '${env:A}',
      { A: 'value' },
      'A'.repeat(75),
      75,
    ],
    ['a label of 75 code points of its own leaves no room for a value of one code point either', 'A'.repeat(75) + '${env:A}', { A: 'v' }, 'A'.repeat(75), 75],
    [
      'a label of 75 characters outside the basic plane leaves no room either',
      ASTRAL.repeat(75) + '${env:A}',
      { A: 'value' },
      ASTRAL.repeat(75),
      75,
    ],
    ['a label of 74 code points of its own leaves room for the mark alone', 'A'.repeat(74) + '${env:A}', { A: 'value' }, 'A'.repeat(74) + MARK, 75],
  ]
  for (const [name, label, env, expected, size] of shortened) {
    test(name, () => {
      const built = button(label, env)
      assert.equal(labelOf(built.body), expected)
      assert.equal(points(expected), size)
      assert.ok(size <= 75)
      assert.deepEqual(built.warnings, CLIPPED)
    })
  }

  /** Labels of which no value is shortened: those that fit, and those that are too long without any value. @type {[string, string, Record<string, string>, string][]} */
  const untouched = [
    ['14 `&` are 73 code points once they are written: the label fits', 'Go ${env:A}', { A: '&'.repeat(14) }, 'Go ' + '&amp;'.repeat(14)],
    ['a label of 74 code points of its own has room for a value of one', 'A'.repeat(74) + '${env:A}', { A: 'v' }, 'A'.repeat(74) + 'v'],
    ['a label of exactly 75 code points of its own and a value that is empty', 'A'.repeat(75) + '${env:A}', { A: '' }, 'A'.repeat(75)],
    ['a label of exactly 75 code points of its own and a variable that is not set', 'A'.repeat(75) + '${env:A}', {}, 'A'.repeat(75)],
    ['a label of exactly 75 code points of its own and a value of which the cleaning leaves nothing', 'A'.repeat(75) + '${env:A}', { A: ch(0x200d).repeat(50) }, 'A'.repeat(75)],
    ['a label of exactly 75 characters outside the basic plane and a value that is empty', ASTRAL.repeat(75) + '${env:A}', { A: '' }, ASTRAL.repeat(75)],
    ['a label of 76 code points of its own goes out with its value whole', 'A'.repeat(76) + '${env:A}', { A: 'value' }, 'A'.repeat(76) + 'value'],
    [
      'a label of 80 code points of its own, around its value, goes out with the value whole',
      'A'.repeat(40) + '${env:A}' + 'B'.repeat(40),
      { A: 'value' },
      'A'.repeat(40) + 'value' + 'B'.repeat(40),
    ],
    [
      'a label that is too long without its value keeps a value of 200 code points whole',
      'A'.repeat(40) + '${env:A}' + 'B'.repeat(40),
      { A: 'x'.repeat(200) },
      'A'.repeat(40) + 'x'.repeat(200) + 'B'.repeat(40),
    ],
    [
      'a label of 76 characters outside the basic plane goes out with its value whole',
      ASTRAL.repeat(76) + '${env:A}',
      { A: 'value' },
      ASTRAL.repeat(76) + 'value',
    ],
    [
      'a label that a `${env:` no `}` follows makes too long without its value: that text is its own, and the value stays whole',
      'A'.repeat(68) + '${env:A} ${env:A',
      { A: 'value' },
      'A'.repeat(68) + 'value ${env:A',
    ],
    [
      'a label that is too long without its values keeps each of them whole',
      'A'.repeat(76) + '${env:A}${env:B}',
      { A: 'x'.repeat(100), B: '<' + 'y'.repeat(100) + '>' },
      'A'.repeat(76) + 'x'.repeat(100) + '&lt;' + 'y'.repeat(100) + '&gt;',
    ],
    [
      'in a label that is too long without its value, a value over 1 000 code points is cut at 1 000 as everywhere',
      'A'.repeat(76) + '${env:A}',
      { A: 'x'.repeat(1001) },
      'A'.repeat(76) + 'x'.repeat(999) + MARK,
    ],
  ]
  for (const [name, label, env, expected] of untouched) {
    test(name + ': no warning', () => {
      const built = button(label, env)
      assert.equal(labelOf(built.body), expected)
      assert.deepEqual(built.warnings, [])
    })
  }

  // A value that is empty, or cut to nothing, directly beside a backtick of
  // the label is written as one blank, and that blank counts where the sizes
  // are compared. A label of 75 code points of its own with such a placeholder
  // is 76 without its value: it is longer without its values, and no value is
  // shortened for it.
  /** @type {[string, string, Record<string, string>, string, number][]} */
  const atTheEdge = [
    ['the placeholder directly behind a backtick', 'A'.repeat(74) + '`${env:A}', { A: 'value' }, 'A'.repeat(74) + '`value', 80],
    ['the placeholder directly in front of a backtick', '${env:A}`' + 'A'.repeat(74), { A: 'value' }, 'value`' + 'A'.repeat(74), 80],
    ['the placeholder in a code span', 'A'.repeat(73) + '`${env:A}`', { A: 'value' }, 'A'.repeat(73) + '`value`', 80],
    ['a value of 200 code points', 'A'.repeat(74) + '`${env:A}', { A: 'x'.repeat(200) }, 'A'.repeat(74) + '`' + 'x'.repeat(200), 275],
    ['characters outside the basic plane, which count once each', ASTRAL.repeat(74) + '`${env:A}', { A: 'value' }, ASTRAL.repeat(74) + '`value', 80],
    ['a value that is empty, which is the one blank', 'A'.repeat(74) + '`${env:A}', { A: '' }, 'A'.repeat(74) + '` ', 76],
    ['a variable that is not set, which is the one blank too', 'A'.repeat(74) + '`${env:A}', {}, 'A'.repeat(74) + '` ', 76],
  ]
  for (const [name, label, env, expected, size] of atTheEdge) {
    test('a label of 75 code points of its own whose placeholder stands beside a backtick is longer without its value, and goes out as written: ' + name, () => {
      // Without its placeholder the label is 75 code points, the backtick among them.
      assert.equal(points(label.replace('${env:A}', '')), 75)
      const built = button(label, env)
      assert.equal(labelOf(built.body), expected)
      assert.equal(points(expected), size)
      assert.ok(size > 75)
      assert.deepEqual(built.warnings, [])
    })
  }

  /** One code point fewer, and the label fits without its value: the value is shortened as in any label. @type {[string, string, Record<string, string>, string][]} */
  const underTheEdge = [
    ['the placeholder directly behind a backtick: the mark alone is left of the value', 'A'.repeat(73) + '`${env:A}', { A: 'value' }, 'A'.repeat(73) + '`' + MARK],
    ['the placeholder directly in front of a backtick', '${env:A}`' + 'A'.repeat(73), { A: 'value' }, MARK + '`' + 'A'.repeat(73)],
    ['the placeholder in a code span', 'A'.repeat(72) + '`${env:A}`', { A: 'value' }, 'A'.repeat(72) + '`' + MARK + '`'],
    ['a value of two code points loses both for the mark', 'A'.repeat(73) + '`${env:A}', { A: 'vw' }, 'A'.repeat(73) + '`' + MARK],
    ['characters outside the basic plane', ASTRAL.repeat(73) + '`${env:A}', { A: 'value' }, ASTRAL.repeat(73) + '`' + MARK],
  ]
  for (const [name, label, env, expected] of underTheEdge) {
    test('a label of 74 code points of its own whose placeholder stands beside a backtick has its value shortened, and keeps to 75: ' + name, () => {
      assert.equal(points(label.replace('${env:A}', '')), 74)
      const built = button(label, env)
      assert.equal(labelOf(built.body), expected)
      assert.equal(points(expected), 75)
      assert.deepEqual(built.warnings, CLIPPED)
    })
  }

  test('such a label of 74 code points of its own fits with a value of one code point, and with the blank of an empty value: no warning', () => {
    /** @type {[Record<string, string>, string][]} */
    const fitting = [
      [{ A: 'v' }, 'A'.repeat(73) + '`v'],
      [{ A: '' }, 'A'.repeat(73) + '` '],
      [{}, 'A'.repeat(73) + '` '],
    ]
    for (const [env, expected] of fitting) {
      const built = button('A'.repeat(73) + '`${env:A}', env)
      assert.equal(labelOf(built.body), expected)
      assert.equal(points(expected), 75)
      assert.deepEqual(built.warnings, [])
    }
  })

  test('the blank counts only beside a backtick: 75 code points of its own that end with another character leave no room, and the value is left out', () => {
    for (const last of ['A', ' ', "'", '*']) {
      const built = button('A'.repeat(74) + last + '${env:A}', { A: 'value' })
      assert.equal(labelOf(built.body), 'A'.repeat(74) + last)
      assert.deepEqual(built.warnings, CLIPPED)
    }
  })

  /** @type {[string, string][]} */
  const noPlaceholder = [
    ['of 80 characters outside the basic plane', ASTRAL.repeat(80)],
    ['of 80 code points that ends with a `${env:` no `}` follows', 'A'.repeat(73) + '${env:A'],
    ['of 200 code points with entities of its own', '&amp;'.repeat(40)],
  ]
  for (const [name, label] of noPlaceholder) {
    test('a label with no placeholder is never cut: one ' + name, () => {
      const built = button(label, { A: 'value' })
      assert.equal(labelOf(built.body), label)
      assert.ok(points(label) > 75)
      assert.deepEqual(built.warnings, [])
    })
  }

  test('a label with a placeholder and, behind it, a `${env:` that no `}` follows: the one is expanded, the other is text', () => {
    const built = button('Open ${env:A} ${env:A', { A: 'now' })
    assert.equal(labelOf(built.body), 'Open now ${env:A')
    assert.deepEqual(built.warnings, [])
  })

  test('such a label is shortened by its one value', () => {
    const built = button('Open ${env:A} ${env:A', { A: 'x'.repeat(200) })
    // Beside the value: five characters in front, and a blank and seven characters behind.
    assert.equal(labelOf(built.body), 'Open ' + 'x'.repeat(61) + MARK + ' ${env:A')
    assert.equal(points(labelOf(built.body)), 75)
    assert.deepEqual(built.warnings, CLIPPED)
  })

  test('a label with no placeholder and a mention token has the token escaped, and nothing cut', () => {
    const built = button('<!here> ' + 'A'.repeat(80), { A: 'value' })
    assert.equal(labelOf(built.body), '&lt;!here&gt; ' + 'A'.repeat(80))
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('a label whose mention token is escaped and whose value fits has the one warning of the mention', () => {
    const built = button('<!here> ${env:A}', { A: 'x'.repeat(61) })
    assert.equal(labelOf(built.body), '&lt;!here&gt; ' + 'x'.repeat(61))
    assert.equal(points(labelOf(built.body)), 75)
    assert.deepEqual(built.warnings, [{ code: 'mentions_escaped', count: 1 }])
  })

  test('one code point more in that value, and it is shortened to fit behind the escaped token', () => {
    const built = button('<!here> ${env:A}', { A: 'x'.repeat(62) })
    assert.equal(labelOf(built.body), '&lt;!here&gt; ' + 'x'.repeat(60) + MARK)
    assert.deepEqual(codesOf(built.warnings), ['label_clipped', 'mentions_escaped'])
  })

  /**
   * @param {string[]} labels
   * @returns {Record<string, unknown>}
   */
  const buttons = (labels) => ({
    blocks: [{ type: 'actions', elements: labels.map((label, index) => ({ type: 'button', text: { type: 'plain_text', text: label }, action_id: 'b' + index })) }],
  })

  test('two labels that are both shortened leave the warning once', () => {
    const built = payload(buttons(['Open ${env:A}', 'Run ${env:B}']), { names: ['A', 'B'], env: { A: 'a'.repeat(200), B: 'b'.repeat(200) } })
    assert.deepEqual(built.body, buttons(['Open ' + 'a'.repeat(69) + MARK, 'Run ' + 'b'.repeat(70) + MARK]))
    assert.deepEqual(built.warnings, CLIPPED)
  })

  test('one shortened label among labels that fit leaves the warning once, and the others whole', () => {
    const built = payload(buttons(['Run ${env:B}', 'Open ${env:A}', 'Stop', 'A'.repeat(80) + ' ${env:B}']), { names: ['A', 'B'], env: { A: 'a'.repeat(200), B: 'now' } })
    assert.deepEqual(built.body, buttons(['Run now', 'Open ' + 'a'.repeat(69) + MARK, 'Stop', 'A'.repeat(80) + ' now']))
    assert.deepEqual(built.warnings, CLIPPED)
  })

  test('labels of which none is shortened leave no such warning, beside a text whose values are shortened for the size of the body', () => {
    const source = { text: 'x'.repeat(15400) + ' ${env:A}', ...buttons(['Run ${env:B}']) }
    const built = payload(source, { names: ['A', 'B'], env: { A: 'a'.repeat(1000), B: 'now' } })
    assert.equal(built.body.blocks[0].elements[0].text.text, 'Run now')
    assert.ok(built.bytes.length <= 16384)
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('a label that is shortened beside such a text leaves both warnings', () => {
    const source = { text: 'x'.repeat(15400) + ' ${env:A}', ...buttons(['Open ${env:A}']) }
    const built = payload(source, { names: ['A'], env: { A: 'a'.repeat(1000) } })
    assert.equal(built.body.blocks[0].elements[0].text.text, 'Open ' + 'a'.repeat(69) + MARK)
    assert.ok(built.bytes.length <= 16384)
    assert.deepEqual(codesOf(built.warnings), ['label_clipped', 'values_clipped'])
  })

  test('where the size of the body leaves a value less room than the label would, the label holds the value as the text does, and no label is said to be shortened', () => {
    /** @param {string} value What stands for the value, in the text and in the label. */
    const filled = (value) => ({ text: 'x'.repeat(16200) + ' ' + value, ...buttons(['Open ' + value]) })
    // Without the value the body leaves 50 bytes for its two places. Cut at 23
    // code points it is 22 characters and the mark, which is three bytes: 25
    // bytes in each place. The label is 28 code points then, far under its 75.
    assert.equal(Buffer.byteLength(JSON.stringify(filled(''))), 16384 - 50)
    const built = payload(filled('${env:A}'), { names: ['A'], env: { A: 'a'.repeat(1000) } })
    assert.deepEqual(built.body, filled('a'.repeat(22) + MARK))
    assert.equal(built.bytes.length, 16384)
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('whatever a label and its values hold, the values are cut at the longest length at which the label keeps to 75 code points', () => {
    /**
     * A label by the rule, written a second time: its values whole when it
     * fits with them, or when it is too long without them; else every value
     * cut at one length, the longest at which the label fits.
     * @param {string} template
     * @param {Record<string, string>} env
     * @returns {{ label: string, cut: boolean }}
     */
    function byRule(template, env) {
      /** @param {number} limit */
      const at = (limit) => template.replace(/\$\{env:([AB])\}/g, (_slot, name) => escapeValue(env[name] ?? '', limit))
      if (points(at(VALUE_MAX)) <= 75 || points(at(0)) > 75) return { label: at(VALUE_MAX), cut: false }
      // A value cut at more code points than a label may have fits in none: the search starts at 75.
      let limit = 75
      while (points(at(limit)) > 75) limit -= 1
      return { label: at(limit), cut: true }
    }

    const own = ['Open ', 'Run', ' | ', ASTRAL, '&amp;', '-', ' ', 'x', 'A long word of the label ', '${env:A}', '${env:A}', '${env:B}']
    const inValue = ['a', 'b', '&', '<', '>', ASTRAL, 'word ', '`', ' ', 'https://evil.test/', ch(0x200d), '\n', ch(0xe9)]
    const next = numbers(75)
    /** @returns {string} */
    const value = () => {
      const roll = next()
      if (roll < 0.1) return ''
      return textOf(next, inValue, roll < 0.4 ? 5 : 120)
    }
    const seen = { cut: 0, whole: 0, tooLong: 0 }
    for (let round = 0; round < 400; round += 1) {
      let template = textOf(next, own, 8)
      if (!template.includes('${env:')) template += '${env:A}'
      if (round % 5 === 0) template = 'L'.repeat(60 + Math.floor(next() * 30)) + template
      const env = { A: value(), B: value() }
      const where = JSON.stringify([template, env])
      const built = button(template, env)
      const expected = byRule(template, env)
      assert.equal(labelOf(built.body), expected.label, where)
      assert.equal(built.warnings.some((warning) => warning.code === 'label_clipped'), expected.cut, where)
      if (expected.cut) {
        assert.ok(points(expected.label) <= 75, where)
        seen.cut += 1
      } else if (points(expected.label) > 75) {
        seen.tooLong += 1
      } else {
        seen.whole += 1
      }
    }
    assert.ok(seen.cut >= 100 && seen.whole >= 50 && seen.tooLong >= 20, JSON.stringify(seen))
  })
})

// ---------------------------------------------------------------------------
// buildBody: size
// ---------------------------------------------------------------------------

/** The bytes of a body whose text is empty and that names no conversation. */
const BARE_BYTES = Buffer.byteLength('{"text":""}')
/** The bytes the note costs in a body: its line break is two. */
const NOTE_BYTES = Buffer.byteLength(JSON.stringify(CLIP_NOTE)) - 2
/** How many bytes of its own text a clipped message may keep, when it names no conversation. */
const ROOM = BODY_MAX_BYTES - BARE_BYTES - NOTE_BYTES

/**
 * What a clipped text kept of the text it was made from.
 * @param {string} text
 * @returns {string}
 */
function keptOf(text) {
  assert.ok(text.endsWith(CLIP_NOTE), 'a clipped text ends with the note')
  return text.slice(0, text.length - CLIP_NOTE.length)
}

describe('buildBody: the size of a message', () => {
  test('a body of exactly 16 384 bytes is sent as it is', () => {
    const text = 'a'.repeat(BODY_MAX_BYTES - BARE_BYTES)
    const built = message(text)
    assert.equal(built.bytes.length, 16384)
    assert.equal(built.body.text, text)
    assert.deepEqual(built.warnings, [])
  })

  test('a body of 16 385 bytes is clipped, with the note and a warning', () => {
    const built = message('a'.repeat(BODY_MAX_BYTES - BARE_BYTES + 1))
    assert.ok(built.bytes.length <= 16384)
    assert.ok(built.body.text.endsWith(CLIP_NOTE))
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }])
  })

  test('a clipped message keeps as much of its text as fits', () => {
    const built = message('a'.repeat(30000))
    assert.equal(keptOf(built.body.text), 'a'.repeat(ROOM))
    assert.equal(built.bytes.length, 16384)
  })

  test('the note stands once, at the end', () => {
    const built = message('a'.repeat(30000))
    assert.equal(count(built.body.text, CLIP_NOTE), 1)
    assert.ok(built.body.text.endsWith(CLIP_NOTE))
  })

  test('a body of exactly 16 384 bytes with `channel` and `thread` is sent as it is', () => {
    const routed = Buffer.byteLength(JSON.stringify({ text: '', channel: 'CH-000012', thread_ts: 'MSG-000312' }))
    const text = 'a'.repeat(BODY_MAX_BYTES - routed)
    const built = message(text, { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.equal(built.bytes.length, 16384)
    assert.deepEqual(built.body, { text, channel: 'CH-000012', thread_ts: 'MSG-000312' })
    assert.deepEqual(built.warnings, [])
  })

  test('one byte more with `channel` and `thread` is clipped, and both are still there', () => {
    const routed = Buffer.byteLength(JSON.stringify({ text: '', channel: 'CH-000012', thread_ts: 'MSG-000312' }))
    const built = message('a'.repeat(BODY_MAX_BYTES - routed + 1), { channel: 'CH-000012', thread: 'MSG-000312' })
    assert.equal(built.bytes.length, 16384)
    assert.equal(keptOf(built.body.text), 'a'.repeat(BODY_MAX_BYTES - routed - NOTE_BYTES))
    assert.equal(built.body.channel, 'CH-000012')
    assert.equal(built.body.thread_ts, 'MSG-000312')
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }])
  })

  test('an `&` costs six bytes: the cut leaves whole escapes', () => {
    const built = message('&'.repeat(4000))
    assert.ok(built.bytes.length <= 16384)
    assert.ok(!built.bytes.includes(0x26))
    assert.equal(keptOf(built.body.text), '&'.repeat(Math.floor(ROOM / 6)))
  })

  test('a quote costs two bytes: the cut leaves whole escapes', () => {
    const built = message('"'.repeat(12000))
    assert.ok(built.bytes.length <= 16384)
    assert.equal(keptOf(built.body.text), '"'.repeat(Math.floor(ROOM / 2)))
  })

  test('a character of three bytes is kept whole or not at all', () => {
    const euro = ch(0x20ac)
    const built = message(euro.repeat(8000))
    assert.ok(built.bytes.length <= 16384)
    assert.equal(keptOf(built.body.text), euro.repeat(Math.floor(ROOM / 3)))
    assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(built.bytes), built.raw)
  })

  test('the cut never falls inside a surrogate pair', () => {
    const built = message(ASTRAL.repeat(6000))
    assert.ok(built.bytes.length <= 16384)
    assert.ok(built.body.text.isWellFormed())
    assert.equal(keptOf(built.body.text), ASTRAL.repeat(Math.floor(ROOM / 4)))
  })

  test('the cut never falls inside a surrogate pair, whatever stands before it', () => {
    for (let lead = 0; lead < 4; lead += 1) {
      const built = message('a'.repeat(lead) + ASTRAL.repeat(6000))
      assert.ok(built.bytes.length <= 16384)
      assert.ok(built.body.text.isWellFormed(), 'lead ' + lead)
      assert.doesNotMatch(built.raw, /\\u[dD][89a-fA-F]/)
    }
  })

  test('the cut never falls inside a token: a link that does not fit is left out whole', () => {
    const lead = 'a'.repeat(ROOM - 30)
    const built = message(lead + ' <https://example.test/' + 'p'.repeat(100) + '|label> end')
    assert.ok(built.bytes.length <= 16384)
    assert.equal(keptOf(built.body.text).trimEnd(), lead)
  })

  test('a token that ends where the room ends is kept whole', () => {
    const link = '<https://example.test/x|y>'
    const lead = 'a'.repeat(ROOM - link.length)
    const built = message(lead + link + 'b'.repeat(100))
    assert.equal(keptOf(built.body.text), lead + link)
    assert.equal(built.bytes.length, 16384)
  })

  test('wherever the room ends in a link, the link is whole or gone', () => {
    const link = '<https://example.test/run/7|run 7>'
    for (let shift = 0; shift <= link.length + 1; shift += 1) {
      const lead = 'a'.repeat(ROOM - shift)
      const built = message(lead + link + ' and then ' + 'b'.repeat(200))
      const kept = keptOf(built.body.text)
      assert.ok(built.bytes.length <= 16384)
      assert.ok(kept === lead || kept.startsWith(lead + link), 'shift ' + shift)
    }
  })

  test('wherever the room ends in a link whose label holds a `>` in a code span, the link is whole or gone', () => {
    // As the text stands the token ends at the `>` of the code span; with
    // code spans taken out it ends at the last `>`.
    const link = '<https://example.test/run/7|see `a > b` here>'
    for (let shift = 0; shift <= link.length + 1; shift += 1) {
      const lead = 'a'.repeat(ROOM - shift)
      const built = message(lead + link + ' and then ' + 'b'.repeat(200))
      const kept = keptOf(built.body.text)
      assert.ok(built.bytes.length <= 16384)
      assert.ok(kept === lead || kept.startsWith(lead + link), 'shift ' + shift)
    }
  })

  test('a code span that the cut falls in is whole, closed again or gone: it is never left open', () => {
    const span = '`' + 'c'.repeat(40) + '`'
    for (let shift = 0; shift <= span.length + 2; shift += 1) {
      const lead = 'a'.repeat(ROOM - shift)
      const built = message(lead + ' ' + span + ' and then ' + 'b'.repeat(200))
      const kept = keptOf(built.body.text)
      assert.ok(built.bytes.length <= 16384)
      assert.ok(kept.startsWith(lead), 'shift ' + shift)
      assert.match(kept.slice(lead.length), /^(?: `c+`[ a-z]*)?$/, 'shift ' + shift)
    }
  })

  test('a message that is one token too long for a body keeps the note alone', () => {
    const built = message('<https://example.test/' + 'p'.repeat(20000) + '|label>')
    assert.equal(built.body.text, CLIP_NOTE)
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }])
  })

  test('the cut never falls inside an entity that a value brought', () => {
    const built = message('${env:TITLE} ${env:TITLE}', { names: ['TITLE'], env: { TITLE: '&'.repeat(1000) } })
    assert.ok(built.bytes.length <= 16384)
    const fit = Math.floor((ROOM - 10000 - 1) / 10)
    assert.equal(keptOf(built.body.text), '&amp;'.repeat(1000) + ' ' + '&amp;'.repeat(fit))
  })

  test('wherever the room ends in an entity, the entity is whole or gone', () => {
    for (const entity of ['&amp;', '&lt;', '&gt;']) {
      const cost = 6 + entity.length - 1
      for (let shift = 0; shift <= cost; shift += 1) {
        const lead = 'a'.repeat(ROOM - shift)
        const built = message(lead + entity + 'b'.repeat(200))
        const kept = keptOf(built.body.text)
        assert.ok(built.bytes.length <= 16384)
        assert.ok(kept === lead || kept.startsWith(lead + entity), entity + ' shift ' + shift)
      }
    }
  })

  test('a message over the size is clipped as a whole: its values are not shortened further', () => {
    const built = message('${env:TITLE} '.repeat(20), { names: ['TITLE'], env: { TITLE: 'v'.repeat(1000) } })
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }])
    assert.ok(built.body.text.startsWith(('v'.repeat(1000) + ' ').repeat(16)))
    assert.ok(built.bytes.length <= 16384)
  })

  test('a mention token before the cut is escaped, and both warnings are given', () => {
    const built = message('<!channel> ' + 'a'.repeat(30000))
    assert.ok(built.body.text.startsWith('&lt;!channel&gt; aaaa'))
    assert.ok(built.body.text.endsWith(CLIP_NOTE))
    assert.deepEqual(codesOf(built.warnings), ['mentions_escaped', 'message_clipped'])
    assert.deepEqual(
      built.warnings.find((warning) => warning.code === 'mentions_escaped'),
      { code: 'mentions_escaped', count: 1 },
    )
  })

  test('a clipped message of texts made by rule holds no mention token for either reading', () => {
    const next = numbers(7731)
    for (let round = 0; round < 40; round += 1) {
      let text = ''
      while (text.length < 17000) text += textOf(next, TOKEN_PIECES, 12) + ' '
      const built = message(text)
      assert.ok(built.bytes.length <= 16384)
      assert.ok(built.body.text.endsWith(CLIP_NOTE))
      assert.deepEqual(liveMentions(built.body.text), [], 'round ' + round)
    }
  })

  test('a clipped message still holds no mention token, wherever the cut falls around a code span', () => {
    // Whole, the text shows a mention token to neither reading: the token
    // stands in a code span, behind a `<` of an earlier one.
    const tail = '`<` see `<@UA0000042>'
    let clipped = 0
    for (let shift = -30; shift <= 10; shift += 1) {
      const text = 'a'.repeat(ROOM - tail.length - 1 + shift) + ' ' + tail + '` and then enough words to pass the size of a body by a good measure'
      assert.deepEqual(liveMentions(text), [])
      const built = message(text)
      if (built.warnings.some((warning) => warning.code === 'message_clipped')) clipped += 1
      assert.ok(built.bytes.length <= 16384)
      assert.deepEqual(liveMentions(built.body.text), [], 'shift ' + shift)
    }
    assert.ok(clipped > 0)
  })

  test('in clipped messages made by rule, the cut falls outside every token and entity, and what was code is code still', () => {
    const pieces = [
      '<', '>', '<@UA0000042', '<!channel', '<!here|', '<@', '!here', '|', '`', '`', FENCE, '\n', ' ', ' ', 'a', 'word', '@', '&lt;', '&gt;', '&amp;',
      '<https://example.test/x|', 'label>', ASTRAL, '"', BACKSLASH, 'https://example.test/p', '`code`', '<@UA0000042>', '<!here>',
    ]
    let rounds = 0
    let placed = 0
    for (const mode of /** @type {const} */ (['none', 'users'])) {
      const next = numbers(mode === 'none' ? 1234 : 4321)
      for (let round = 0; round < 120; round += 1) {
        // Plain words up to the place of the cut, and a thousand bytes or more of pieces around it.
        let text = 'a'.repeat(15900 + Math.floor(next() * 300)) + ' '
        let more = 1000 + Math.floor(next() * 400)
        while (more > 0) {
          const piece = pieces[Math.floor(next() * pieces.length)] ?? ''
          text += piece
          more -= Buffer.byteLength(JSON.stringify(piece)) - 2
        }
        const built = message(text, { mentions: mode })
        const where = mode + ', round ' + round
        rounds += 1
        assert.ok(built.bytes.length <= 16384, where)
        assert.ok(codesOf(built.warnings).includes('message_clipped'), where)
        const kept = keptOf(built.body.text)
        assert.ok(kept.isWellFormed(), where)
        assert.deepEqual(liveMentions(built.body.text).filter((found) => mode === 'none' || found.kind === 'everyone'), [], where)

        // The whole text as it would have left, and where it was cut. A code
        // span the cut falls in is closed with a backtick of the action's
        // own, a fenced block with a line break and a fence.
        const whole = escapeMentions(text, mode).text
        const added = whole.startsWith(kept)
          ? ''
          : kept.endsWith('`') && whole.startsWith(kept.slice(0, -1))
            ? '`'
            : kept.endsWith('\n' + FENCE) && whole.startsWith(kept.slice(0, -4))
              ? '\n' + FENCE
              : null
        if (added === null) continue
        placed += 1
        const cut = kept.length - added.length
        for (const token of tokensSeen(whole)) {
          assert.ok(!(token.start < cut && cut <= token.end), where + ': the cut falls in ' + JSON.stringify(whole.slice(token.start, token.end + 1)))
        }
        for (const entity of ['&amp;', '&lt;', '&gt;']) {
          for (let back = 1; back < entity.length; back += 1) assert.ok(!whole.startsWith(entity, cut - back), where + ': the cut falls in ' + entity)
        }
        const before = codeKinds(whole)
        const after = codeKinds(kept)
        for (let at = 0; at < cut; at += 1) assert.ok(before[at] !== 'c' || after[at] === 'c', where + ': what was code is plain text now')
      }
    }
    assert.ok(placed >= rounds * 0.9, 'the place of the cut was found in ' + placed + ' of ' + rounds)
  })

  test('a `channel` so long that no text fits beside it is refused', () => {
    refusal(() => message('hello', { channel: 'c'.repeat(20000) }), ['cccccccc'])
  })

  test('no body is ever over 16 384 bytes', () => {
    const next = numbers(5512)
    for (let round = 0; round < 60; round += 1) {
      const size = 16000 + Math.floor(next() * 800)
      let text = ''
      while (Buffer.byteLength(text) < size) text += textOf(next, HOSTILE_PIECES.filter((piece) => !piece.includes('${')), 6)
      const built = message(text)
      assert.ok(built.bytes.length <= 16384, 'round ' + round)
      assert.equal(built.bytes[0], 0x7b)
      assert.ok(!built.bytes.includes(0x26))
    }
  })
})

describe('buildBody: a message that is cut inside a fenced block of code', () => {
  /** What a block is closed with again: a line break and a fence of the action's own. Five bytes of a body. */
  const CLOSING = '\n' + FENCE
  /** The bytes of a block beside its code: its fence, the line break behind it, and what closes it again. */
  const BLOCK_BYTES = 3 + 2 + 5
  const CODE = 'c'.repeat(40)

  /**
   * What a clipped message is held to, whatever it kept: its text is what was
   * kept and the note, and the written body is JSON of at most 16 384 bytes
   * that starts with `{` and holds no raw `&`.
   * @param {ReturnType<typeof build>} built
   * @param {string} kept
   * @param {Record<string, string>} [routing]
   * @param {string} [where]
   */
  function clippedTo(built, kept, routing = {}, where = '') {
    assert.deepEqual(built.body, { text: kept + CLIP_NOTE, ...routing }, where)
    assert.ok(built.body.text.endsWith(CLIP_NOTE), where)
    assert.ok(built.bytes.length <= 16384, where)
    assert.equal(built.bytes[0], 0x7b, where)
    assert.ok(!built.bytes.includes(0x26), where)
    assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(built.bytes), built.raw, where)
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }], where)
  }

  /**
   * A message whose block of forty characters of code begins `shift` bytes
   * before the room for the text ends.
   * @param {number} shift
   */
  function around(shift) {
    const lead = 'a'.repeat(ROOM - shift)
    return { lead, text: lead + FENCE + '\n' + CODE + '\n' + FENCE + ' ' + 'b'.repeat(200) }
  }

  test('the block is closed again by a fence on a line of its own, in front of the note', () => {
    const built = message(FENCE + '\n' + 'c'.repeat(30000))
    clippedTo(built, FENCE + '\n' + 'c'.repeat(ROOM - BLOCK_BYTES) + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('the note behind such a block is not drawn as code, and what is left of the block is', () => {
    const text = message(FENCE + '\n' + 'c'.repeat(30000)).body.text
    assert.equal(codeKinds(text), 'ddd' + 'c'.repeat(1 + ROOM - BLOCK_BYTES + 1) + 'ddd' + 'n'.repeat(CLIP_NOTE.length))
    // Without the fence that closes the block, the note would be drawn as code.
    const open = text.slice(0, text.length - CLIP_NOTE.length - CLOSING.length) + CLIP_NOTE
    assert.equal(codeKinds(open).slice(-CLIP_NOTE.length), 'c'.repeat(CLIP_NOTE.length))
  })

  test('a block that the message itself closes further on is closed the same way', () => {
    const built = message(FENCE + '\n' + 'c'.repeat(30000) + '\n' + FENCE + ' and words behind it')
    clippedTo(built, FENCE + '\n' + 'c'.repeat(ROOM - BLOCK_BYTES) + CLOSING)
  })

  test('what stands in front of the block is kept', () => {
    // The eight characters in front, and their line break of two bytes.
    const built = message('the log:\n' + FENCE + '\n' + 'c'.repeat(30000) + '\n' + FENCE)
    clippedTo(built, 'the log:\n' + FENCE + '\n' + 'c'.repeat(ROOM - 10 - BLOCK_BYTES) + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('a block that opens in the middle of a line is closed on a line of its own', () => {
    const built = message('see ' + FENCE + 'c'.repeat(30000) + FENCE)
    clippedTo(built, 'see ' + FENCE + 'c'.repeat(ROOM - 4 - 3 - 5) + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('a block of many lines keeps whole lines, and of the line the cut falls in what fits', () => {
    // A line is twelve characters and a line break of two bytes. A line break the cut leaves at the end is dropped.
    const built = message(FENCE + '\n' + 'line of code\n'.repeat(3000) + FENCE)
    const lines = Math.floor((ROOM - BLOCK_BYTES) / 14)
    const rest = ROOM - BLOCK_BYTES - 14 * lines
    const code = 'line of code\n'.repeat(lines) + 'line of code'.slice(0, rest)
    assert.ok(lines > 1000)
    clippedTo(built, (FENCE + '\n' + code).trimEnd() + CLOSING)
  })

  test('an `&` of the code costs six bytes: whole escapes are kept, and the block is closed', () => {
    const built = message(FENCE + '\n' + '&'.repeat(5000) + '\n' + FENCE)
    clippedTo(built, FENCE + '\n' + '&'.repeat(Math.floor((ROOM - BLOCK_BYTES) / 6)) + CLOSING)
  })

  test('a character outside the basic plane in the code is kept whole or not at all, and the block is closed', () => {
    const built = message(FENCE + '\n' + ASTRAL.repeat(6000) + '\n' + FENCE)
    clippedTo(built, FENCE + '\n' + ASTRAL.repeat(Math.floor((ROOM - BLOCK_BYTES) / 4)) + CLOSING)
  })

  test('the second block of a message is closed the same way', () => {
    // In front of its code: three fences, three and five characters, and a line break of two bytes.
    const lead = FENCE + 'one' + FENCE + ' and ' + FENCE + '\n'
    const built = message(lead + 'c'.repeat(30000))
    clippedTo(built, lead + 'c'.repeat(ROOM - 19 - 5) + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('behind a block that is closed, a cut adds no fence', () => {
    const lead = FENCE + 'one' + FENCE + ' '
    const built = message(lead + 'a'.repeat(30000))
    clippedTo(built, lead + 'a'.repeat(ROOM - 10))
    assert.equal(built.bytes.length, 16384)
  })

  test('with `channel` and `thread`, the block is closed and both are still there', () => {
    const routing = { channel: 'CH-000012', thread_ts: 'MSG-000312' }
    const routed = Buffer.byteLength(JSON.stringify({ text: '', ...routing }))
    const built = message(FENCE + '\n' + 'c'.repeat(30000), { channel: 'CH-000012', thread: 'MSG-000312' })
    clippedTo(built, FENCE + '\n' + 'c'.repeat(BODY_MAX_BYTES - routed - NOTE_BYTES - BLOCK_BYTES) + CLOSING, routing)
    assert.equal(built.bytes.length, 16384)
  })

  test('a cut between the three backticks of a fence moves in front of them: no backtick of the fence is left', () => {
    for (const shift of [1, 2]) {
      const { lead, text } = around(shift)
      clippedTo(message(text), lead, {}, 'shift ' + shift)
    }
  })

  test('room for one backtick of a fence keeps none of the fence, whatever the length of what stands behind it', () => {
    // The room ends behind the first backtick of the fence. What follows stands on the line of the fence.
    const lead = 'a'.repeat(ROOM - 1)
    for (let more = 50; more < 82; more += 1) {
      clippedTo(message(lead + FENCE + 'x'.repeat(more)), lead, {}, more + ' characters behind the fence')
    }
  })

  test('room for one backtick of the fence of a second block keeps none of that fence', () => {
    // In front of the second block: one block of three characters, closed, and a blank.
    const lead = FENCE + 'one' + FENCE + ' ' + 'a'.repeat(ROOM - 10 - 1)
    for (let more = 50; more < 82; more += 1) {
      clippedTo(message(lead + FENCE + 'x'.repeat(more)), lead, {}, more + ' characters behind the fence')
    }
  })

  test('room for one backtick of a fence keeps none of a block of two characters either', () => {
    const lead = 'a'.repeat(ROOM - 1)
    for (let more = 50; more < 82; more += 1) {
      clippedTo(message(lead + FENCE + 'cc' + FENCE + 'x'.repeat(more)), lead, {}, more + ' characters behind the block')
    }
  })

  test('where nothing of the code of a block would be left, the cut moves in front of its fence: no open block is left, and no empty one', () => {
    // The room ends behind the fence, behind its line break, or where one
    // character of code and the fence that closes it would not fit.
    for (let shift = 3; shift <= 10; shift += 1) {
      const { lead, text } = around(shift)
      clippedTo(message(text), lead, {}, 'shift ' + shift)
    }
  })

  test('one character of code is enough for the block to stay, closed again', () => {
    const { lead, text } = around(11)
    const built = message(text)
    clippedTo(built, lead + FENCE + '\nc' + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('where nothing of the code of a second block would be left, the cut moves in front of its fence: the block in front of it is not taken for its code', () => {
    for (let shift = 3; shift <= 10; shift += 1) {
      // In front of the second block: one block of three characters, closed, a blank, and plain words.
      const lead = FENCE + 'one' + FENCE + ' ' + 'a'.repeat(ROOM - 10 - shift)
      clippedTo(message(lead + FENCE + '\n' + CODE + '\n' + FENCE + ' ' + 'b'.repeat(200)), lead, {}, 'shift ' + shift)
    }
  })

  test('a block that fits to the last backtick of its own fence is kept as it is written, the empty line at its end too', () => {
    // The block is 52 bytes of a body: two fences, three line breaks of two bytes, and the code.
    const block = FENCE + '\n' + CODE + '\n\n' + FENCE
    const lead = 'a'.repeat(ROOM - 52)
    const built = message(lead + block + 'b'.repeat(200))
    clippedTo(built, lead + block)
    assert.equal(built.bytes.length, 16384)
  })

  test('four backticks open one block, not two: it is closed again', () => {
    const built = message(FENCE + '`\n' + 'c'.repeat(30000))
    clippedTo(built, FENCE + '`\n' + 'c'.repeat(ROOM - 1 - BLOCK_BYTES) + CLOSING)
    assert.equal(built.bytes.length, 16384)
  })

  test('a line break that the cut leaves at the end of the code is dropped: the block is closed right behind its last character', () => {
    // The first line of code, its line break and the fence that closes the block fill the room to the byte.
    const line = 'c'.repeat(ROOM - BLOCK_BYTES - 2)
    const built = message(FENCE + '\n' + line + '\n' + 'd'.repeat(1000) + '\n' + FENCE)
    clippedTo(built, FENCE + '\n' + line + CLOSING)
    assert.equal(built.bytes.length, 16384 - 2)
  })

  test('wherever the room ends around a block, the block is gone, closed again around what is left of its code, or whole', () => {
    for (let shift = 0; shift <= 70; shift += 1) {
      const where = 'shift ' + shift
      const { lead, text } = around(shift)
      const expected =
        shift <= 10
          ? lead
          : shift < 50
            ? lead + FENCE + '\n' + 'c'.repeat(shift - 10) + CLOSING
            : lead + FENCE + '\n' + CODE + '\n' + FENCE + (shift >= 52 ? ' ' + 'b'.repeat(shift - 51) : '')
      const built = message(text)
      clippedTo(built, expected, {}, where)
      // What is kept of the code is code still, with the line breaks around it, and the note is not.
      const kinds = codeKinds(built.body.text)
      assert.equal(kinds.slice(-CLIP_NOTE.length), 'n'.repeat(CLIP_NOTE.length), where)
      assert.equal(count(kinds, 'c'), shift <= 10 ? 0 : Math.min(shift - 10, 40) + 2, where)
    }
  })
})

describe('buildBody: the size of a payload', () => {
  test('a body of exactly 16 384 bytes is sent as it is', () => {
    const text = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES)
    const built = payload({ text })
    assert.equal(built.bytes.length, 16384)
    assert.deepEqual(built.body, { text })
    assert.deepEqual(built.warnings, [])
  })

  test('a body of 16 385 bytes with no value to shorten is refused', () => {
    refusal(() => payload({ text: 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES + 1) }), ['xxxxxxxx'])
  })

  test('`channel` and `thread` count: a payload that fits without them is refused with them', () => {
    const text = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES)
    assert.equal(payload({ text }).bytes.length, 16384)
    refusal(() => payload({ text }, { channel: 'CH-000012' }), ['xxxxxxxx'])
  })

  test('a payload over the size has its longest value shortened until it fits', () => {
    const fixed = 'x'.repeat(15400)
    const built = payload({ text: fixed + ' ${env:LONG} ${env:SHORT}' }, { names: ['LONG', 'SHORT'], env: { LONG: 'L'.repeat(1000), SHORT: 'S'.repeat(50) } })
    const text = built.body.text
    assert.ok(built.bytes.length <= 16384)
    assert.ok(built.bytes.length > 16384 - 4, 'no more is cut than is needed')
    assert.ok(text.startsWith(fixed + ' ' + 'L'.repeat(900)))
    assert.ok(count(text, 'L') < 1000)
    assert.ok(text.endsWith(' ' + 'S'.repeat(50)))
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('the longer of two values is shortened first: the shorter stays whole while that is enough', () => {
    const fixed = 'x'.repeat(15071)
    const built = payload({ text: fixed + ' ${env:A} ${env:B}' }, { names: ['A', 'B'], env: { A: 'a'.repeat(1000), B: 'b'.repeat(600) } })
    const text = built.body.text
    assert.ok(built.bytes.length <= 16384)
    assert.equal(count(text, 'b'), 600)
    assert.ok(count(text, 'a') < 1000)
    assert.ok(count(text, 'a') >= 690)
  })

  test('when that is not enough, both values are shortened to the same length', () => {
    const fixed = 'x'.repeat(15671)
    const built = payload({ text: fixed + ' ${env:A} ${env:B}' }, { names: ['A', 'B'], env: { A: 'a'.repeat(1000), B: 'b'.repeat(600) } })
    const text = built.body.text
    assert.ok(built.bytes.length <= 16384)
    assert.ok(built.bytes.length > 16384 - 8, 'no more is cut than is needed')
    assert.ok(count(text, 'a') < 600 && count(text, 'b') < 600)
    assert.ok(Math.abs(count(text, 'a') - count(text, 'b')) <= 1)
  })

  test('values in different fields are shortened alike', () => {
    const built = payload(
      {
        text: 'x'.repeat(15000) + ' ${env:A}',
        attachments: [{ title: '${env:B}' }],
        blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '${env:C}' } }],
      },
      { names: ['A', 'B', 'C'], env: { A: 'a'.repeat(1000), B: 'b'.repeat(1000), C: 'c'.repeat(1000) } },
    )
    assert.ok(built.bytes.length <= 16384)
    const lengths = [count(built.body.text, 'a'), count(built.body.attachments[0].title, 'b'), count(built.body.blocks[0].text.text, 'c')]
    assert.ok(Math.max(...lengths) - Math.min(...lengths) <= 1)
    assert.ok(Math.max(...lengths) < 1000)
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('a payload that fits only without its values is sent without them', () => {
    const fixed = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES)
    const built = payload({ text: fixed + '${env:TITLE}' }, { names: ['TITLE'], env: { TITLE: 'v'.repeat(500) } })
    assert.equal(built.body.text, fixed)
    assert.equal(built.bytes.length, 16384)
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('a value of which the size leaves nothing still leaves a blank between two backticks', () => {
    // Without the value the body is one byte under the size; the blank fills it.
    const fixed = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES - 3)
    const built = payload({ text: fixed + '`${env:TITLE}`' }, { names: ['TITLE'], env: { TITLE: 'v'.repeat(500) } })
    assert.equal(built.body.text, fixed + '` `')
    assert.equal(built.bytes.length, 16384)
    assert.deepEqual(built.warnings, [{ code: 'values_clipped' }])
  })

  test('a payload that is over the size without its values is refused', () => {
    const fixed = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES + 1)
    const error = refusal(() => payload({ text: fixed + ' ${env:TITLE}' }, WITH_TITLE), ['xxxxxxxx', TITLE_PIECE])
    assert.equal(error.message, '`payload` is over 16384 bytes without the values it inserts')
  })

  test('a payload that is over the size without its values is refused, when the values are empty too', () => {
    const fixed = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES + 1)
    const error = refusal(() => payload({ text: fixed + ' ${env:TITLE}' }, { names: ['TITLE'], env: {} }), ['xxxxxxxx'])
    assert.equal(error.message, '`payload` is over 16384 bytes without the values it inserts')
  })

  test('a payload is never clipped as a message is: the note is not written into it', () => {
    const built = payload({ text: 'x'.repeat(15400) + ' ${env:TITLE}' }, { names: ['TITLE'], env: { TITLE: 'v'.repeat(1000) } })
    assert.ok(!built.raw.includes(CLIP_NOTE.trim()))
    assert.ok(built.body.text.startsWith('x'.repeat(15400) + ' vvvv'))
  })

  test('a payload under the size keeps its values whole', () => {
    const built = payload({ text: 'x'.repeat(15000) + ' ${env:TITLE}' }, { names: ['TITLE'], env: { TITLE: 'v'.repeat(1000) } })
    assert.equal(built.body.text, 'x'.repeat(15000) + ' ' + 'v'.repeat(1000))
    assert.deepEqual(built.warnings, [])
  })

  test('the mention tokens of a shortened payload are counted once', () => {
    const built = payload({ text: '<!here> ' + 'x'.repeat(15400) + ' ${env:TITLE}' }, { names: ['TITLE'], env: { TITLE: 'v'.repeat(1000) } })
    assert.deepEqual(codesOf(built.warnings), ['mentions_escaped', 'values_clipped'])
    assert.deepEqual(
      built.warnings.find((warning) => warning.code === 'mentions_escaped'),
      { code: 'mentions_escaped', count: 1 },
    )
  })

  test('an entity of a shortened value is never cut', () => {
    const built = payload({ text: 'x'.repeat(15000) + ' ${env:TITLE}' }, { names: ['TITLE'], env: { TITLE: '&'.repeat(1000) } })
    assert.ok(built.bytes.length <= 16384)
    assert.match(built.body.text, /^x{15000} (?:&amp;)+[^&]?$/u)
  })
})

// ---------------------------------------------------------------------------
// buildBody: the action's own secrets
// ---------------------------------------------------------------------------

describe("buildBody: the action's own secrets", () => {
  const secrets = [ADDRESS, CREDENTIAL]

  test('a message that holds a secret is refused, and the refusal does not repeat it', () => {
    refusal(() => message('posting to ' + ADDRESS, { secrets }), [CREDENTIAL, ADDRESS, 'chat.example.test', 'WH-0007'])
  })

  test('a message that holds the secret part of the address alone is refused', () => {
    refusal(() => message('key ' + CREDENTIAL + ' in use', { secrets }), [CREDENTIAL])
  })

  test('a secret that arrives through a value is refused', () => {
    refusal(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: 'see ' + CREDENTIAL }, secrets }), [CREDENTIAL])
  })

  test('a secret that a value completes is refused', () => {
    const options = { names: ['REST'], env: { REST: CREDENTIAL.slice(32) }, secrets }
    refusal(() => message('key ' + CREDENTIAL.slice(0, 32) + '${env:REST}', options), [CREDENTIAL, CREDENTIAL.slice(0, 32), CREDENTIAL.slice(32)])
  })

  test('a secret that two values make together is refused', () => {
    const options = { names: ['A', 'B'], env: { A: CREDENTIAL.slice(0, 20), B: CREDENTIAL.slice(20) }, secrets }
    refusal(() => payload({ attachments: [{ footer: '${env:A}${env:B}' }] }, options), [CREDENTIAL.slice(0, 20), CREDENTIAL.slice(20)])
  })

  test('a secret that the removal of a character from a value brings together is refused', () => {
    for (const removed of [ch(0x07), ch(0x200b), ch(0x202e), ch(0xfeff)]) {
      const value = 'key ' + CREDENTIAL.slice(0, 32) + removed + CREDENTIAL.slice(32)
      const options = { names: ['TITLE'], env: { TITLE: value }, secrets }
      refusal(() => message('PR: ${env:TITLE}', options), [CREDENTIAL, CREDENTIAL.slice(0, 32), CREDENTIAL.slice(32)])
    }
  })

  test('a secret in a text of a payload is refused', () => {
    refusal(() => payload({ attachments: [{ fields: [{ title: 'key', value: CREDENTIAL }] }] }, { secrets }), [CREDENTIAL])
  })

  test('a secret in a field that is no text is refused', () => {
    refusal(() => payload(withButton({ type: 'plain_text', text: 'Open' }, { url: ADDRESS }), { secrets }), [CREDENTIAL, 'chat.example.test'])
    refusal(() => payload({ text: 'x', username: CREDENTIAL }, { secrets }), [CREDENTIAL])
  })

  test('a secret in a key of a payload is refused', () => {
    refusal(() => payload({ blocks: [{ type: 'mystery', deep: [{ [CREDENTIAL]: 'v' }] }] }, { secrets }), [CREDENTIAL])
  })

  test('a secret in `channel` is refused', () => {
    refusal(() => message('hello', { channel: CREDENTIAL, secrets }), [CREDENTIAL])
  })

  test('a secret that is written with JSON escapes in the body is found all the same', () => {
    const secret = 'p4ss"w0rd&m' + BACKSLASH + 're'
    refusal(() => message('it is ' + secret + ' today', { secrets: [secret] }), [secret, 'p4ss', 'w0rd'])
  })

  test('any one of several secrets is enough', () => {
    refusal(() => message('key ' + CREDENTIAL, { secrets: ['another-secret-0001', CREDENTIAL, 'another-secret-0002'] }), [CREDENTIAL])
  })

  test('a secret of 7 characters is ignored', () => {
    assert.deepEqual(message('see abc1234 here', { secrets: ['abc1234'] }).body, { text: 'see abc1234 here' })
  })

  test('a secret of 8 characters is not', () => {
    refusal(() => message('see abc12345 here', { secrets: ['abc12345'] }), ['abc12345'])
  })

  test('an empty secret is ignored', () => {
    assert.deepEqual(message('hello', { secrets: [''] }).body, { text: 'hello' })
  })

  test('a body that holds no secret is sent', () => {
    const built = message('nightly 31 is green', { secrets, channel: 'CH-000012' })
    assert.deepEqual(built.body, { text: 'nightly 31 is green', channel: 'CH-000012' })
    assert.deepEqual(built.warnings, [])
  })

  test('with no secret to look for, a body is sent', () => {
    assert.deepEqual(message('key ' + CREDENTIAL, { secrets: [] }).body, { text: 'key ' + CREDENTIAL })
  })

  test('a secret in a key that is dropped never leaves', () => {
    const built = builtOrRefused(() => payload({ text: 'hello', note: CREDENTIAL, [CREDENTIAL]: 1 }, { secrets }))
    if (built !== null) assert.ok(!built.raw.includes(CREDENTIAL))
  })

  test('a secret that the clip of a message would cut in two is refused all the same', () => {
    for (const keep of [8, 16, 32, 48, 63]) {
      // The room for the text ends `keep` characters into the credential.
      const text = 'a'.repeat(ROOM - 1 - keep) + ' ' + CREDENTIAL + ' and then enough words to pass the size of a body by a good measure, and a few more of them'
      const built = builtOrRefused(() => message(text, { secrets }))
      if (built !== null) assert.ok(!built.body.text.includes(CREDENTIAL.slice(0, 8)), 'a piece of the secret left, ' + keep + ' characters of it')
    }
  })

  test('a secret that the cut of a value would cut in two is refused all the same', () => {
    const value = 'a'.repeat(960) + CREDENTIAL
    const built = builtOrRefused(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: value }, secrets }))
    if (built !== null) assert.ok(!built.body.text.includes(CREDENTIAL.slice(0, 8)), 'a piece of the secret left')
  })

  test('a secret that the escaping of a value would rewrite is refused all the same', () => {
    const secret = 'tok&en<12345>x'
    const built = builtOrRefused(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: 'see ' + secret }, secrets: [secret] }))
    if (built !== null) {
      // Read with its entities, the text must not show the secret.
      const shown = built.body.text.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&')
      assert.ok(!shown.includes(secret), 'the secret left, written with entities')
    }
  })

  // The same, when the secret arrives in pieces or the action's own escape of a mention writes its characters.
  /** @type {[string, string, Record<string, string>, string][]} */
  const WRITTEN = [
    ['two values make together', '${env:A}${env:B}', { A: 'tok&en', B: '<12345>x' }, 'tok&en<12345>x'],
    ['a value completes', 'tok-en-${env:B}', { B: '<12345>x' }, 'tok-en-<12345>x'],
    ['holds a mention token', 'see abc<@UA0000042>defgh', {}, 'abc<@UA0000042>defgh'],
  ]
  for (const [what, text, env, secret] of WRITTEN) {
    test('a secret that ' + what + ' does not leave written with entities', () => {
      const built = builtOrRefused(() => message(text, { names: Object.keys(env), env, secrets: [secret] }))
      if (built !== null) {
        const shown = built.body.text.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&')
        assert.ok(!shown.includes(secret), 'the secret left, written with entities')
      }
    })
  }
})

describe('buildBody: a secret in a value', () => {
  /** A made-up request token of the runner. */
  const REQUEST_TOKEN = 'runner-request-token-OKAPI-3306-0123456789'
  const secrets = [ADDRESS, CREDENTIAL, REQUEST_TOKEN]
  const SECRET_HELD = 'the message holds a secret of this step (an address with its credential, or a token), which is never sent as text'
  /** Pieces of the secrets that no refusal may repeat. */
  const PIECES = [ADDRESS, CREDENTIAL, REQUEST_TOKEN, 'chat.example.test', 'WH-0007', CREDENTIAL.slice(0, 16), 'OKAPI']

  /**
   * A message with one placeholder, whose variable holds this value, is
   * refused in the one sentence, which repeats nothing of a secret.
   * @param {string} value
   * @param {string} [where]
   */
  function refusedFor(value, where = '') {
    const error = refusal(() => message('PR: ${env:TITLE} done', { names: ['TITLE'], env: { TITLE: value }, secrets }), PIECES)
    assert.equal(error.message, SECRET_HELD, where)
  }

  /** @type {[string, string][]} */
  const held = [
    ["the step's address", ADDRESS],
    ['the secret segment of the address', CREDENTIAL],
    ["the runner's request token", REQUEST_TOKEN],
  ]
  for (const [what, secret] of held) {
    test('a value that holds ' + what + ' is refused', () => {
      refusedFor('see ' + secret + ' here')
      refusedFor(secret)
    })

    test('a value that holds ' + what + ' beyond its 1 000th code point is refused, though the cut would leave nothing of it', () => {
      refusedFor('a'.repeat(1500) + secret + ' tail')
      refusedFor(ASTRAL.repeat(1500) + secret)
    })

    test('a value in which the cut at 1 000 code points would part ' + what + ' is refused, wherever the cut falls in it', () => {
      // The first `keep` characters of the secret are the last that the cut leaves of the value.
      for (const keep of [1, 2, 8, 20, secret.length - 1]) refusedFor('a'.repeat(999 - keep) + secret + ' tail', 'keep ' + keep)
    })
  }

  /** What the cleaning of a value removes. @type {[string, string][]} */
  const removed = [
    ['a bell (U+0007)', ch(0x07)],
    ['a zero-width space (U+200B)', ch(0x200b)],
    ['a right-to-left override (U+202E)', ch(0x202e)],
    ['a byte-order mark (U+FEFF)', ch(0xfeff)],
    ['a private-use character (U+E000)', ch(0xe000)],
    ['a lone surrogate', ch(0xd83d)],
  ]
  for (const [what, gone] of removed) {
    test('a secret with ' + what + ' between its parts is refused: cleaned, the value holds it', () => {
      refusedFor('key ' + CREDENTIAL.slice(0, 32) + gone + CREDENTIAL.slice(32))
    })

    test('a secret with ' + what + ' between its parts is refused beyond the 1 000th code point of the value too', () => {
      refusedFor('a'.repeat(1500) + CREDENTIAL.slice(0, 32) + gone + CREDENTIAL.slice(32))
    })
  }

  test('a secret with a character that the cleaning removes between each two of its own is refused', () => {
    refusedFor('a'.repeat(1500) + Array.from(REQUEST_TOKEN).join(ch(0x200d)))
  })

  /** @type {[string, string, string][]} */
  const changed = [
    ['removes a character of', 'tok' + ch(0x200d) + 'en-7731-ZEBRA', 'ZEBRA'],
    ['writes a blank for a tab of', 'tok\ten-7731-ZEBRA', 'ZEBRA'],
  ]
  for (const [what, secret, piece] of changed) {
    test('a secret is found in a value as it was set, where the cleaning ' + what + ' the secret', () => {
      // Cleaned, the value holds the secret no more; as it was set, it does.
      for (const value of ['x ' + secret + ' y', 'a'.repeat(1500) + secret]) {
        const error = refusal(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: value }, secrets: [secret] }), [secret, piece])
        assert.equal(error.message, SECRET_HELD)
      }
    })
  }

  test('a secret that the escaping of a value would rewrite is refused, beyond the 1 000th code point too', () => {
    const secret = 'tok&en<12345>x'
    for (const value of ['see ' + secret, 'a'.repeat(1500) + secret]) {
      const error = refusal(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: value }, secrets: [secret] }), [secret, 'tok&', '12345'])
      assert.equal(error.message, SECRET_HELD)
    }
  })

  test('a secret of 8 characters in a value is refused, beyond the 1 000th code point too', () => {
    for (const value of ['see abc12345 here', 'a'.repeat(1500) + 'abc12345']) {
      const error = refusal(() => message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: value }, secrets: ['abc12345'] }), ['abc12345'])
      assert.equal(error.message, SECRET_HELD)
    }
  })

  test('what is shorter than 8 characters is no secret in a value either', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: 'see abc1234 here' }, secrets: ['abc1234'] })
    assert.deepEqual(built.body, { text: 'PR: see abc1234 here' })
    assert.deepEqual(built.warnings, [])
  })

  test('with no secret to look for, a long value is inserted and cut as ever', () => {
    const built = message('PR: ${env:TITLE}', { names: ['TITLE'], env: { TITLE: 'a'.repeat(1500) + CREDENTIAL }, secrets: [] })
    assert.deepEqual(built.body, { text: 'PR: ' + 'a'.repeat(999) + cutMark() })
  })

  test('a payload over the size whose value holds a secret beyond the cut is refused, not shortened', () => {
    const source = { text: 'x'.repeat(15400) + ' ${env:TITLE}' }
    const error = refusal(() => payload(source, { names: ['TITLE'], env: { TITLE: 'a'.repeat(1500) + CREDENTIAL }, secrets }), [...PIECES, 'xxxxxxxx'])
    assert.equal(error.message, SECRET_HELD)
  })

  test('a payload that fits only without its value is refused when what stood around the value then reads as a secret', () => {
    // The two halves of the credential stand around the placeholder. With the value between them the body holds
    // no secret and is over the size; without the value it fits, to the byte, and holds the credential whole.
    const fixed = 'x'.repeat(BODY_MAX_BYTES - BARE_BYTES - CREDENTIAL.length - 1)
    const source = { text: fixed + ' ' + CREDENTIAL.slice(0, 32) + '${env:TITLE}' + CREDENTIAL.slice(32) }
    const options = { names: ['TITLE'], env: { TITLE: 'v'.repeat(500) } }
    const sent = payload(source, { ...options, secrets: [] })
    assert.equal(sent.body.text, fixed + ' ' + CREDENTIAL)
    assert.equal(sent.bytes.length, 16384)
    assert.deepEqual(sent.warnings, [{ code: 'values_clipped' }])
    const error = refusal(() => payload(source, { ...options, secrets }), [...PIECES, CREDENTIAL.slice(32), 'xxxxxxxx'])
    assert.equal(error.message, SECRET_HELD)
  })
})

describe('buildBody: in every text field a value that holds a secret beyond its 1 000th code point is refused', () => {
  const secrets = [ADDRESS, CREDENTIAL]
  for (const field of TEXT_FIELDS) {
    test(field.name, () => {
      const options = { names: ['TITLE'], env: { TITLE: 'a'.repeat(1500) + CREDENTIAL }, secrets }
      const error = refusal(() => payload(field.put('Now: ${env:TITLE}'), options), [CREDENTIAL, CREDENTIAL.slice(0, 16)])
      assert.equal(error.message, 'the message holds a secret of this step (an address with its credential, or a token), which is never sent as text')
    })
  }
})

describe('buildBody: a listed variable is read once', () => {
  /**
   * An environment that writes down every look at it.
   * @param {Record<string, string>} values
   * @returns {{ env: Record<string, string | undefined>, looks: string[] }}
   */
  function watched(values) {
    /** @type {string[]} */
    const looks = []
    const env = new Proxy(
      { ...values },
      {
        get(target, key, receiver) {
          looks.push('read ' + String(key))
          return Reflect.get(target, key, receiver)
        },
        has(target, key) {
          looks.push('asked for ' + String(key))
          return Reflect.has(target, key)
        },
        ownKeys(target) {
          looks.push('listed')
          return Reflect.ownKeys(target)
        },
        getOwnPropertyDescriptor(target, key) {
          looks.push('described ' + String(key))
          return Reflect.getOwnPropertyDescriptor(target, key)
        },
      },
    )
    return { env, looks }
  }

  /** A payload that is over the size with its values whole: nine times the long value outside a label, and once in one. */
  const LARGE = {
    text: 'x'.repeat(9000) + ' ${env:TITLE}',
    attachments: [{ title: '${env:TITLE}', text: '${env:TITLE} ${env:TITLE} ${env:TITLE}', fields: [{ title: '${env:SHORT}', value: '${env:TITLE}' }] }],
    blocks: [
      { type: 'section', text: { type: 'mrkdwn', text: '${env:TITLE}' }, fields: [{ type: 'mrkdwn', text: '${env:TITLE}' }] },
      { type: 'context', elements: [{ type: 'mrkdwn', text: '${env:TITLE}' }] },
      { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open ${env:TITLE}' }, action_id: 'open' }] },
    ],
  }

  /**
   * What that payload leaves as, when its long value is a thousand times the
   * digit 1 and its short one is `now`: the nine values cut to one length,
   * the longest at which the body fits, and the label cut to its own.
   * @returns {Record<string, unknown>}
   */
  function largeAsSent() {
    /** @param {string} v */
    const filled = (v) => ({
      text: 'x'.repeat(9000) + ' ' + v,
      attachments: [{ title: v, text: v + ' ' + v + ' ' + v, fields: [{ title: 'now', value: v }] }],
      blocks: [
        { type: 'section', text: { type: 'mrkdwn', text: v }, fields: [{ type: 'mrkdwn', text: v }] },
        { type: 'context', elements: [{ type: 'mrkdwn', text: v }] },
        { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open ' + '1'.repeat(69) + cutMark() }, action_id: 'open' }] },
      ],
    })
    // A value cut at a length is one digit less than that, and the mark: three bytes.
    const fixed = Buffer.byteLength(JSON.stringify(filled('')))
    const length = Math.floor((BODY_MAX_BYTES - fixed) / 9) - 2
    assert.ok(length > 75 && length < VALUE_MAX)
    return filled('1'.repeat(length - 1) + cutMark())
  }

  test('five hundred placeholders of one name in a message read the variable once, and nothing else of the environment', () => {
    const { env, looks } = watched({ TITLE: 'run <7>', OTHER: 'o' })
    const built = message('${env:TITLE} '.repeat(500), { names: ['TITLE', 'OTHER'], env })
    assert.deepEqual(looks, ['read TITLE'])
    assert.equal(built.body.text, 'run &lt;7&gt; '.repeat(500))
    assert.deepEqual(built.warnings, [])
  })

  test('a message that is over the size and clipped reads the variable once', () => {
    const { env, looks } = watched({ TITLE: 'v'.repeat(1000) })
    const built = message('${env:TITLE} '.repeat(40), { names: ['TITLE'], env })
    assert.deepEqual(looks, ['read TITLE'])
    assert.equal(keptOf(built.body.text), ('v'.repeat(1000) + ' ').repeat(16) + 'v'.repeat(ROOM - 16 * 1001))
    assert.deepEqual(built.warnings, [{ code: 'message_clipped' }])
  })

  test('two names in one message are each read once', () => {
    const { env, looks } = watched({ A: 'one', B: 'two' })
    const built = message('${env:A} ${env:B} '.repeat(100), { names: ['A', 'B'], env })
    assert.deepEqual([...looks].sort(), ['read A', 'read B'])
    assert.equal(built.body.text, 'one two '.repeat(100))
  })

  test('a payload that is over the size, and built again and again until it fits, reads each variable once', () => {
    const { env, looks } = watched({ TITLE: '1'.repeat(1000), SHORT: 'now', OTHER: 'o' })
    const built = payload(LARGE, { names: ['TITLE', 'SHORT', 'OTHER'], env })
    assert.deepEqual([...looks].sort(), ['read SHORT', 'read TITLE'])
    assert.deepEqual(built.body, largeAsSent())
    assert.ok(built.bytes.length <= 16384)
    assert.deepEqual(codesOf(built.warnings), ['label_clipped', 'values_clipped'])
  })

  test('a variable that would answer differently each time it is read stands as one text at every placeholder', () => {
    let reads = 0
    /** @type {Record<string, string | undefined>} */
    const env = {}
    Object.defineProperty(env, 'TITLE', {
      enumerable: true,
      get() {
        reads += 1
        return 'answer ' + reads
      },
    })
    const built = message('${env:TITLE} | ${env:TITLE} | ${env:TITLE}', { names: ['TITLE'], env })
    assert.equal(reads, 1)
    assert.equal(built.body.text, 'answer 1 | answer 1 | answer 1')
  })

  test('in a payload that is built again and again, every field holds what the one read gave, cut alike', () => {
    let reads = 0
    /** @type {Record<string, string | undefined>} */
    const env = { SHORT: 'now' }
    Object.defineProperty(env, 'TITLE', {
      enumerable: true,
      get() {
        reads += 1
        return String(reads).repeat(1000)
      },
    })
    const built = payload(LARGE, { names: ['TITLE', 'SHORT'], env })
    assert.equal(reads, 1)
    assert.deepEqual(built.body, largeAsSent())
  })

  test('a variable that is set to nothing, and one that is not set, are read once as well, however often they are named', () => {
    const { env, looks } = watched({ EMPTY: '', OTHER: 'o' })
    const built = message('[${env:EMPTY}|${env:UNSET}] '.repeat(50), { names: ['EMPTY', 'UNSET', 'OTHER'], env })
    assert.deepEqual([...looks].sort(), ['read EMPTY', 'read UNSET'])
    assert.equal(built.body.text, '[|] '.repeat(50))
    assert.deepEqual(built.warnings, [])
  })

  test('a payload that is built again and again reads a variable that is not set once', () => {
    // The short value of that payload is not set: its field is empty, and the long value is cut as before.
    const { env, looks } = watched({ TITLE: '1'.repeat(1000) })
    const built = payload(LARGE, { names: ['TITLE', 'SHORT'], env })
    assert.deepEqual([...looks].sort(), ['read SHORT', 'read TITLE'])
    assert.equal(built.body.attachments[0].fields[0].title, '')
    assert.ok(built.bytes.length <= 16384)
    assert.deepEqual(codesOf(built.warnings), ['label_clipped', 'values_clipped'])
  })

  test('a listed variable that no placeholder names is not read', () => {
    const inMessage = watched({ TITLE, OTHER: 'o' })
    assert.deepEqual(message('plain words', { names: ['TITLE', 'OTHER'], env: inMessage.env }).body, { text: 'plain words' })
    assert.deepEqual(inMessage.looks, [])

    const inPayload = watched({ TITLE, OTHER: 'o' })
    assert.deepEqual(payload(SAMPLE, { names: ['TITLE', 'OTHER'], env: inPayload.env }).body, SAMPLE)
    assert.deepEqual(inPayload.looks, [])
  })
})

// ---------------------------------------------------------------------------
// Texts made by rule
// ---------------------------------------------------------------------------

describe('buildBody: messages made by rule', () => {
  const next = numbers(3306)
  const texts = Array.from({ length: 1500 }, () => textOf(next, TOKEN_PIECES, 14))

  test('with `none`, no body holds a mention token for either reading', () => {
    for (const text of texts) assert.deepEqual(liveMentions(message(text).body.text), [], JSON.stringify(text))
  })

  test('with `users`, no body holds a whole-channel token for either reading', () => {
    for (const text of texts) {
      const left = liveMentions(message(text, { mentions: 'users' }).body.text).filter((found) => found.kind === 'everyone')
      assert.deepEqual(left, [], JSON.stringify(text))
    }
  })

  test('with `all`, the text is sent as written', () => {
    for (const text of texts) assert.equal(message(text, { mentions: 'all' }).body.text, text)
  })

  test('every body starts with `{`, holds no raw `&` and reads back as one object with one key', () => {
    for (const text of texts) {
      const built = message(text)
      assert.equal(built.bytes[0], 0x7b)
      assert.ok(!built.bytes.includes(0x26))
      assert.deepEqual(Object.keys(built.body), ['text'])
    }
  })

  test('the warning is given exactly when the text was changed', () => {
    for (const text of texts) {
      const built = message(text)
      assert.equal(built.warnings.length > 0, built.body.text !== text, JSON.stringify(text))
    }
  })
})

describe('buildBody: values made by rule', () => {
  const next = numbers(42)
  const values = [
    ...Array.from({ length: 1200 }, () => textOf(next, HOSTILE_PIECES, 10)),
    ...Array.from({ length: 40 }, () => textOf(next, HOSTILE_PIECES, 10).repeat(60)),
  ]
  const names = ['TITLE', 'AUTHOR']

  test('escapeValue writes what the rule says, step by step', () => {
    for (const value of values) assert.equal(escapeValue(value), safeValue(value), JSON.stringify(value))
  })

  test('an escaped value holds no `<`, `>`, backtick, line end or control character, and no `&` but that of an entity', () => {
    for (const value of values) {
      const out = escapeValue(value)
      assert.doesNotMatch(out, /[<>`]/, JSON.stringify(value))
      assert.doesNotMatch(out, /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]/u, JSON.stringify(value))
      assert.equal(out.replaceAll('&amp;', '').replaceAll('&lt;', '').replaceAll('&gt;', '').includes('&'), false, JSON.stringify(value))
    }
  })

  test('in a message, each value stands where its placeholder stood and nothing else changes', () => {
    for (let i = 0; i + 1 < values.length; i += 2) {
      const title = values[i] ?? ''
      const author = values[i + 1] ?? ''
      const built = message('PR: ${env:TITLE} by `${env:AUTHOR}`', { names, env: { TITLE: title, AUTHOR: author }, channel: 'CH-000012' })
      const safeAuthor = safeValue(author)
      assert.deepEqual(
        built.body,
        { text: 'PR: ' + safeValue(title) + ' by `' + (safeAuthor === '' ? ' ' : safeAuthor) + '`', channel: 'CH-000012' },
        JSON.stringify([title, author]),
      )
    }
  })

  test('in a message, no value makes a token, a code span or a line of its own', () => {
    for (let i = 0; i + 1 < values.length; i += 2) {
      const built = message('PR: ${env:TITLE} by `${env:AUTHOR}`', { names, env: { TITLE: values[i], AUTHOR: values[i + 1] }, mentions: 'all' })
      const text = built.body.text
      assert.deepEqual(tokensOf(text), [])
      assert.equal(count(text, '`'), 2)
      assert.doesNotMatch(text, /[\n\r]/)
      assert.deepEqual(built.warnings, [])
    }
  })

  test('beside the tokens of a template, no value adds one or changes one', () => {
    const template = 'ping <@UA0000042> for <https://example.test/pull/7|#7> ${env:TITLE} `${env:AUTHOR}` <!here>'
    for (let i = 0; i + 1 < values.length; i += 2) {
      const text = message(template, { names, env: { TITLE: values[i], AUTHOR: values[i + 1] }, mentions: 'all' }).body.text
      const tokens = tokensOf(text).map((token) => text.slice(token.start, token.end + 1))
      assert.deepEqual(tokens, ['<@UA0000042>', '<https://example.test/pull/7|#7>', '<!here>'], JSON.stringify([values[i], values[i + 1]]))
      assert.deepEqual(tokensOf(maskCode(text)).length, 3)
    }
  })

  test('in a payload, no value adds a key, changes an address or names the conversation', () => {
    for (let i = 0; i + 1 < values.length; i += 2) {
      const built = payload(
        {
          text: 'PR: ${env:TITLE}',
          attachments: [{ title: '${env:TITLE}', title_link: 'https://example.test/pull/7', footer: 'by ${env:AUTHOR}' }],
          blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '*${env:TITLE}*' } }],
        },
        { names, env: { TITLE: values[i], AUTHOR: values[i + 1] }, channel: 'CH-000012', thread: 'MSG-000312' },
      )
      const title = safeValue(values[i] ?? '')
      assert.deepEqual(
        built.body,
        {
          text: 'PR: ' + title,
          attachments: [{ title, title_link: 'https://example.test/pull/7', footer: 'by ' + safeValue(values[i + 1] ?? '') }],
          blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '*' + title + '*' } }],
          channel: 'CH-000012',
          thread_ts: 'MSG-000312',
        },
        JSON.stringify([values[i], values[i + 1]]),
      )
      assert.equal(built.bytes[0], 0x7b)
      assert.ok(!built.bytes.includes(0x26))
    }
  })
})

describe('buildBody: templates made by rule', () => {
  const SLOT = '${env:TITLE}'
  const pieces = ['<', '>', '`', FENCE, ' ', ' ', '\n', '\t', 'a', '|', 'http://', 'HTTPS://x', 'ht', 'tp://', SLOT, SLOT, '<https://example.test/a|b>', '`c`', '<@UA0000042>']
  const next = numbers(99)
  const templates = Array.from({ length: 12000 }, () => textOf(next, pieces, 14)).filter((template) => template.includes(SLOT))

  /**
   * Where the placeholders of a template stand, by the rule: in a token of
   * the text as it stands, in a token of the text with code taken out, or in
   * a word with an address, a `<` or a `>`.
   * @param {string} template
   * @returns {{ refusedForSure: boolean, mayStand: boolean }} `refusedForSure`: a placeholder that is no code itself stands in one of them. `mayStand`: none stands in any.
   */
  function standing(template) {
    /** @param {string} seen */
    const tokens = (seen) => Array.from(seen.matchAll(/<[^>]*>/g), (match) => ({ start: match.index, end: match.index + match[0].length - 1 }))
    const plain = tokens(template)
    const seen = withoutCode(template)
    const coded = tokens(seen)
    let refusedForSure = false
    let mayStand = true
    let from = 0
    for (;;) {
      const at = template.indexOf(SLOT, from)
      if (at === -1) break
      from = at + SLOT.length
      /** @param {{ start: number, end: number }} token */
      const around = (token) => token.start < at && at < token.end
      if (plain.some(around)) refusedForSure = true
      if (coded.some(around)) {
        mayStand = false
        if (seen[at] !== HELD) refusedForSure = true
      }
      let first = at
      while (first > 0 && !/\s/.test(template[first - 1] ?? '')) first -= 1
      let last = at + SLOT.length
      while (last < template.length && !/\s/.test(template[last] ?? '')) last += 1
      const word = template.slice(first, last).split(SLOT).join('')
      if (/https?:\/\//i.test(word) || /[<>]/.test(word)) refusedForSure = true
    }
    return { refusedForSure, mayStand: mayStand && !refusedForSure }
  }

  /** @param {string} template */
  const expanded = (template) => builtOrRefused(() => message(template, { names: ['TITLE'], env: { TITLE: 'V' }, mentions: 'all' }))

  test('the templates are of both kinds', () => {
    assert.ok(templates.filter((template) => standing(template).refusedForSure).length > 1000)
    assert.ok(templates.filter((template) => standing(template).mayStand).length > 1000)
  })

  test('a placeholder in a token, or in a word with an address, a `<` or a `>`, is refused', () => {
    for (const template of templates) {
      if (standing(template).refusedForSure) assert.equal(expanded(template), null, JSON.stringify(template))
    }
  })

  test('a placeholder that stands in neither is replaced, and the text around it is left as it is', () => {
    for (const template of templates) {
      if (!standing(template).mayStand) continue
      const built = expanded(template)
      assert.notEqual(built, null, JSON.stringify(template))
      assert.equal(built?.body.text, template.split(SLOT).join('V'), JSON.stringify(template))
    }
  })

  for (const mode of /** @type {const} */ (['none', 'users', 'all'])) {
    test('with `' + mode + '`, a value that is inserted stands in no token of the text that leaves', () => {
      let taken = 0
      for (const template of templates) {
        const built = builtOrRefused(() => message(template, { names: ['TITLE'], env: { TITLE: 'VALUE7731' }, mentions: mode }))
        if (built === null) continue
        taken += 1
        const text = built.body.text
        assert.equal(count(text, 'VALUE7731'), count(template, SLOT), JSON.stringify(template))
        for (const token of tokensSeen(text)) {
          assert.ok(!text.slice(token.start, token.end + 1).includes('VALUE7731'), JSON.stringify(template) + ' left as ' + JSON.stringify(text))
        }
        if (mode !== 'all') {
          assert.deepEqual(liveMentions(text).filter((found) => mode === 'none' || found.kind === 'everyone'), [], JSON.stringify(template))
        }
      }
      assert.ok(taken > 1000, 'only ' + taken + ' templates were taken')
    })
  }
})

describe('buildBody: payloads made by rule', () => {
  const keys = [
    'text', 'attachments', 'blocks', 'username', 'icon_url', 'icon_emoji', 'channel', 'thread_ts', 'type', 'fields', 'elements', 'title', 'value',
    'alt_text', 'accessory', 'confirm', 'url', 'other', '__proto__', 'constructor', 'toString', 'pretext', 'footer', 'short', 'image_url', 'style', 'action_id',
  ]
  const leaves = [
    'plain', '', 'section', 'header', 'context', 'image', 'actions', 'button', 'mrkdwn', 'plain_text', 'rich_text', 'divider', '${env:TITLE}',
    'a ${env:TITLE} b', '${env:OTHER}', '<!channel>', '<@UA0000042|x>', '`<` <!here>', '<https://example.test/a|b>', 'a & b',
    'https://example.test/${env:TITLE}', '<a ${env:TITLE}>', '`${env:TITLE}`', ch(0xd83d),
  ]
  const top = ['text', 'attachments', 'blocks', 'username', 'icon_url', 'icon_emoji', 'channel', 'thread_ts', 'other']

  /**
   * @param {() => number} next
   * @param {number} depth
   * @returns {unknown}
   */
  function valueOf(next, depth) {
    const roll = next()
    if (depth > 5 || roll < 0.35) return leaves[Math.floor(next() * leaves.length)]
    if (roll < 0.42) return Math.floor(next() * 100)
    if (roll < 0.47) return next() < 0.5
    if (roll < 0.5) return null
    if (roll < 0.72) return Array.from({ length: Math.floor(next() * 4) }, () => valueOf(next, depth + 1))
    /** @type {Record<string, unknown>} */
    const out = {}
    for (let left = Math.floor(next() * 5); left > 0; left -= 1) {
      const key = keys[Math.floor(next() * keys.length)] ?? 'other'
      Object.defineProperty(out, key, { value: valueOf(next, depth + 1), enumerable: true, writable: true, configurable: true })
    }
    return out
  }

  const next = numbers(7)
  const sources = Array.from({ length: 6000 }, () => {
    /** @type {Record<string, unknown>} */
    const source = {}
    for (let left = 1 + Math.floor(next() * 4); left > 0; left -= 1) source[top[Math.floor(next() * top.length)] ?? 'other'] = valueOf(next, 0)
    return JSON.stringify(source)
  })
  const options = { channel: 'CH-000012', names: ['TITLE'], env: { TITLE: 'x<y>&`z`' } }

  test('whatever a payload holds, it is taken or refused, and a body that is built keeps every rule', () => {
    let taken = 0
    let refused = 0
    for (const json of sources) {
      const built = builtOrRefused(() => payload(json, options))
      if (built === null) {
        refused += 1
        continue
      }
      taken += 1
      assert.equal(built.bytes[0], 0x7b, json)
      assert.ok(!built.bytes.includes(0x26), json)
      assert.ok(built.bytes.length <= 16384, json)
      assert.deepEqual(
        Object.keys(built.body).filter((key) => !['text', 'attachments', 'blocks', 'username', 'icon_url', 'icon_emoji', 'channel'].includes(key)),
        [],
        json,
      )
      assert.equal(built.body.channel, 'CH-000012', json)
      assert.deepEqual(stringsOf(built.body).flatMap(liveMentions), [], json)
      assert.ok(!built.raw.includes('${env:'), json)
      assert.ok(!built.raw.includes('x<y>'), json)
      for (const text of stringsOf(built.body, { keys: true })) assert.ok(text.isWellFormed(), json)
    }
    assert.ok(taken > 500 && refused > 500)
  })

  test('no refusal of a payload repeats a word of it', () => {
    for (const json of sources) {
      try {
        payload(json, options)
      } catch (error) {
        assert.ok(error instanceof InputError)
        for (const word of ['UA0000042', 'example.test', 'TITLE', 'OTHER', 'CH-000012', 'x<y>']) assert.ok(!error.message.includes(word), json)
      }
    }
  })
})

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

describe('buildBody: time', () => {
  const options = { names: ['TITLE'], env: { TITLE: 'v' } }

  /**
   * The shortest of a few runs, in milliseconds.
   * @param {string} text
   * @param {number} runs
   * @param {Options} [given]
   * @returns {number}
   */
  function timeOf(text, runs, given = options) {
    let best = Infinity
    for (let run = 0; run < runs; run += 1) {
      const start = performance.now()
      message(text, given)
      best = Math.min(best, performance.now() - start)
    }
    return best
  }

  test('two and a half thousand placeholders in one word are expanded in about the time they take in words of their own', () => {
    const apart = '${env:TITLE} '.repeat(2500)
    const joined = '${env:TITLE}'.repeat(2500)
    timeOf('${env:TITLE} warm up', 1)
    const base = timeOf(apart, 3)
    const one = timeOf(joined, 2)
    assert.ok(one <= 50 * Math.max(base, 1), 'one word of 2 500 placeholders took ' + Math.round(one) + ' ms; in words of their own they took ' + base.toFixed(1) + ' ms')
  })

  test('eight thousand beginnings of placeholders that are never closed are read in about the time of as many whole ones', () => {
    const closed = '${env:TITLE} '.repeat(8000)
    const open = '${env:'.repeat(8000)
    timeOf('${env:TITLE} warm up', 1)
    const base = timeOf(closed, 3)
    const one = timeOf(open, 2)
    assert.ok(one <= 50 * Math.max(base, 1), '8 000 beginnings took ' + Math.round(one) + ' ms; 8 000 whole placeholders took ' + base.toFixed(1) + ' ms')
  })

  test('four hundred placeholders of one name whose value is long are expanded in about the time of one', () => {
    // A value of 120 000 characters of which the cleaning leaves two: the work is in the value, and it is done once.
    const long = { names: ['TITLE'], env: { TITLE: 'ok' + ch(0x200d).repeat(120000) } }
    const many = '${env:TITLE} '.repeat(400)
    assert.equal(message(many, long).body.text, 'ok '.repeat(400))
    timeOf('${env:TITLE} warm up', 1, long)
    const base = timeOf('${env:TITLE}', 3, long)
    const all = timeOf(many, 2, long)
    assert.ok(all <= 50 * Math.max(base, 1), '400 placeholders took ' + Math.round(all) + ' ms; one took ' + base.toFixed(1) + ' ms')
  })
})
