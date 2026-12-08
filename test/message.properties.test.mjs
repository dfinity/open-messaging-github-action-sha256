// Properties of src/message.mjs, held over generated inputs.
//
// - Each property runs over inputs drawn from a small seeded generator, so a
//   run repeats. PROPERTIES_SEED picks another seed; PROPERTIES_CASES scales
//   the number of cases, in percent (a run of fewer than all of them is not
//   held to how its inputs were spread).
// - A property that fails prints the seed, what is wrong, and the input after
//   it was shrunk by dropping characters while it still failed.
// - The two readers of mention tokens are written here from the rules alone
//   and share no code with src/message.mjs.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { inspect, isDeepStrictEqual } from 'node:util'

import { InputError } from '../src/inputs.mjs'
import { buildBody, CLIP_NOTE, escapeValue } from '../src/message.mjs'

// ---------------------------------------------------------------------------
// The figures the rules give.

/** The largest body, in bytes. */
const CAP = 16_384
/** The longest an inserted value may be, in code points. */
const VALUE_POINTS = 1000
/** The longest a button's label that holds a value, in code points. */
const LABEL_POINTS = 75
/** The keys of a payload that carry content. */
const CONTENT_KEYS = ['text', 'attachments', 'blocks', 'username', 'icon_url', 'icon_emoji']
/** The entities a text field is read with. */
const ENTITIES = ['&amp;', '&lt;', '&gt;']
/** @typedef {'none' | 'users' | 'all'} Mode What `allow-mentions` says. */
/** @type {Mode[]} */
const MODES = ['none', 'users', 'all']

// ---------------------------------------------------------------------------
// Characters. None is written as an escape of its code: each is made here.

const BT = '`'
const FENCE = BT + BT + BT
const LF = '\n'
const CR = '\r'
const TAB = '\t'
const BACKSLASH = '\\'
/** @param {number} code */
const chr = (code) => String.fromCodePoint(code)
const HIGH = String.fromCharCode(0xd83d) // half a pair, alone
const LOW = String.fromCharCode(0xde00) // the other half, alone
const E_ACUTE = chr(0xe9)
const FACE = chr(0x1f600)
const NBSP = chr(0xa0)
const NUL = chr(0)
const ESC = chr(0x1b)
const DEL = chr(0x7f)
const VT = chr(0x0b)
const FF = chr(0x0c)
const NEL = chr(0x85)
const LINE_SEP = chr(0x2028)
const PARA_SEP = chr(0x2029)
const ZERO_WIDTH = chr(0x200b)
const JOINER = chr(0x200d)
const OVERRIDE = chr(0x202e)
const BOM = chr(0xfeff)
const PRIVATE = chr(0xe000)
const PRIVATE_15 = chr(0xf0000)
const TAG = chr(0xe0001)
/** Stands for a code span where a reader has taken code out. */
const STAND_IN = chr(0xfffc)
/** Stands for a placeholder where a template is judged by position. */
const SLOT = chr(0xffff)

// ---------------------------------------------------------------------------
// The generator.

const BASE_SEED = wholeNumber(process.env['PROPERTIES_SEED'], 20261207)
const SCALE = wholeNumber(process.env['PROPERTIES_CASES'], 100)

/**
 * @param {string | undefined} text
 * @param {number} fallback
 * @returns {number}
 */
function wholeNumber(text, fallback) {
  return typeof text === 'string' && /^[0-9]{1,9}$/.test(text) ? Number(text) : fallback
}

/**
 * A number for a name, so that every property draws its own inputs.
 * @param {string} text
 * @returns {number}
 */
function hashOf(text) {
  let hash = 0x811c9dc5
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return hash >>> 0
}

/**
 * A small seeded generator (mulberry32).
 * @param {number} seed
 */
function randomFrom(seed) {
  let state = seed >>> 0
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  return {
    /** @param {number} n @returns {number} A whole number from 0 to n - 1. */
    int: (n) => Math.floor(next() * n),
    /** @param {number} low @param {number} high @returns {number} A whole number from low to high. */
    range: (low, high) => low + Math.floor(next() * (high - low + 1)),
    /** @param {number} p @returns {boolean} */
    chance: (p) => next() < p,
    /** @template T @param {T[]} list @returns {T} */
    pick: (list) => /** @type {any} */ (list[Math.floor(next() * list.length)]),
  }
}

/** @typedef {ReturnType<typeof randomFrom>} Rand */

/**
 * A list to pick from, each text as often as its weight says.
 * @param {[number, string][]} pairs
 * @returns {string[]}
 */
function table(pairs) {
  const out = []
  for (const [weight, atom] of pairs) for (let i = 0; i < weight; i += 1) out.push(atom)
  return out
}

const PERSON = '<@U0AAA111>'
const LINK = '<https://x.test/p|label>'

/**
 * What every text is made of: rich in what a reader of tokens and of code
 * looks at, and in the shapes on which two such readers part ways (an angle
 * bracket or a token inside code, a pair of code fences).
 * @type {[number, string][]}
 */
const COMMON = [
  [9, '<'], [8, '>'], [4, '|'], [5, '@'], [4, '!'], [8, BT], [10, ' '], [4, LF], [3, '&'],
  [2, BT + '<' + BT], [2, BT + '>' + BT], [1, BT + PERSON + ' b' + BT], [2, FENCE + FENCE], [1, FENCE + '>' + FENCE],
  [2, 'channel'], [2, 'here'], [2, 'everyone'], [1, 'subteam^S1'], [1, 'group'], [1, 'HERE'],
  [2, 'http://'], [2, 'https://'], [2, 'x.test/p'],
  [2, '&lt;'], [2, '&gt;'], [2, '&amp;'],
  [3, PERSON], [1, '<@U0AAA111|ann>'], [2, '<!here>'], [2, '<!channel>'], [1, '<!everyone>'], [1, '<!here|x>'],
  [1, '<!subteam^S1|team>'], [1, '<@@UA1>'], [1, '< @UA2 >'], [1, '<!HERE>'], [2, LINK], [1, '<#C0001|general>'],
  [6, 'a'], [3, 'b'], [2, 'U'], [1, 'M'], [2, '7'], [3, 'word'], [1, 'Z'],
  [1, '*'], [1, '_'], [1, '~'], [1, ':'], [1, '/'], [1, '#'], [1, '"'], [1, BACKSLASH], [1, "'"], [1, CR], [1, TAB],
  [1, '$'], [1, '{'], [1, '}'],
  [1, E_ACUTE], [1, FACE], [1, ZERO_WIDTH], [1, NBSP], [1, LINE_SEP],
]
/** Any text, code fences and halves of pairs included. */
const RICH = table([...COMMON, [3, FENCE], [1, HIGH], [1, LOW]])
/** The same with a placeholder now and then. */
const RICH_SLOTS = table([...COMMON, [3, FENCE], [1, HIGH], [1, LOW], [3, '${env:A}']])
/** A template's own characters: well-formed, and no placeholder. */
const TEMPLATE = table([...COMMON, [3, FENCE]])
/** A value: all of the above, and what a value may try besides. */
const VALUE = table([
  ...COMMON, [3, FENCE], [2, HIGH], [2, LOW],
  [3, '${env:B}'], [1, '${env:A}'], [1, '${env:'],
  [2, NUL], [1, chr(1)], [1, ESC], [1, DEL], [1, NEL], [1, VT], [1, FF], [1, PARA_SEP], [1, CR + LF],
  [1, OVERRIDE], [2, JOINER], [1, BOM], [1, PRIVATE], [1, PRIVATE_15], [1, TAG],
  [1, '","'], [1, '"}'], [1, BACKSLASH + '"'], [1, '='],
])
/** Text that costs many bytes for each character. */
const HEAVY = table([
  ...COMMON, [3, FENCE], [1, HIGH], [1, LOW],
  [6, '&'], [3, '"'], [3, BACKSLASH], [2, NUL], [3, FACE], [3, E_ACUTE], [2, '&amp;'],
])
/** A template's own words, where most templates are to be accepted. */
const MILD = table([
  [6, 'a'], [4, ' '], [3, 'word'], [2, BT], [1, '*'], [1, '&amp;'], [1, ':'], [1, '.'], [1, LF],
  [1, PERSON], [1, LINK], [1, '&'], [1, '"'], [1, BACKSLASH],
])

/**
 * A text of some atoms.
 * @param {Rand} rand
 * @param {string[]} atoms
 * @param {number} min
 * @param {number} max
 * @returns {string}
 */
function textOf(rand, atoms, min, max) {
  let out = ''
  for (let n = rand.range(min, max); n > 0; n -= 1) out += rand.pick(atoms)
  return out
}

/**
 * A text of about so many characters.
 * @param {Rand} rand
 * @param {string[]} atoms
 * @param {number} chars
 * @returns {string}
 */
function longText(rand, atoms, chars) {
  let out = ''
  if (rand.chance(0.5)) {
    while (out.length < chars) out += rand.pick(atoms)
  } else {
    const chunk = textOf(rand, atoms, 8, 40)
    while (out.length < chars) out += rand.chance(0.9) ? chunk : rand.pick(atoms)
  }
  return out
}

/**
 * The same text with no run of three backticks left in it: it is one part
 * for a reader that splits on code fences.
 * @param {string} text
 * @returns {string}
 */
function onePart(text) {
  let out = text
  while (out.includes(FENCE)) out = out.replace(FENCE, BT + ' ' + BT)
  return out
}

/**
 * Twelve capital letters, to know a generated input by.
 * @param {Rand} rand
 * @returns {string}
 */
function marker(rand) {
  let out = ''
  for (let i = 0; i < 12; i += 1) out += String.fromCharCode(65 + rand.int(26))
  return out
}

// ---------------------------------------------------------------------------
// Holding a property, shrinking an input that fails it, and showing it.

/**
 * @template T
 * @typedef {object} Property
 * @property {number} cases
 * @property {(rand: Rand, n: number) => T} generate
 * @property {(input: T) => string | null} check Null, or what is wrong.
 * @property {(input: T) => Iterable<T>} [smaller] Smaller inputs to try when one fails.
 * @property {number} [budget] How many smaller inputs are tried at most.
 */

/**
 * Hold a property over generated inputs.
 * @template T
 * @param {string} name
 * @param {Property<T>} property
 * @returns {number} How many inputs were tried.
 */
function forAll(name, property) {
  const rand = randomFrom((BASE_SEED ^ hashOf(name)) >>> 0)
  const total = Math.max(1, Math.round((property.cases * SCALE) / 100))
  for (let n = 0; n < total; n += 1) {
    const input = property.generate(rand, n)
    const problem = verdict(property.check, input)
    if (problem === null) continue
    const least = shrunk(input, (candidate) => verdict(property.check, candidate) !== null, property.smaller, property.budget ?? 3000)
    const said = verdict(property.check, least) ?? problem
    assert.fail(
      [
        name,
        '  seed ' + BASE_SEED + ' (PROPERTIES_SEED sets another), case ' + n,
        '  what is wrong: ' + said,
        '  the input, shrunk: ' + shown(least),
        ...(said === problem ? [] : ['  what was wrong before it was shrunk: ' + problem]),
        '  the input, as generated: ' + shown(input),
      ].join('\n'),
    )
  }
  return total
}

/**
 * Hold a run to its spread: enough of the generated inputs reached what the
 * property is about. Only a run of the full number of cases is held to it.
 * @param {boolean} reached
 * @param {string} message
 */
function spread(reached, message) {
  if (SCALE >= 100) assert.ok(reached, message)
}

/**
 * What a check says of an input. A check that throws has failed.
 * @template T
 * @param {(input: T) => string | null} check
 * @param {T} input
 * @returns {string | null}
 */
function verdict(check, input) {
  try {
    return check(input)
  } catch (error) {
    return 'it threw ' + (error instanceof Error ? error.name + ': ' + error.message : String(error))
  }
}

/**
 * The smallest input found that still fails.
 * @template T
 * @param {T} input
 * @param {(candidate: T) => boolean} fails
 * @param {((input: T) => Iterable<T>) | undefined} smaller
 * @param {number} budget
 * @returns {T}
 */
function shrunk(input, fails, smaller, budget) {
  if (smaller === undefined) return input
  let least = input
  let spent = 0
  for (let again = true; again && spent < budget; ) {
    again = false
    for (const candidate of smaller(least)) {
      spent += 1
      if (fails(candidate)) {
        least = candidate
        again = true
        break
      }
      if (spent >= budget) break
    }
  }
  return least
}

/**
 * A text with characters dropped: the whole, then halves, then smaller runs, down to one.
 * @param {string} text
 * @returns {Generator<string>}
 */
function* smallerText(text) {
  const points = Array.from(text)
  for (let size = points.length; size >= 1; size = size >> 1) {
    for (let at = 0; at + size <= points.length; at += size) {
      yield points.slice(0, at).concat(points.slice(at + size)).join('')
    }
  }
}

/**
 * A text of the same length with runs of it made plain letters. It keeps a
 * long text as long as it was, which dropping cannot.
 * @param {string} text
 * @returns {Generator<string>}
 */
function* plainerText(text) {
  const points = Array.from(text)
  for (let size = points.length >> 1; size >= 1; size = size >> 1) {
    for (let at = 0; at + size <= points.length; at += size) {
      if (points.slice(at, at + size).every((point) => point === 'a')) continue
      yield points.slice(0, at).concat(Array(size).fill('a'), points.slice(at + size)).join('')
    }
  }
}

/**
 * A value of a payload made smaller: an item or a key dropped, or a text shortened.
 * @param {unknown} value
 * @returns {Generator<any>}
 */
function* smallerValue(value) {
  if (typeof value === 'string') {
    yield* smallerText(value)
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) yield value.slice(0, i).concat(value.slice(i + 1))
    for (let i = 0; i < value.length; i += 1) {
      for (const item of smallerValue(value[i])) yield value.slice(0, i).concat([item], value.slice(i + 1))
    }
  } else if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value)
    for (let i = 0; i < entries.length; i += 1) yield Object.fromEntries(entries.slice(0, i).concat(entries.slice(i + 1)))
    for (let i = 0; i < entries.length; i += 1) {
      const [key, item] = /** @type {[string, unknown]} */ (entries[i])
      for (const less of smallerValue(item)) yield Object.fromEntries(entries.slice(0, i).concat([[key, less]], entries.slice(i + 1)))
    }
  }
}

/**
 * Smaller inputs, made by shrinking some of an input's parts.
 * @param {Record<string, (part: any) => Iterable<any>>} parts
 * @returns {(input: any) => Generator<any>}
 */
function smallerBy(parts) {
  return function* (input) {
    for (const [key, how] of Object.entries(parts)) {
      for (const less of how(input[key])) yield { ...input, [key]: less }
    }
  }
}

/**
 * A text as an ASCII literal.
 * @param {string} text
 * @returns {string}
 */
function quoted(text) {
  return JSON.stringify(text).replace(/[^ -~]/g, (unit) => BACKSLASH + 'u' + unit.charCodeAt(0).toString(16).padStart(4, '0'))
}

/**
 * A text as ASCII; a long run of one character is counted, not written out.
 * @param {string} text
 * @returns {string}
 */
function showText(text) {
  const points = Array.from(text)
  const pieces = []
  let plain = ''
  for (let i = 0; i < points.length; ) {
    let j = i
    while (j < points.length && points[j] === points[i]) j += 1
    if (j - i >= 24) {
      if (plain !== '') pieces.push(quoted(plain))
      plain = ''
      pieces.push(quoted(points[i] ?? '') + '.repeat(' + (j - i) + ')')
    } else {
      plain += points.slice(i, j).join('')
    }
    i = j
  }
  if (plain !== '' || pieces.length === 0) pieces.push(quoted(plain))
  return pieces.join(' + ')
}

/**
 * Any generated input as ASCII.
 * @param {unknown} value
 * @returns {string}
 */
function show(value) {
  if (typeof value === 'string') return showText(value)
  if (typeof value === 'function') return '(a function)'
  if (Array.isArray(value)) return '[' + value.map(show).join(', ') + ']'
  if (value !== null && typeof value === 'object') {
    return '{' + Object.entries(value).map(([key, item]) => quoted(key) + ': ' + show(item)).join(', ') + '}'
  }
  return String(value)
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function shown(value) {
  const text = show(value)
  return text.length <= 4000 ? text : text.slice(0, 4000) + ' ... (' + text.length + ' characters in all)'
}

// ---------------------------------------------------------------------------
// The two readers, from the rules alone.

/**
 * @typedef {object} Token
 * @property {number} start Where its `<` stands in the text.
 * @property {number} end Where its `>` stands.
 * @property {string} inner What the reader sees between the two.
 */

/** @typedef {Token & { kind: 'person' | 'channel' }} Mention */

const WHOLE_CHANNEL = ['!channel', '!here', '!everyone']

/**
 * What stands before a token's first `|`.
 * @param {string} inner
 * @returns {string}
 */
function headOf(inner) {
  const bar = inner.indexOf('|')
  return bar === -1 ? inner : inner.slice(0, bar)
}

/**
 * The tokens of a text as it stands: a `<` opens one, and every character up
 * to the next `>` belongs to it, a further `<` included. A `<` with no `>`
 * behind it is a character.
 * @param {string} text
 * @returns {Token[]}
 */
function tokensAsItStands(text) {
  const tokens = []
  let at = 0
  while (at < text.length) {
    if (text[at] !== '<') {
      at += 1
      continue
    }
    let close = at + 1
    while (close < text.length && text[close] !== '>') close += 1
    if (close === text.length) break
    tokens.push({ start: at, end: close, inner: text.slice(at + 1, close) })
    at = close + 1
  }
  return tokens
}

/**
 * The first reader. It knows no code and reads no entities. A head that
 * starts with `@`, with more after its leading `@`s, names a person; a head
 * that is exactly one of three words names the whole channel.
 * @param {string} text
 * @returns {Mention[]}
 */
function mentionsAsItStands(text) {
  /** @type {Mention[]} */
  const found = []
  for (const token of tokensAsItStands(text)) {
    const head = headOf(token.inner)
    let ats = 0
    while (head[ats] === '@') ats += 1
    if (ats > 0 && ats < head.length) found.push({ ...token, kind: 'person' })
    else if (WHOLE_CHANNEL.includes(head)) found.push({ ...token, kind: 'channel' })
  }
  return found
}

/**
 * The parts of a text split on three backticks. Those with an odd index are code.
 * @param {string} text
 * @returns {{ code: boolean, from: number, to: number }[]}
 */
function partsOf(text) {
  const parts = []
  let from = 0
  for (let index = 0; ; index += 1) {
    const fence = text.indexOf(FENCE, from)
    parts.push({ code: index % 2 === 1, from, to: fence === -1 ? text.length : fence })
    if (fence === -1) return parts
    from = fence + FENCE.length
  }
}

/**
 * The code spans of one part: a backtick, one or more characters that are
 * neither a backtick nor a line break, a backtick.
 * @param {string} text
 * @param {number} from
 * @param {number} to
 * @returns {{ start: number, end: number }[]} Where the two backticks of each span stand.
 */
function spansOf(text, from, to) {
  const spans = []
  let at = from
  while (at < to) {
    if (text[at] !== BT) {
      at += 1
      continue
    }
    let close = at + 1
    while (close < to && text[close] !== BT && text[close] !== LF) close += 1
    if (close < to && text[close] === BT && close > at + 1) {
      spans.push({ start: at, end: close })
      at = close + 1
    } else {
      at += 1
    }
  }
  return spans
}

/** @typedef {{ ch: string, at: number }} Cell One character a reader sees, and where it stands in the text. */

/**
 * What is left of one part when its code spans are taken out: each span is
 * one stand-in character.
 * @param {string} text
 * @param {{ from: number, to: number }} part
 * @returns {Cell[]}
 */
function cellsOf(text, part) {
  const spans = spansOf(text, part.from, part.to)
  /** @type {Cell[]} */
  const cells = []
  let next = 0
  for (let at = part.from; at < part.to; at += 1) {
    const span = spans[next]
    if (span !== undefined && span.start === at) {
      cells.push({ ch: STAND_IN, at })
      at = span.end
      next += 1
    } else {
      cells.push({ ch: text[at] ?? '', at })
    }
  }
  return cells
}

/**
 * The tokens of a row of characters: each runs from a `<` to the next `>`.
 * @param {Cell[]} cells
 * @returns {Token[]} With `start` and `end` as places in the text itself.
 */
function tokensIn(cells) {
  const tokens = []
  let i = 0
  while (i < cells.length) {
    if (cells[i]?.ch !== '<') {
      i += 1
      continue
    }
    let close = i + 1
    while (close < cells.length && cells[close]?.ch !== '>') close += 1
    if (close === cells.length) break
    tokens.push({
      start: cells[i]?.at ?? 0,
      end: cells[close]?.at ?? 0,
      inner: cells.slice(i + 1, close).map((cell) => cell.ch).join(''),
    })
    i = close + 1
  }
  return tokens
}

/**
 * The tokens of a text with code taken out first: the parts between code
 * fences are left out, every code span of the other parts is one stand-in
 * character, and then a token runs from a `<` to the next `>` of its part.
 * @param {string} text
 * @returns {Token[]}
 */
function tokensWithoutCode(text) {
  const tokens = []
  for (const part of partsOf(text)) if (!part.code) tokens.push(...tokensIn(cellsOf(text, part)))
  return tokens
}

/**
 * The same with the parts read as one row: a `<` before a code block is
 * closed by a `>` behind it. No reader pairs them so; the rule of where a
 * placeholder may stand can be read to.
 * @param {string} text
 * @returns {Token[]}
 */
function tokensAcrossBlocks(text) {
  /** @type {Cell[]} */
  const cells = []
  for (const part of partsOf(text)) if (!part.code) cells.push(...cellsOf(text, part))
  return tokensIn(cells)
}

/**
 * The second reader. It takes code out first. A head that starts with `@`
 * names a person; a head that is exactly one of three words names the whole
 * channel.
 * @param {string} text
 * @returns {Mention[]}
 */
function mentionsWithoutCode(text) {
  /** @type {Mention[]} */
  const found = []
  for (const token of tokensWithoutCode(text)) {
    const head = headOf(token.inner)
    if (head[0] === '@') found.push({ ...token, kind: 'person' })
    else if (WHOLE_CHANNEL.includes(head)) found.push({ ...token, kind: 'channel' })
  }
  return found
}

/**
 * The wider reading of a head: it is trimmed; one that starts with `@` is a
 * person, unless a `!` follows its leading `@`s: that one counts as a whole
 * channel; `!channel`, `!here`, `!everyone` and `!group` in any letter case,
 * and a head that starts with `!subteam^`, are a whole channel or a group.
 * @param {string} head
 * @returns {'person' | 'channel' | null}
 */
function widerKind(head) {
  const trimmed = head.trim()
  if (trimmed[0] === '@') {
    let ats = 0
    while (trimmed[ats] === '@') ats += 1
    return trimmed[ats] === '!' ? 'channel' : 'person'
  }
  if (['!channel', '!here', '!everyone', '!group'].includes(trimmed.toLowerCase())) return 'channel'
  return trimmed.startsWith('!subteam^') ? 'channel' : null
}

/**
 * The tokens a scan finds that the wider reading takes for a mention.
 * @param {(text: string) => Token[]} scan
 * @returns {(text: string) => Mention[]}
 */
function widerMentions(scan) {
  return (text) => {
    /** @type {Mention[]} */
    const found = []
    for (const token of scan(text)) {
      const kind = widerKind(headOf(token.inner))
      if (kind !== null) found.push({ ...token, kind })
    }
    return found
  }
}

/**
 * What the second reader takes for code: the blocks between fences, and the spans.
 * @param {string} text
 * @returns {{ kind: 'block' | 'span', start: number, end: number }[]}
 *   A block from the first backtick of its opening fence to the first of its
 *   closing one (-1 when it runs to the end); a span from backtick to backtick.
 */
function codeOf(text) {
  /** @type {{ kind: 'block' | 'span', start: number, end: number }[]} */
  const regions = []
  for (const part of partsOf(text)) {
    if (part.code) regions.push({ kind: 'block', start: part.from - FENCE.length, end: part.to < text.length ? part.to : -1 })
    else for (const span of spansOf(text, part.from, part.to)) regions.push({ kind: 'span', ...span })
  }
  return regions
}

/**
 * Is this place inside code?
 * @param {{ kind: 'block' | 'span', start: number, end: number }[]} regions
 * @param {number} at
 * @returns {boolean}
 */
function inCode(regions, at) {
  return regions.some((region) => at > region.start && (region.end === -1 || at < region.end))
}

// ---------------------------------------------------------------------------
// Building a body, and reading it back.

/**
 * @typedef {object} Spec
 * @property {string} [message]
 * @property {unknown} [payload] Written out as JSON, unless `json` is given.
 * @property {string} [json]
 * @property {'none' | 'users' | 'all'} [mode]
 * @property {Record<string, string | undefined>} [env]
 * @property {string[]} [names]
 * @property {string | null} [channel]
 * @property {string | null} [thread]
 * @property {string[]} [secrets]
 */

/**
 * Build a body. A refusal is an answer; anything else that is thrown is not.
 * @param {Spec} spec
 * @returns {{ ok: true, bytes: Buffer, warnings: { code: string, count?: number }[] } | { ok: false, error: InputError }}
 */
function build(spec) {
  /** @type {import('../src/inputs.mjs').Content} */
  const content =
    spec.message !== undefined
      ? { kind: 'message', text: spec.message }
      : { kind: 'payload', json: spec.json ?? JSON.stringify(spec.payload) }
  const input = {
    content,
    channel: spec.channel ?? null,
    thread: spec.thread ?? null,
    escapeEnv: spec.names ?? [],
    allowMentions: spec.mode ?? 'none',
  }
  try {
    const built = buildBody(input, spec.env ?? {}, spec.secrets ?? [])
    return { ok: true, bytes: built.bytes, warnings: built.warnings }
  } catch (error) {
    if (error instanceof InputError) return { ok: false, error }
    throw error
  }
}

const UTF8 = new TextDecoder('utf-8', { fatal: true })

/**
 * Read a body's bytes back. Every body, whatever was asked for: it fits, it
 * starts with `{`, it holds no raw `&`, and it is UTF-8 JSON of an object.
 * @param {Uint8Array} bytes
 * @returns {{ problem: string, body: null } | { problem: null, body: Record<string, any> }}
 */
function read(bytes) {
  /** @param {string} problem */
  const bad = (problem) => ({ problem, body: null })
  if (!(bytes instanceof Uint8Array)) return bad('the body is not bytes')
  if (bytes.length > CAP) return bad('the body has ' + bytes.length + ' bytes')
  if (bytes[0] !== 0x7b) return bad('the body does not start with {')
  if (bytes.includes(0x26)) return bad('the body holds a raw &')
  let text
  try {
    text = UTF8.decode(bytes)
  } catch {
    return bad('the body is not UTF-8')
  }
  let body
  try {
    body = JSON.parse(text)
  } catch {
    return bad('the body is not JSON')
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return bad('the body is not a JSON object')
  return { problem: null, body }
}

/**
 * Every string value of a body, with where it stands.
 * @param {unknown} value
 * @param {string} [path]
 * @param {{ path: string, text: string }[]} [out]
 * @returns {{ path: string, text: string }[]}
 */
function stringsOf(value, path = '$', out = []) {
  if (typeof value === 'string') out.push({ path, text: value })
  else if (Array.isArray(value)) value.forEach((item, i) => stringsOf(item, path + '[' + i + ']', out))
  else if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) stringsOf(item, path + '.' + key, out)
  }
  return out
}

/**
 * Every key of a body, at any depth, with the object it stands in.
 * @param {unknown} value
 * @param {string} [path]
 * @param {{ path: string, text: string }[]} [out]
 * @returns {{ path: string, text: string }[]}
 */
function keysOf(value, path = '$', out = []) {
  if (Array.isArray(value)) value.forEach((item, i) => keysOf(item, path + '[' + i + ']', out))
  else if (value !== null && typeof value === 'object') {
    for (const [key, item] of Object.entries(value)) {
      out.push({ path: path + ' (a key of it)', text: key })
      keysOf(item, path + '.' + key, out)
    }
  }
  return out
}

/**
 * A value with every string made well-formed, the keys too.
 * @param {unknown} value
 * @returns {unknown}
 */
function wellFormed(value) {
  if (typeof value === 'string') return value.toWellFormed()
  if (Array.isArray(value)) return value.map(wellFormed)
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key.toWellFormed(), wellFormed(item)]))
  }
  return value
}

/**
 * How many code points a text holds.
 * @param {string} text
 * @returns {number}
 */
function pointsOf(text) {
  let n = 0
  for (const _ of text) n += 1
  return n
}

/**
 * Is `out` the start of `from`, with some `<` and `>` written as entities
 * and nothing else changed?
 * @param {string} from
 * @param {string} out
 * @returns {{ read: number, rewritten: number } | null} How far into `from` it reaches, or null when it is not.
 */
function anglesRewritten(from, out) {
  let i = 0
  let j = 0
  let rewritten = 0
  while (j < out.length) {
    if (i >= from.length) return null
    if (from[i] === out[j]) {
      i += 1
      j += 1
    } else if (from[i] === '<' && out.startsWith('&lt;', j)) {
      i += 1
      j += 4
      rewritten += 1
    } else if (from[i] === '>' && out.startsWith('&gt;', j)) {
      i += 1
      j += 4
      rewritten += 1
    } else {
      return null
    }
  }
  return { read: i, rewritten }
}

/**
 * The first mention a reader finds that the mode does not admit.
 * @param {(text: string) => Mention[]} reader
 * @param {string} called
 * @param {{ path: string, text: string }[]} strings
 * @param {string} mode
 * @returns {string | null}
 */
function mentionProblem(reader, called, strings, mode) {
  if (mode === 'all') return null
  for (const { path, text } of strings) {
    for (const mention of reader(text)) {
      if (mode === 'users' && mention.kind === 'person') continue
      const token = showText(text.slice(mention.start, mention.end + 1))
      return 'with allow-mentions ' + mode + ', ' + called + ' finds the mention ' + token + ' at ' + mention.start + ' of the string ' + path + ': ' + showText(text)
    }
  }
  return null
}

// ---------------------------------------------------------------------------
// A value made safe, written from the rule's five steps.

const LINE_ENDS = [LF, CR, TAB, VT, FF, NEL, LINE_SEP, PARA_SEP]
const REMOVED = /^[\p{Cc}\p{Cf}\p{Co}\p{Cs}]$/u

/**
 * Steps one and two: line ends and tabs to blanks, then control, format,
 * private-use and surrogate characters out.
 * @param {string} value
 * @returns {string}
 */
function cleaned(value) {
  let out = ''
  for (const point of value) {
    if (LINE_ENDS.includes(point)) out += ' '
    else if (!REMOVED.test(point)) out += point
  }
  return out
}

/**
 * Steps four and five: the three entities, then a backtick to `'`.
 * @param {string} text
 * @returns {string}
 */
function entities(text) {
  let out = ''
  for (const point of text) {
    if (point === '&') out += '&amp;'
    else if (point === '<') out += '&lt;'
    else if (point === '>') out += '&gt;'
    else if (point === BT) out += "'"
    else out += point
  }
  return out
}

/**
 * A value of at most 1,000 code points made safe.
 * @param {string} value
 * @returns {string}
 */
function madeSafe(value) {
  return entities(cleaned(value))
}

/**
 * A text in which every CR LF pair is written as the one line break it is.
 * @param {string} text
 * @returns {string}
 */
function pairsAsOne(text) {
  return text.split(CR + LF).join(LF)
}

/**
 * A text in which no CR is followed by a LF.
 * @param {string} text
 * @returns {string}
 */
function noPair(text) {
  let out = text
  while (out.includes(CR + LF)) out = out.replace(CR + LF, LF)
  return out
}

/**
 * What must hold of whatever stands where a value was inserted.
 * @param {string} inserted
 * @returns {string | null}
 */
function insertedProblem(inserted) {
  if (/[<>]/.test(inserted)) return 'the inserted value holds a < or a >: ' + showText(inserted)
  if (inserted.includes(BT)) return 'the inserted value holds a backtick: ' + showText(inserted)
  for (const point of inserted) {
    if (LINE_ENDS.includes(point)) return 'the inserted value holds a line end or a tab: ' + showText(inserted)
    if (REMOVED.test(point)) return 'the inserted value holds a control, format, private-use or surrogate character: ' + showText(inserted)
  }
  if (/&(?!amp;|lt;|gt;)/.test(inserted)) return 'the inserted value holds a & that starts no entity: ' + showText(inserted)
  const plain = inserted.replace(/&(?:amp|lt|gt);/g, '&')
  if (pointsOf(plain) > VALUE_POINTS) return 'the inserted value has ' + pointsOf(plain) + ' characters'
  return null
}

/** @type {string | undefined} */
let markOfACut

/**
 * What stands behind the start of a value that was cut, to mark the cut: one
 * character, or nothing. It is read once, from a value of 1,001 letters.
 * @returns {string}
 */
function cutMark() {
  if (markOfACut === undefined) {
    const built = build({ message: '${env:A}', mode: 'all', env: { A: 'v'.repeat(VALUE_POINTS + 1) }, names: ['A'] })
    assert.ok(built.ok, 'a value of 1,001 letters was refused')
    const text = String(read(built.bytes).body?.['text'])
    const letters = text.length - text.replace(/^v+/, '').length
    const behind = Array.from(text.slice(letters))
    assert.ok(behind.length <= 1 && letters + behind.length === VALUE_POINTS, 'a value of 1,001 letters went in as ' + showText(text))
    markOfACut = behind.join('')
  }
  return markOfACut
}

/**
 * A value at a limit of characters: whole when it has no more of them, and
 * else its start with the mark of a cut behind it, as long as the limit
 * together.
 * @param {string} value Its line ends and its unseen characters already dealt with.
 * @param {number} limit
 * @returns {string}
 */
function atLimit(value, limit) {
  const points = Array.from(value)
  if (points.length <= limit) return value
  if (limit <= 0) return ''
  const mark = cutMark()
  return points.slice(0, limit - pointsOf(mark)).join('') + mark
}

// ---------------------------------------------------------------------------
// Payloads with every kind of field.

/**
 * @template T
 * @param {Rand} rand
 * @param {number} min
 * @param {number} max
 * @param {() => T} item
 * @returns {T[]}
 */
function listOf(rand, min, max, item) {
  const out = []
  for (let n = rand.range(min, max); n > 0; n -= 1) out.push(item())
  return out
}

/**
 * @param {Rand} rand
 * @param {string} text
 * @returns {Record<string, unknown>}
 */
function textObject(rand, text) {
  /** @type {Record<string, unknown>} */
  const out = { type: rand.pick(['mrkdwn', 'plain_text']), text }
  if (rand.chance(0.2)) out['emoji'] = true
  return out
}

/**
 * @param {Rand} rand
 * @param {() => string} plain A string for a field no value goes into.
 * @param {() => string} field A string for a text field.
 * @returns {unknown}
 */
function attachmentOf(rand, plain, field) {
  if (rand.chance(0.05)) return rand.pick([plain(), 7, null, [plain()]])
  /** @type {Record<string, unknown>} */
  const out = {}
  for (const key of ['pretext', 'title', 'text', 'author_name', 'footer', 'fallback']) if (rand.chance(0.4)) out[key] = field()
  for (const key of ['color', 'title_link', 'author_link', 'image_url', 'thumb_url', 'footer_icon', 'callback_id']) {
    if (rand.chance(0.25)) out[key] = plain()
  }
  if (rand.chance(0.4)) out['fields'] = listOf(rand, 1, 2, () => ({ title: field(), value: field(), short: rand.chance(0.5) }))
  if (rand.chance(0.15)) out['mrkdwn_in'] = [plain(), plain()]
  if (rand.chance(0.15)) out['ts'] = 1733500000.12
  if (rand.chance(0.1)) out['actions'] = [{ name: plain(), text: plain(), type: 'button' }]
  return out
}

/**
 * @param {Rand} rand
 * @param {() => string} plain
 * @param {() => string} field
 * @returns {unknown}
 */
function blockOf(rand, plain, field) {
  /** @returns {unknown} */
  const text = () => (rand.chance(0.85) ? textObject(rand, field()) : field())
  switch (rand.int(9)) {
    case 0:
    case 1: {
      /** @type {Record<string, unknown>} */
      const out = { type: 'section' }
      if (rand.chance(0.8)) out['text'] = text()
      if (rand.chance(0.4)) out['fields'] = listOf(rand, 1, 2, text)
      if (rand.chance(0.2)) out['accessory'] = { type: 'image', image_url: plain(), alt_text: plain() }
      if (rand.chance(0.2)) out['block_id'] = plain()
      return out
    }
    case 2:
      return { type: 'header', text: text() }
    case 3:
      return {
        type: 'context',
        elements: listOf(rand, 1, 3, () =>
          rand.chance(0.75) ? textObject(rand, field()) : { type: 'image', image_url: plain(), alt_text: plain() },
        ),
      }
    case 4:
      return { type: 'image', image_url: plain(), alt_text: field(), title: text() }
    case 5:
      return {
        type: 'actions',
        elements: listOf(rand, 1, 2, () =>
          rand.chance(0.8)
            ? { type: 'button', text: text(), url: plain(), action_id: plain(), value: plain() }
            : { type: 'static_select', placeholder: { type: 'plain_text', text: plain() }, action_id: plain() },
        ),
      }
    case 6:
      return { type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: plain() }] }] }
    case 7:
      return rand.chance(0.5) ? { type: 'divider' } : { type: 'video', title: { type: 'plain_text', text: plain() }, description: plain() }
    default:
      return rand.pick([plain(), 3, null, [plain()], { text: plain() }])
  }
}

/**
 * A payload with every kind of field.
 * @param {Rand} rand
 * @param {() => string} plain A string for a field no value goes into.
 * @param {() => string} field A string for a text field.
 * @returns {Record<string, unknown>}
 */
function payloadOf(rand, plain, field) {
  /** @type {Record<string, unknown>} */
  const payload = {}
  if (rand.chance(0.7)) payload['text'] = field()
  if (rand.chance(0.3)) payload['username'] = plain()
  if (rand.chance(0.2)) payload['icon_url'] = plain()
  if (rand.chance(0.2)) payload['icon_emoji'] = plain()
  if (rand.chance(0.6)) payload['attachments'] = listOf(rand, 1, 2, () => attachmentOf(rand, plain, field))
  if (rand.chance(0.7)) payload['blocks'] = listOf(rand, 1, 3, () => blockOf(rand, plain, field))
  return payload
}

/**
 * Does a payload hold one of the three keys that give something to post?
 * One that holds none may be built or refused: what is built of it is held
 * to every property all the same.
 * @param {unknown} payload
 * @returns {boolean}
 */
function hasContent(payload) {
  if (payload === null || typeof payload !== 'object') return false
  const record = /** @type {Record<string, unknown>} */ (payload)
  return ['text', 'attachments', 'blocks'].some((key) => Object.hasOwn(record, key) && record[key] !== null)
}

/**
 * The same payload with one more member, of an odd name, in some of the
 * objects below its top.
 * @param {Rand} rand
 * @param {unknown} value
 * @param {() => string} key A name for the member.
 * @param {boolean} [top]
 * @returns {any}
 */
function withOddKeys(rand, value, key, top = true) {
  if (Array.isArray(value)) return value.map((item) => withOddKeys(rand, item, key, false))
  if (value === null || typeof value !== 'object') return value
  /** @type {Record<string, unknown>} */
  const out = {}
  for (const [name, item] of Object.entries(value)) out[name] = withOddKeys(rand, item, key, false)
  if (!top && rand.chance(0.2)) {
    const name = key()
    if (name !== '' && !Object.hasOwn(out, name)) out[name] = rand.pick(['x', 1, true, { odd: 'x' }])
  }
  return out
}

/**
 * Does any string of a value hold a placeholder?
 * @param {unknown} value
 * @returns {boolean}
 */
function holdsPlaceholder(value) {
  return stringsOf(value).some((entry) => entry.text.includes('${env:'))
}

// ---------------------------------------------------------------------------
// 1. Mentions are off by default.

/**
 * Tokens that only the wider reading takes for a mention.
 * @type {[number, string][]}
 */
const WIDER = [
  [2, '<  @UA3>'], [2, '<!Channel>'], [1, '<!EVERYONE>'], [2, '<!group>'], [1, '<!Group|g>'], [2, '<!subteam^S2>'],
  [2, '< !here >'], [1, '<!here |x>'], [1, '<' + TAB + '@UA4>'], [1, '<' + NBSP + '!here>'],
  [2, '<@!here>'], [1, '<@@!channel|x>'], [1, '< @!everyone>'],
]
const RICH_WIDER = table([...COMMON, ...WIDER, [3, FENCE], [1, HIGH], [1, LOW], [2, '${env:A}']])
const NO_ANGLE = RICH.filter((atom) => !atom.includes('<'))
const NO_BANG = RICH.filter((atom) => !atom.includes('!'))
const NO_AT_NO_BANG = NO_BANG.filter((atom) => !atom.includes('@'))

/**
 * @typedef {object} MentionCase
 * @property {string} [text] A message, or
 * @property {Record<string, unknown>} [payload] a payload.
 * @property {string} value What `${env:A}` stands for.
 * @property {'none' | 'users' | 'all'} mode
 */

/**
 * @param {Rand} rand
 * @param {string[]} atoms
 * @param {(text: string) => string} [shape]
 * @returns {MentionCase}
 */
function messageCase(rand, atoms, shape = (text) => text) {
  return { text: shape(textOf(rand, atoms, 1, 24)), value: textOf(rand, VALUE, 0, 8), mode: rand.pick(['none', 'none', 'users']) }
}

/**
 * A payload with the atoms' text in every kind of field, and in a key here
 * and there. A placeholder stands only where a value may go.
 * @param {Rand} rand
 * @param {string[]} atoms
 * @param {(text: string) => string} [shape]
 * @returns {MentionCase}
 */
function payloadCase(rand, atoms, shape = (text) => text) {
  const bare = atoms.filter((atom) => !atom.includes('${env:'))
  const plain = () => shape(textOf(rand, bare, 0, 6))
  const field = () => shape(textOf(rand, rand.chance(0.15) ? atoms : bare, 0, 6))
  const payload = withOddKeys(rand, payloadOf(rand, plain, field), () => shape(textOf(rand, bare, 1, 3)))
  return { payload, value: textOf(rand, VALUE, 0, 8), mode: rand.pick(['none', 'none', 'users']) }
}

/**
 * Build a case and hand the strings of its body, the keys among them, to a
 * judge. An input that holds a placeholder may be refused; any other must be
 * built.
 * @param {MentionCase} input
 * @param {{ built: number }} seen
 * @param {(strings: { path: string, text: string }[], mode: string) => string | null} judge
 * @returns {string | null}
 */
function mentionsOff(input, seen, judge) {
  const built = build({
    ...(input.text !== undefined ? { message: input.text } : { payload: input.payload }),
    mode: input.mode,
    env: { A: input.value },
    names: ['A'],
  })
  if (!built.ok) {
    const slots = input.text !== undefined ? input.text.includes('${env:') : holdsPlaceholder(input.payload) || !hasContent(input.payload)
    return slots ? null : 'an input with no placeholder was refused: ' + built.error.message
  }
  const { problem, body } = read(built.bytes)
  if (problem !== null) return problem
  seen.built += 1
  return judge([...stringsOf(body), ...keysOf(body)], input.mode)
}

const SMALLER_MESSAGE = smallerBy({ text: smallerText, value: smallerText })
const SMALLER_PAYLOAD = smallerBy({ payload: smallerValue, value: smallerText })

/**
 * @param {string} name
 * @param {number} cases
 * @param {(rand: Rand) => MentionCase} generate
 * @param {(strings: { path: string, text: string }[], mode: string) => string | null} judge
 */
function mentionProperty(name, cases, generate, judge) {
  test(name, () => {
    const seen = { built: 0 }
    const total = forAll(name, {
      cases,
      generate,
      check: (input) => mentionsOff(input, seen, judge),
      smaller: (input) => (input.text !== undefined ? SMALLER_MESSAGE(input) : SMALLER_PAYLOAD(input)),
    })
    spread(seen.built * 2 >= total, 'too few of the generated inputs were built: ' + seen.built + ' of ' + total)
  })
}

mentionProperty(
  '1. a message, mentions off: the reader of the text as it stands finds no mention (none), and none of a whole channel (users)',
  3000,
  (rand) => messageCase(rand, RICH_SLOTS),
  (strings, mode) => mentionProblem(mentionsAsItStands, 'the reader of the text as it stands', strings, mode),
)

mentionProperty(
  '1. a message, mentions off: the reader that takes code out first finds no mention (none), and none of a whole channel (users)',
  3000,
  (rand) => messageCase(rand, RICH_SLOTS),
  (strings, mode) => mentionProblem(mentionsWithoutCode, 'the reader that takes code out first', strings, mode),
)

mentionProperty(
  '1. a payload, mentions off: the reader of the text as it stands finds no mention in any string, whatever the field',
  1500,
  (rand) => payloadCase(rand, RICH_SLOTS),
  (strings, mode) => mentionProblem(mentionsAsItStands, 'the reader of the text as it stands', strings, mode),
)

mentionProperty(
  '1. a payload, mentions off: the reader that takes code out first finds no mention in any string, whatever the field',
  1500,
  (rand) => payloadCase(rand, RICH_SLOTS),
  (strings, mode) => mentionProblem(mentionsWithoutCode, 'the reader that takes code out first', strings, mode),
)

mentionProperty(
  '1. mentions off: as the text stands, no token is left that the wider reading takes for a mention (a trimmed head, any letter case, !group, !subteam^)',
  2500,
  (rand) => (rand.chance(0.6) ? messageCase(rand, RICH_WIDER) : payloadCase(rand, RICH_WIDER)),
  (strings, mode) => mentionProblem(widerMentions(tokensAsItStands), 'the wider reading of the text as it stands', strings, mode),
)

mentionProperty(
  '1. mentions off, a text with no code fence: with code taken out, neither the second reader nor the wider reading finds a mention',
  2500,
  (rand) => (rand.chance(0.6) ? messageCase(rand, RICH_WIDER, onePart) : payloadCase(rand, RICH_WIDER, onePart)),
  (strings, mode) => {
    const fenced = strings.find((entry) => entry.text.includes(FENCE))
    if (fenced !== undefined) return 'a code fence stands in the string ' + fenced.path + ', and the input had none: ' + showText(fenced.text)
    return (
      mentionProblem(mentionsWithoutCode, 'the reader that takes code out first', strings, mode) ??
      mentionProblem(widerMentions(tokensWithoutCode), 'the wider reading with code taken out', strings, mode)
    )
  },
)

/**
 * The content of a payload: its six keys, every string well-formed.
 * @param {Record<string, unknown>} payload
 * @returns {Record<string, unknown>}
 */
function contentOf(payload) {
  /** @type {Record<string, unknown>} */
  const out = {}
  for (const key of CONTENT_KEYS) if (Object.hasOwn(payload, key)) out[key] = wellFormed(payload[key])
  return out
}

{
  const name = '1. escaping rewrites a < and a > of the input and nothing else, and a warning says so; nothing escaped, no warning'
  test(name, () => {
    forAll(name, {
      cases: 2500,
      generate: (rand) => {
        const mode = rand.pick(MODES)
        if (rand.chance(0.6)) return { text: textOf(rand, RICH, 1, 24), mode }
        const plain = () => textOf(rand, RICH, 0, 6)
        return { payload: payloadOf(rand, plain, plain), mode }
      },
      check: (input) => {
        const built = build({ ...(input.text !== undefined ? { message: input.text } : { payload: input.payload }), mode: input.mode })
        if (!built.ok) return input.text === undefined && !hasContent(input.payload) ? null : 'an input with no placeholder was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const source = input.text !== undefined ? { text: input.text.toWellFormed() } : contentOf(input.payload ?? {})
        const before = new Map(stringsOf(source).map((entry) => [entry.path, entry.text]))
        let rewritten = 0
        for (const { path, text } of stringsOf(body)) {
          const from = before.get(path)
          if (from === undefined) return 'the body holds a string at ' + path + ' and the input holds none there'
          const walk = anglesRewritten(from, text)
          if (walk === null || walk.read !== from.length) {
            return 'at ' + path + ' more than a < or a > was rewritten: ' + showText(text) + ' from ' + showText(from)
          }
          rewritten += walk.rewritten
        }
        const warned = built.warnings.filter((warning) => warning.code === 'mentions_escaped')
        if (input.mode === 'all' && rewritten > 0) return 'allow-mentions all, and ' + rewritten + ' characters were rewritten'
        if (rewritten > 0 && warned.length === 0) return 'tokens were escaped and no warning says so'
        if (rewritten > 0 && !(Number.isInteger(warned[0]?.count) && Number(warned[0]?.count) >= 1)) return 'the warning does not count the escaped tokens'
        if (rewritten === 0 && warned.length > 0) return 'a warning of escaped tokens, and nothing was escaped'
        return null
      },
      smaller: (input) => (input.text !== undefined ? smallerBy({ text: smallerText })(input) : smallerBy({ payload: smallerValue })(input)),
    })
  })
}

{
  const name = '1. mentions off: a text that holds no <, or no @ and no !, goes out as written; with users, so does one that holds no !'
  test(name, () => {
    forAll(name, {
      cases: 3000,
      generate: (rand) => {
        const kind = rand.int(3)
        if (kind === 0) return { text: textOf(rand, NO_ANGLE, 1, 30), mode: rand.pick(['none', 'users']) }
        if (kind === 1) return { text: textOf(rand, NO_AT_NO_BANG, 1, 30), mode: rand.pick(['none', 'users']) }
        return { text: textOf(rand, NO_BANG, 1, 30), mode: 'users' }
      },
      check: ({ text, mode }) => {
        const built = build({ message: text, mode })
        if (!built.ok) return 'a message with no placeholder was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        if (body['text'] !== text.toWellFormed()) return 'the text went out as ' + showText(String(body['text']))
        return built.warnings.some((warning) => warning.code === 'mentions_escaped') ? 'a warning of escaped tokens, and nothing was escaped' : null
      },
      smaller: smallerBy({ text: smallerText }),
    })
  })
}

/**
 * Heads the wider reading takes for a mention.
 * @type {[string, 'person' | 'channel' | null][]}
 */
const MENTION_HEADS = [
  ['@U0AAA111', 'person'], ['@', 'person'], ['@@UA1', 'person'], [' @UA2 ', 'person'], [TAB + '@UA3', 'person'], ['@ann smith', 'person'],
  ['!here', 'channel'], ['!channel', 'channel'], ['!everyone', 'channel'], ['!group', 'channel'],
  ['!HERE', 'channel'], ['!Channel', 'channel'], ['!eVeRyOnE', 'channel'], ['!GROUP', 'channel'],
  [' !here ', 'channel'], ['!channel' + TAB, 'channel'], ['!subteam^S1', 'channel'], ['!subteam^', 'channel'], ['  !subteam^S2 x', 'channel'],
  ['@a<@b', 'person'], ['@UA1<', 'person'], ['!subteam^S<<x', 'channel'],
  // A `!` right behind the leading `@`s: no person, and escaped as a whole-channel token is.
  ['@!here', 'channel'], ['@!channel', 'channel'], ['@@!everyone', 'channel'], [' @!x ', 'channel'], ['@!', 'channel'], ['@!<@UA1', 'channel'],
  ['@UA1!', 'person'], ['@a!here', 'person'],
]
/**
 * Heads of links, of references and of words in brackets: no mention under any reading.
 * @type {[string, 'person' | 'channel' | null][]}
 */
const PLAIN_HEADS = [
  'https://x.test/p', 'http://x.test', 'HTTPS://X.TEST/A', 'mailto:ann@x.test', '#C0001', 'ann@x.test', 'word', 'x!here', '#!here',
  'https://x.test/@u', 'U@M', 'a !here', '/c/general', '&lt;@UA1', '&amp;!here', '.@x', '-!channel', '',
].map((head) => [head, null])
/**
 * Heads that begin with `!` and are none of the four words, nor begin with `!subteam^`.
 * @type {[string, 'person' | 'channel' | null][]}
 */
const BANG_HEADS = [
  '!', '!heres', '!here1', '!channels', '!everyone!', '!groups', '!sub^team', '!subteam', '!date^1733500000^x', '!here x', '!x here', '!!here',
  '! here', '!  channel', '! subteam^S1',
].map((head) => [head, null])
const APART_WORDS = ['build', 'passed', '@channel', '@here', '@everyone', 'a&b', '&lt;tag&gt;', '*bold*', ':tada:', '->', 'https://x.test/a', E_ACUTE, '"quoted"']
const LABELS = ['', '', '|label', '|ann', '|a|b', '| x ']

/**
 * @typedef {object} ApartCase
 * @property {{ text: string, kind: 'person' | 'channel' | null }[]} pieces Words and tokens; a blank stands between two of them.
 * @property {'none' | 'users' | 'all'} mode
 */

/**
 * A text whose tokens stand apart: each is closed by its own `>` and there
 * is no code, so both readers see the same tokens.
 * @param {Rand} rand
 * @param {[string, 'person' | 'channel' | null][]} heads
 * @returns {ApartCase}
 */
function apartCase(rand, heads) {
  const pieces = listOf(rand, 1, 8, () => {
    if (rand.chance(0.35)) return { text: rand.pick(APART_WORDS), kind: null }
    const [head, kind] = rand.pick(heads)
    return { text: '<' + head + rand.pick(LABELS) + '>', kind }
  })
  return { pieces, mode: rand.pick(MODES) }
}

/**
 * Exactly the mention tokens that the mode does not admit are escaped: the
 * `<` and the `>` of each, and every `<` inside it. The warning counts them.
 * @param {ApartCase} input
 * @returns {string | null}
 */
function apartProblem({ pieces, mode }) {
  /** @param {{ kind: 'person' | 'channel' | null }} piece */
  const escaped = (piece) => piece.kind !== null && (mode === 'none' || (mode === 'users' && piece.kind === 'channel'))
  const text = pieces.map((piece) => piece.text).join(' ')
  const expected = pieces.map((piece) => (escaped(piece) ? '&lt;' + piece.text.slice(1, -1).split('<').join('&lt;') + '&gt;' : piece.text)).join(' ')
  const count = pieces.filter(escaped).length
  const built = build({ message: text, mode })
  if (!built.ok) return 'a message with no placeholder was refused: ' + built.error.message
  const { problem, body } = read(built.bytes)
  if (problem !== null) return problem
  if (body['text'] !== expected) return 'the text went out as ' + show(body['text']) + ' and not as ' + showText(expected)
  const warned = built.warnings.filter((warning) => warning.code === 'mentions_escaped')
  if (count === 0) return warned.length === 0 ? null : 'a warning of escaped tokens, and none was to be escaped'
  return warned.length === 1 && warned[0]?.count === count ? null : 'the warnings are ' + show(warned) + ', and ' + count + ' tokens were escaped'
}

/**
 * The same text with one piece less.
 * @param {ApartCase} input
 * @returns {Generator<ApartCase>}
 */
function* fewerPieces(input) {
  for (let i = 0; i < input.pieces.length; i += 1) yield { ...input, pieces: input.pieces.slice(0, i).concat(input.pieces.slice(i + 1)) }
}

for (const [name, heads] of /** @type {[string, [string, 'person' | 'channel' | null][]][]} */ ([
  [
    '1. tokens that stand apart: exactly the mention tokens the mode does not admit are escaped, each by its own < and >, and by every < inside it; a link, a reference and a word in brackets go out as written',
    [...MENTION_HEADS, ...PLAIN_HEADS],
  ],
  [
    '1. tokens that stand apart: a head that begins with ! is a mention only as one of the four words, in any letter case, or when it begins with !subteam^',
    [...BANG_HEADS, ...BANG_HEADS, ...MENTION_HEADS],
  ],
])) {
  test(name, () => {
    forAll(name, { cases: 2500, generate: (rand) => apartCase(rand, heads), check: apartProblem, smaller: fewerPieces })
  })
}

{
  const name =
    '1. the channel names a conversation: with a mention token in it, under any reading and whatever allow-mentions says, the post is refused in one sentence; without one it goes out as given'
  // A `<` in a code span in front of a token: read as it stands, that `<` opens a token that is no mention, and only a reader that takes code out sees the mention.
  // A `<` in front of a fenced block, and a token behind the block: the `<` runs on to the `>` of the token as the text stands and
  // with the code read as one row, and only a reader that takes the text part by part between the fences sees the mention.
  const atoms = table([
    [4, 'builds'], [2, '<!channel>'], [2, '<!here>'], [2, PERSON], [2, ' '], [1, '#'], [1, 'a'], [1, '<'], [1, '>'], [1, LINK], [1, '&'], [1, BT], [2, BT + '<' + BT],
    [2, '<' + FENCE + FENCE],
  ])
  /** The refusal, whole. Escaped, a token would name another conversation: none is escaped there. */
  const REFUSED = '`channel` holds a mention token, which names no conversation and no message'
  test(name, () => {
    const seen = { built: 0, refused: 0, withoutCodeOnly: 0, byPartsOnly: 0 }
    const total = forAll(name, {
      cases: 800,
      generate: (rand) => ({ channel: textOf(rand, atoms, 1, 5), mode: rand.pick(MODES) }),
      check: ({ channel, mode }) => {
        const built = build({ message: 'done', mode, channel })
        // A mention under any reading of the tokens, the widest included: a person's too, with `users` and with `all`.
        const [asItStands, byParts, asOneRow] = [tokensAsItStands, tokensWithoutCode, tokensAcrossBlocks].map((scan) => widerMentions(scan)(channel).length > 0)
        const live = asItStands || byParts || asOneRow
        if (!built.ok) {
          if (!live) return 'a channel that holds no mention token was refused: ' + built.error.message
          seen.refused += 1
          if (!asItStands) seen.withoutCodeOnly += 1
          if (!asItStands && !asOneRow) seen.byPartsOnly += 1
          return built.error.message === REFUSED ? null : 'a channel that holds a mention token was refused in other words: ' + built.error.message
        }
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        if (live) return 'with allow-mentions ' + mode + ', a channel that holds a mention token was sent, as ' + show(body['channel'])
        seen.built += 1
        if (!isDeepStrictEqual(body, { text: 'done', channel })) return 'a channel that holds no mention token went out in the body ' + show(body)
        return built.warnings.length === 0 ? null : 'a channel that went out as given left the warnings ' + show(built.warnings)
      },
      smaller: smallerBy({ channel: smallerText }),
    })
    spread(seen.built * 4 >= total, 'too few of the generated channels were built: ' + seen.built + ' of ' + total)
    spread(seen.refused * 4 >= total, 'too few of the generated channels were refused: ' + seen.refused + ' of ' + total)
    // "Under any reading" is held to its inputs: enough channels were refused for a token that the text as it stands does not
    // show, and enough for one that the reading part by part alone shows.
    spread(seen.withoutCodeOnly * 50 >= total, 'too few of the refused channels held a token that the text as it stands does not show: ' + seen.withoutCodeOnly + ' of ' + total)
    spread(seen.byPartsOnly * 100 >= total, 'too few of the refused channels held a token that the reading part by part alone shows: ' + seen.byPartsOnly + ' of ' + total)
  })
}

/** What a run of rich text is made of here: tokens, whole and in pieces. */
const RUN_PIECES = table([
  [6, 'a'], [3, ' '], [2, 'word'], [3, '<'], [3, '>'], [2, '<!he'], [2, 're>'], [2, '<@UA'], [2, '7>'], [2, '<!'], [2, 'here'], [1, 'channel'], [1, 'everyone>'],
  [2, '@'], [2, '!'], [1, '|x'], [2, PERSON], [2, '<!here>'], [1, '<!channel|x>'], [1, LINK], [2, BT], [1, FENCE], [1, '&lt;'], [1, '&gt;'], [1, '&'],
  [1, '<!subteam^'], [1, '<@!'],
])
/** Tokens to part over runs that follow each other. */
const WHOLE_TOKENS = ['<!here>', '<!channel|x>', '<!everyone>', PERSON, '<@U0AAA111|ann>', '<!subteam^S1>', '<@!here>', LINK, '< !here >', '<!HERE>']

/**
 * @typedef {Record<string, unknown>} Run With a `text`, for the most part.
 * @typedef {{ type: string, elements: Run[] }} Section
 * @typedef {{ type: string, style: string, elements: Section[] }} RichList A section one level down.
 * @typedef {{ type: string, elements: (Section | RichList)[] }} RichBlock
 */

/**
 * A rich_text block: sections of runs, and for the most part a token in
 * pieces that follow each other, in one section or over the end of one.
 * Now and then a section stands one level down, in a list.
 * @param {Rand} rand
 * @returns {RichBlock}
 */
function richBlock(rand) {
  const piece = () => textOf(rand, RUN_PIECES, 0, 3)
  /** @returns {Run} */
  const run = () => {
    if (rand.chance(0.1)) return { type: 'emoji', name: 'tada' }
    if (rand.chance(0.1)) return { type: 'link', url: 'https://x.test/p', text: piece() }
    return rand.chance(0.15) ? { type: 'text', text: piece(), style: { bold: true } } : { type: 'text', text: piece() }
  }
  /** @type {Section[]} */
  const sections = listOf(rand, 1, 3, () => ({
    type: rand.pick(['rich_text_section', 'rich_text_section', 'rich_text_section', 'rich_text_quote', 'rich_text_preformatted']),
    elements: listOf(rand, 1, 3, run),
  }))
  if (rand.chance(0.6)) {
    const token = rand.pick(WHOLE_TOKENS)
    const first = rand.range(1, token.length - 1)
    const second = rand.chance(0.3) ? rand.range(first, token.length - 1) : token.length
    /** @type {Run[]} */
    const parts = [token.slice(0, first), token.slice(first, second), token.slice(second)].filter((part) => part !== '').map((text) => ({ type: 'text', text }))
    if (rand.chance(0.2)) parts.splice(1, 0, { type: 'emoji', name: 'tada' })
    const at = rand.int(sections.length)
    const section = sections[at]
    if (section !== undefined && rand.chance(0.2)) {
      // Over the end of a section: the first piece ends it, the others begin the next.
      section.elements.push(...parts.slice(0, 1))
      const next = sections[at + 1]
      if (next !== undefined) next.elements.unshift(...parts.slice(1))
      else sections.push({ type: 'rich_text_section', elements: parts.slice(1) })
    } else if (section !== undefined) {
      section.elements.splice(rand.int(section.elements.length + 1), 0, ...parts)
    }
  }
  return {
    type: 'rich_text',
    elements: sections.map((section) => (rand.chance(0.15) ? { type: 'rich_text_list', style: 'bullet', elements: [section] } : section)),
  }
}

/**
 * Every list named `elements` in a rich_text block, at any depth, in the
 * order of the block: the list of an object before the lists below it.
 * @param {unknown} block
 * @returns {unknown[][]}
 */
function elementLists(block) {
  /** @type {unknown[][]} */
  const lists = []
  /** @param {unknown} node */
  const visit = (node) => {
    if (node === null || typeof node !== 'object') return
    if (Array.isArray(node)) {
      node.forEach(visit)
      return
    }
    const record = /** @type {Record<string, unknown>} */ (node)
    if (Array.isArray(record['elements'])) lists.push(record['elements'])
    Object.values(record).forEach(visit)
  }
  visit(block)
  return lists
}

/**
 * The text of a run, if it is an object that holds one.
 * @param {unknown} run
 * @returns {string | null}
 */
function runText(run) {
  if (run === null || typeof run !== 'object' || Array.isArray(run)) return null
  const text = /** @type {Record<string, unknown>} */ (run)['text']
  return typeof text === 'string' ? text : null
}

/**
 * The runs of a rich_text block that hold a text, in the order of the block.
 * @param {unknown} block
 * @returns {Record<string, unknown>[]}
 */
function textRuns(block) {
  return elementLists(block).flatMap((list) => /** @type {Record<string, unknown>[]} */ (list.filter((run) => runText(run) !== null)))
}

/**
 * The lines the runs of a rich_text block make: the texts of the runs that
 * stand under one `elements`, joined, wherever in the block that list stands.
 * @param {unknown} block
 * @returns {string[]}
 */
function linesOf(block) {
  return elementLists(block).map((list) => list.map((run) => runText(run) ?? '').join(''))
}

/**
 * The texts a reader may take the runs of a rich_text block as: a line by
 * itself, or all the lines as one text, one to a line or with nothing
 * between them.
 * @param {unknown} block
 * @returns {string[]}
 */
function runsTogether(block) {
  const lines = linesOf(block)
  return [...lines, lines.join(LF), lines.join('')]
}

{
  const name =
    '1. a payload, mentions off: the runs of a rich_text block go out as each goes out alone, and read together, line by line and as one text, they hold no mention; a block is refused only for a mention that its runs make together'
  /** @param {string} text */
  const oneRun = (text) => ({ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text }] }] })
  test(name, () => {
    const seen = { built: 0, refused: 0, kept: 0 }
    const total = forAll(name, {
      cases: 2500,
      generate: (rand) => ({ blocks: listOf(rand, 1, 2, () => richBlock(rand)), mode: rand.pick(/** @type {Mode[]} */ (['none', 'none', 'users', 'users', 'all'])) }),
      check: (/** @type {{ blocks: RichBlock[], mode: Mode }} */ { blocks, mode }) => {
        // Shrinking can leave a block that is no rich_text block: no case of this property.
        if (blocks.some((block) => block.type !== 'rich_text')) return null
        // Each run by itself: the only run of a block of its own.
        const texts = blocks.flatMap(textRuns).map((run) => String(run['text']))
        /** @type {unknown[]} */
        let alone = []
        if (texts.length > 0) {
          const each = build({ payload: { blocks: texts.map(oneRun) }, mode })
          if (!each.ok) return 'a rich_text block of one run was refused: ' + each.error.message
          const single = read(each.bytes)
          if (single.problem !== null) return single.problem
          alone = /** @type {unknown[]} */ (single.body['blocks'] ?? []).flatMap(textRuns).map((run) => run['text'])
          if (alone.length !== texts.length) return 'of ' + texts.length + ' blocks of one run each, ' + alone.length + ' runs were sent'
        }
        const expected = structuredClone(blocks)
        expected.flatMap(textRuns).forEach((run, i) => {
          run['text'] = alone[i]
        })
        const together = expected.map(runsTogether)
        const built = build({ payload: { blocks }, mode })
        if (!built.ok) {
          if (mode === 'all') return 'every mention is allowed, and the payload was refused: ' + built.error.message
          // A mention under any reading of the tokens, the widest included. With users it
          // is one of a whole channel, and a person's head that holds a `!` may count as one.
          const made = together.flat().some((text) =>
            [tokensAsItStands, tokensWithoutCode, tokensAcrossBlocks]
              .flatMap((scan) => widerMentions(scan)(text))
              .some((mention) => mode === 'none' || mention.kind === 'channel' || headOf(mention.inner).includes('!')),
          )
          if (!made) return 'the payload was refused, and the runs of no block make a mention together: ' + built.error.message
          seen.refused += 1
          return null
        }
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        seen.built += 1
        if (!isDeepStrictEqual(body, { blocks: expected })) return 'the runs did not go out as each goes out alone: ' + show(body) + ' and not ' + show({ blocks: expected })
        const strings = together.flatMap((texts, i) => texts.map((text, j) => ({ path: '$.blocks[' + i + '], its runs read together (reading ' + j + ')', text })))
        const found =
          mentionProblem(mentionsAsItStands, 'the reader of the text as it stands', strings, mode) ??
          mentionProblem(mentionsWithoutCode, 'the reader that takes code out first', strings, mode) ??
          mentionProblem(widerMentions(tokensAsItStands), 'the wider reading of the text as it stands', strings, mode) ??
          mentionProblem(widerMentions(tokensWithoutCode), 'the wider reading with code taken out', strings, mode)
        if (found !== null) return found
        // A token that no run holds whole, and that was let through.
        const parted = expected.some((block) => {
          const own = textRuns(block).map((run) => String(run['text']))
          const text = linesOf(block).join(LF)
          return tokensAsItStands(text).some((token) => !own.some((one) => one.includes(text.slice(token.start, token.end + 1))))
        })
        if (parted) seen.kept += 1
        return null
      },
      smaller: smallerBy({ blocks: smallerValue }),
    })
    spread(seen.refused * 10 >= total, 'too few of the generated payloads were refused: ' + seen.refused + ' of ' + total)
    spread(seen.built * 4 >= total, 'too few of the generated payloads were built: ' + seen.built + ' of ' + total)
    spread(seen.kept * 20 >= total, 'too few of the built payloads held a token in pieces: ' + seen.kept + ' of ' + total)
  })
}

// ---------------------------------------------------------------------------
// 2. With every mention allowed and no placeholder, the body is the input.

/**
 * Where the post goes, as the inputs say.
 * @param {Rand} rand
 * @returns {{ channel: string | null, thread: string | null }}
 */
function routingOf(rand) {
  return { channel: rand.pick([null, null, 'CH-000012', 'builds']), thread: rand.pick([null, null, 'MSG-000312']) }
}

/**
 * @param {Record<string, unknown>} content
 * @param {{ channel: string | null, thread: string | null }} routing
 * @returns {Record<string, unknown>}
 */
function withRouting(content, routing) {
  const out = { ...content }
  if (routing.channel !== null) out['channel'] = routing.channel
  if (routing.thread !== null) out['thread_ts'] = routing.thread
  return out
}

{
  const name = '2. allow-mentions all, no placeholder: a message is the text of the body as written, made well-formed'
  test(name, () => {
    forAll(name, {
      cases: 3000,
      generate: (rand) => ({ text: textOf(rand, RICH, 1, 40), ...routingOf(rand) }),
      check: ({ text, channel, thread }) => {
        const built = build({ message: text, mode: 'all', channel, thread })
        if (!built.ok) return 'a message with no placeholder was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const expected = withRouting({ text: text.toWellFormed() }, { channel, thread })
        if (!isDeepStrictEqual(body, expected)) return 'the body is ' + show(body) + ' and not ' + show(expected)
        return built.warnings.some((warning) => warning.code === 'mentions_escaped') ? 'a warning of escaped tokens with allow-mentions all' : null
      },
      smaller: smallerBy({ text: smallerText }),
    })
  })
}

{
  const name =
    '2. allow-mentions all, no placeholder: a payload goes out as its six keys with every string as written, however its JSON was spaced; where it goes comes from the inputs alone, and a warning tells of a key left out'
  // A key written as this one goes into the JSON under a name that every object has a member of.
  const standIn = 'member-of-every-object'
  const inherited = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf']
  test(name, () => {
    forAll(name, {
      cases: 1500,
      generate: (rand) => {
        const plain = () => textOf(rand, RICH, 0, 6)
        const payload = withOddKeys(rand, payloadOf(rand, plain, plain), () => (rand.chance(0.2) ? standIn : textOf(rand, RICH, 1, 3)))
        for (const key of ['channel', 'thread_ts', 'link_names', 'mrkdwn', 'unfurl_links', standIn, textOf(rand, RICH, 1, 3)]) {
          if (rand.chance(0.15) && !CONTENT_KEYS.includes(key) && key !== 'reference') payload[key] = rand.pick([plain(), true, 3, { a: plain() }])
        }
        return { payload, member: rand.pick(inherited), spaced: rand.chance(0.3), ...routingOf(rand) }
      },
      check: ({ payload, member, spaced, channel, thread }) => {
        const json = JSON.stringify(payload, null, spaced ? 2 : 0).split(JSON.stringify(standIn)).join(JSON.stringify(member))
        const written = JSON.parse(json)
        const built = build({ json, mode: 'all', channel, thread })
        if (!built.ok) return hasContent(written) ? 'a payload with no placeholder was refused: ' + built.error.message : null
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const expected = withRouting(contentOf(written), { channel, thread })
        if (!isDeepStrictEqual(body, expected)) return 'the body is ' + show(body) + ' and not ' + show(expected)
        // The codes of the warnings that tell of a key left out all end alike.
        const leftOut = Object.keys(written).some((key) => !CONTENT_KEYS.includes(key))
        const told = built.warnings.some((warning) => warning.code.endsWith('_dropped'))
        if (leftOut !== told) return leftOut ? 'a key of the payload was left out and no warning says so' : 'a warning of a key left out, and none was'
        return null
      },
      smaller: smallerBy({ payload: smallerValue }),
    })
  })
}

{
  const name =
    '2. the channel and the thread go out as given; a channel that holds half of a surrogate pair is refused in one sentence, whatever allow-mentions says, and is never sent with another character in its place'
  const atoms = table([
    [4, 'a'], [2, 'builds'], [1, HIGH], [1, LOW], [1, '#'], [1, ' '], [1, FACE], [1, 'CH-000012'], [1, '&'], [1, '"'], [1, E_ACUTE], [1, BACKSLASH],
  ])
  /** The refusal, whole. Half of a pair names no conversation: nothing is put in its place. */
  const REFUSED = '`channel` holds half of a surrogate pair, which names no conversation and no message'
  test(name, () => {
    const seen = { built: 0, refused: 0 }
    const total = forAll(name, {
      cases: 600,
      generate: (rand) => ({ channel: textOf(rand, atoms, 1, 6), thread: rand.pick([null, 'MSG-000312', 'MSG-1']), mode: rand.pick(MODES) }),
      check: ({ channel, thread, mode }) => {
        const built = build({ message: 'done', mode, channel, thread })
        // Two halves that stand side by side in the right order are one character, and no half.
        const whole = channel.isWellFormed()
        if (!built.ok) {
          if (whole) return 'a well-formed channel with no token in it was refused: ' + built.error.message
          seen.refused += 1
          return built.error.message === REFUSED ? null : 'a channel that holds half of a pair was refused in other words: ' + built.error.message
        }
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        if (!whole) return 'with allow-mentions ' + mode + ', a channel that holds half of a pair was sent, as ' + show(body['channel'])
        seen.built += 1
        const expected = withRouting({ text: 'done' }, { channel, thread })
        if (!isDeepStrictEqual(body, expected)) return 'the body is ' + show(body) + ' and not ' + show(expected)
        return built.warnings.length === 0 ? null : 'a channel that went out as given left the warnings ' + show(built.warnings)
      },
      smaller: smallerBy({ channel: smallerText }),
    })
    spread(seen.built * 2 >= total, 'too few of the generated channels were built: ' + seen.built + ' of ' + total)
    spread(seen.refused * 4 >= total, 'too few of the generated channels were refused: ' + seen.refused + ' of ' + total)
  })
}

// ---------------------------------------------------------------------------
// 3. A value never makes a token, a mention or a code span.

/**
 * An ordinary word for each name. No generated template can spell one.
 * @type {Record<string, string>}
 */
const WORDS = { A: 'kiwi', B: 'plum', C: 'yuzu' }

/**
 * The template's own stretches of a text that was built with ordinary words.
 * @param {string} text
 * @param {string[]} words The word of each placeholder, in order.
 * @returns {string[] | null} One stretch more than there are words, or null when a word is missing.
 */
function ownStretches(text, words) {
  const own = []
  let from = 0
  for (const word of words) {
    const at = text.indexOf(word, from)
    if (at === -1) return null
    own.push(text.slice(from, at))
    from = at + word.length
  }
  own.push(text.slice(from))
  return own
}

/**
 * What the two readers make of a built text. Every place is given by the
 * template's own characters: in which stretch it lies, and how far in.
 * @param {string} text
 * @param {number[]} lengths The lengths of the stretches in order: own, inserted, own, ..., own.
 */
function readingOf(text, lengths) {
  /** @param {number} position */
  const where = (position) => {
    if (position < 0) return 'the end'
    let from = 0
    for (let i = 0; i < lengths.length; i += 1) {
      const to = from + (lengths[i] ?? 0)
      if (position < to) return (i % 2 === 0 ? 'own ' : 'value ') + (i >> 1) + '+' + (position - from)
      from = to
    }
    return 'past the end'
  }
  const first = new Map(mentionsAsItStands(text).map((mention) => [mention.start, mention.kind]))
  const second = new Map(mentionsWithoutCode(text).map((mention) => [mention.start, mention.kind]))
  let backticks = 0
  let from = 0
  for (let i = 0; i < lengths.length; i += 1) {
    const to = from + (lengths[i] ?? 0)
    if (i % 2 === 0) backticks += text.slice(from, to).split(BT).length - 1
    from = to
  }
  return {
    asItStands: tokensAsItStands(text).map((token) => [where(token.start), where(token.end), first.get(token.start) ?? 'no mention'].join(' ')),
    withoutCode: tokensWithoutCode(text).map((token) => [where(token.start), where(token.end), second.get(token.start) ?? 'no mention'].join(' ')),
    code: codeOf(text).map((region) => [region.kind, where(region.start), where(region.end)].join(' ')),
    backticksOutsideValues: backticks,
  }
}

/**
 * Do the readers make the same of two built texts?
 * @param {string} withWords
 * @param {number[]} wordLengths
 * @param {string} withValues
 * @param {number[]} valueLengths
 * @returns {string | null}
 */
function readingProblem(withWords, wordLengths, withValues, valueLengths) {
  const expected = readingOf(withWords, wordLengths)
  const got = readingOf(withValues, valueLengths)
  if (isDeepStrictEqual(got, expected)) return null
  return 'with these values the readers make ' + show(got) + ' of ' + showText(withValues) + ', and with ordinary words ' + show(expected) + ' of ' + showText(withWords)
}

{
  const name =
    '3. one placeholder, any value: the tokens of both readers, the code and the backticks are those of the template built with an ordinary word, at the same places'
  test(name, () => {
    const seen = { accepted: 0 }
    const total = forAll(name, {
      cases: 4000,
      generate: (rand) => ({
        before: textOf(rand, TEMPLATE, 0, 8) + rand.pick(['', ' ', ' ', BT]),
        after: rand.pick(['', ' ', ' ', BT]) + textOf(rand, TEMPLATE, 0, 8),
        value: rand.chance(0.1) ? rand.pick(['', ZERO_WIDTH, HIGH]) : textOf(rand, VALUE, 0, 12),
        mode: rand.pick(MODES),
      }),
      check: ({ before, after, value, mode }) => {
        const template = before + '${env:A}' + after
        const base = build({ message: template, mode, env: { A: WORDS['A'] }, names: ['A'] })
        if (!base.ok) return null
        const got = build({ message: template, mode, env: { A: value }, names: ['A'] })
        if (!got.ok) return 'accepted with an ordinary word, refused with this value: ' + got.error.message
        const word = read(base.bytes)
        const valued = read(got.bytes)
        if (word.problem !== null) return word.problem
        if (valued.problem !== null) return valued.problem
        seen.accepted += 1
        const withWord = String(word.body['text'])
        const text = String(valued.body['text'])
        const own = ownStretches(withWord, [WORDS['A'] ?? ''])
        if (own === null) return 'the ordinary word does not stand in the text that was built with it'
        const head = own[0] ?? ''
        const tail = own[1] ?? ''
        if (text.length < head.length + tail.length || !text.startsWith(head) || !text.endsWith(tail)) {
          return "the template's own characters differ with this value: " + showText(text) + ' against ' + showText(withWord)
        }
        const inserted = text.slice(head.length, text.length - tail.length)
        return (
          insertedProblem(inserted) ??
          readingProblem(withWord, [head.length, (WORDS['A'] ?? '').length, tail.length], text, [head.length, inserted.length, tail.length])
        )
      },
      smaller: smallerBy({ value: smallerText, before: smallerText, after: smallerText }),
    })
    spread(seen.accepted * 5 >= total, 'too few of the generated templates were accepted: ' + seen.accepted + ' of ' + total)
  })
}

/** Little but tokens and code: what decides whether a value stands inside a token. */
const TOKENS_AND_CODE = table([
  [3, '<'], [3, '>'], [2, BT + '<' + BT], [2, BT + '>' + BT], [3, PERSON], [2, '<!here>'], [1, '<@>'], [1, LINK],
  [4, ' '], [3, 'a'], [2, BT], [1, FENCE], [1, '|'], [1, '&lt;'], [1, LF],
])

/**
 * The token of the body that an inserted value is part of, if a scan finds one.
 * @param {{ before: string, after: string, mode: 'none' | 'users' | 'all' }} input A template with one placeholder.
 * @param {{ accepted: number }} seen
 * @param {(text: string, at: number) => Token[]} scan The tokens to look in, given the text and where the value stands.
 * @returns {string | null}
 */
function valueInToken(input, seen, scan) {
  const word = WORDS['A'] ?? ''
  const built = build({ message: input.before + '${env:A}' + input.after, mode: input.mode, env: { A: word }, names: ['A'] })
  if (!built.ok) return null
  const { problem, body } = read(built.bytes)
  if (problem !== null) return problem
  seen.accepted += 1
  const text = String(body['text'])
  const at = text.indexOf(word)
  if (at === -1) return 'the value does not stand in the text'
  const token = scan(text, at).find((found) => found.start < at && at + word.length - 1 < found.end)
  if (token === undefined) return null
  return 'the value is part of the token ' + showText(text.slice(token.start, token.end + 1)) + ' of the text ' + showText(text)
}

for (const [reader, scan] of /** @type {[string, (text: string, at: number) => Token[]][]} */ ([
  ['the reader of the text as it stands', (text) => tokensAsItStands(text)],
  ['the reader that takes code out first', (text, at) => (inCode(codeOf(text), at) ? [] : tokensWithoutCode(text))],
])) {
  const name = '3. in the body that is sent, ' + reader + ' takes no inserted value as part of a token'
  test(name, () => {
    const seen = { accepted: 0 }
    const total = forAll(name, {
      cases: 20000,
      generate: (rand) => {
        const atoms = rand.chance(0.8) ? TOKENS_AND_CODE : TEMPLATE
        return {
          before: textOf(rand, atoms, 0, 8) + rand.pick(['', ' ', ' ', BT]),
          after: rand.pick(['', ' ', ' ', BT]) + textOf(rand, atoms, 0, 8),
          mode: rand.pick(MODES),
        }
      },
      check: (input) => valueInToken(input, seen, scan),
      smaller: smallerBy({ before: smallerText, after: smallerText }),
    })
    spread(seen.accepted * 5 >= total, 'too few of the generated templates were accepted: ' + seen.accepted + ' of ' + total)
  })
}

{
  const name =
    '3. several placeholders: the text is the template with each value made safe in the order the rule gives, an empty one beside a backtick as one blank; both readers see the tokens of the template'
  test(name, () => {
    const seen = { accepted: 0 }
    const listed = ['A', 'B', 'C']
    const total = forAll(name, {
      cases: 4000,
      generate: (rand) => {
        const atoms = rand.chance(0.5) ? TEMPLATE : MILD
        const slots = rand.range(2, 3)
        /** @type {string[]} */
        const own = []
        /** @type {string[]} */
        const names = []
        for (let i = 0; i <= slots; i += 1) own.push(rand.pick(['', ' ', BT]) + textOf(rand, atoms, 0, 4) + rand.pick(['', ' ', BT]))
        for (let i = 0; i < slots; i += 1) names.push(rand.pick(['A', 'A', 'B', 'C']))
        /** @type {Record<string, string>} */
        const env = {}
        for (const key of listed) {
          if (rand.chance(0.15)) continue
          env[key] = rand.chance(0.3) ? rand.pick(['', ZERO_WIDTH, HIGH + JOINER, NUL]) : noPair(textOf(rand, VALUE, 1, 8))
        }
        return { own, names, env, mode: rand.pick(MODES) }
      },
      check: (/** @type {{ own: string[], names: string[], env: Record<string, string>, mode: Mode }} */ { own, names, env, mode }) => {
        let template = own[0] ?? ''
        names.forEach((key, i) => {
          template += '${env:' + key + '}' + (own[i + 1] ?? '')
        })
        const base = build({ message: template, mode, env: WORDS, names: listed })
        if (!base.ok) return null
        const got = build({ message: template, mode, env, names: listed })
        if (!got.ok) return 'accepted with ordinary words, refused with these values: ' + got.error.message
        const word = read(base.bytes)
        const valued = read(got.bytes)
        if (word.problem !== null) return word.problem
        if (valued.problem !== null) return valued.problem
        seen.accepted += 1
        const withWords = String(word.body['text'])
        const text = String(valued.body['text'])
        const stretches = ownStretches(withWords, names.map((key) => WORDS[key] ?? ''))
        if (stretches === null) return 'an ordinary word does not stand in the text that was built with it'
        let expected = stretches[0] ?? ''
        const wordLengths = [expected.length]
        const valueLengths = [expected.length]
        names.forEach((key, i) => {
          let inserted = madeSafe(env[key] ?? '')
          if (inserted === '' && ((own[i] ?? '').endsWith(BT) || (own[i + 1] ?? '').startsWith(BT))) inserted = ' '
          const next = stretches[i + 1] ?? ''
          expected += inserted + next
          wordLengths.push((WORDS[key] ?? '').length, next.length)
          valueLengths.push(inserted.length, next.length)
        })
        if (text !== expected) return 'the text is ' + showText(text) + ' and not ' + showText(expected)
        return readingProblem(withWords, wordLengths, text, valueLengths)
      },
      smaller: smallerBy({ env: smallerValue, own: smallerValue }),
    })
    spread(seen.accepted * 10 >= total, 'too few of the generated templates were accepted: ' + seen.accepted + ' of ' + total)
  })
}

/**
 * What the rules of position say of a template in which SLOT stands for each
 * placeholder: 'refuse' when one refuses it, 'expand' when none does, and
 * 'either' where a rule can be read both ways:
 * - a placeholder inside code, where that code stands between a `<` and the
 *   next `>` once code is taken out;
 * - a placeholder between a `<` before a code block and a `>` behind it;
 * - an address that the template's characters spell only across a placeholder.
 * @param {string} marked
 * @returns {'refuse' | 'expand' | 'either'}
 */
function ruleOf(marked) {
  const asItStands = tokensAsItStands(marked)
  const withoutCode = tokensWithoutCode(marked)
  const acrossBlocks = tokensAcrossBlocks(marked)
  const code = codeOf(marked)
  /** @type {'expand' | 'either'} */
  let rule = 'expand'
  for (let at = 0; at < marked.length; at += 1) {
    if (marked[at] !== SLOT) continue
    /** @param {Token} token */
    const around = (token) => token.start < at && at < token.end
    if (asItStands.some(around)) return 'refuse'
    if (!inCode(code, at) && withoutCode.some(around)) return 'refuse'
    if (acrossBlocks.some(around)) rule = 'either'
    // The word the placeholder stands in: what lies between two whitespace characters.
    let from = at
    while (from > 0 && !/\s/.test(marked[from - 1] ?? '')) from -= 1
    let to = at + 1
    while (to < marked.length && !/\s/.test(marked[to] ?? '')) to += 1
    const word = marked.slice(from, to)
    if (/[<>]/.test(word)) return 'refuse'
    const stretches = word.split(SLOT)
    if (stretches.some((stretch) => /https?:\/\//i.test(stretch))) return 'refuse'
    if (/https?:\/\//i.test(stretches.join(''))) rule = 'either'
  }
  return rule
}

/** A template's own characters, with the start of an address in other letter cases too. */
const ADDRESSED = table([...COMMON, [3, FENCE], [2, 'HTTPS://'], [2, 'Http://'], [1, 'hTTp://'], [1, 'x.test/HTTP://']])

/**
 * A template with one or two placeholders, each written as SLOT.
 * @param {Rand} rand
 */
function slotCase(rand) {
  let marked = textOf(rand, ADDRESSED, 0, 6)
  for (let slots = rand.chance(0.8) ? 1 : 2; slots > 0; slots -= 1) {
    marked += rand.pick(['', ' ', ' ', BT]) + SLOT + rand.pick(['', ' ', ' ', BT]) + textOf(rand, ADDRESSED, 0, 6)
  }
  return { marked, listed: rand.chance(0.9), mode: rand.pick(MODES) }
}

{
  const name =
    '3. a placeholder is refused where either reader would take it as part of a token, where its word holds an address or an angle bracket, and when its name is not listed'
  test(name, () => {
    const seen = { refused: 0 }
    const total = forAll(name, {
      cases: 5000,
      generate: slotCase,
      check: ({ marked, listed, mode }) => {
        if (listed && ruleOf(marked) !== 'refuse') return null
        seen.refused += 1
        const built = build({ message: marked.replaceAll(SLOT, '${env:A}'), mode, env: { A: WORDS['A'] }, names: listed ? ['A'] : ['B'] })
        return built.ok ? 'the template was accepted, and its body is ' + showText(built.bytes.toString('utf8')) : null
      },
      smaller: smallerBy({ marked: smallerText }),
    })
    spread(seen.refused * 5 >= total, 'too few of the generated templates were to be refused: ' + seen.refused + ' of ' + total)
  })
}

{
  const name = '3. a placeholder that no rule of position refuses is replaced by its value'
  test(name, () => {
    const seen = { expanded: 0 }
    const total = forAll(name, {
      cases: 5000,
      generate: slotCase,
      check: ({ marked }) => {
        if (ruleOf(marked) !== 'expand') return null
        seen.expanded += 1
        const built = build({ message: marked.replaceAll(SLOT, '${env:A}'), mode: 'all', env: { A: WORDS['A'] }, names: ['A'] })
        if (!built.ok) return 'the template was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const expected = marked.replaceAll(SLOT, WORDS['A'] ?? '')
        return body['text'] === expected ? null : 'the text is ' + showText(String(body['text'])) + ' and not ' + showText(expected)
      },
      smaller: smallerBy({ marked: smallerText }),
    })
    spread(seen.expanded * 5 >= total, 'too few of the generated templates were to be expanded: ' + seen.expanded + ' of ' + total)
  })
}

{
  const name = '3. an empty value beside a backtick of the template is one blank, and nothing anywhere else'
  const sides = ['', '', 'a', ' ', BT, 'a' + BT, BT + BT, FENCE, BT + ' ', LF]
  test(name, () => {
    forAll(name, {
      cases: 1500,
      generate: (rand) => ({
        before: textOf(rand, MILD, 0, 3) + rand.pick(sides),
        after: rand.pick(sides.map((side) => Array.from(side).reverse().join(''))) + textOf(rand, MILD, 0, 3),
        empty: rand.pick([null, '', ZERO_WIDTH, HIGH, JOINER + BOM, NUL + ESC, PRIVATE]),
        mode: rand.pick(MODES),
      }),
      check: ({ before, after, empty, mode }) => {
        const template = before + '${env:A}' + after
        const base = build({ message: template, mode, env: { A: WORDS['A'] }, names: ['A'] })
        if (!base.ok) return null
        const got = build({ message: template, mode, env: empty === null ? {} : { A: empty }, names: ['A'] })
        if (!got.ok) return 'accepted with an ordinary word, refused with an empty value: ' + got.error.message
        const word = read(base.bytes)
        const valued = read(got.bytes)
        if (word.problem !== null) return word.problem
        if (valued.problem !== null) return valued.problem
        const own = ownStretches(String(word.body['text']), [WORDS['A'] ?? ''])
        if (own === null) return 'the ordinary word does not stand in the text that was built with it'
        const expected = (own[0] ?? '') + (before.endsWith(BT) || after.startsWith(BT) ? ' ' : '') + (own[1] ?? '')
        return valued.body['text'] === expected ? null : 'the text is ' + showText(String(valued.body['text'])) + ' and not ' + showText(expected)
      },
      smaller: smallerBy({ before: smallerText, after: smallerText }),
    })
  })
}

{
  const name = '3. a value is made safe in the order the rule gives: line ends to blanks, four categories out, cut at 1,000 characters, entities, a backtick to an apostrophe'
  test(name, () => {
    forAll(name, {
      cases: 3000,
      generate: (rand) => {
        const value = textOf(rand, VALUE, 0, 30)
        return { value: rand.chance(0.1) ? value.repeat(rand.range(20, 80)) : value }
      },
      check: ({ value }) => {
        const got = escapeValue(value)
        const bad = insertedProblem(got)
        if (bad !== null) return bad
        // A CR LF pair is one line break or two characters: either reading of the rule is taken.
        const readings = [cleaned(pairsAsOne(value)), cleaned(value)]
        if (readings.some((reading) => pointsOf(reading) <= VALUE_POINTS && got === entities(reading))) return null
        if (readings.every((reading) => pointsOf(reading) <= VALUE_POINTS)) {
          return 'the value went in as ' + showText(got) + ' and not as ' + showText(entities(readings[0] ?? ''))
        }
        // Cut: what is kept starts as the value does, up to the last character at least.
        const kept = readings.some((reading) => got.startsWith(entities(Array.from(reading).slice(0, VALUE_POINTS - 1).join(''))))
        return kept ? null : 'a value over 1,000 characters was not cut to its own start: ' + showText(got)
      },
      smaller: smallerBy({ value: smallerText }),
    })
  })
}

// ---------------------------------------------------------------------------
// 4. A value never changes a payload's structure.

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * Compare two bodies. Strings may differ, and where they do is noted; any
 * other difference is a problem.
 * @param {unknown} left
 * @param {unknown} right
 * @param {string} path
 * @param {string[]} differing
 * @returns {string | null}
 */
function shapeProblem(left, right, path, differing) {
  if (typeof left === 'string' && typeof right === 'string') {
    if (left !== right) differing.push(path)
    return null
  }
  if (Array.isArray(left) && Array.isArray(right)) {
    if (left.length !== right.length) return 'the list at ' + path + ' has ' + right.length + ' items and not ' + left.length
    for (let i = 0; i < left.length; i += 1) {
      const problem = shapeProblem(left[i], right[i], path + '[' + i + ']', differing)
      if (problem !== null) return problem
    }
    return null
  }
  if (isRecord(left) && isRecord(right)) {
    const keys = Object.keys(left)
    if (!isDeepStrictEqual(Object.keys(right), keys)) return 'the keys at ' + path + ' are ' + show(Object.keys(right)) + ' and not ' + show(keys)
    for (const key of keys) {
      const problem = shapeProblem(left[key], right[key], path + '.' + key, differing)
      if (problem !== null) return problem
    }
    return null
  }
  return Object.is(left, right) ? null : 'the value at ' + path + ' is ' + show(right) + ' and not ' + show(left)
}

/**
 * Is this the place of a button's label, which may be shortened?
 * @param {Record<string, unknown>} payload
 * @param {string} path
 * @returns {boolean}
 */
function isLabel(payload, path) {
  const match = /^\$\.blocks\[(\d+)\]\.elements\[\d+\]\.text(?:\.text)?$/.exec(path)
  if (match === null) return false
  const blocks = payload['blocks']
  const block = Array.isArray(blocks) ? blocks[Number(match[1])] : undefined
  return isRecord(block) && block['type'] === 'actions'
}

{
  const name =
    '4. any values: the body has the keys, the list lengths and the other values of the same payload built with ordinary words; only the strings of fields that hold a placeholder differ, and by the value alone'
  test(name, () => {
    const seen = { accepted: 0 }
    const names = ['A', 'B']
    const total = forAll(name, {
      cases: 2000,
      generate: (rand) => {
        const plain = () => textOf(rand, RICH, 0, 5)
        const slotted = () =>
          textOf(rand, MILD, 0, 4) + rand.pick(['', ' ', ' ']) + '${env:' + rand.pick(names) + '}' + rand.pick(['', ' ', ' ']) + textOf(rand, MILD, 0, 4)
        /** @type {Record<string, string>} */
        const env = {}
        for (const key of names) if (rand.chance(0.9)) env[key] = textOf(rand, VALUE, 0, 10)
        return { payload: payloadOf(rand, plain, () => (rand.chance(0.35) ? slotted() : plain())), env, mode: rand.pick(MODES) }
      },
      check: ({ payload, env, mode }) => {
        const base = build({ payload, mode, env: WORDS, names })
        if (!base.ok) return null
        const got = build({ payload, mode, env, names })
        if (!got.ok) return 'accepted with ordinary words, refused with these values: ' + got.error.message
        const word = read(base.bytes)
        const valued = read(got.bytes)
        if (word.problem !== null) return word.problem
        if (valued.problem !== null) return valued.problem
        if (holdsPlaceholder(payload)) seen.accepted += 1
        /** @type {string[]} */
        const differing = []
        const shape = shapeProblem(word.body, valued.body, '$', differing)
        if (shape !== null) return shape
        const templates = new Map(stringsOf(payload).map((entry) => [entry.path, entry.text]))
        for (const path of differing) {
          if (!(templates.get(path) ?? '').includes('${env:')) return 'the string at ' + path + ' differs, and its field holds no placeholder'
        }
        // A field with one placeholder: its string differs by the inserted value alone.
        const withWords = new Map(stringsOf(word.body).map((entry) => [entry.path, entry.text]))
        const withValues = new Map(stringsOf(valued.body).map((entry) => [entry.path, entry.text]))
        for (const [path, template] of templates) {
          const slots = Array.from(template.matchAll(/\$\{env:([AB])\}/g), (match) => match[1] ?? '')
          if (slots.length !== 1) continue
          const own = ownStretches(withWords.get(path) ?? '', [WORDS[slots[0] ?? ''] ?? ''])
          if (own === null) {
            if (isLabel(payload, path)) continue
            return 'the ordinary word does not stand in the string at ' + path
          }
          const text = withValues.get(path) ?? ''
          const head = own[0] ?? ''
          const tail = own[1] ?? ''
          if (text.length < head.length + tail.length || !text.startsWith(head) || !text.endsWith(tail)) {
            return 'at ' + path + " the template's own characters differ with this value: " + showText(text) + ' against ' + showText(withWords.get(path) ?? '')
          }
          const bad = insertedProblem(text.slice(head.length, text.length - tail.length))
          if (bad !== null) return 'at ' + path + ' ' + bad
        }
        return null
      },
      smaller: smallerBy({ env: smallerValue, payload: smallerValue }),
    })
    spread(seen.accepted * 4 >= total, 'too few of the generated payloads held a placeholder and were accepted: ' + seen.accepted + ' of ' + total)
  })
}

// ---------------------------------------------------------------------------
// 5. A placeholder is expanded in each field the rule lists, and refused in every other.

/**
 * The fields a value may go into, as places in a payload: `*` is any item of
 * a list, and `*<type>` an item whose `type` is that one.
 */
const TEXT_FIELDS = [
  'text',
  'attachments.*.pretext',
  'attachments.*.title',
  'attachments.*.text',
  'attachments.*.author_name',
  'attachments.*.footer',
  'attachments.*.fallback',
  'attachments.*.fields.*.title',
  'attachments.*.fields.*.value',
  'blocks.*<section>.text',
  'blocks.*<section>.text.text',
  'blocks.*<section>.fields.*',
  'blocks.*<section>.fields.*.text',
  'blocks.*<header>.text',
  'blocks.*<header>.text.text',
  'blocks.*<context>.elements.*.text',
  'blocks.*<image>.title',
  'blocks.*<image>.title.text',
  'blocks.*<image>.alt_text',
  'blocks.*<actions>.elements.*<button>.text',
  'blocks.*<actions>.elements.*<button>.text.text',
]

/**
 * Does the table list this place?
 * @param {unknown} payload
 * @param {(string | number)[]} path
 * @returns {boolean}
 */
function takesValue(payload, path) {
  return TEXT_FIELDS.some((pattern) => {
    const steps = pattern.split('.')
    if (steps.length !== path.length) return false
    /** @type {any} */
    let node = payload
    for (let i = 0; i < steps.length; i += 1) {
      const step = steps[i] ?? ''
      const key = path[i]
      const item = /^\*(?:<(\w+)>)?$/.exec(step)
      if (item === null) {
        if (key !== step) return false
      } else if (typeof key !== 'number') {
        return false
      }
      node = node?.[/** @type {string | number} */ (key)]
      if (item !== null && item[1] !== undefined && !(isRecord(node) && node['type'] === item[1])) return false
    }
    return true
  })
}

const FILLER = ['build', 'passed', 'main', 'deploy 42', 'ok', 'v1.2.3', 'Release', 'tests']

/**
 * A payload that holds every kind of field, each with plain words in it.
 * @param {Rand} rand
 * @returns {Record<string, unknown>}
 */
function everyField(rand) {
  const w = () => rand.pick(FILLER)
  /** @param {string} text */
  const object = (text) => ({ type: rand.pick(['mrkdwn', 'plain_text']), text })
  return {
    text: w(),
    username: w(),
    icon_url: 'https://x.test/icon.png',
    icon_emoji: ':rocket:',
    attachments: [
      {
        color: '#36a64f',
        pretext: w(),
        author_name: w(),
        author_link: 'https://x.test/author',
        author_icon: 'https://x.test/author.png',
        title: w(),
        title_link: 'https://x.test/title',
        text: w(),
        fields: [{ title: w(), value: w(), short: true }, { title: w(), value: w() }],
        image_url: 'https://x.test/image.png',
        thumb_url: 'https://x.test/thumb.png',
        footer: w(),
        footer_icon: 'https://x.test/footer.png',
        fallback: w(),
        callback_id: w(),
        mrkdwn_in: ['text', 'pretext'],
      },
      { fallback: w(), text: w() },
    ],
    blocks: [
      { type: 'section', block_id: w(), text: object(w()), fields: [object(w()), w()] },
      { type: 'section', text: w() },
      { type: 'header', text: { type: 'plain_text', text: w() } },
      { type: 'header', text: w() },
      {
        type: 'context',
        elements: [{ type: 'mrkdwn', text: w() }, { type: 'plain_text', text: w() }, { type: 'image', image_url: 'https://x.test/c.png', alt_text: w() }],
      },
      { type: 'image', image_url: 'https://x.test/i.png', alt_text: w(), title: { type: 'plain_text', text: w() } },
      { type: 'image', image_url: 'https://x.test/j.png', alt_text: w(), title: w() },
      {
        type: 'actions',
        elements: [
          { type: 'button', text: { type: 'plain_text', text: w() }, url: 'https://x.test/go', action_id: w(), value: w(), style: 'primary' },
          { type: 'button', text: w(), action_id: w() },
          { type: 'static_select', placeholder: { type: 'plain_text', text: w() }, action_id: w() },
        ],
      },
      { type: 'divider', block_id: w() },
      { type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: w() }] }] },
      { type: 'video', title: { type: 'plain_text', text: w() }, description: { type: 'plain_text', text: w() }, alt_text: w() },
    ],
  }
}

/**
 * The place of every string of a value, or of every object below its top.
 * @param {unknown} value
 * @param {'strings' | 'objects'} what
 * @param {(string | number)[]} [path]
 * @param {(string | number)[][]} [out]
 * @returns {(string | number)[][]}
 */
function placesOf(value, what, path = [], out = []) {
  if (typeof value === 'string') {
    if (what === 'strings') out.push(path)
  } else if (Array.isArray(value)) {
    value.forEach((item, i) => placesOf(item, what, [...path, i], out))
  } else if (isRecord(value)) {
    if (what === 'objects' && path.length > 0) out.push(path)
    for (const [key, item] of Object.entries(value)) placesOf(item, what, [...path, key], out)
  }
  return out
}

/**
 * A copy of a payload with one place set.
 * @param {unknown} payload
 * @param {(string | number)[]} path
 * @param {unknown} value
 * @returns {unknown}
 */
function setAt(payload, path, value) {
  const copy = structuredClone(payload)
  /** @type {any} */
  let node = copy
  for (const key of path.slice(0, -1)) node = node[key]
  node[/** @type {string | number} */ (path[path.length - 1])] = value
  return copy
}

{
  const name = '5. one placeholder at a random place of a payload: replaced by its value in each field the rule lists, refused in every other and in a key'
  test(name, () => {
    const seen = { expanded: 0, refused: 0 }
    const word = WORDS['A'] ?? ''
    const total = forAll(name, {
      cases: 2000,
      generate: (rand) => {
        const payload = everyField(rand)
        const slot = '${env:A}'
        const w = () => rand.pick(FILLER)
        const template = rand.pick([slot, w() + ' ' + slot, slot + ' ' + w(), w() + ' ' + slot + ' ' + w(), w() + slot])
        const asKey = rand.chance(0.1)
        return { payload, template, asKey, path: rand.pick(placesOf(payload, asKey ? 'objects' : 'strings')), mode: rand.pick(MODES) }
      },
      check: ({ payload, template, asKey, path, mode }) => {
        const names = ['A']
        const env = { A: word }
        const written = template.replace('${env:A}', word)
        const place = path.join('.')
        const control = build({ payload: setAt(payload, asKey ? [...path, written] : path, asKey ? 'x' : written), mode, env, names })
        if (!control.ok) return 'the payload is refused with no placeholder in it: ' + control.error.message
        const built = build({ payload: setAt(payload, asKey ? [...path, template] : path, asKey ? 'x' : template), mode, env, names })
        if (asKey || !takesValue(payload, path)) {
          seen.refused += 1
          return built.ok ? 'a placeholder was accepted ' + (asKey ? 'in a key of ' : 'at ') + place : null
        }
        seen.expanded += 1
        if (!built.ok) return 'a placeholder was refused at ' + place + ': ' + built.error.message
        const expected = read(control.bytes)
        const got = read(built.bytes)
        if (expected.problem !== null) return expected.problem
        if (got.problem !== null) return got.problem
        return isDeepStrictEqual(got.body, expected.body) ? null : 'with a placeholder at ' + place + ' the body is ' + show(got.body) + ' and not ' + show(expected.body)
      },
    })
    spread(seen.expanded * 5 >= total && seen.refused * 5 >= total, 'the places were not spread: ' + show(seen) + ' of ' + total)
  })
}

{
  const name = '5. a name that escape-env does not list is refused; a listed name stands for its value, and for nothing when it is not set'
  const first = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_'
  test(name, () => {
    forAll(name, {
      cases: 1500,
      generate: (rand) => {
        let key = first[rand.int(first.length)] ?? 'a'
        for (let n = rand.int(11); n > 0; n -= 1) key += (first + '0123456789')[rand.int(first.length + 10)] ?? '0'
        return { key: 'v' + key, listed: rand.chance(0.7), set: rand.chance(0.5), inPayload: rand.chance(0.4), mode: rand.pick(MODES) }
      },
      check: ({ key, listed, set, inPayload, mode }) => {
        const template = 'a ${env:' + key + '} b'
        const built = build({
          ...(inPayload ? { payload: { attachments: [{ title: template }] } } : { message: template }),
          mode,
          env: set ? { [key]: 'kiwi' } : {},
          names: listed ? [key] : [key + '_'],
        })
        if (!listed) return built.ok ? 'a name that is not listed was accepted' : null
        if (!built.ok) return 'a listed name was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const text = inPayload ? body['attachments']?.[0]?.['title'] : body['text']
        const expected = set ? 'a kiwi b' : 'a  b'
        return text === expected ? null : 'the text is ' + show(text) + ' and not ' + show(expected)
      },
    })
  })
}

{
  const name = '5. a listed name that is not set stands for nothing, also when every object has a member of that name'
  const inherited = [
    'constructor', 'toString', 'valueOf', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable', 'toLocaleString',
    '__proto__', '__defineGetter__', '__lookupSetter__',
  ]
  test(name, () => {
    forAll(name, {
      cases: 200,
      generate: (rand) => ({ key: rand.pick(inherited), set: rand.chance(0.3), mode: rand.pick(MODES) }),
      check: ({ key, set, mode }) => {
        const built = build({ message: 'a ${env:' + key + '} b', mode, env: set ? Object.fromEntries([[key, 'kiwi']]) : {}, names: [key] })
        if (!built.ok) return 'a listed name was refused: ' + built.error.message
        const { problem, body } = read(built.bytes)
        if (problem !== null) return problem
        const expected = set ? 'a kiwi b' : 'a  b'
        return body['text'] === expected ? null : 'the text is ' + show(body['text']) + ' and not ' + show(expected)
      },
    })
  })
}

// ---------------------------------------------------------------------------
// 6. Every body starts with `{`, holds no raw `&`, is UTF-8 JSON and fits the
//    size, or the input is refused.

const ENCODER = new TextEncoder()

/**
 * The size of a body written with no space, every `&` as its JSON escape.
 * @param {unknown} body
 * @returns {number}
 */
function compactBytes(body) {
  return ENCODER.encode(JSON.stringify(body).split('&').join(BACKSLASH + 'u0026')).length
}

/**
 * What every body is held to, whatever went in.
 * @param {Uint8Array} bytes
 * @returns {{ problem: string, body: null } | { problem: null, body: Record<string, any> }}
 */
function readWhole(bytes) {
  const got = read(bytes)
  if (got.problem !== null) return got
  const halved = [...stringsOf(got.body), ...keysOf(got.body)].find((entry) => !entry.text.isWellFormed())
  if (halved !== undefined) return { problem: 'the string ' + halved.path + ' of the body holds half a pair: ' + showText(halved.text), body: null }
  return got
}

/** The bytes of `{"text":""}`: what a message's body holds besides its text. */
const MESSAGE_FRAME = 11

/**
 * @typedef {object} SizeCase
 * @property {'message' | 'slots' | 'payload' | 'payload with slots' | 'letters' | 'costly' | 'at the size'} kind
 * @property {Spec} spec
 */

/**
 * Inputs of every size, most of them costly to write.
 * @param {Rand} rand
 * @returns {SizeCase}
 */
function sizeCase(rand) {
  const mode = rand.pick(MODES)
  const routing = routingOf(rand)
  const names = ['A', 'B']
  const values = () => ({ A: longText(rand, VALUE, rand.range(0, 1500)), B: rand.pick(['&', '<', '"', BT, FACE]).repeat(rand.range(0, 1200)) })
  switch (rand.int(8)) {
    case 0:
      return { kind: 'message', spec: { message: longText(rand, HEAVY, rand.range(2000, 30000)), mode, ...routing } }
    case 1: {
      let message = ''
      for (let slots = rand.range(1, 30); slots > 0; slots -= 1) message += textOf(rand, MILD, 0, 6) + ' ${env:' + rand.pick(names) + '} '
      return { kind: 'slots', spec: { message, mode, env: values(), names, ...routing } }
    }
    case 2: {
      const plain = () => (rand.chance(0.12) ? longText(rand, HEAVY, rand.range(100, 5000)) : textOf(rand, RICH, 0, 6))
      const payload = payloadOf(rand, plain, plain)
      // Now and then one whose content is over the size for certain.
      if (rand.chance(0.2)) payload['text'] = longText(rand, rand.pick([HEAVY, RICH]), rand.range(17_000, 20_000))
      return { kind: 'payload', spec: { payload, mode, ...routing } }
    }
    case 3: {
      const plain = () => textOf(rand, RICH, 0, 6)
      const field = () =>
        rand.chance(0.5) ? textOf(rand, MILD, 0, 4) + ' ${env:' + rand.pick(names) + '} ' + textOf(rand, MILD, 0, rand.pick([4, 4, 400])) : plain()
      return { kind: 'payload with slots', spec: { payload: payloadOf(rand, plain, field), mode, env: values(), names, ...routing } }
    }
    case 4:
      return { kind: 'letters', spec: { message: rand.pick(['a', 'a', 'Z', '7']).repeat(CAP + rand.range(-400, 4000)), mode, ...routing } }
    case 5: {
      const costly = rand.pick(['&', '"', BACKSLASH, NUL, FACE, E_ACUTE, PERSON, LF, HIGH, '&amp;', BT + '<' + BT, DEL, LINE_SEP])
      return { kind: 'costly', spec: { message: costly.repeat(rand.range(900, 9000)), mode, ...routing } }
    }
    case 6:
      return { kind: 'at the size', spec: { message: 'a'.repeat(CAP - MESSAGE_FRAME + rand.range(-4, 40)), mode } }
    default:
      return { kind: 'message', spec: { message: textOf(rand, RICH, 1, 30), mode, ...routing } }
  }
}

/**
 * @param {SizeCase} input
 * @param {Record<string, number>} seen
 * @returns {string | null}
 */
function sizeProblem({ kind, spec }, seen) {
  const built = build(spec)
  const routing = { channel: spec.channel ?? null, thread: spec.thread ?? null }
  // A payload with no placeholder: its content is what it holds under the six keys, and where it goes.
  const content = kind === 'payload' ? withRouting(contentOf(/** @type {Record<string, unknown>} */ (spec.payload)), routing) : null
  if (!built.ok) {
    seen['refused'] = (seen['refused'] ?? 0) + 1
    if (kind === 'payload with slots' || (spec.message === undefined && !hasContent(spec.payload))) return null
    if (content === null) return 'a message is never refused for its size, and this one was: ' + built.error.message
    // Escaping a token makes a body longer by eight bytes for each < and > at most.
    const angles = [...stringsOf(content), ...keysOf(content)].reduce((n, entry) => n + entry.text.split(/[<>]/).length - 1, 0)
    const most = compactBytes(content) + (spec.mode === 'all' ? 0 : 8 * angles)
    return most <= CAP ? 'a payload whose body has at most ' + most + ' bytes was refused: ' + built.error.message : null
  }
  seen[kind] = (seen[kind] ?? 0) + 1
  const { problem, body } = readWhole(built.bytes)
  if (problem !== null) return problem
  if (content !== null) {
    // Nothing of a payload is cut but an inserted value, and an escape makes it no shorter.
    if (compactBytes(content) > CAP) return 'a payload of ' + compactBytes(content) + ' bytes was built, in ' + built.bytes.length
    // Every mention allowed: the body is known to the byte.
    if (spec.mode === 'all' && !isDeepStrictEqual(body, content)) return 'the body is not the content of the payload'
  }
  if (kind === 'at the size') {
    const text = spec.message ?? ''
    const clipped = built.warnings.some((warning) => warning.code === 'message_clipped')
    if (text.length + MESSAGE_FRAME <= CAP) {
      if (body['text'] !== text || clipped) return 'a message whose body fits was not sent whole'
    } else {
      if (!clipped) return 'a message was cut and no warning says so'
      if (typeof body['text'] !== 'string' || !body['text'].endsWith(CLIP_NOTE)) return 'a message that was cut does not end with the note'
      if (!text.startsWith(body['text'].slice(0, -CLIP_NOTE.length))) return 'what is left of the message is not its start'
      if (built.bytes.length < CAP - 8) return 'a message of plain letters was cut to ' + built.bytes.length + ' bytes: more of it fits'
    }
  }
  return null
}

/**
 * A size case made smaller: runs of a long text made plain letters, then characters dropped.
 * @param {SizeCase} input
 * @returns {Generator<SizeCase>}
 */
function* smallerSize(input) {
  const { message, payload } = input.spec
  if (message !== undefined) {
    for (const less of plainerText(message)) yield { ...input, spec: { ...input.spec, message: less } }
    for (const less of smallerText(message)) yield { ...input, spec: { ...input.spec, message: less } }
  } else {
    for (const less of smallerValue(payload)) yield { ...input, spec: { ...input.spec, payload: less } }
  }
  for (const key of Object.keys(input.spec.env ?? {})) {
    for (const less of smallerText(input.spec.env?.[key] ?? '')) yield { ...input, spec: { ...input.spec, env: { ...input.spec.env, [key]: less } } }
  }
}

{
  const name = '6. every body starts with {, holds no raw &, is UTF-8 JSON of well-formed strings and has at most 16,384 bytes; a message is never refused for its size, a payload only when its content is over it'
  test(name, () => {
    /** @type {Record<string, number>} */
    const seen = {}
    forAll(name, { cases: 500, generate: sizeCase, check: (input) => sizeProblem(input, seen), smaller: smallerSize, budget: 400 })
    for (const kind of ['message', 'slots', 'payload', 'payload with slots', 'letters', 'costly', 'at the size', 'refused']) {
      spread((seen[kind] ?? 0) > 0, 'no case of the kind "' + kind + '" was seen: ' + show(seen))
    }
  })
}

/**
 * A payload with a value in its text and in every field of one attachment.
 * @param {number} fields
 * @param {string} filler
 * @param {(name: 'A' | 'B') => string} slot What stands where a value goes.
 * @returns {Record<string, any>}
 */
function cutPayload(fields, filler, slot) {
  return {
    text: 'top ' + slot('A') + ' end',
    attachments: [
      {
        fallback: filler,
        fields: Array.from({ length: fields }, (_, i) => ({ title: 't' + i, value: 'v ' + slot(i % 2 === 0 ? 'A' : 'B') + ' z' })),
      },
    ],
  }
}

/**
 * A text with its three entities read.
 * @param {string} text
 * @returns {string}
 */
function entitiesRead(text) {
  return text.split('&lt;').join('<').split('&gt;').join('>').split('&amp;').join('&')
}

{
  const name =
    '6. a payload over the size has its values cut, the longest first, until the body fits, and a warning says so; it is refused only when it is over the size without them'
  const sizes = [200, 3000, 9000, 14000, 15000, 16000, 16300, 16380, 16384, 16385, 16390, 16500, 17500, 20000, 30000]
  const lengths = [0, 5, 40, 300, 999, 1000]
  test(name, () => {
    const seen = { whole: 0, cut: 0, refused: 0 }
    forAll(name, {
      cases: 350,
      generate: (rand) => {
        const fields = rand.range(1, 12)
        const size = rand.pick(sizes) + rand.pick([0, 0, 0, rand.range(-6, 6)])
        const a = rand.pick(['v', 'v', 'v', '&', FACE, '"', E_ACUTE]).repeat(rand.pick(lengths))
        const b = rand.pick(['w', 'w', '&', '>']).repeat(rand.pick(lengths))
        return { fields, size, env: { A: a, B: b }, mode: rand.pick(MODES) }
      },
      check: ({ fields, size, env, mode }) => {
        const empty = cutPayload(fields, '', () => '')
        const filler = 'f'.repeat(Math.max(0, size - compactBytes(empty)))
        const own = compactBytes(cutPayload(fields, filler, () => ''))
        const whole = cutPayload(fields, filler, (key) => entities(env[key] ?? ''))
        const built = build({ payload: cutPayload(fields, filler, (key) => '${env:' + key + '}'), mode, env, names: ['A', 'B'] })
        if (own > CAP) {
          seen.refused += 1
          return built.ok ? 'a payload of ' + own + ' bytes without its values was built' : null
        }
        if (!built.ok) return 'a payload of ' + own + ' bytes without its values was refused: ' + built.error.message
        const { problem, body } = readWhole(built.bytes)
        if (problem !== null) return problem
        const warned = built.warnings.some((warning) => warning.code === 'values_clipped')
        if (compactBytes(whole) <= CAP) {
          seen.whole += 1
          if (!isDeepStrictEqual(body, whole)) return 'the values fit whole, and the body is ' + show(body)
          return warned ? 'a warning that values were cut, and they fit whole' : null
        }
        seen.cut += 1
        if (!warned) return 'values were cut for the size and no warning says so'
        // Where each value stands, what stands around it, and the value it is of.
        /** @type {[unknown, string, string, 'A' | 'B'][]} */
        const places = [[body['text'], 'top ', ' end', 'A']]
        for (let i = 0; i < fields; i += 1) places.push([body['attachments']?.[0]?.['fields']?.[i]?.['value'], 'v ', ' z', i % 2 === 0 ? 'A' : 'B'])
        const cut = []
        const uncut = []
        for (const [text, before, after, key] of places) {
          if (typeof text !== 'string' || text.length < before.length + after.length || !text.startsWith(before) || !text.endsWith(after)) {
            return 'the words around a value are not as written: ' + show(text)
          }
          const inserted = text.slice(before.length, text.length - after.length)
          const bad = insertedProblem(inserted)
          if (bad !== null) return bad
          const value = env[key] ?? ''
          const points = Array.from(entitiesRead(inserted))
          if (points.join('') === value) {
            uncut.push(points.length)
            continue
          }
          // What is left of a cut value is its start, with one character at most behind it to mark the cut.
          const kept = value.startsWith(points.join('')) ? points.length : value.startsWith(points.slice(0, -1).join('')) ? points.length - 1 : -1
          if (kept === -1 || points.length > pointsOf(value)) return 'what is left of a value is not its start: ' + showText(inserted)
          cut.push(points.length)
        }
        if (cut.length === 0) return 'the body was over the size, and no value in it is cut'
        const longest = Math.max(...cut)
        if (longest - Math.min(...cut) > 1) return 'the values were not cut to one length: ' + show(cut)
        if (uncut.some((length) => length > longest)) return 'a value of ' + Math.max(...uncut) + ' characters stayed whole beside one cut to ' + longest
        // Until the body fits, and no further: with one character more of every value it would not.
        const next = compactBytes(cutPayload(fields, filler, (key) => entities(atLimit(env[key] ?? '', longest + 1))))
        if (next <= CAP) return 'the values were cut to ' + longest + ' characters, and with ' + (longest + 1) + ' the body has ' + next + ' bytes: more of them fits'
        return null
      },
    })
    spread(seen.whole > 20 && seen.cut > 20 && seen.refused > 20, 'the sizes were not spread: ' + show(seen))
  })
}

// ---------------------------------------------------------------------------
// 7. No refusal says what was in the input.

/**
 * Sixty-four characters that read as a credential.
 * @param {Rand} rand
 * @returns {string}
 */
function secretOf(rand) {
  let out = ''
  for (let i = 0; i < 64; i += 1) out += '0123456789abcdef'[rand.int(16)] ?? '0'
  return out
}

/**
 * Which of these marks a text holds a piece of, if any. A piece is nine
 * characters or more of a mark, in any letter case.
 * @param {string} text
 * @param {Record<string, string>} marks
 * @returns {string | null}
 */
function pieceOf(text, marks) {
  const hay = text.toLowerCase()
  for (const [called, mark] of Object.entries(marks)) {
    const low = mark.toLowerCase()
    for (let at = 0; at + 8 <= low.length; at += 2) if (hay.includes(low.slice(at, at + 8))) return called
  }
  return null
}

/**
 * An input to be refused, with a mark of its own in everything it is made of.
 * @param {Rand} rand
 * @returns {{ kind: string, must: boolean, spec: Spec, marks: Record<string, string> }}
 */
function refusalCase(rand) {
  const m = marker(rand)
  const v = marker(rand)
  const n = 'N_' + marker(rand)
  const c = marker(rand)
  const k = marker(rand)
  const s = secretOf(rand)
  const slot = '${env:' + n + '}'
  const value = v + ' ' + textOf(rand, VALUE, 0, 4) + v
  /** @type {[string, boolean, Spec][]} What it is, whether it must be refused, and the input. */
  const kinds = [
    ['a placeholder inside a token', true, { message: m + ' <https://x.test/' + m + '|' + slot + '>' }],
    ['a placeholder inside a token of a text field', true, { payload: { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '<' + m + ' ' + slot + '>' } }] } }],
    ['a name that is not listed', true, { message: m + ' ' + slot, names: ['OTHER'] }],
    ['a name that is not listed, in a payload', true, { payload: { attachments: [{ title: m + ' ' + slot + ' ${env:' + m + '}' }] } }],
    ['a name that is no name', true, { message: m + ' ${env:' + m + ' ' + v + '}' }],
    ['a placeholder in an address', true, { message: 'https://x.test/' + m + slot }],
    ['a placeholder beside an angle bracket', true, { message: m + '>' + slot + ' ' + m }],
    ['a secret in the text', true, { message: m + ' ' + s + ' ' + m }],
    ['a secret in a value', true, { message: m + ' ' + slot, env: { [n]: v + s + v } }],
    ['a secret in a value, parted by a character that is taken out', true, { message: m + ' ' + slot, env: { [n]: v + s.slice(0, 30) + ZERO_WIDTH + s.slice(30) } }],
    ['a secret in a field no value goes into', true, { payload: { text: m, attachments: [{ footer_icon: 'https://x.test/' + s }] } }],
    ['a secret in a key', true, { payload: { text: m, blocks: [{ type: 'section', text: m, [s]: k }] } }],
    ['a secret as the channel', true, { message: m, channel: s }],
    ['a payload that is cut short', true, { json: '{"text": "' + m }],
    ['a payload with a comma too many', true, { json: '{"text": "' + m + '",}' }],
    ['a payload that is a bare word', true, { json: m }],
    ['a payload with a bare word in it', true, { json: '{"' + k + '": ' + m + '}' }],
    ['a payload with words behind it', true, { json: '{"text": "' + m + '"} ' + v }],
    ['a payload with a raw line break in a string', true, { json: '{"text": "' + m + LF + v + '"}' }],
    ['a payload that is a string', true, { json: JSON.stringify(m) }],
    ['a payload that is a list', true, { json: JSON.stringify([m, { text: v }]) }],
    ['a payload that is no object', true, { json: rand.pick(['null', '42', 'true', '']) }],
    ['a payload with a reference', true, { payload: { text: m, reference: v } }],
    ['a placeholder in a name', true, { payload: { text: m, [rand.pick(['username', 'icon_emoji', 'icon_url'])]: m + ' ' + slot } }],
    [
      'a placeholder in an address or a colour of an attachment',
      true,
      { payload: { attachments: [{ title: m, [rand.pick(['title_link', 'author_link', 'image_url', 'thumb_url', 'color'])]: m + slot }] } },
    ],
    ['a placeholder in a type', true, { payload: { blocks: [{ type: m + slot, text: { type: 'mrkdwn', text: m } }] } }],
    ['a placeholder in a run of rich text', true, { payload: { blocks: [{ type: 'rich_text', elements: [{ type: 'rich_text_section', elements: [{ type: 'text', text: m + ' ' + slot }] }] }] } }],
    ['a placeholder in the address of a button', true, { payload: { blocks: [{ type: 'actions', elements: [{ type: 'button', text: m, url: 'https://x.test/' + m + '?' + slot }] }] } }],
    ['a placeholder in a key', true, { payload: { text: m, attachments: [{ [k + slot]: m }] } }],
    ['a payload whose content is over the size', true, { payload: { text: m + 'a'.repeat(17_000) + m } }],
    ['a payload far over the size', true, { json: '{"text":"' + m + 'a'.repeat(1_100_000) + '"}' }],
    ['a text that is no string', false, { payload: { text: rand.pick([5, [m], { [k]: m }, null]) } }],
    ['a list that is no list', false, { payload: { text: m, [rand.pick(['attachments', 'blocks'])]: rand.pick([m, { [k]: m }, 7]) } }],
    ['a name that is no string', false, { payload: { text: m, username: { [k]: m } } }],
    ['a payload nested deep', false, { json: '{"text":"' + m + '","attachments":' + '['.repeat(40) + '"' + v + '"' + ']'.repeat(40) + '}' }],
    ['a name of the step itself', false, { message: m + ' ${env:INPUT_' + m + '}', names: ['INPUT_' + m], env: { ['INPUT_' + m]: value } }],
    ['a mention token in the channel', false, { message: m, channel: c + ' <!here> ' + c, mode: 'none' }],
    ['a mention token in the thread', false, { message: m, thread: '<@' + c + '>', mode: 'none' }],
    ['half a pair in the channel', false, { message: m, channel: c + HIGH + c }],
    ['a secret that a cut would part', false, { message: m + 'a'.repeat(16_300) + s + 'a'.repeat(900) + m }],
  ]
  const [kind, must, spec] = rand.pick(kinds)
  return {
    kind,
    must,
    spec: { mode: rand.pick(MODES), names: [n], env: { [n]: value }, secrets: [s], ...spec },
    marks: { 'the words of the input': m, 'a value': v, 'the name of a variable': n, 'the channel': c, 'a key': k, 'a secret': s },
  }
}

{
  const name = '7. no refusal holds a piece of the input: not of its words, of a value, of a name, of a key, of the channel, nor of a secret'
  test(name, () => {
    /** @type {Record<string, number>} */
    const refused = {}
    const total = forAll(name, {
      cases: 2000,
      generate: refusalCase,
      check: ({ kind, must, spec, marks }) => {
        const built = build(spec)
        if (built.ok) return must ? kind + ' was accepted' : null
        refused[kind] = (refused[kind] ?? 0) + 1
        const error = built.error
        if (error.name !== 'InputError' || typeof error.message !== 'string' || error.message === '') return 'a refusal with no name or no words'
        const said = [error.message, String(error), inspect(error, { depth: 6 }), inspect(Object.entries(error), { depth: 6 })].join(LF)
        const piece = pieceOf(said, marks)
        return piece === null ? null : 'the refusal of ' + kind + ' holds a piece of ' + piece + ': ' + showText(error.message)
      },
    })
    const count = Object.values(refused).reduce((sum, n) => sum + n, 0)
    spread(count * 10 >= total * 7, 'too few of the inputs were refused: ' + count + ' of ' + total)
    spread(Object.keys(refused).length >= 30, 'too few kinds of refusal were seen: ' + show(refused))
  })
}

// ---------------------------------------------------------------------------
// 8. An inserted value is never read again.

{
  const name = '8. a value that names another variable, whole or in pieces, never brings that variable into the body'
  const tries = [
    '${env:B}', ' ${env:B} ', '${env:${env:B}}', '$${env:B}', '${env:A}', '${env:B', 'env:B}', '${ENV:B}', '%B%', '$B', '${B}', '${{ env.B }}', '$(B)',
    '{env:B}', '${env:B}${env:B}${env:B}', '${env:B}' + LF + '${env:B}', BT + '${env:B}' + BT, '&#36;{env:B}', BACKSLASH + 'u0024{env:B}',
  ]
  test(name, () => {
    /** @type {Record<string, number>} */
    const seen = {}
    forAll(name, {
      cases: 1500,
      generate: (rand) => {
        const hidden = marker(rand)
        const a = textOf(rand, VALUE, 0, 3) + rand.pick(tries) + textOf(rand, VALUE, 0, 3)
        const names = ['A', 'B', 'C']
        const mode = rand.pick(MODES)
        /** @type {[string, boolean, Spec][]} What it is, whether it may be refused, and the input. */
        const shapes = [
          ['a message', false, { message: 'x ${env:A} y', env: { A: a, B: hidden } }],
          ['a message with the value twice', false, { message: '${env:A} and ${env:A}', env: { A: a, B: hidden } }],
          ['a name closed by the template', false, { message: 'x ${env:A}B} y', env: { A: rand.pick(['${env:', 'z ${env:', '$${env:']), B: hidden } }],
          ['a name opened by one value and closed by the next', false, { message: 'x ${env:A}${env:C} y', env: { A: '${env:', B: hidden, C: 'B}' } }],
          ['a name spelt by three values', false, { message: '${env:A}${env:C}${env:A}', env: { A: rand.pick(['${', '$']), B: hidden, C: rand.pick(['env:B}', '{env:B}']) } }],
          ['a placeholder inside a placeholder', true, { message: 'x ${env:${env:A}} y', env: { A: 'B', B: hidden } }],
          ['a text field of a payload', false, { payload: { text: 'x ${env:A}', attachments: [{ title: '${env:A} y', fields: [{ title: 't', value: '${env:A}' }] }] }, env: { A: a, B: hidden } }],
          [
            'the label of a button',
            false,
            { payload: { blocks: [{ type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open ${env:A}' }, url: 'https://x.test/go' }] }] }, env: { A: a.repeat(rand.range(1, 30)), B: hidden } },
          ],
        ]
        /** @type {[string, boolean, Spec][]} The same for inputs over the size, which take longer to build. */
        const large = [
          ['a message over the size', false, { message: 'x ${env:A} y '.repeat(20), env: { A: (a + ' ').repeat(120), B: hidden } }],
          [
            'a payload over the size',
            false,
            { payload: { attachments: [{ fields: Array.from({ length: 20 }, () => ({ title: 't', value: 'v ${env:A} z' })) }] }, env: { A: (a + ' ').repeat(120), B: hidden } },
          ],
        ]
        const [shape, mayRefuse, spec] = rand.pick(rand.chance(0.04) ? large : shapes)
        return { shape, mayRefuse, hidden, spec: { mode, names, ...spec } }
      },
      check: ({ shape, mayRefuse, hidden, spec }) => {
        const built = build(spec)
        if (!built.ok) return mayRefuse ? null : shape + ' was refused: ' + built.error.message
        seen[shape] = (seen[shape] ?? 0) + 1
        const { problem } = readWhole(built.bytes)
        if (problem !== null) return problem
        return new TextDecoder().decode(built.bytes).includes(hidden) ? 'the body holds what the other variable stands for' : null
      },
    })
    spread(Object.keys(seen).length >= 9, 'too few shapes were built: ' + show(seen))
  })
}

{
  const name =
    '8. of the environment, only the listed variables that a placeholder of the template names are read, each of them once, however often it is named and however often the body is built'
  test(name, () => {
    /** @type {Record<string, number>} */
    const seen = {}
    forAll(name, {
      cases: 400,
      generate: (rand) => {
        const named = rand.pick([['A'], ['A', 'B'], ['B', 'A', 'A'], ['A', 'A', 'A', 'A']])
        const words = named.map((key) => 'x ${env:' + key + '} y').join(' ')
        const value = rand.chance(0.5) ? rand.pick(['v', '&', 'word ']).repeat(rand.range(200, 1000)) : textOf(rand, VALUE, 0, 6)
        /** @type {[string, Spec][]} What is built, and the input; with a long value the two that say so are over the size. */
        const shapes = [
          ['a message', { message: words }],
          ['a message that may be over the size', { message: (words + ' ').repeat(12) }],
          ['a payload', { payload: { text: words, attachments: [{ title: words, fields: [{ title: 't', value: words }] }] } }],
          ['a payload that may be over the size', { payload: { attachments: [{ fields: Array.from({ length: 24 }, () => ({ title: 't', value: words })) }] } }],
          ['the label of a button', { payload: { blocks: [{ type: 'actions', elements: [{ type: 'button', text: 'Open ' + words, action_id: 'go' }] }] } }],
        ]
        const [shape, spec] = rand.pick(shapes)
        // B names C, which no placeholder of the template does; D is listed and never named.
        const values = { A: value, B: '${env:C} ' + value, C: marker(rand), D: 'unused', INPUT_MESSAGE: 'own', GITHUB_TOKEN: 'own' }
        return { shape, spec, named, values, mode: rand.pick(MODES) }
      },
      check: ({ shape, spec, named, values, mode }) => {
        /** @type {string[]} */
        const reads = []
        /** @param {string | symbol} key */
        const note = (key) => {
          if (typeof key === 'string') reads.push(key)
        }
        const env = new Proxy(/** @type {Record<string, string>} */ (values), {
          get: (target, key) => {
            note(key)
            return Reflect.get(target, key)
          },
          has: (target, key) => {
            note(key)
            return Reflect.has(target, key)
          },
          getOwnPropertyDescriptor: (target, key) => {
            note(key)
            return Reflect.getOwnPropertyDescriptor(target, key)
          },
          ownKeys: (target) => {
            reads.push('(the names of all of them)')
            return Reflect.ownKeys(target)
          },
        })
        const built = build({ ...spec, mode, env, names: ['A', 'B', 'C', 'D'] })
        if (!built.ok) return shape + ' was refused: ' + built.error.message
        const { problem } = readWhole(built.bytes)
        if (problem !== null) return problem
        seen[shape] = (seen[shape] ?? 0) + 1
        const expected = Array.from(new Set(named)).sort()
        return isDeepStrictEqual(reads.slice().sort(), expected) ? null : 'the variables read were ' + show(reads) + ', and the template names ' + show(expected)
      },
    })
    spread(Object.keys(seen).length === 5, 'not every shape was built: ' + show(seen))
  })
}

// ---------------------------------------------------------------------------
// 9. A message that is cut keeps every promise.

/** How many letters fit in the body of a message that ends with the note. */
const ROOM = CAP - MESSAGE_FRAME - (JSON.stringify(CLIP_NOTE).length - 2)

test('9. the note of a message that was cut is one line of words: no <, no >, no &, no backtick, and nothing a reader takes for a mention', () => {
  assert.equal(typeof CLIP_NOTE, 'string')
  assert.ok(CLIP_NOTE.trim().length > 0, 'the note is blank')
  assert.ok(!/[<>&`]/.test(CLIP_NOTE), 'the note holds a character that a reader of tokens, entities or code looks at')
  assert.ok(CLIP_NOTE.isWellFormed())
  assert.ok(ROOM > 16_000, 'the note leaves little of the body')
})

/**
 * How far what is left of a cut message reaches into the message. What is
 * left is the start of the message, with a `<` or a `>` written as its
 * entity here and there. Where the cut fell in code, the code may be closed
 * again behind it: a code span by one backtick, a code block by a line break
 * and a code fence.
 * @param {string} whole The message, well-formed.
 * @param {string} kept
 * @returns {{ read: number, rewritten: number, closed: 'span' | 'block' | null } | null} Null when it is anything else.
 */
function keptOf(whole, kept) {
  const plain = anglesRewritten(whole, kept)
  if (plain !== null) return { ...plain, closed: null }
  if (kept.endsWith(LF + FENCE)) {
    const walk = anglesRewritten(whole, kept.slice(0, -(LF + FENCE).length))
    const at = walk?.read ?? -1
    const block = codeOf(whole).some((region) => region.kind === 'block' && region.start + FENCE.length <= at && (region.end === -1 || at <= region.end))
    if (walk !== null && block) return { ...walk, closed: 'block' }
  }
  if (kept.endsWith(BT)) {
    const walk = anglesRewritten(whole, kept.slice(0, -1))
    const at = walk?.read ?? -1
    if (walk !== null && codeOf(whole).some((region) => region.kind === 'span' && region.start + 1 < at && at <= region.end)) return { ...walk, closed: 'span' }
  }
  return null
}

/**
 * Build a message, and say what is wrong with what was sent of it: whole
 * when its body fits, and cut when it does not.
 * @param {string} message
 * @param {'none' | 'users' | 'all'} mode
 * @param {{ cut: number }} seen
 * @returns {string | null}
 */
function cutProblem(message, mode, seen) {
  const whole = message.toWellFormed()
  const built = build({ message, mode })
  if (!built.ok) return 'a message was refused for its size: ' + built.error.message
  const { problem, body } = readWhole(built.bytes)
  if (problem !== null) return problem
  const text = body['text']
  if (typeof text !== 'string') return 'the text of the body is no text'
  // The wider reading takes for a mention whatever either reader does: one pass with it over each reader's tokens.
  const strings = [{ path: '$.text', text }]
  const mention =
    mentionProblem(widerMentions(tokensAsItStands), 'the reader of the text as it stands', strings, mode) ??
    mentionProblem(widerMentions(tokensWithoutCode), 'the reader that takes code out first', strings, mode)
  if (mention !== null) return mention.length <= 600 ? mention : mention.slice(0, 600) + ' ...'

  if (!built.warnings.some((warning) => warning.code === 'message_clipped')) {
    const sent = anglesRewritten(whole, text)
    return sent !== null && sent.read === whole.length ? null : 'no warning that the message was cut, and what was sent is not the message'
  }
  seen.cut += 1
  if (compactBytes({ text: whole }) <= CAP && mode === 'all') return 'a message whose body fits was cut'
  if (!text.endsWith(CLIP_NOTE)) return 'the text of a message that was cut does not end with the note: ' + showText(text.slice(-80))
  const kept = text.slice(0, -CLIP_NOTE.length)
  const walk = keptOf(whole, kept)
  if (walk === null) return 'what is left is not the start of the message: it ends ' + showText(kept.slice(-60))
  const at = walk.read
  if (mode === 'all' && walk.rewritten > 0) return 'allow-mentions all, and a < or a > of the message was rewritten'
  if (walk.closed !== 'span' && codeOf(whole).some((region) => region.kind === 'span' && region.start < at && at <= region.end)) {
    return 'the cut falls in a code span and leaves it open: what is left ends ' + showText(kept.slice(-40))
  }
  for (const entity of ENTITIES) {
    for (let back = 1; back < entity.length; back += 1) {
      if (at - back >= 0 && whole.startsWith(entity, at - back)) return 'the cut falls inside an entity: what is left ends ' + showText(kept.slice(-30))
    }
  }
  if (mode !== 'all') return null
  // With every token as written, the tokens of what was sent are those of the message: the cut falls in none.
  for (const [reader, tokens] of /** @type {[string, Token[]][]} */ ([
    ['the reader of the text as it stands', tokensAsItStands(whole)],
    ['the reader that takes code out first', tokensWithoutCode(whole)],
  ])) {
    const token = tokens.find((found) => found.start < at && at <= found.end)
    if (token !== undefined) return 'the cut falls inside a token of ' + reader + ': ' + showText(whole.slice(token.start, token.end + 1).slice(0, 120))
  }
  return null
}

/**
 * A long message made smaller: runs of it made plain letters, which keeps
 * its length, then characters dropped.
 * @param {{ message: string, mode: 'none' | 'users' | 'all' }} input
 */
function* smallerCut(input) {
  for (const less of plainerText(input.message)) yield { ...input, message: less }
  for (const less of smallerText(input.message)) yield { ...input, message: less }
}

/** Little but what a cut can fall in: tokens, code, entities, characters of two units. */
const AT_THE_CUT = table([
  ...TOKENS_AND_CODE.map((atom) => /** @type {[number, string]} */ ([1, atom])),
  [3, '&amp;'], [2, '&lt;'], [2, '&gt;'], [2, '&'], [3, FACE], [1, E_ACUTE], [2, '<!channel>'], [1, '<@U0AAA111|ann>'], [1, 'x y'], [1, HIGH],
])

/** Stretches in which a cut finds a code span to open, a token to part, or an entity or a pair to halve. */
const MOTIFS = [
  BT + '<' + BT + ' ' + BT + PERSON + ' y' + BT + ' z',
  BT + '<' + BT + ' ' + BT + 'x <!here> y' + BT + ' z',
  '<' + BT + '>' + BT + ' ' + BT + 'a <!channel> b' + BT + ' >',
  '&amp;&lt;&gt;&amp;' + FACE + FACE + ' ' + LINK + ' &amp;' + E_ACUTE + FACE,
  FENCE + PERSON + FENCE + ' ' + BT + 'code ' + LINK + BT + ' ' + BT + ' ' + BT + PERSON + BT,
  'x ' + BT + 'a' + LF + PERSON + ' ' + BT + '<!here> ' + BT + ' ' + FENCE + ' <@UA1> ' + BT + ' <!here>',
]

for (const [name, cases, modes, generate] of /** @type {[string, number, ('none' | 'users' | 'all')[], (rand: Rand, n: number) => string][]} */ ([
  [
    '9. a message far over the size, mentions off: what is sent fits, is the start of the message and the note, and neither reader finds a mention in it',
    100,
    ['none', 'none', 'users'],
    (rand) => longText(rand, rand.pick([RICH, HEAVY, AT_THE_CUT]), rand.range(17_000, 30_000)),
  ],
  [
    '9. a cut at each place of a stretch of code spans, tokens and entities, mentions off: no code span is opened, and neither reader finds a mention',
    0,
    ['none', 'none', 'users'],
    (rand, n) => {
      // First each motif with the cut at each of its places, then stretches of the same making.
      let rest = n
      for (const motif of MOTIFS) {
        const places = compactBytes(motif) + 2
        if (rest < places) return 'a'.repeat(ROOM - rest) + motif + 'a'.repeat(3000)
        rest -= places
      }
      const stretch = textOf(rand, AT_THE_CUT, 6, 30)
      return 'a'.repeat(ROOM - rand.int(compactBytes(stretch) + 2)) + stretch + rand.pick(['a', ' a', BT, '>']).repeat(1500)
    },
  ],
  [
    '9. a cut message, every mention allowed: nothing of it is rewritten, and the cut falls outside every token of both readers, outside an entity and between two characters',
    160,
    ['all'],
    (rand, n) => {
      if (n % 3 === 0) return longText(rand, rand.pick([RICH, HEAVY, AT_THE_CUT]), rand.range(17_000, 30_000))
      const stretch = n % 3 === 1 ? rand.pick(MOTIFS) : textOf(rand, AT_THE_CUT, 6, 30)
      return 'a'.repeat(ROOM - rand.int(compactBytes(stretch) + 2)) + stretch + rand.pick(['a', ' a', BT, '>']).repeat(1500)
    },
  ],
])) {
  test(name, () => {
    const swept = MOTIFS.reduce((sum, motif) => sum + compactBytes(motif) + 2, 0)
    const seen = { cut: 0 }
    const total = forAll(name, {
      cases: cases > 0 ? cases : swept + 60,
      generate: (rand, n) => ({ message: generate(rand, n), mode: rand.pick(modes) }),
      check: ({ message, mode }) => cutProblem(message, mode, seen),
      smaller: smallerCut,
      budget: 500,
    })
    assert.equal(seen.cut, total, 'not every generated message was over the size')
  })
}

// ---------------------------------------------------------------------------
// A value in the label of a button.

/**
 * Is this what stands of a value: the whole of it made safe, or its start
 * with one character at most behind it to mark a cut?
 * @param {string} inserted
 * @param {string} value The value with its line ends and its unseen characters already dealt with.
 * @returns {'whole' | 'cut' | null} Null when it is neither.
 */
function standsFor(inserted, value) {
  if (insertedProblem(inserted) !== null) return null
  // A backtick of the value stands as an apostrophe.
  const plain = value.split(BT).join("'")
  const points = Array.from(entitiesRead(inserted))
  if (points.join('') === plain) return 'whole'
  if (points.length > pointsOf(plain)) return null
  return plain.startsWith(points.join('')) || plain.startsWith(points.slice(0, -1).join('')) ? 'cut' : null
}

{
  const name =
    "a button's label that holds a value: where its own words fit in 75 characters so does the label, a value is shortened for that and no further, the words stay as written, and a warning says so; a label whose own words are longer goes out with its values whole"
  const words = table([[4, 'Open'], [3, 'run'], [2, 'Build'], [5, ' '], [2, 'of'], [2, '#42'], [1, ':rocket:'], [1, E_ACUTE], [1, FACE], [2, 'a'], [1, '-'], [1, '&amp;'], [1, '&'], [1, '"']])
  // No value can spell what stands between the two values of a label.
  const between = ' QX '
  test(name, () => {
    const seen = { whole: 0, shortened: 0, long: 0 }
    forAll(name, {
      cases: 2500,
      generate: (rand) => {
        const value = () => {
          const kind = rand.int(5)
          if (kind === 0) return ''
          if (kind === 1) return noPair(textOf(rand, VALUE, 0, 12))
          if (kind === 2) return noPair(textOf(rand, VALUE, 10, 60))
          return rand.pick(['v', '&', FACE, '<', E_ACUTE, 'word ', BT]).repeat(rand.range(1, 120))
        }
        const own = () => textOf(rand, words, 0, rand.pick([3, 6, 12, 40]))
        return {
          before: own() + rand.pick([' ', ' ', '']),
          after: rand.pick([' ', ' ', '']) + own(),
          two: rand.chance(0.3),
          env: { A: value(), B: value() },
          object: rand.chance(0.7),
          mode: rand.pick(MODES),
        }
      },
      check: ({ before, after, two, env, object, mode }) => {
        const template = before + '${env:A}' + (two ? between + '${env:B}' : '') + after
        const button = { type: 'button', text: object ? { type: 'plain_text', text: template } : template, url: 'https://x.test/go', action_id: 'go' }
        const built = build({ payload: { blocks: [{ type: 'actions', elements: [button] }] }, mode, env, names: ['A', 'B'] })
        if (!built.ok) return 'a label with a value in it was refused: ' + built.error.message
        const { problem, body } = readWhole(built.bytes)
        if (problem !== null) return problem
        const sent = body['blocks']?.[0]?.['elements']?.[0]?.['text']
        const label = object ? sent?.['text'] : sent
        if (typeof label !== 'string') return 'the label is no text: ' + show(sent)
        const warned = built.warnings.some((warning) => warning.code === 'label_clipped')
        const a = cleaned(env.A ?? '')
        const b = cleaned(env.B ?? '')
        const whole = before + entities(a) + (two ? between + entities(b) : '') + after
        const own = pointsOf(before) + pointsOf(after) + (two ? pointsOf(between) : 0)
        if (pointsOf(whole) <= LABEL_POINTS) {
          seen.whole += 1
          if (label !== whole) return 'the label fits whole, and it is ' + showText(label) + ' and not ' + showText(whole)
          return warned ? 'a warning that a label was shortened, and it fits whole' : null
        }
        if (own > LABEL_POINTS) {
          // No value made it too long: it goes out as written, its values whole.
          seen.long += 1
          if (label !== whole) return 'the words of the label have ' + own + ' characters, and it went out as ' + showText(label) + ' and not as ' + showText(whole)
          return warned ? 'a warning that a label was shortened, and its own words are too long without any value' : null
        }
        // The words of the label stand as written, and between them what is left of each value.
        if (label.length < before.length + after.length || !label.startsWith(before) || !label.endsWith(after)) {
          return 'the words of the label are not as written: ' + showText(label)
        }
        const middle = label.slice(before.length, label.length - after.length)
        const split = two ? middle.indexOf(between) : middle.length
        if (split === -1) return 'the words of the label are not as written: ' + showText(label)
        const parts = two ? [middle.slice(0, split), middle.slice(split + between.length)] : [middle]
        const stand = [standsFor(parts[0] ?? '', a), two ? standsFor(parts[1] ?? '', b) : 'whole']
        if (stand.includes(null)) return 'what stands for a value in the label is neither the value nor its start: ' + showText(label)
        seen.shortened += 1
        if (pointsOf(label) > LABEL_POINTS) return 'the label has ' + pointsOf(label) + ' characters, and its own words have ' + own
        if (!warned) return 'a label was shortened and no warning says so'
        // Until the label fits, and no further: with one character more of every value it would not.
        const longest = Math.max(...parts.map((part, i) => (stand[i] === 'cut' ? pointsOf(entitiesRead(part)) : 0)))
        const next = before + entities(atLimit(a, longest + 1)) + (two ? between + entities(atLimit(b, longest + 1)) : '') + after
        if (pointsOf(next) <= LABEL_POINTS) {
          return 'the values of the label were cut to ' + longest + ' characters, and with ' + (longest + 1) + ' it has ' + pointsOf(next) + ': more of them fits'
        }
        return null
      },
      smaller: smallerBy({ env: smallerValue, before: smallerText, after: smallerText }),
    })
    spread(seen.whole > 100 && seen.shortened > 100 && seen.long > 20, 'the labels were not spread: ' + show(seen))
  })
}

// ---------------------------------------------------------------------------
// Values and cuts together: what is cut for a size keeps the promises too.

/** Whole tokens and whole code for the most part, with a loose character now and then. */
const MOSTLY_WHOLE = table([
  [6, 'a'], [8, ' '], [3, 'word'], [2, LF], [3, PERSON], [3, '<!here>'], [2, '<!channel|x>'], [2, LINK], [1, '<@>'], [1, '< @UA2 >'], [1, '<!subteam^S1>'],
  [3, BT + 'code' + BT], [2, BT + '<' + BT], [2, BT + '>' + BT], [2, BT + PERSON + BT], [1, BT + '<!here> x' + BT], [2, FENCE + 'x <!here> y' + FENCE], [1, FENCE + '<' + FENCE],
  [2, '&amp;'], [1, '&lt;'], [1, '&gt;'], [1, '&'], [1, FACE], [1, '<'], [1, '>'], [1, BT], [1, FENCE], [1, '|'], [1, '@'], [1, '!'],
])
/** The same with whole tokens and whole code spans alone. */
const ALL_WHOLE = MOSTLY_WHOLE.filter((atom) => !['<', '>', BT, FENCE, '|'].includes(atom) && !atom.includes(BT + '<') && !atom.includes(BT + '>') && !atom.includes(FENCE + '<'))

/**
 * Values that each hold the ordinary word of A, and with it what a value may
 * try to open or close a token or a code span with.
 * @param {Rand} rand
 * @param {number} most How often the piece of A is repeated at most.
 * @returns {Record<string, string>}
 */
function wordyValues(rand, most) {
  const word = WORDS['A'] ?? ''
  const piece = rand.pick([word + ' ', word, word + '&', word + '<', FACE + word + ' ', word + '>', word + BT, word + '<!here>', '<@' + word + '>'])
  return { A: piece.repeat(rand.range(1, most)), B: rand.pick(['', word, (word + ' ').repeat(Math.min(most, 300)), ZERO_WIDTH]) }
}

/**
 * A text with some placeholders, each between blanks for the most part.
 * @param {Rand} rand
 * @param {string[]} atoms
 * @param {number} most How many placeholders at most.
 * @returns {string}
 */
function slottedText(rand, atoms, most) {
  const side = () => (rand.chance(0.06) ? BT : rand.pick([' ', ' ', ' ', LF]))
  let out = ''
  for (let slots = rand.range(1, most); slots > 0; slots -= 1) {
    out += textOf(rand, atoms, 0, 5) + side() + '${env:' + rand.pick(['A', 'A', 'B']) + '}' + side() + textOf(rand, atoms, 0, 5)
  }
  return out
}

/**
 * What no body may show, whatever was cut on the way to it: a mention to
 * either reader, the wider reading included, or a token that the word of an
 * inserted value is part of.
 * @param {Uint8Array} bytes
 * @param {string} mode
 * @returns {string | null}
 */
function promisesProblem(bytes, mode) {
  const { problem, body } = readWhole(bytes)
  if (problem !== null) return problem
  const strings = [...stringsOf(body), ...keysOf(body)]
  const mention =
    mentionProblem(widerMentions(tokensAsItStands), 'the reader of the text as it stands', strings, mode) ??
    mentionProblem(widerMentions(tokensWithoutCode), 'the reader that takes code out first', strings, mode)
  if (mention !== null) return mention.length <= 600 ? mention : mention.slice(0, 600) + ' ...'
  const word = WORDS['A'] ?? ''
  for (const { path, text } of strings) {
    if (!text.includes(word) || !text.includes('<')) continue
    const code = codeOf(text)
    for (const [reader, tokens, sees] of /** @type {[string, Token[], (at: number) => boolean][]} */ ([
      ['the reader of the text as it stands', tokensAsItStands(text), () => true],
      ['the reader that takes code out first', tokensWithoutCode(text), (at) => !inCode(code, at)],
    ])) {
      for (const token of tokens) {
        for (let at = text.indexOf(word, token.start); at !== -1 && at < token.end; at = text.indexOf(word, at + 1)) {
          if (!sees(at)) continue
          return 'in the string ' + path + ', ' + reader + ' takes a value as part of the token ' + showText(text.slice(token.start, token.end + 1).slice(0, 160))
        }
      }
    }
  }
  return null
}

{
  const name = '9. a message with values that is cut for the size: what is sent fits, no reader finds a mention in it, and no value has become part of a token'
  test(name, () => {
    const seen = { cut: 0 }
    const total = forAll(name, {
      cases: 500,
      generate: (rand) => {
        const atoms = rand.chance(0.6) ? ALL_WHOLE : MOSTLY_WHOLE
        const filler = rand.pick(['a'.repeat(rand.range(10_000, 16_300)), longText(rand, atoms, rand.range(8000, 16_000)), 'a'.repeat(rand.range(15_000, 16_300))])
        const first = slottedText(rand, atoms, 3)
        const message = rand.pick([filler + ' ' + first, first + ' ' + filler, first + ' ' + filler + ' ' + slottedText(rand, atoms, 3)])
        return { message, env: wordyValues(rand, 400), mode: rand.pick(MODES) }
      },
      check: ({ message, env, mode }) => {
        const built = build({ message, mode, env, names: ['A', 'B'] })
        // A placeholder where none may stand: not what this property is about.
        if (!built.ok) return /size/.test(built.error.message) ? 'a message was refused for its size: ' + built.error.message : null
        if (built.warnings.some((warning) => warning.code === 'message_clipped')) seen.cut += 1
        return promisesProblem(built.bytes, mode)
      },
      smaller: smallerBy({ message: smallerText, env: smallerValue }),
      budget: 400,
    })
    spread(seen.cut * 12 >= total, 'too few of the generated messages were built and cut: ' + seen.cut + ' of ' + total)
  })
}

{
  const name = '6. a payload whose values are cut for the size: no reader finds a mention in any string of the body, and no value has become part of a token'
  test(name, () => {
    const seen = { cut: 0 }
    const total = forAll(name, {
      cases: 500,
      generate: (rand) => {
        const atoms = rand.chance(0.7) ? ALL_WHOLE : MOSTLY_WHOLE
        const field = () => slottedText(rand, atoms, 1)
        const payload = {
          text: rand.chance(0.5) ? field() : 'done',
          attachments: [
            {
              fallback: 'a'.repeat(rand.pick([0, 5000, 12_000, 15_000, 16_000])),
              title: field(),
              fields: Array.from({ length: rand.range(1, 16) }, () => ({ title: field(), value: field() })),
            },
          ],
          blocks: [
            { type: 'section', text: { type: 'mrkdwn', text: field() }, fields: [field(), { type: 'plain_text', text: field() }] },
            { type: 'context', elements: [{ type: 'mrkdwn', text: field() }] },
          ],
        }
        return { payload, env: wordyValues(rand, 400), mode: rand.pick(MODES) }
      },
      check: ({ payload, env, mode }) => {
        const built = build({ payload, mode, env, names: ['A', 'B'] })
        if (!built.ok) return null
        if (built.warnings.some((warning) => warning.code === 'values_clipped')) seen.cut += 1
        return promisesProblem(built.bytes, mode)
      },
      smaller: smallerBy({ payload: smallerValue, env: smallerValue }),
      budget: 400,
    })
    spread(seen.cut * 25 >= total, 'too few of the generated payloads were built with their values cut: ' + seen.cut + ' of ' + total)
  })
}

{
  const name = "a button's label whose values are shortened, with tokens and code around them: no reader finds a mention in it, and no value has become part of a token"
  test(name, () => {
    const seen = { cut: 0 }
    const total = forAll(name, {
      cases: 1500,
      generate: (rand) => {
        const atoms = rand.chance(0.5) ? ALL_WHOLE : MOSTLY_WHOLE
        const env = wordyValues(rand, 40)
        return { label: slottedText(rand, atoms, 2), object: rand.chance(0.5), env: { ...env, A: (env['A'] ?? '').slice(0, rand.range(4, 160)) }, mode: rand.pick(MODES) }
      },
      check: ({ label, object, env, mode }) => {
        const button = { type: 'button', text: object ? { type: 'plain_text', text: label } : label, action_id: 'go' }
        const built = build({ payload: { blocks: [{ type: 'actions', elements: [button] }] }, mode, env, names: ['A', 'B'] })
        if (!built.ok) return null
        if (built.warnings.some((warning) => warning.code === 'label_clipped')) seen.cut += 1
        return promisesProblem(built.bytes, mode)
      },
      smaller: smallerBy({ label: smallerText, env: smallerValue }),
      budget: 600,
    })
    spread(seen.cut * 12 >= total, 'too few of the generated labels were built and shortened: ' + seen.cut + ' of ' + total)
  })
}

// ---------------------------------------------------------------------------
// The step's own secrets and variables.

{
  const name =
    '4. a body that would hold a secret of the step is refused, wherever it stands: in the text, a field, a key, a value, across a value and the words around it, or as the channel; the same input without the secret is built'
  test(name, () => {
    /** @type {Record<string, number>} */
    const seen = {}
    forAll(name, {
      cases: 1500,
      generate: (rand) => {
        const hex = secretOf(rand)
        const secret = rand.pick([
          hex,
          'https://ryjl3-tyaaa-aaaaa-aaaba-cai.gateway.test/api/hooks/WH-0007/' + hex,
          'https://rrkah-fqaaa-aaaaa-aaaaq-cai.gateway.test/api/senders/SN-0001/' + hex,
          'eyJ' + hex.slice(0, 20) + '.' + hex.slice(20, 50) + '.' + hex.slice(50) + '-_',
          'tok&' + hex.slice(0, 24) + '"q<' + hex.slice(24, 40) + '>',
        ])
        const cut = rand.range(1, secret.length - 1)
        const w = rand.pick(FILLER)
        const x = rand.pick(FILLER)
        /** @type {[string, (it: string) => Spec][]} Where the secret stands, and the input with `it` standing there. */
        const places = [
          ['in the text of a message', (it) => ({ message: w + ' ' + it + ' ' + x })],
          ['as the whole message', (it) => ({ message: it })],
          ['in a text field of a payload', (it) => ({ payload: { text: w, attachments: [{ text: x + it, fields: [{ title: w, value: it }] }] } })],
          ['in a block', (it) => ({ payload: { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: w }, fields: [it + ' ' + x] }] } })],
          ['in a field no value goes into', (it) => ({ payload: { text: w, attachments: [{ image_url: it }], blocks: [{ type: 'divider', block_id: it }] } })],
          ['in a name', (it) => ({ payload: { text: w, username: x + it } })],
          ['deep in a field no value goes into', (it) => ({ payload: { text: w, blocks: [{ type: 'unknown', a: [{ b: [1, null, { c: it }] }] }] } })],
          ['in a key', (it) => ({ payload: { text: w, attachments: [{ title: x, [it]: 1 }] } })],
          ['as the channel', (it) => ({ message: w, channel: it, mode: 'all' })],
          // A value is written with entities, and a reader of entities shows the secret whole all the same.
          ['in a value', (it) => ({ message: w + ' ${env:A} ' + x, env: { A: x + ' ' + it + w } })],
          ['in a value of a text field', (it) => ({ payload: { blocks: [{ type: 'header', text: { type: 'plain_text', text: '${env:A}' } }] }, env: { A: it } })],
          ['across two values', (it) => ({ message: w + ' ${env:A}${env:B}', env: { A: it.slice(0, cut), B: it.slice(cut) } })],
          ['across the words and a value', (it) => ({ payload: { attachments: [{ footer: it.slice(0, cut) + '${env:A}' }] }, env: { A: it.slice(cut) } })],
        ]
        const [place, at] = rand.pick(places)
        return { place, secret, other: secretOf(rand), spec: at, mode: rand.pick(MODES), more: rand.chance(0.3) ? [secretOf(rand), marker(rand)] : [] }
      },
      check: ({ place, secret, other, spec, mode, more }) => {
        const secrets = [...more, secret]
        const names = ['A', 'B']
        const held = build({ mode, names, ...spec(secret), secrets })
        if (held.ok) return 'a body with a secret ' + place + ' was built'
        // The same with other characters where the secret stood: nothing to refuse.
        const plain = other.slice(0, 8) + ' ' + other.slice(8, 20)
        const free = build({ mode, names, ...spec(plain), secrets })
        if (!free.ok) return 'an input with no secret ' + place + ' was refused: ' + free.error.message
        const { problem, body } = readWhole(free.bytes)
        if (problem !== null) return problem
        seen[place] = (seen[place] ?? 0) + 1
        const strings = [...stringsOf(body), ...keysOf(body)]
        return strings.some((entry) => secrets.some((one) => entry.text.includes(one))) ? 'a body that was built holds a secret' : null
      },
    })
    spread(Object.keys(seen).length === 13, 'not every place was tried: ' + show(seen))
  })
}

{
  const name =
    '7. a variable of the step itself (INPUT_*, ACTIONS_*, GITHUB_TOKEN) never reaches the body, listed or not; a name that only looks like one is a variable like any other'
  const own = ['INPUT_WEBHOOK', 'INPUT_SENDER', 'INPUT_MESSAGE', 'INPUT_ESCAPE-ENV', 'INPUT_X', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_X', 'GITHUB_TOKEN']
  const alike = ['GITHUB_TOKENS', 'GITHUB_SHA', 'MY_GITHUB_TOKEN', 'INPUT', 'INPUTS_X', 'MY_INPUT_X', 'ACTIONS', 'ACTION_X', 'RUNNER_OS', 'TITLE']
  test(name, () => {
    forAll(name, {
      cases: 1000,
      generate: (rand) => {
        const kept = rand.chance(0.6)
        return { key: rand.pick(kept ? own : alike), kept, hidden: marker(rand), listed: rand.chance(0.8), inPayload: rand.chance(0.4), mode: rand.pick(MODES) }
      },
      check: ({ key, kept, hidden, listed, inPayload, mode }) => {
        const template = 'a ${env:' + key + '} b'
        const built = build({
          ...(inPayload ? { payload: { blocks: [{ type: 'section', text: { type: 'mrkdwn', text: template } }] } } : { message: template }),
          mode,
          env: { [key]: hidden, OTHER: 'x' },
          names: listed ? [key, 'OTHER'] : ['OTHER'],
        })
        if (!listed) return built.ok ? 'a name that is not listed was accepted' : null
        if (!built.ok) return kept ? null : 'a listed name was refused: ' + built.error.message
        const { problem, body } = readWhole(built.bytes)
        if (problem !== null) return problem
        const text = inPayload ? body['blocks']?.[0]?.['text']?.['text'] : body['text']
        if (kept) return new TextDecoder().decode(built.bytes).includes(hidden) ? 'the body holds what ' + key + ' stands for' : null
        return text === 'a ' + hidden + ' b' ? null : 'the text is ' + show(text) + ' and not the value between its words'
      },
    })
  })
}
