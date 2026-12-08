// The runner's protocol as src/core.mjs speaks it: inputs, masks,
// annotations, redaction and the outputs file.
//
// Two kinds of test stand here.
//
//   - The formats are those of actions/toolkit. They are held to golden
//     vectors taken once from @actions/core: fixtures/toolkit-vectors.json,
//     made by fixtures/generate-toolkit-vectors.mjs. No test runs that script.
//   - What the action adds to them. A value shorter than 8 characters is
//     never masked. A secret of several lines is given to the runner line
//     by line, where the toolkit writes one line for all of it. A registered
//     secret is taken out of every later line, annotation (its title too)
//     and output. Nothing is written that the runner would read as a
//     command.
//
// The log of a test run is read by a runner as well. So no name of a test
// holds the opener of a legacy command, and a text is shown with it parted.

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { EOL, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { MIN_SECRET_LENGTH, appendText, createCore, escapeData, escapeProperty, inputVariable, keyValueMessage, neutralise } from '../src/core.mjs'

const HERE = dirname(fileURLToPath(import.meta.url))
const CORE_FILE = join(HERE, '..', 'src', 'core.mjs')

/**
 * @typedef {object} Vectors
 * @property {{ name: string, version: string }} toolkit
 * @property {string} generated
 * @property {string} eol What stands where the toolkit wrote the platform's line end.
 * @property {{ name: string, variable: string, raw: string | null, value: string }[]} inputs
 * @property {{ data: string, escaped: string, stdout: string }[]} data
 * @property {{ property: string, escaped: string, stdout: string }[]} properties
 * @property {{ value: string, stdout: string }[]} masks
 * @property {{ calls: { name: string, value: string, uuid: string }[], file: string, stdout: string }[]} outputs
 * @property {{ command: 'notice' | 'warning' | 'error', title: string, message: string, stdout: string }[]} annotations
 * @property {{ message: string, stdout: string }[]} info
 */

/** @type {Vectors} */
const vectors = JSON.parse(readFileSync(join(HERE, 'fixtures', 'toolkit-vectors.json'), 'utf8'))

// ---------------------------------------------------------------------------
// Made-up values.
// ---------------------------------------------------------------------------

const HEX = 'fedcba9876543210'.repeat(4)
const ADDRESS = `https://gateway.test/api/hooks/WH-0007/${HEX}`
const SECRET = 'correct-horse-battery'
const TWO_LINES = 'first-line-of-a-secret\nsecond-line-of-a-secret'
/** What stands where a secret stood. */
const STARS = '***'
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
const FIXED_UUID = '00000000-0000-4000-8000-000000000000'
const OTHER_UUID = '11111111-1111-4111-8111-111111111111'
/** How a legacy command opens. */
const LEGACY_OPENER = '##['
/** What the platform itself needs in a child's environment. */
const KEPT = ['SystemRoot', 'windir', 'TEMP', 'TMP']

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

const BACKSLASH = String.fromCharCode(92)

/**
 * A character by its code point: this file stays ASCII without one escape.
 * @param {...number} codes
 * @returns {string}
 */
const chr = (...codes) => String.fromCodePoint(...codes)

/**
 * A code point as a name of a test shows it.
 * @param {number} code
 * @returns {string}
 */
const codePoint = (code) => `U+${code.toString(16).toUpperCase().padStart(4, '0')}`

/**
 * A value as a name of a test or a message shows it: quoted, in ASCII, cut
 * when it is long, and with the opener of a legacy command parted.
 * @param {unknown} value
 * @returns {string}
 */
function show(value) {
  const quoted = JSON.stringify(value)
    .replace(/[^\x20-\x7e]/g, (c) => `${BACKSLASH}u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    .split(LEGACY_OPENER)
    .join(`#${BACKSLASH}u0023[`)
  return quoted.length > 72 ? `${quoted.slice(0, 69)}...` : quoted
}

/**
 * A text of the vectors, with the toolkit's line ends as this platform writes them.
 * @param {string} text
 * @returns {string}
 */
const native = (text) => text.split(vectors.eol).join(EOL)

/**
 * @template T
 * @param {T | undefined} value
 * @param {string} what
 * @returns {T}
 */
function need(value, what) {
  if (value === undefined) throw new Error(`the vectors hold no ${what}`)
  return value
}

/**
 * The lines of what was written, without their ends.
 * @param {string} text
 * @returns {string[]}
 */
function linesOf(text) {
  if (text === '') return []
  assert.ok(text.endsWith(EOL), `what is written ends with the line end: ${show(text)}`)
  return text.slice(0, text.length - EOL.length).split(EOL)
}

/**
 * The one line that `text` is: ended by the line end, with no line break in it.
 * @param {string} text
 * @returns {string}
 */
function oneLine(text) {
  assert.ok(text.endsWith(EOL), `what is written ends with the line end: ${show(text)}`)
  const line = text.slice(0, text.length - EOL.length)
  assert.doesNotMatch(line, /[\r\n]/, `what is written is one line: ${show(text)}`)
  return line
}

/**
 * A core whose every way out is caught.
 * @param {Record<string, string | undefined>} [env]
 * @param {{ uuid?: () => string }} [deps]
 */
function harness(env = {}, deps = {}) {
  /** @type {string[]} */
  const written = []
  /** @type {{ path: string, text: string }[]} */
  const appended = []
  const core = createCore({
    env,
    write: (text) => {
      written.push(text)
    },
    appendFile: (path, text) => {
      appended.push({ path, text })
    },
    ...deps,
  })
  return {
    core,
    appended,
    /** Everything written to stdout so far. */
    stdout: () => written.join(''),
    /** The lines written to stdout so far. */
    lines: () => linesOf(written.join('')),
    /** Everything appended to the outputs file so far. */
    file: () => appended.map((entry) => entry.text).join(''),
    /**
     * What `act` writes to stdout.
     * @param {() => void} act
     * @returns {string}
     */
    during(act) {
      const before = written.join('').length
      act()
      return written.join('').slice(before)
    },
  }
}

/** The five that write a line. */
const SAYS = /** @type {const} */ (['info', 'debug', 'notice', 'warning', 'error'])
/** The four that write a command. */
const COMMANDS = /** @type {const} */ (['debug', 'notice', 'warning', 'error'])
/** Every way a text can leave. */
const WAYS_OUT = /** @type {const} */ ([...SAYS, 'output'])

/**
 * What leaves through one way out for `text`. An output needs GITHUB_OUTPUT.
 * @param {ReturnType<typeof harness>} h
 * @param {typeof WAYS_OUT[number]} way
 * @param {string} text
 * @returns {string}
 */
function leaves(h, way, text) {
  if (way === 'output') {
    const before = h.file().length
    assert.equal(h.core.output('text', text), true)
    return h.file().slice(before)
  }
  return h.during(() => h.core[way](text))
}

/**
 * How each command line starts: the toolkit's line for an empty text, without
 * its end.
 * @param {string} stdout
 * @returns {string}
 */
const start = (stdout) => stdout.slice(0, stdout.length - vectors.eol.length)
const HEAD = {
  debug: start(need(vectors.data.find((v) => v.data === ''), 'debug line of an empty text').stdout),
  notice: start(need(vectors.annotations.find((v) => v.command === 'notice' && v.message === ''), 'notice of an empty text').stdout),
  warning: start(need(vectors.annotations.find((v) => v.command === 'warning' && v.message === ''), 'warning of an empty text').stdout),
  error: start(need(vectors.annotations.find((v) => v.command === 'error' && v.message === ''), 'error of an empty text').stdout),
}

// ---------------------------------------------------------------------------
// How the runner reads a line of a step's output, as the action's rules have
// it. It reads a command in `::name::` at a line's start, after any blanks,
// and in a legacy command (its opener, a name, `]`) anywhere in a line. After
// the name, a blank and properties may stand before the closing mark.
// ---------------------------------------------------------------------------

/** The blanks: every character that is white space. */
const BLANK_CODES = [
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680,
  0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
  0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
]
const BLANKS = new Set(BLANK_CODES.map((code) => chr(code)))

/**
 * Is this what stands between the marks of a command: a name, then perhaps a
 * blank and properties?
 * @param {string} inside
 * @returns {boolean}
 */
const named = (inside) => /^[A-Za-z0-9_-]+$/.test(inside.split(' ')[0] ?? '')

/**
 * Does the line start, after any blanks, with `::name::`?
 * @param {string} line
 * @returns {boolean}
 */
function commandAtStart(line) {
  let at = 0
  while (at < line.length && BLANKS.has(line.charAt(at))) at += 1
  if (!line.startsWith('::', at)) return false
  const end = line.indexOf('::', at + 2)
  return end !== -1 && named(line.slice(at + 2, end))
}

/**
 * Does the line hold a legacy command, anywhere?
 * @param {string} line
 * @returns {boolean}
 */
function legacyCommandIn(line) {
  for (let at = line.indexOf(LEGACY_OPENER); at !== -1; at = line.indexOf(LEGACY_OPENER, at + 1)) {
    const end = line.indexOf(']', at)
    if (end !== -1 && named(line.slice(at + LEGACY_OPENER.length, end))) return true
  }
  return false
}

/**
 * Does the runner read a command in this line?
 * @param {string} line
 * @returns {boolean}
 */
const commandIn = (line) => commandAtStart(line) || legacyCommandIn(line)

/**
 * Does the runner read a command in a line of this text?
 * @param {string} text
 * @returns {boolean}
 */
const commandInText = (text) => text.split(/\r\n|\r|\n/).some(commandIn)

/**
 * The data of a command as the runner reads it back.
 * @param {string} data
 * @returns {string}
 */
const readBack = (data) => data.replace(/%0D/g, '\r').replace(/%0A/g, '\n').replace(/%25/g, '%')

/** Texts that are commands as they stand. Each holds the word `forged`. */
const HOSTILE = [
  { label: 'a command at the start', text: '::error::forged' },
  { label: 'a command with a property', text: '::error title=forged::forged' },
  { label: 'a command after blanks', text: '   ::warning::forged' },
  { label: 'a command after a tab', text: '\t::notice::forged' },
  { label: 'a command that sets an output', text: '::set-output name=ok::forged' },
  { label: 'a command that adds a mask', text: '::add-mask::forged' },
  { label: 'a command that stops commands', text: '::stop-commands::forged' },
  { label: 'a command on a second line', text: 'first\n::error::forged' },
  { label: 'a command on a second line, after CR LF and blanks', text: 'first\r\n  ::error::forged' },
  { label: 'a command after a lone carriage return', text: 'first\r::error::forged' },
  { label: 'a command after a line break at the start', text: '\n::error::forged' },
  { label: 'a legacy command at the start', text: '##[error]forged' },
  { label: 'a legacy command in the middle of a line', text: 'the answer was ##[set-output name=ok]forged' },
  { label: 'a legacy command at the end', text: 'forged ##[error]' },
  { label: 'a legacy command on a second line', text: 'first\n##[warning]forged' },
  { label: 'two legacy commands', text: '##[error]forged##[add-mask]forged' },
  { label: 'both forms at once', text: '::error::##[error]forged' },
]

/**
 * Random numbers in [0, 1) that are the same in every run.
 * @param {number} seed
 * @returns {() => number}
 */
function randomOf(seed) {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** What the texts of a sweep are put together from. */
const INLINE_BLANKS = BLANK_CODES.filter((code) => code !== 0x0a && code !== 0x0d).map((code) => chr(code))
const NAMES = ['error', 'warning', 'notice', 'debug', 'add-mask', 'set-output name=ok', 'stop-commands', 'group']
const WORDS = ['forged', 'true', 'x', 'a b', '']
const BREAKS = ['\n', '\r', '\r\n']
const FRAGMENTS = [':', '::', ':::', '#', '##', LEGACY_OPENER, '[', ']', '%', '=']

/**
 * Texts put together at random from commands of both forms, their pieces,
 * blanks, line breaks and words. A seed gives the same texts in every run.
 * @param {number} count
 * @param {number} seed
 * @returns {string[]}
 */
function sweep(count, seed) {
  const random = randomOf(seed)
  /** @param {string[]} list */
  const pick = (list) => list[Math.floor(random() * list.length)] ?? ''
  /**
   * @param {string[]} list
   * @param {number} most
   */
  const some = (list, most) => {
    let out = ''
    for (let n = Math.floor(random() * (most + 1)); n > 0; n -= 1) out += pick(list)
    return out
  }
  const parts = [
    () => `${some(INLINE_BLANKS, 3)}::${pick(NAMES)}::${pick(WORDS)}`,
    () => `${pick(WORDS)}${LEGACY_OPENER}${pick(NAMES)}]${pick(WORDS)}`,
    () => pick(BREAKS),
    () => pick(WORDS),
    () => pick(FRAGMENTS),
    () => some(INLINE_BLANKS, 2),
  ]
  /** @type {string[]} */
  const texts = []
  for (let i = 0; i < count; i += 1) {
    let text = ''
    for (let n = 1 + Math.floor(random() * 4); n > 0; n -= 1) text += (parts[Math.floor(random() * parts.length)] ?? (() => ''))()
    texts.push(text)
  }
  return texts
}

// ---------------------------------------------------------------------------

describe('the golden vectors', () => {
  test('name the toolkit, its version and the day they were taken', () => {
    assert.equal(vectors.toolkit.name, '@actions/core')
    assert.match(vectors.toolkit.version, /^[0-9]+\.[0-9]+\.[0-9]+/)
    assert.match(vectors.generated, /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/)
  })

  test('hold cases of every kind', () => {
    for (const kind of /** @type {const} */ (['inputs', 'data', 'properties', 'masks', 'outputs', 'annotations', 'info'])) {
      assert.ok(Array.isArray(vectors[kind]) && vectors[kind].length >= 5, kind)
    }
    assert.ok(vectors.inputs.some((v) => v.name.includes('-')), 'an input name with a hyphen')
    assert.ok(vectors.inputs.some((v) => v.name.includes(' ')), 'an input name with a blank')
    assert.ok(vectors.inputs.some((v) => /[A-Z]/.test(v.name)), 'an input name in mixed case')
    assert.ok(vectors.inputs.some((v) => v.raw !== null && v.raw !== v.value), 'an input that is trimmed')
    assert.ok(vectors.inputs.some((v) => v.raw === null), 'an input that is not set')
    for (const piece of ['%', '\r', '\n', ':', ',']) {
      assert.ok(vectors.data.some((v) => v.data.includes(piece)), `data with ${show(piece)}`)
      assert.ok(vectors.properties.some((v) => v.property.includes(piece)), `a property with ${show(piece)}`)
    }
    assert.ok(vectors.masks.some((v) => v.value.includes('\n')), 'a multi-line secret')
    assert.ok(vectors.masks.every((v) => v.value.length >= MIN_SECRET_LENGTH), 'no secret too short to mask')
    assert.ok(vectors.outputs.some((v) => v.calls.length > 1), 'several outputs in one file')
    assert.ok(vectors.outputs.some((v) => v.calls.some((call) => call.value.includes('\n'))), 'a multi-line output')
    assert.ok(vectors.outputs.some((v) => v.calls.some((call) => call.value.includes('%'))), 'an output with a percent sign')
    for (const command of ['notice', 'warning', 'error']) {
      assert.ok(vectors.annotations.some((v) => v.command === command && v.title !== ''), `${command} with a title`)
    }
  })

  test('mark each line end of the toolkit', () => {
    assert.ok(typeof vectors.eol === 'string' && vectors.eol !== '')
    for (const { stdout } of [...vectors.data, ...vectors.properties, ...vectors.masks, ...vectors.annotations, ...vectors.info]) {
      assert.ok(stdout.endsWith(vectors.eol) && stdout.indexOf(vectors.eol) === stdout.length - vectors.eol.length, show(stdout))
    }
  })
})

// ---------------------------------------------------------------------------

describe('inputs', () => {
  const variables = new Map(vectors.inputs.map((v) => [v.name, v.variable]))
  for (const [name, variable] of variables) {
    test(`the input ${show(name)} is in the variable ${show(variable)}`, () => {
      assert.equal(inputVariable(name), variable)
    })
  }

  for (const { name, variable, raw, value } of vectors.inputs) {
    const held = raw === null ? 'a variable that is not set' : show(raw)
    test(`input(${show(name)}) of ${held} is ${show(value)}`, () => {
      const h = harness(raw === null ? {} : { [variable]: raw })
      assert.equal(h.core.input(name), value)
    })
  }

  test('an input is read from the environment that was handed in, not from the process', () => {
    const variable = 'INPUT_CORE_TEST_PROBE'
    process.env[variable] = 'from the process'
    try {
      assert.equal(harness({}).core.input('core_test_probe'), '')
      assert.equal(harness({ [variable]: 'handed in' }).core.input('core_test_probe'), 'handed in')
    } finally {
      delete process.env[variable]
    }
  })

  test('an input that is not set is empty', () => {
    assert.equal(harness({}).core.input('webhook'), '')
    assert.equal(harness({ INPUT_WEBHOOK: undefined }).core.input('webhook'), '')
    assert.equal(harness({ INPUT_SENDER: 'set' }).core.input('webhook'), '')
  })

  test('an input is trimmed at both ends and nowhere else', () => {
    const h = harness({ INPUT_CHANNEL: '  CH-000012\n', INPUT_MESSAGE: '\n  one\n  two  \n' })
    assert.equal(h.core.input('channel'), 'CH-000012')
    assert.equal(h.core.input('message'), 'one\n  two')
  })

  test('a hyphen in a name stays a hyphen: the variable with an underscore in its place is another one', () => {
    assert.equal(harness({ INPUT_FAIL_ON_ERROR: 'false' }).core.input('fail-on-error'), '')
    assert.equal(harness({ 'INPUT_FAIL-ON-ERROR': 'false' }).core.input('fail-on-error'), 'false')
  })

  test('the letter case of a name does not matter', () => {
    const h = harness({ 'INPUT_ALLOW-MENTIONS': 'users' })
    for (const name of ['allow-mentions', 'Allow-Mentions', 'ALLOW-MENTIONS', 'aLLoW-mEnTiOnS']) {
      assert.equal(h.core.input(name), 'users', name)
    }
  })

  test('reading an input writes nothing', () => {
    const h = harness({ INPUT_MESSAGE: 'Build finished', GITHUB_OUTPUT: 'the-outputs-file' })
    h.core.input('message')
    h.core.input('webhook')
    assert.equal(h.stdout(), '')
    assert.deepEqual(h.appended, [])
  })
})

// ---------------------------------------------------------------------------

describe('command escaping', () => {
  for (const { data, escaped } of vectors.data) {
    test(`the data ${show(data)} is written ${show(escaped)}`, () => {
      assert.equal(escapeData(data), escaped)
    })
  }

  for (const { property, escaped } of vectors.properties) {
    test(`the property ${show(property)} is written ${show(escaped)}`, () => {
      assert.equal(escapeProperty(property), escaped)
    })
  }

  test('what is escaped holds no line break', () => {
    const texts = [...vectors.data.map((v) => v.data), ...vectors.properties.map((v) => v.property), ...vectors.masks.map((v) => v.value), ...sweep(500, 7)]
    for (const text of texts) {
      assert.doesNotMatch(escapeData(text), /[\r\n]/, show(text))
      assert.doesNotMatch(escapeProperty(text), /[\r\n]/, show(text))
    }
  })

  test('an escaped property holds no colon and no comma', () => {
    for (const text of [...vectors.properties.map((v) => v.property), ...sweep(500, 8)]) {
      assert.doesNotMatch(escapeProperty(text), /[:,]/, show(text))
    }
  })
})

// ---------------------------------------------------------------------------

describe('mask', () => {
  /** How a mask line starts. */
  const MASK_LINE = '::add-mask::'
  /** The vectors of a secret of one line: for these the action writes the toolkit's line. */
  const OF_ONE_LINE = vectors.masks.filter((v) => !/[\r\n]/.test(v.value))
  /** The vectors of a secret of several lines: for these the action writes lines of its own. */
  const OF_SEVERAL_LINES = vectors.masks.filter((v) => /[\r\n]/.test(v.value))

  /**
   * The masks the runner is given for a secret, by the rule: each line of it
   * without the blanks at its ends, and none of fewer than 8 characters.
   * @param {string} value
   * @returns {string[]}
   */
  const masksOf = (value) =>
    value
      .split(/\r\n|\r|\n/)
      .map((line) => line.replace(/^[\s\u0085]+|[\s\u0085]+$/g, ''))
      .filter((line) => line.length >= 8)

  for (const { value, stdout } of OF_ONE_LINE) {
    test(`mask(${show(value)}) writes the toolkit's line`, () => {
      const h = harness()
      h.core.mask(value)
      assert.equal(h.stdout(), native(stdout))
    })
  }

  // A secret of several lines. The toolkit writes one line for it, with each
  // line break escaped, and the runner then masks every line of that secret,
  // however short: a line of one letter would blank that letter out of the
  // whole log. So the action gives the runner each line by itself, without
  // the blanks at its ends, and a line of fewer than 8 characters not at
  // all. The vectors stay as the record of what the toolkit writes.
  /** @type {ReadonlyArray<readonly [string, string[]]>} A secret of several lines, and the masks the action writes for it. */
  const OWN_MASKS = [
    ['first-line-of-a-secret\nsecond-line-of-a-secret', ['first-line-of-a-secret', 'second-line-of-a-secret']],
    ['first-line-of-a-secret\r\nsecond-line-of-a-secret', ['first-line-of-a-secret', 'second-line-of-a-secret']],
    ['three\nlines\nof-a-secret', ['of-a-secret']],
    ['a-lone-carriage-return\rin-a-secret', ['a-lone-carriage-return', 'in-a-secret']],
    ['a-secret-that-ends-with-a-line-break\n', ['a-secret-that-ends-with-a-line-break']],
  ]

  test('the vectors hold masks of one line, and the five of several lines that this file writes the masks of', () => {
    assert.ok(OF_ONE_LINE.length >= 5, 'masks of one line')
    assert.deepEqual(
      OF_SEVERAL_LINES.map((v) => v.value),
      OWN_MASKS.map(([value]) => value),
    )
  })

  for (const [value, own] of OWN_MASKS) {
    test(`mask(${show(value)}): the toolkit writes one line with the breaks escaped, the action a line for each line of the secret`, () => {
      const vector = need(
        OF_SEVERAL_LINES.find((v) => v.value === value),
        'mask of these lines',
      )
      // The record of what the toolkit writes: the whole secret on one line.
      assert.equal(vector.stdout, `${MASK_LINE}${escapeData(value)}${vectors.eol}`)
      assert.match(vector.stdout, /%0[AD]/)
      // What the action writes: the runner would mask every line of the toolkit's one mask, however short, so each line is a mask of its own.
      const h = harness()
      h.core.mask(value)
      assert.equal(h.stdout(), own.map((line) => `${MASK_LINE}${line}${EOL}`).join(''))
      assert.deepEqual(own, masksOf(value), 'the masks written out in this file are those of the rule')
      assert.notEqual(h.stdout(), native(vector.stdout))
    })
  }

  test('every line of a mask is a line of its own, whatever the secret holds', () => {
    for (const { value } of vectors.masks) {
      const h = harness()
      h.core.mask(value)
      const lines = h.lines()
      // As many lines as the secret has lines of 8 characters or more, and so one for a secret of one line.
      assert.equal(lines.length, masksOf(value).length, show(value))
      assert.ok(lines.length >= 1, show(value))
      if (!/[\r\n]/.test(value)) assert.equal(lines.length, 1, show(value))
      for (const [index, line] of lines.entries()) {
        assert.equal(line, `${MASK_LINE}${escapeData(String(masksOf(value)[index]))}`, show(line))
        assert.ok(line.startsWith(MASK_LINE), show(line))
        assert.doesNotMatch(line, /[\r\n]/, show(line))
      }
    }
  })

  for (const [label, br] of [
    ['a line feed', '\n'],
    ['CR LF', '\r\n'],
    ['a lone carriage return', '\r'],
    ['an empty line', '\n\n'],
    ['three empty lines, by CR LF', '\r\n\r\n\r\n\r\n'],
    ['LF CR', '\n\r'],
    ['a line of blanks alone', '\n  \t \n'],
  ]) {
    test(`a secret of two lines parted by ${label} is given to the runner as two masks, a line each`, () => {
      const h = harness()
      h.core.mask(`first-line-of-a-secret${br}second-line-of-a-secret`)
      assert.equal(h.stdout(), `${MASK_LINE}first-line-of-a-secret${EOL}${MASK_LINE}second-line-of-a-secret${EOL}`)
    })
  }

  test('a secret that begins and ends with line breaks is given as its lines alone', () => {
    const h = harness()
    h.core.mask('\r\n\nfirst-line-of-a-secret\nsecond-line-of-a-secret\n\r\n')
    assert.equal(h.stdout(), `${MASK_LINE}first-line-of-a-secret${EOL}${MASK_LINE}second-line-of-a-secret${EOL}`)
  })

  test('each line is given without the blanks at its ends, and with those inside it', () => {
    const h = harness()
    h.core.mask('  indented line of a secret\t\n\tsecond line of a secret  ')
    assert.equal(h.stdout(), `${MASK_LINE}indented line of a secret${EOL}${MASK_LINE}second line of a secret${EOL}`)
  })

  test('a secret of one line is given without the blanks at its ends', () => {
    const h = harness()
    h.core.mask('  correct-horse-battery\t ')
    assert.equal(h.stdout(), `${MASK_LINE}correct-horse-battery${EOL}`)
  })

  test('a line of fewer than 8 characters gets no mask: the runner would blank it out of the whole log', () => {
    const h = harness()
    h.core.mask('e\nt\nlonger-line-of-the-answer')
    assert.equal(h.stdout(), `${MASK_LINE}longer-line-of-the-answer${EOL}`)
    assert.equal(h.core.redact('every e and every t of the log stays'), 'every e and every t of the log stays')
    assert.equal(h.core.redact('but longer-line-of-the-answer goes'), `but ${STARS} goes`)
  })

  test('a line of 7 characters gets no mask and a line of 8 gets one, counted without the blanks at its ends', () => {
    const h = harness()
    h.core.mask('1234567\n12345678\n  abcdefg  \n  abcdefgh  ')
    assert.equal(h.stdout(), `${MASK_LINE}12345678${EOL}${MASK_LINE}abcdefgh${EOL}`)
  })

  test('a secret of one line that is shorter than 8 characters without the blanks at its ends gets no mask', () => {
    const h = harness()
    h.core.mask('  1234567  ')
    assert.equal(h.stdout(), '')
    h.core.mask('  12345678  ')
    assert.equal(h.stdout(), `${MASK_LINE}12345678${EOL}`)
  })

  test('a secret whose every line is shorter than 8 characters gets no mask at all, and the logger still takes it out where it stands whole', () => {
    const h = harness()
    h.core.mask('abc\ndef\nghi')
    assert.equal(h.stdout(), '')
    assert.equal(h.core.redact('abc def ghi, each by itself'), 'abc def ghi, each by itself')
    assert.equal(h.core.redact('x abc\ndef\nghi y'), `x ${STARS} y`)
  })

  test('no mask line holds an escaped line break, and each is a line of the secret, whatever the secret holds', () => {
    const values = [
      ...vectors.masks.map((v) => v.value),
      ...sweep(500, 11).map((text) => `${text}\nand-a-line-long-enough\r\n${text}\r${text}`),
      'a-literal-%0A-in-a-secret\nand-a-literal-%0D-on-its-second-line',
      'a-percent-sign-100%\r\nat-the-end-of-a-line%',
      '%0A%0D%0A%0D\n%0D%0A%0D%0A',
    ]
    let masks = 0
    let severalAtOnce = 0
    for (const value of values) {
      const h = harness()
      h.core.mask(value)
      const lines = h.lines()
      for (const line of lines) {
        assert.ok(line.startsWith(MASK_LINE), `${show(value)} is written ${show(line)}`)
        assert.doesNotMatch(line, /%0[AD]/i, `${show(value)} is written ${show(line)}`)
        assert.doesNotMatch(line, /[\r\n]/, `${show(value)} is written ${show(line)}`)
      }
      // What the runner reads back from each line is a line of the secret, as the rule gives them.
      assert.deepEqual(
        lines.map((line) => readBack(line.slice(MASK_LINE.length))),
        masksOf(value),
        show(value),
      )
      masks += lines.length
      if (lines.length > 1) severalAtOnce += 1
    }
    assert.ok(masks >= 1000, `${masks} masks were written`)
    assert.ok(severalAtOnce >= 250, `${severalAtOnce} secrets were given as several masks`)
  })

  test('the logger takes out a secret of several lines as it did before: whole, and line by line, with and without the blanks at the ends of a line', () => {
    const value = '  indented-line-of-a-secret\t\nsecond-line-of-a-secret\npin'
    const masked = harness()
    masked.core.mask(value)
    const hidden = harness()
    hidden.core.hide(value)
    assert.equal(masked.stdout(), `${MASK_LINE}indented-line-of-a-secret${EOL}${MASK_LINE}second-line-of-a-secret${EOL}`)
    assert.equal(hidden.stdout(), '')
    for (const [text, left] of [
      [`a ${value} b`, `a ${STARS} b`],
      ['x indented-line-of-a-secret y', `x ${STARS} y`],
      ['x   indented-line-of-a-secret\t y', `x ${STARS} y`],
      ['second-line-of-a-secret, then indented-line-of-a-secret', `${STARS}, then ${STARS}`],
      ['the pin stays, and so does a pinch', 'the pin stays, and so does a pinch'],
    ]) {
      assert.equal(masked.core.redact(text), left, show(text))
      assert.equal(hidden.core.redact(text), left, show(text))
    }
  })

  test('MIN_SECRET_LENGTH is 8', () => {
    assert.equal(MIN_SECRET_LENGTH, 8)
  })

  for (let length = 0; length < 8; length += 1) {
    const value = 'Zk4-vq7'.slice(0, length)
    test(`a value of ${length} character(s) is never masked`, () => {
      const h = harness()
      h.core.mask(value)
      h.core.hide(value)
      assert.equal(h.stdout(), '', 'no line is written for it')
      const text = `it reads ${value} and stays`
      assert.equal(h.core.redact(text), text)
      h.core.info(text)
      assert.equal(h.stdout(), `${text}${EOL}`)
    })
  }

  test('a multi-line value of fewer than 8 characters is never masked', () => {
    const h = harness()
    h.core.mask('ab\ncd')
    h.core.hide('ab\ncd')
    assert.equal(h.stdout(), '')
    assert.equal(h.core.redact('ab cd ab\ncd'), 'ab cd ab\ncd')
  })

  test('a value of 8 characters is masked', () => {
    const h = harness()
    h.core.mask('Zk4-vq7x')
    assert.equal(h.stdout(), `::add-mask::Zk4-vq7x${EOL}`)
    assert.equal(h.core.redact('it reads Zk4-vq7x and goes'), `it reads ${STARS} and goes`)
  })

  test('a masked secret is registered with the logger too', () => {
    const h = harness()
    h.core.mask(SECRET)
    assert.equal(h.core.redact(`it reads ${SECRET}`), `it reads ${STARS}`)
  })

  test('a secret that holds an earlier secret is registered whole: its line is not redacted', () => {
    const h = harness()
    h.core.mask(HEX)
    assert.equal(h.during(() => h.core.mask(ADDRESS)), `::add-mask::${ADDRESS}${EOL}`)
  })

  test('hide registers a secret with the logger only: nothing is written', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
    h.core.hide(SECRET)
    h.core.hide(TWO_LINES)
    assert.equal(h.stdout(), '')
    assert.deepEqual(h.appended, [])
    assert.equal(h.core.redact(`it reads ${SECRET}`), `it reads ${STARS}`)
  })
})

// ---------------------------------------------------------------------------

describe('hide', () => {
  /** How a mask line starts. */
  const MASK_LINE = '::add-mask::'

  for (const [label, secret] of [
    ['a secret of one line', SECRET],
    ['a secret of two lines', TWO_LINES],
    ['a secret that holds a percent sign', '100%-of-a-secret'],
    ['a secret that starts as a command does', '::secret-of-colons::'],
    ['an address', ADDRESS],
  ]) {
    test(`no mask line is written for ${label}, then or later`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
      h.core.hide(secret)
      assert.equal(h.stdout(), '', 'hiding writes nothing')
      for (const say of SAYS) h.core[say](`it reads ${secret} here`)
      assert.equal(h.core.output('result', `it reads ${secret} here`), true)
      const lines = h.lines()
      assert.equal(lines.length, SAYS.length)
      assert.deepEqual(lines.filter((line) => line.includes(MASK_LINE)), [])
      assert.deepEqual(lines, [
        `it reads ${STARS} here`,
        `${HEAD.debug}it reads ${STARS} here`,
        `${HEAD.notice}it reads ${STARS} here`,
        `${HEAD.warning}it reads ${STARS} here`,
        `${HEAD.error}it reads ${STARS} here`,
      ])
      const delimiter = `ghadelimiter_${FIXED_UUID}`
      assert.equal(h.file(), `result<<${delimiter}${EOL}it reads ${STARS} here${EOL}${delimiter}${EOL}`)
    })
  }

  test('mask writes its line for the same secret, where hide wrote none', () => {
    const hidden = harness()
    hidden.core.hide(SECRET)
    const masked = harness()
    masked.core.mask(SECRET)
    assert.equal(hidden.stdout(), '')
    assert.equal(masked.stdout(), `${MASK_LINE}${SECRET}${EOL}`)
    assert.equal(hidden.core.redact(`it reads ${SECRET}`), masked.core.redact(`it reads ${SECRET}`))
  })

  test('a secret that was hidden is still masked with the runner when mask is asked: one line, once', () => {
    const h = harness()
    h.core.hide(SECRET)
    assert.equal(h.during(() => h.core.mask(SECRET)), `${MASK_LINE}${SECRET}${EOL}`)
    assert.equal(h.during(() => h.core.hide(SECRET)), '')
    assert.equal(h.core.redact(`x ${SECRET} y`), `x ${STARS} y`)
  })

  test('a secret is hidden in the logger it was given to, and in no other', () => {
    const first = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    const second = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    first.core.hide(SECRET)
    const text = `it reads ${SECRET} here`
    assert.equal(first.core.redact(text), `it reads ${STARS} here`)
    assert.equal(second.core.redact(text), text)
    assert.equal(
      second.during(() => second.core.info(text)),
      `${text}${EOL}`,
    )
    assert.equal(second.core.output('result', text), true)
    const delimiter = `ghadelimiter_${FIXED_UUID}`
    assert.equal(second.file(), `result<<${delimiter}${EOL}${text}${EOL}${delimiter}${EOL}`)
    assert.equal(first.stdout(), '')
  })

  test('a value one character short of the least length is not registered, and one of that length is', () => {
    const short = 'Zk4-vq7xQ2m'.slice(0, MIN_SECRET_LENGTH - 1)
    const least = 'Yp3-hs5jD1g'.slice(0, MIN_SECRET_LENGTH)
    assert.equal(short.length, 7)
    assert.equal(least.length, 8)
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    h.core.hide(short)
    h.core.hide(least)
    assert.equal(h.stdout(), '')
    const text = `it reads ${short} and ${least} here`
    const left = `it reads ${short} and ${STARS} here`
    assert.equal(h.core.redact(text), left)
    assert.deepEqual(
      SAYS.map((say) => h.during(() => h.core[say](text))),
      [`${left}${EOL}`, `${HEAD.debug}${left}${EOL}`, `${HEAD.notice}${left}${EOL}`, `${HEAD.warning}${left}${EOL}`, `${HEAD.error}${left}${EOL}`],
    )
    assert.equal(h.core.output('result', text), true)
    const delimiter = `ghadelimiter_${FIXED_UUID}`
    assert.equal(h.file(), `result<<${delimiter}${EOL}${left}${EOL}${delimiter}${EOL}`)
  })

  for (let length = 0; length < MIN_SECRET_LENGTH; length += 1) {
    test(`hide alone leaves a value of ${length} character(s) as it is`, () => {
      const value = 'Hq9_wn3'.slice(0, length)
      const h = harness()
      h.core.hide(value)
      assert.equal(h.stdout(), '')
      const text = `it reads ${value} and stays`
      assert.equal(h.core.redact(text), text)
      assert.equal(
        h.during(() => h.core.warning(text)),
        `${HEAD.warning}${text}${EOL}`,
      )
    })
  }

  test('of a secret of several lines, hide leaves a line shorter than the least length as it is', () => {
    const h = harness()
    h.core.hide('pin\nthe-long-line-of-a-secret\n1234567')
    assert.equal(h.stdout(), '')
    assert.equal(h.core.redact('the pin stays, and so does 1234567'), 'the pin stays, and so does 1234567')
    assert.equal(h.core.redact('but the-long-line-of-a-secret goes'), `but ${STARS} goes`)
  })

  test('a line written before the secret was hidden stays as it was written', () => {
    const h = harness()
    for (const say of SAYS) h.core[say](`early ${SECRET}`)
    h.core.hide(SECRET)
    for (const say of SAYS) h.core[say](`late ${SECRET}`)
    assert.deepEqual(h.lines(), [
      `early ${SECRET}`,
      `${HEAD.debug}early ${SECRET}`,
      `${HEAD.notice}early ${SECRET}`,
      `${HEAD.warning}early ${SECRET}`,
      `${HEAD.error}early ${SECRET}`,
      `late ${STARS}`,
      `${HEAD.debug}late ${STARS}`,
      `${HEAD.notice}late ${STARS}`,
      `${HEAD.warning}late ${STARS}`,
      `${HEAD.error}late ${STARS}`,
    ])
  })
})

// ---------------------------------------------------------------------------

describe('redaction', () => {
  test('a line written before a secret is registered is not touched; every later one is', () => {
    const h = harness()
    h.core.info(`early ${SECRET}`)
    h.core.hide(SECRET)
    h.core.info(`late ${SECRET}`)
    h.core.info(`later ${SECRET}`)
    assert.deepEqual(h.lines(), [`early ${SECRET}`, `late ${STARS}`, `later ${STARS}`])
  })

  test('a secret is taken out wherever it stands, and however often', () => {
    const h = harness()
    h.core.hide(SECRET)
    assert.equal(h.core.redact(`${SECRET} at the start, ${SECRET} in the middle, at the end ${SECRET}`), `${STARS} at the start, ${STARS} in the middle, at the end ${STARS}`)
    assert.equal(h.core.redact(SECRET), STARS)
  })

  test('two secrets that touch are written as one mark, as the runner writes them', () => {
    const h = harness()
    h.core.hide(SECRET)
    h.core.hide('a-third-secret')
    assert.equal(h.core.redact(`${SECRET}${SECRET}`), STARS)
    assert.equal(h.core.redact(`x ${SECRET}a-third-secret${SECRET} y`), `x ${STARS} y`)
  })

  for (const [order, secrets] of [
    ['the first registered first', ['abcdefgh1234', '1234ijklmnop']],
    ['the second registered first', ['1234ijklmnop', 'abcdefgh1234']],
  ]) {
    test(`two secrets that overlap in a text leave nothing of either (${order})`, () => {
      const h = harness()
      for (const secret of secrets) h.core.hide(secret)
      assert.equal(h.core.redact('x abcdefgh1234ijklmnop y'), `x ${STARS} y`)
      assert.equal(h.core.redact('abcdefgh1234ijklmnop'), STARS)
      assert.equal(h.core.redact('x abcdefgh1234 y 1234ijklmnop z'), `x ${STARS} y ${STARS} z`)
    })
  }

  test('a secret that overlaps itself in a text leaves nothing of itself', () => {
    const h = harness()
    h.core.hide('abcabcabc')
    assert.equal(h.core.redact('x abcabcabcabc y'), `x ${STARS} y`)
    assert.equal(h.core.redact('x abcabcabcabcab y'), `x ${STARS}ab y`)
  })

  test('a text that holds no secret is left as it is', () => {
    const h = harness()
    h.core.hide(SECRET)
    for (const text of ['', 'webhook WH-0007: posted as MSG-000312', SECRET.slice(1), SECRET.slice(0, -1)]) {
      assert.equal(h.core.redact(text), text)
    }
  })

  test('every registered secret is taken out', () => {
    const h = harness()
    h.core.hide(SECRET)
    h.core.mask(HEX)
    h.core.hide('a-third-secret')
    assert.equal(h.core.redact(`one ${SECRET}, two ${HEX}, three a-third-secret`), `one ${STARS}, two ${STARS}, three ${STARS}`)
  })

  for (const [label, long] of [
    ['at its start', 'abcdefghIJKL'],
    ['in its middle', 'IJabcdefghKL'],
    ['at its end', 'IJKLabcdefgh'],
  ]) {
    const short = 'abcdefgh'
    for (const [order, secrets] of [
      ['the shorter registered first', [short, long]],
      ['the longer registered first', [long, short]],
    ]) {
      test(`the longest secret first: a secret with a shorter one ${label} goes whole (${order})`, () => {
        const h = harness()
        for (const secret of secrets) h.core.hide(secret)
        assert.equal(h.core.redact(`x ${long} y ${short} z`), `x ${STARS} y ${STARS} z`)
      })
    }
  }

  for (const [order, secrets] of [
    ['the address registered first', [ADDRESS, HEX]],
    ['the segment registered first', [HEX, ADDRESS]],
  ]) {
    test(`an address goes whole when its secret segment is registered too (${order})`, () => {
      const h = harness()
      for (const secret of secrets) h.core.mask(secret)
      assert.equal(h.core.redact(`posting to ${ADDRESS} failed`), `posting to ${STARS} failed`)
      assert.equal(h.core.redact(`the segment ${HEX} alone`), `the segment ${STARS} alone`)
    })
  }

  test('each line of a multi-line secret is taken out too', () => {
    const h = harness()
    h.core.mask(TWO_LINES)
    assert.equal(h.core.redact('a first-line-of-a-secret b'), `a ${STARS} b`)
    assert.equal(h.core.redact('a second-line-of-a-secret b'), `a ${STARS} b`)
    assert.equal(h.core.redact('second-line-of-a-secret, then first-line-of-a-secret'), `${STARS}, then ${STARS}`)
  })

  test('a multi-line secret that stands whole goes whole', () => {
    const h = harness()
    h.core.hide(TWO_LINES)
    assert.equal(h.core.redact(`a ${TWO_LINES} b`), `a ${STARS} b`)
  })

  for (const [label, parted] of [
    ['CR LF', 'first-line-of-a-secret\r\nsecond-line-of-a-secret'],
    ['a lone carriage return', 'first-line-of-a-secret\rsecond-line-of-a-secret'],
    ['an empty line', 'first-line-of-a-secret\n\nsecond-line-of-a-secret'],
  ]) {
    test(`the lines of a secret parted by ${label} are each taken out`, () => {
      const h = harness()
      h.core.mask(parted)
      assert.equal(h.core.redact('a first-line-of-a-secret b second-line-of-a-secret c'), `a ${STARS} b ${STARS} c`)
    })
  }

  test('a secret that ends with a line break is taken out where it stands without the break', () => {
    const h = harness()
    h.core.mask('a-secret-and-a-line-break\n')
    assert.equal(h.core.redact('x a-secret-and-a-line-break y'), `x ${STARS} y`)
  })

  test('a line of a multi-line secret is taken out with and without the blanks at its ends', () => {
    const h = harness()
    h.core.hide('  indented-line-of-a-secret\t\nsecond-line-of-a-secret')
    assert.equal(h.core.redact('x indented-line-of-a-secret y'), `x ${STARS} y`)
    assert.equal(h.core.redact('x   indented-line-of-a-secret\t y'), `x ${STARS} y`)
    assert.equal(h.core.redact('second-line-of-a-secret'), STARS)
  })

  test('a line of a multi-line secret that is shorter than 8 characters is left alone', () => {
    const h = harness()
    h.core.mask('pin\nthe-long-line-of-a-secret')
    assert.equal(h.core.redact('the pin stays, and so does a pinch'), 'the pin stays, and so does a pinch')
    assert.equal(h.core.redact('but the-long-line-of-a-secret goes'), `but ${STARS} goes`)
  })

  test('a secret is matched as text, not as a pattern', () => {
    const h = harness()
    const secret = 'a.c*e+g?(i)[k]$m^'
    h.core.hide(secret)
    assert.equal(h.core.redact(`x ${secret} y`), `x ${STARS} y`)
    assert.equal(h.core.redact('x abcdefghijklm y'), 'x abcdefghijklm y')
  })

  for (const way of WAYS_OUT) {
    test(`${way} never carries a secret registered by mask`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
      h.core.mask(SECRET)
      const left = leaves(h, way, `before ${SECRET} between ${SECRET} after`)
      assert.ok(!left.includes(SECRET), show(left))
      assert.ok(left.includes(`before ${STARS} between ${STARS} after`), show(left))
    })

    test(`${way} never carries a secret registered by hide`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
      h.core.hide(SECRET)
      const left = leaves(h, way, `before ${SECRET} between ${SECRET} after`)
      assert.ok(!left.includes(SECRET), show(left))
      assert.ok(left.includes(`before ${STARS} between ${STARS} after`), show(left))
    })

    test(`${way} never carries a line of a multi-line secret`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
      h.core.hide(TWO_LINES)
      const left = leaves(h, way, 'it holds second-line-of-a-secret and first-line-of-a-secret here')
      assert.ok(left.includes(`it holds ${STARS} and ${STARS} here`), show(left))
    })

    test(`${way} takes the longest secret out first`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
      h.core.hide(HEX)
      h.core.hide(ADDRESS)
      const left = leaves(h, way, `posting to ${ADDRESS} failed`)
      assert.ok(left.includes(`posting to ${STARS} failed`), show(left))
    })
  }

  for (const say of SAYS) {
    test(`${say} takes out a multi-line secret that stands whole, and writes one line`, () => {
      const h = harness()
      h.core.hide(TWO_LINES)
      const line = oneLine(h.during(() => h.core[say](`before ${TWO_LINES} after`)))
      assert.ok(line.includes(`before ${STARS} after`), show(line))
    })
  }

  for (const say of COMMANDS) {
    test(`${say} takes out a secret that holds a percent sign`, () => {
      const h = harness()
      h.core.hide('100%-secret')
      assert.equal(h.during(() => h.core[say]('the value 100%-secret was sent')), `${HEAD[say]}the value ${STARS} was sent${EOL}`)
    })
  }

  for (const [label, secret] of [
    ['holds the opener of a legacy command', `tok${LEGACY_OPENER}en-of-a-secret`],
    ['starts as a command does', '::secret-of-colons::'],
    ['holds a colon and a comma', 'a-colon:a-comma,a-secret'],
  ]) {
    test(`a secret that ${label} is taken out like any other`, () => {
      for (const say of SAYS) {
        const h = harness()
        h.core.hide(secret)
        const line = oneLine(h.during(() => h.core[say](`${secret} and again ${secret}`)))
        assert.ok(line.endsWith(`${STARS} and again ${STARS}`), `${say}: ${show(line)}`)
      }
    })
  }

  // A line break in a text is taken out before the line is written. Whatever
  // stands in its place then, the line that is written carries no secret.
  for (const say of SAYS) {
    test(`${say} writes no secret that a line break in the text had parted`, () => {
      for (const [secret, text] of [
        ['correct horse battery', 'it reads correct\nhorse battery here'],
        ['correct horse battery', 'it reads correct horse\r\nbattery here'],
        ['correct horse battery', 'it reads correct\rhorse\nbattery here'],
        ['correcthorse-battery', 'it reads correct\nhorse-battery here'],
      ]) {
        const h = harness()
        h.core.hide(secret)
        const line = oneLine(h.during(() => h.core[say](text)))
        // What a command carries is read back by the runner.
        const read = say === 'info' ? line : readBack(line.slice(HEAD[say].length))
        assert.ok(!read.includes(secret), `the secret ${show(secret)} is written: ${show(text)} leaves as ${show(line)}`)
      }
    })
  }

  test('the one line that carries a secret is its own ::add-mask:: line', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
    h.core.mask(ADDRESS)
    h.core.mask(HEX)
    for (const say of SAYS) h.core[say](`posting to ${ADDRESS} with ${HEX}`)
    assert.equal(h.core.output('result', `failed for ${ADDRESS} with ${HEX}`), true)
    for (const say of SAYS) h.core[say](`and again ${HEX}`)

    const lines = h.lines()
    assert.equal(lines.length, 2 + 2 * SAYS.length)
    assert.deepEqual(lines.filter((line) => line.includes(HEX)), [`::add-mask::${ADDRESS}`, `::add-mask::${HEX}`])
    assert.deepEqual(lines.filter((line) => line.includes('gateway.test')), [`::add-mask::${ADDRESS}`])
    assert.ok(!h.file().includes(HEX) && !h.file().includes('gateway.test'), show(h.file()))
  })
})

// ---------------------------------------------------------------------------

describe('the title of an annotation is redacted like its text', () => {
  /** The three that write a title. */
  const TITLED = /** @type {const} */ (['notice', 'warning', 'error'])
  /** The title of every annotation of the action. */
  const TITLE = 'Open Messaging'

  test('the vectors were taken with the title of the action: each annotation starts with it, and debug has none', () => {
    for (const say of TITLED) assert.equal(HEAD[say], `::${say} title=${TITLE}::`)
    assert.equal(HEAD.debug, '::debug::')
  })

  for (const register of /** @type {const} */ (['hide', 'mask'])) {
    for (const [label, secret, title] of [
      ['the whole title', 'Open Messaging', STARS],
      ['the second word of the title', 'Messaging', `Open ${STARS}`],
      ['the first 8 characters of the title', 'Open Mes', `${STARS}saging`],
      ['the last 8 characters of the title', 'essaging', `Open M${STARS}`],
      ['the middle of the title', 'en Messag', `Op${STARS}ing`],
    ]) {
      test(`after ${register} of ${label}, a notice, a warning and an error show the mark in their title`, () => {
        const h = harness()
        h.core[register](secret)
        assert.deepEqual(
          TITLED.map((say) => h.during(() => h.core[say]('a line'))),
          TITLED.map((say) => `::${say} title=${title}::a line${EOL}`),
        )
      })
    }
  }

  test('the mark stands in the title and in the text alike', () => {
    const h = harness()
    h.core.hide('Messaging')
    for (const say of TITLED) {
      assert.equal(
        h.during(() => h.core[say]('Open Messaging did not answer')),
        `::${say} title=Open ${STARS}::Open ${STARS} did not answer${EOL}`,
      )
    }
  })

  test('a line of a secret of several lines is taken out of the title too', () => {
    const h = harness()
    h.core.hide('first-line-of-a-secret\n  Messaging  ')
    for (const say of TITLED) assert.equal(h.during(() => h.core[say]('a line')), `::${say} title=Open ${STARS}::a line${EOL}`)
  })

  test('with no secret that the title holds, the title is as before', () => {
    const h = harness()
    for (const say of TITLED) assert.equal(h.during(() => h.core[say]('a line')), `::${say} title=Open Messaging::a line${EOL}`)
    // A secret of another text, a piece of the title that is too short to register, and the title in another letter case.
    h.core.hide(SECRET)
    h.core.hide('Messagi')
    h.core.mask('Open Me')
    h.core.hide('open messaging')
    h.core.hide('OpenMessaging')
    for (const say of TITLED) {
      const line = h.during(() => h.core[say](`a line with ${SECRET}`))
      assert.equal(line, `::${say} title=Open Messaging::a line with ${STARS}${EOL}`)
      assert.equal(line, `${HEAD[say]}a line with ${STARS}${EOL}`)
    }
  })

  test('an annotation written before the secret was registered keeps its title; every later one shows the mark', () => {
    const h = harness()
    h.core.error('early')
    h.core.hide('Open Messaging')
    h.core.error('late')
    h.core.warning('later')
    assert.deepEqual(h.lines(), ['::error title=Open Messaging::early', `::error title=${STARS}::late`, `::warning title=${STARS}::later`])
  })

  test('debug and info carry no title: they are written as before', () => {
    const h = harness()
    h.core.hide('Open Messaging')
    assert.equal(h.during(() => h.core.debug('a line')), `::debug::a line${EOL}`)
    assert.equal(h.during(() => h.core.info('a line')), `a line${EOL}`)
  })

  test('once a piece of the title is a secret, no line the logger writes holds it but its own mask line', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
    h.core.mask('Messaging')
    for (const say of SAYS) h.core[say]('Open Messaging did not answer')
    assert.equal(h.core.output('result', 'Open Messaging did not answer'), true)
    const lines = h.lines()
    assert.equal(lines.length, 1 + SAYS.length)
    assert.deepEqual(lines.filter((line) => line.includes('Messaging')), ['::add-mask::Messaging'])
    assert.ok(!h.file().includes('Messaging'), show(h.file()))
  })
})

// ---------------------------------------------------------------------------

describe('log lines', () => {
  for (const { message, stdout } of vectors.info) {
    test(`info(${show(message)}) writes the toolkit's line`, () => {
      const h = harness()
      h.core.info(message)
      assert.equal(h.stdout(), native(stdout))
    })
  }

  // A text that holds a line break is not compared: the toolkit writes the
  // break as %0A, and the action need not.
  for (const { data, stdout } of vectors.data.filter((v) => !/[\r\n]/.test(v.data) && !commandInText(v.data))) {
    test(`debug(${show(data)}) writes the toolkit's line`, () => {
      const h = harness()
      h.core.debug(data)
      assert.equal(h.stdout(), native(stdout))
    })
  }

  for (const { command, title, message, stdout } of vectors.annotations) {
    test(`${command}(${show(message)}) writes the toolkit's line, titled ${show(title)}`, () => {
      const h = harness()
      h.core[command](message)
      assert.equal(h.stdout(), native(stdout))
    })
  }

  test('the vectors hold lines to compare debug with', () => {
    assert.ok(vectors.data.filter((v) => !/[\r\n]/.test(v.data) && !commandInText(v.data)).length >= 5)
  })

  test('a log line goes to stdout, and nothing goes to the outputs file', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
    for (const say of SAYS) h.core[say]('a line')
    assert.deepEqual(h.lines(), ['a line', `${HEAD.debug}a line`, `${HEAD.notice}a line`, `${HEAD.warning}a line`, `${HEAD.error}a line`])
    assert.deepEqual(h.appended, [])
  })
})

// ---------------------------------------------------------------------------

describe('nothing is written that the runner would read as a command', () => {
  test('each example below is a command as it stands', () => {
    for (const { label, text } of HOSTILE) {
      assert.equal(commandInText(text), true, label)
      assert.ok(text.includes('forged'), label)
    }
  })

  test('the texts of a sweep hold commands of both forms, and texts that are none', () => {
    const texts = sweep(4000, 1)
    const lines = texts.flatMap((text) => text.split(/\r\n|\r|\n/))
    assert.ok(lines.filter(commandAtStart).length >= 400, 'commands at the start of a line')
    assert.ok(lines.filter(legacyCommandIn).length >= 400, 'legacy commands')
    assert.ok(texts.filter((text) => !commandInText(text)).length >= 400, 'texts that are no command')
    for (const code of BLANK_CODES) {
      const blank = chr(code)
      assert.ok(texts.some((text) => text.startsWith(`${blank}::`)), `a command after ${codePoint(code)}`)
    }
    assert.deepEqual(sweep(50, 1), texts.slice(0, 50), 'the same texts in every run')
  })

  for (const { label, text } of HOSTILE) {
    test(`info writes one line and no command for ${label}`, () => {
      const h = harness()
      h.core.info(text)
      const line = oneLine(h.stdout())
      assert.equal(commandIn(line), false, show(line))
      assert.ok(line.includes('forged'), show(line))
    })

    test(`debug, notice, warning and error each write one line, their own command, for ${label}`, () => {
      for (const say of COMMANDS) {
        const h = harness()
        h.core[say](text)
        const line = oneLine(h.stdout())
        assert.ok(line.startsWith(HEAD[say]), `${say}: ${show(line)}`)
        assert.equal(legacyCommandIn(line), false, `${say}: ${show(line)}`)
        assert.ok(line.includes('forged'), `${say}: ${show(line)}`)
      }
    })
  }

  test('a text of several lines is written as one line that keeps its words apart', () => {
    for (const say of SAYS) {
      const h = harness()
      h.core[say]('first\nsecond\r\nthird\rfourth\n')
      const line = oneLine(h.stdout())
      // What a command carries is read back by the runner, so a line break
      // may stand in it escaped. A plain line has no such way.
      const text = say === 'info' ? line : readBack(line.slice(HEAD[say].length))
      assert.deepEqual(text.split(/\s+/).filter((word) => word !== ''), ['first', 'second', 'third', 'fourth'], `${say}: ${show(line)}`)
    }
  })

  test('whatever the text, neutralise and info leave the runner no command to read', () => {
    /** @type {string[]} */
    const read = []
    for (const text of sweep(4000, 1)) {
      const h = harness()
      h.core.info(text)
      oneLine(h.stdout())
      if (commandInText(neutralise(text)) || commandInText(h.stdout())) read.push(text)
    }
    assert.equal(read.length, 0, `${read.length} text(s) are still read as a command, such as ${read.slice(0, 3).map(show).join(' and ')}`)
  })

  test('whatever the text, debug, notice, warning and error write one line, their own command', () => {
    for (const text of sweep(1000, 2)) {
      for (const say of COMMANDS) {
        const h = harness()
        h.core[say](text)
        const line = oneLine(h.stdout())
        assert.ok(line.startsWith(HEAD[say]), `${say}: ${show(text)}`)
        assert.equal(legacyCommandIn(line), false, `${say}: ${show(text)}`)
      }
    }
  })
})

// ---------------------------------------------------------------------------

describe('neutralise', () => {
  for (const [label, text] of [
    ['an empty text', ''],
    ['plain words', 'webhook WH-0007: posted as MSG-000312'],
    ['one colon at the start', ':x is no command'],
    ['two colons in the middle', 'the local host is [::1]'],
    ['two colons at the end', 'it ends with ::'],
    ['colons parted by a blank', ': : parted'],
    ['one hash and a bracket', '#[error] is no command'],
    ['two hashes and a blank', '## [error] is no command'],
    ['two hashes alone', 'see ## below'],
    ['brackets alone', '[error] is no command'],
    ['blanks at the start', '   three blanks, then words'],
    ['blanks at the end', 'words, then two blanks  '],
    ['a tab inside', 'a\ttab'],
    ['percent signs', '100% and %0A'],
    ['letters beyond ASCII', `caf${chr(0xe9)} ${chr(0x2713)}`],
  ]) {
    test(`a text with nothing to take out is left as it is: ${label}`, () => {
      assert.equal(commandInText(text), false)
      assert.equal(neutralise(text), text)
    })
  }

  for (const [label, br] of [
    ['a line feed', '\n'],
    ['a carriage return', '\r'],
    ['CR LF', '\r\n'],
    ['two line feeds', '\n\n'],
    ['two CR LF', '\r\n\r\n'],
    ['LF CR', '\n\r'],
  ]) {
    test(`${label} between two words is taken out, and the words stay apart`, () => {
      const out = neutralise(`first${br}second`)
      assert.doesNotMatch(out, /[\r\n]/)
      assert.deepEqual(out.split(/\s+/), ['first', 'second'])
    })

    test(`${label} at each end is taken out`, () => {
      const out = neutralise(`${br}word${br}`)
      assert.doesNotMatch(out, /[\r\n]/)
      assert.equal(out.trim(), 'word')
    })
  }

  for (const name of [
    'error',
    'warning',
    'notice',
    'debug',
    'add-mask',
    'set-output name=ok',
    'save-state name=key',
    'set-env name=KEY',
    'add-path',
    'group',
    'endgroup',
    'echo',
    'stop-commands',
    'add-matcher',
    'remove-matcher owner=one',
    'error title=forged,file=a.js,line=1',
  ]) {
    test(`"::${name}::" at the start of a line is no command afterwards`, () => {
      const out = neutralise(`::${name}::forged`)
      assert.equal(commandInText(out), false, show(out))
      assert.ok(out.includes('forged'), show(out))
    })
  }

  for (const code of BLANK_CODES) {
    test(`a "::" after ${codePoint(code)} is no command afterwards`, () => {
      const out = neutralise(`${chr(code)}::error::forged`)
      assert.equal(commandInText(out), false, `the runner still reads a command in ${show(out)}`)
      assert.ok(out.includes('forged'), show(out))
    })
  }

  for (const [label, blanks] of [
    ['several spaces', '      '],
    ['tabs and spaces', '\t \t '],
    ['a line break among blanks', '  \n  '],
    ['CR LF and a tab', '\r\n\t'],
    ['a no-break space and an ideographic one', `${chr(0xa0)} ${chr(0x3000)}`],
  ]) {
    test(`a "::" after ${label} is no command afterwards`, () => {
      const out = neutralise(`${blanks}::error::forged`)
      assert.equal(commandInText(out), false, show(out))
      assert.ok(out.includes('forged'), show(out))
    })
  }

  for (const [label, text] of [
    ['on a second line', 'first\n::error::forged'],
    ['on a second line, after CR LF', 'first\r\n::error::forged'],
    ['on a second line, after a lone carriage return', 'first\r::error::forged'],
    ['on a second line, after blanks', 'first\n   ::error::forged'],
    ['on a third line', 'first\nsecond\n::error::forged'],
    ['on every line', '::error::forged\n::error::forged\n::error::forged'],
  ]) {
    test(`a "::" command ${label} is no command afterwards`, () => {
      const out = neutralise(text)
      assert.equal(commandInText(out), false, show(out))
      assert.ok(out.includes('forged'), show(out))
    })
  }

  for (const [label, text] of [
    ['at the start', '##[error]forged'],
    ['in the middle of a line', 'before ##[error]forged'],
    ['at the end', 'forged ##[error]'],
    ['with a property', '##[set-output name=ok]forged'],
    ['twice', '##[error]forged ##[warning]forged'],
    ['twice, one opener in the other', '##[##[error]forged'],
    ['after a third hash', '###[error]forged'],
    ['after many hashes', '#####[error]forged'],
    ['on a second line', 'first\n##[error]forged'],
    ['after a "::" command', '::error::##[error]forged'],
  ]) {
    test(`a legacy command ${label} is no command afterwards`, () => {
      assert.equal(commandInText(text), true)
      const out = neutralise(text)
      assert.equal(commandInText(out), false, show(out))
      assert.ok(out.includes('forged'), show(out))
    })
  }

  for (const [label, text] of [
    ['the opener of a legacy command, after its first hash', '#\n#[error]forged'],
    ['the opener of a legacy command, after its second hash', '##\n[error]forged'],
    ['the two colons at the start', ':\n:error::forged'],
    ['the two colons at the start, by CR LF', ':\r\n:error::forged'],
  ]) {
    test(`taking out a line break makes no command: one that parts ${label}`, () => {
      assert.equal(commandInText(text), false)
      const out = neutralise(text)
      assert.doesNotMatch(out, /[\r\n]/)
      assert.equal(commandInText(out), false, show(out))
    })
  }
})

// ---------------------------------------------------------------------------

describe('outputs', () => {
  for (const vector of vectors.outputs) {
    const label = vector.calls.map((call) => `${call.name}=${show(call.value)}`).join(', ')

    test(`output writes the toolkit's entry for ${label}`, () => {
      let uuid = ''
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => uuid })
      for (const call of vector.calls) {
        uuid = call.uuid
        assert.equal(h.core.output(call.name, call.value), true)
      }
      assert.equal(h.file(), native(vector.file))
      assert.ok(h.appended.every((entry) => entry.path === 'the-outputs-file'))
      assert.equal(h.stdout(), native(vector.stdout))
    })

    const [only, ...more] = vector.calls
    if (only !== undefined && more.length === 0) {
      test(`keyValueMessage is the toolkit's entry for ${label}, without its last line end`, () => {
        assert.equal(`${keyValueMessage(only.name, only.value, `ghadelimiter_${only.uuid}`)}${EOL}`, native(vector.file))
      })
    }
  }

  test('an output is appended to the file that GITHUB_OUTPUT names, in UTF-8', () => {
    const beyond = need(vectors.outputs.find((v) => v.calls.some((call) => /[^\x20-\x7e\r\n]/.test(call.value))), 'output beyond ASCII')
    const several = need(vectors.outputs.find((v) => v.calls.length > 1), 'file of several outputs')
    const folder = mkdtempSync(join(tmpdir(), 'core-test-'))
    try {
      const file = join(folder, 'outputs')
      const earlier = `earlier<<end${EOL}kept${EOL}end${EOL}`
      writeFileSync(file, earlier)
      /** @type {string[]} */
      const written = []
      let uuid = ''
      const core = createCore({ env: { GITHUB_OUTPUT: file }, write: (text) => void written.push(text), uuid: () => uuid })
      for (const call of [...beyond.calls, ...several.calls]) {
        uuid = call.uuid
        assert.equal(core.output(call.name, call.value), true)
      }
      assert.deepEqual(readFileSync(file), Buffer.from(`${earlier}${native(beyond.file)}${native(several.file)}`, 'utf8'))
      assert.deepEqual(written, [])
    } finally {
      rmSync(folder, { recursive: true, force: true })
    }
  })

  test('the delimiter is ghadelimiter_ and a random UUID, a new one for each output', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' })
    for (let i = 0; i < 25; i += 1) assert.equal(h.core.output('ok', 'true'), true)
    const entry = new RegExp(`ok<<(ghadelimiter_${UUID})${EOL}true${EOL}${BACKSLASH}1${EOL}`, 'g')
    const found = [...h.file().matchAll(entry)]
    assert.equal(found.map((match) => match[0]).join(''), h.file())
    assert.equal(new Set(found.map((match) => match[1])).size, 25)
  })

  for (const [label, env] of /** @type {[string, Record<string, string | undefined>][]} */ ([
    ['is not set', {}],
    ['is empty', { GITHUB_OUTPUT: '' }],
    ['has no value', { GITHUB_OUTPUT: undefined }],
  ])) {
    test(`when GITHUB_OUTPUT ${label}, output returns false and writes nothing`, () => {
      const h = harness(env)
      assert.equal(h.core.output('ok', 'true'), false)
      assert.equal(h.core.output('message-id', 'MSG-000312'), false)
      assert.deepEqual(h.appended, [])
      assert.equal(h.stdout(), '')
    })
  }

  const delimiter = `ghadelimiter_${FIXED_UUID}`
  for (const [label, value] of [
    ['and nothing else', delimiter],
    ['among other words', `before ${delimiter} after`],
    ['on a line of its own', `true\n${delimiter}\nok<<forged`],
    ['at its end', `true\n${delimiter}`],
  ]) {
    test(`an output whose value holds the delimiter ${label} is refused`, () => {
      const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
      assert.equal(h.core.output('result', value), false)
      assert.deepEqual(h.appended, [])
    })
  }

  test('an output whose name holds the delimiter is refused', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    assert.equal(h.core.output(`result${delimiter}`, 'true'), false)
    assert.deepEqual(h.appended, [])
  })

  test('an output whose value holds another delimiter is written', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    const value = `ghadelimiter_${OTHER_UUID}`
    assert.equal(h.core.output('result', value), true)
    assert.equal(h.file(), `result<<${delimiter}${EOL}${value}${EOL}${delimiter}${EOL}`)
  })

  test('after a refused output the next one is written', () => {
    let uuid = FIXED_UUID
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => uuid })
    assert.equal(h.core.output('result', delimiter), false)
    uuid = OTHER_UUID
    assert.equal(h.core.output('result', delimiter), true)
    assert.equal(h.file(), `result<<ghadelimiter_${OTHER_UUID}${EOL}${delimiter}${EOL}ghadelimiter_${OTHER_UUID}${EOL}`)
  })

  test('a secret in the value of an output is taken out before it is written', () => {
    const h = harness({ GITHUB_OUTPUT: 'the-outputs-file' }, { uuid: () => FIXED_UUID })
    h.core.hide(SECRET)
    assert.equal(h.core.output('result', `it reads ${SECRET}`), true)
    assert.equal(h.file(), `result<<${delimiter}${EOL}it reads ${STARS}${EOL}${delimiter}${EOL}`)
  })
})

// ---------------------------------------------------------------------------

describe('appendText, the one way the action writes to a file', () => {
  /**
   * Run a check with a file path in a folder of its own, which is removed
   * afterwards whatever the check does.
   * @param {(file: string, folder: string) => void} check
   */
  function withFile(check) {
    const folder = mkdtempSync(join(tmpdir(), 'core-test-'))
    try {
      check(join(folder, 'outputs'), folder)
    } finally {
      rmSync(folder, { recursive: true, force: true })
    }
  }

  test('adds the text after what the file holds, and replaces nothing of it', () => {
    withFile((file) => {
      writeFileSync(file, 'earlier<<end\nkept\nend\n')
      appendText(file, 'first\n')
      assert.equal(readFileSync(file, 'utf8'), 'earlier<<end\nkept\nend\nfirst\n')
      appendText(file, 'second\n')
      appendText(file, 'third')
      assert.equal(readFileSync(file, 'utf8'), 'earlier<<end\nkept\nend\nfirst\nsecond\nthird')
    })
  })

  test('a text shorter than what the file holds leaves all of it there', () => {
    withFile((file) => {
      const earlier = 'a long line that was there before\n'.repeat(50)
      writeFileSync(file, earlier)
      appendText(file, 'x')
      assert.equal(readFileSync(file, 'utf8'), `${earlier}x`)
    })
  })

  test('writes the text as UTF-8', () => {
    withFile((file) => {
      const text = `caf${chr(0xe9)} ${chr(0x2713)} ${chr(0x1f680)}`
      appendText(file, 'plain ')
      appendText(file, text)
      const expected = [0x70, 0x6c, 0x61, 0x69, 0x6e, 0x20, 0x63, 0x61, 0x66, 0xc3, 0xa9, 0x20, 0xe2, 0x9c, 0x93, 0x20, 0xf0, 0x9f, 0x9a, 0x80]
      assert.deepEqual([...readFileSync(file)], expected)
      assert.deepEqual(readFileSync(file), Buffer.from(`plain ${text}`, 'utf8'))
    })
  })

  test('adds nothing of its own: no line end, no mark at the start of the file', () => {
    withFile((file) => {
      appendText(file, 'no line end')
      assert.deepEqual(readFileSync(file), Buffer.from('no line end', 'latin1'))
      appendText(file, '')
      assert.deepEqual(readFileSync(file), Buffer.from('no line end', 'latin1'))
      appendText(file, '\r\n\n')
      assert.deepEqual([...readFileSync(file)].slice(-3), [0x0d, 0x0a, 0x0a])
    })
  })

  test('makes the file when it is not there yet', () => {
    withFile((file) => {
      appendText(file, 'the first entry\n')
      assert.equal(readFileSync(file, 'utf8'), 'the first entry\n')
    })
  })

  test('gives nothing back', () => {
    withFile((file) => {
      assert.equal(appendText(file, 'an entry\n'), undefined)
    })
  })

  test('a file in a folder that is not there is not made: the error is thrown', () => {
    withFile((_file, folder) => {
      assert.throws(
        () => appendText(join(folder, 'no-such-folder', 'outputs'), 'an entry\n'),
        (error) => error instanceof Error && 'code' in error && error.code === 'ENOENT',
      )
    })
  })

  test('a logger that is handed no other way appends its outputs through it: what the file held stays', () => {
    withFile((file) => {
      writeFileSync(file, `earlier<<end${EOL}kept${EOL}end${EOL}`)
      const core = createCore({ env: { GITHUB_OUTPUT: file }, write: () => {}, uuid: () => FIXED_UUID })
      assert.equal(core.output('ok', 'true'), true)
      assert.equal(core.output('result', `caf${chr(0xe9)}`), true)
      const delimiter = `ghadelimiter_${FIXED_UUID}`
      const appended = `ok<<${delimiter}${EOL}true${EOL}${delimiter}${EOL}result<<${delimiter}${EOL}caf${chr(0xe9)}${EOL}${delimiter}${EOL}`
      assert.deepEqual(readFileSync(file), Buffer.from(`earlier<<end${EOL}kept${EOL}end${EOL}${appended}`, 'utf8'))
    })
  })
})

// ---------------------------------------------------------------------------

describe('onOutput', () => {
  /** The outputs of the action, as a step writes them. */
  const FIVE = [
    ['ok', 'true'],
    ['status', '200'],
    ['attempts', '1'],
    ['result', 'ok'],
    ['message-id', 'MSG-000312'],
  ]
  const delimiter = `ghadelimiter_${FIXED_UUID}`

  /**
   * A core that tells what happened, in order: each entry that went to the
   * file, and each call of onOutput with the number of things it was handed.
   * @param {Record<string, string | undefined>} env
   * @param {(path: string, text: string) => void} [append] What the file does with an entry; it takes it when not given.
   */
  function watched(env, append = () => {}) {
    /** @type {string[]} */
    const events = []
    /** @type {string[]} */
    const written = []
    const core = createCore({
      env,
      write: (text) => {
        written.push(text)
      },
      appendFile: (path, text) => {
        append(path, text)
        events.push(`appended ${text.slice(0, text.indexOf('<<'))}`)
      },
      uuid: () => FIXED_UUID,
      onOutput: (...handed) => {
        events.push(`onOutput(${handed.length})`)
      },
    })
    return { core, events, stdout: () => written.join('') }
  }

  test('is called once after each output that reached the file, and is handed nothing', () => {
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file' })
    for (const [name, value] of FIVE) assert.equal(w.core.output(String(name), String(value)), true)
    assert.deepEqual(w.events, [
      'appended ok',
      'onOutput(0)',
      'appended status',
      'onOutput(0)',
      'appended attempts',
      'onOutput(0)',
      'appended result',
      'onOutput(0)',
      'appended message-id',
      'onOutput(0)',
    ])
    assert.equal(w.stdout(), '')
  })

  test('is called once for one output, and not again until the next', () => {
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file' })
    assert.deepEqual(w.events, [])
    assert.equal(w.core.output('ok', 'false'), true)
    assert.deepEqual(w.events, ['appended ok', 'onOutput(0)'])
    w.core.info('a line between two outputs')
    assert.deepEqual(w.events, ['appended ok', 'onOutput(0)'])
    assert.equal(w.core.output('result', 'timeout'), true)
    assert.deepEqual(w.events, ['appended ok', 'onOutput(0)', 'appended result', 'onOutput(0)'])
  })

  test('is called when the entry is in the file already', () => {
    const folder = mkdtempSync(join(tmpdir(), 'core-test-'))
    try {
      const file = join(folder, 'outputs')
      writeFileSync(file, '')
      /** @type {string[]} */
      const seen = []
      const core = createCore({
        env: { GITHUB_OUTPUT: file },
        write: () => {},
        uuid: () => FIXED_UUID,
        onOutput: () => {
          seen.push(readFileSync(file, 'utf8'))
        },
      })
      assert.equal(core.output('ok', 'true'), true)
      assert.equal(core.output('result', 'ok'), true)
      const first = `ok<<${delimiter}${EOL}true${EOL}${delimiter}${EOL}`
      const second = `result<<${delimiter}${EOL}ok${EOL}${delimiter}${EOL}`
      assert.deepEqual(seen, [first, `${first}${second}`])
    } finally {
      rmSync(folder, { recursive: true, force: true })
    }
  })

  for (const [label, env] of /** @type {[string, Record<string, string | undefined>][]} */ ([
    ['is not set', {}],
    ['is empty', { GITHUB_OUTPUT: '' }],
    ['has no value', { GITHUB_OUTPUT: undefined }],
  ])) {
    test(`is not called when GITHUB_OUTPUT ${label}: no output reached a file`, () => {
      const w = watched(env)
      for (const [name, value] of FIVE) assert.equal(w.core.output(String(name), String(value)), false)
      assert.deepEqual(w.events, [])
    })
  }

  test('is not called for an output that is refused for the delimiter it holds', () => {
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file' })
    assert.equal(w.core.output('result', `true\n${delimiter}\nok<<forged`), false)
    assert.equal(w.core.output(`result${delimiter}`, 'true'), false)
    assert.deepEqual(w.events, [])
    assert.equal(w.core.output('result', 'true'), true)
    assert.deepEqual(w.events, ['appended result', 'onOutput(0)'])
  })

  test('is not called when the file cannot be written: the error reaches the caller as it was thrown', () => {
    const refusal = new Error('the file is not to be written')
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file' }, () => {
      throw refusal
    })
    for (const [name, value] of FIVE) {
      assert.throws(
        () => w.core.output(String(name), String(value)),
        (error) => error === refusal,
      )
    }
    assert.deepEqual(w.events, [])
    assert.equal(w.stdout(), '', 'the logger says nothing of it by itself')
  })

  test('is called for the outputs that reached the file, and not for the one between them that did not', () => {
    let failing = false
    const refusal = new Error('the file is not to be written')
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file' }, () => {
      if (failing) throw refusal
    })
    assert.equal(w.core.output('ok', 'true'), true)
    failing = true
    assert.throws(
      () => w.core.output('status', '200'),
      (error) => error === refusal,
    )
    failing = false
    assert.equal(w.core.output('attempts', '1'), true)
    assert.deepEqual(w.events, ['appended ok', 'onOutput(0)', 'appended attempts', 'onOutput(0)'])
  })

  test('is not called when the file GITHUB_OUTPUT names is in a folder that is not there', () => {
    const folder = mkdtempSync(join(tmpdir(), 'core-test-'))
    try {
      let calls = 0
      const core = createCore({
        env: { GITHUB_OUTPUT: join(folder, 'no-such-folder', 'outputs') },
        write: () => {},
        onOutput: () => {
          calls += 1
        },
      })
      assert.throws(
        () => core.output('ok', 'true'),
        (error) => error instanceof Error && 'code' in error && error.code === 'ENOENT',
      )
      assert.equal(calls, 0)
    } finally {
      rmSync(folder, { recursive: true, force: true })
    }
  })

  test('is called by an output alone: no line, mask or input calls it', () => {
    const w = watched({ GITHUB_OUTPUT: 'the-outputs-file', INPUT_MESSAGE: 'Build finished' })
    w.core.mask(SECRET)
    w.core.hide(TWO_LINES)
    w.core.redact(`it reads ${SECRET}`)
    w.core.input('message')
    for (const say of SAYS) w.core[say]('a line')
    assert.deepEqual(w.events, [])
  })

  test('a logger that was given no onOutput writes its outputs all the same', () => {
    /** @type {string[]} */
    const appended = []
    const core = createCore({
      env: { GITHUB_OUTPUT: 'the-outputs-file' },
      write: () => {},
      appendFile: (_path, text) => {
        appended.push(text)
      },
      uuid: () => FIXED_UUID,
    })
    assert.equal(core.output('ok', 'true'), true)
    assert.deepEqual(appended, [`ok<<${delimiter}${EOL}true${EOL}${delimiter}${EOL}`])
  })
})

// ---------------------------------------------------------------------------

describe('the logger in a process of its own', () => {
  test('writes to stdout only, and its outputs to the file', () => {
    const folder = mkdtempSync(join(tmpdir(), 'core-test-'))
    try {
      const outputs = join(folder, 'outputs')
      const script = join(folder, 'step.mjs')
      writeFileSync(outputs, '')
      writeFileSync(
        script,
        [
          `import { createCore } from ${JSON.stringify(pathToFileURL(CORE_FILE).href)}`,
          'const core = createCore({ env: process.env, write: (text) => process.stdout.write(text) })',
          `const secret = ${JSON.stringify(SECRET)}`,
          'core.mask(secret)',
          'core.info(`info ${secret}`)',
          'core.debug(`debug ${secret}`)',
          'core.notice(`notice ${secret}`)',
          'core.warning(`warning ${secret}`)',
          'core.error(`error ${secret}`)',
          "core.info(`the message is ${core.input('message')}`)",
          "core.info(`written: ${core.output('ok', 'true')} ${core.output('result', secret)}`)",
          '',
        ].join('\n'),
      )

      /** @type {Record<string, string>} */
      const env = { GITHUB_OUTPUT: outputs, INPUT_MESSAGE: '  Build finished  ' }
      for (const name of KEPT) {
        const value = process.env[name]
        if (value !== undefined) env[name] = value
      }
      const child = spawnSync(process.execPath, [script], { env, encoding: 'utf8', windowsHide: true })

      assert.equal(child.error, undefined)
      assert.equal(child.stderr, '')
      assert.equal(child.status, 0)
      assert.deepEqual(linesOf(child.stdout), [
        `::add-mask::${SECRET}`,
        `info ${STARS}`,
        `${HEAD.debug}debug ${STARS}`,
        `${HEAD.notice}notice ${STARS}`,
        `${HEAD.warning}warning ${STARS}`,
        `${HEAD.error}error ${STARS}`,
        'the message is Build finished',
        'written: true true',
      ])

      const stars = STARS.split('').join(BACKSLASH).replace(/^/, BACKSLASH)
      const entries = new RegExp(`^ok<<(ghadelimiter_${UUID})${EOL}true${EOL}${BACKSLASH}1${EOL}result<<(ghadelimiter_${UUID})${EOL}${stars}${EOL}${BACKSLASH}2${EOL}$`)
      const match = entries.exec(readFileSync(outputs, 'utf8'))
      assert.ok(match !== null, 'the file holds the two outputs, the second without the secret')
      assert.notEqual(match[1], match[2])
    } finally {
      rmSync(folder, { recursive: true, force: true })
    }
  })
})
