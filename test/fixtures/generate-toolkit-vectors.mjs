// Golden vectors of the runner's protocol, taken from actions/toolkit.
//
//   node test/fixtures/generate-toolkit-vectors.mjs <folder of an installed @actions/core> [date] > test/fixtures/toolkit-vectors.json
//
// src/core.mjs speaks to the runner in the formats of @actions/core without
// depending on it. This script runs the real package over a list of cases and
// prints what it read and what it wrote, as one JSON document.
// test/core.test.mjs holds src/core.mjs to that document. The tests never run
// this script: it is run by hand, once for each version of the toolkit the
// formats are checked against. `date` (YYYY-MM-DD) is today when left out.
// Two runs print the same document, apart from the delimiters of the outputs.
//
// Every case runs in a process of its own, whose environment holds the case
// and nothing of a workflow run. Three things are arranged around the
// toolkit, and none inside it:
//   - os.EOL reads as a marker there, so a vector tells the line end the
//     toolkit wrote from a line feed that belongs to a value. The vectors are
//     then the same whichever platform made them.
//   - process.env is watched, so a vector names the variable the toolkit
//     asked for.
//   - GITHUB_OUTPUT names a temporary file, which is read back and removed.
// The delimiter of an output is the toolkit's own random one. The document
// carries it, and a test gives src/core.mjs the same one.

import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import os from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

/** What stands in a vector where the toolkit wrote os.EOL. */
const EOL_MARK = '<EOL>'
/** The first argument of the process that runs one case. */
const CHILD = '--one-case'
const SELF = fileURLToPath(import.meta.url)
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
/** What the platform itself needs in a child's environment. Nothing of a workflow run is among it. */
const KEPT = ['SystemRoot', 'windir', 'TEMP', 'TMP']

/**
 * A character by its code point, so that this file stays ASCII.
 * @param {...number} codes
 * @returns {string}
 */
const chr = (...codes) => String.fromCodePoint(...codes)

// ---------------------------------------------------------------------------
// The cases. Every value is made up.
// ---------------------------------------------------------------------------

const HEX = '0123456789abcdef'.repeat(4)
const TITLE = 'Open Messaging'

/**
 * getInput(name). `raw` is what the variable holds; null leaves it unset.
 * @type {{ name: string, raw: string | null }[]}
 */
const INPUTS = [
  // The action's own inputs.
  { name: 'webhook', raw: `https://gateway.test/api/hooks/WH-0007/${HEX}` },
  { name: 'sender', raw: null },
  { name: 'channel', raw: 'CH-000012' },
  { name: 'message', raw: 'Build finished' },
  { name: 'payload', raw: '{"text":"Build finished"}' },
  { name: 'thread', raw: 'MSG-000312' },
  { name: 'escape-env', raw: 'PR_TITLE, BRANCH' },
  { name: 'allow-mentions', raw: 'users' },
  { name: 'fail-on-error', raw: 'false' },
  { name: 'retries', raw: '3' },
  { name: 'timeout', raw: '60' },
  // Letter case.
  { name: 'Webhook', raw: 'capitalised' },
  { name: 'WEBHOOK', raw: 'upper case' },
  { name: 'Fail-On-Error', raw: 'True' },
  { name: 'camelCase', raw: 'camel case' },
  // A blank becomes an underscore. A hyphen, an underscore, a dot, a digit and a tab stay.
  { name: 'my input', raw: 'one blank' },
  { name: 'two  blanks', raw: 'two blanks in a row' },
  { name: ' padded ', raw: 'a blank at each end' },
  { name: 'with-hyphen and blank', raw: 'a hyphen and a blank' },
  { name: 'under_score', raw: 'an underscore' },
  { name: 'dotted.name', raw: 'a dot' },
  { name: 'digits123', raw: 'digits' },
  { name: 'tab\tname', raw: 'a tab is no blank' },
  { name: `caf${chr(0xe9)}`, raw: 'a letter beyond ASCII' },
  // Trimming.
  { name: 'message', raw: null },
  { name: 'message', raw: '' },
  { name: 'message', raw: '   ' },
  { name: 'message', raw: ' \t\r\n ' },
  { name: 'message', raw: '  blanks at both ends  ' },
  { name: 'message', raw: '\ttabs at both ends\t' },
  { name: 'message', raw: 'a line break at the end\n' },
  { name: 'message', raw: '\r\nline breaks at both ends\r\n' },
  { name: 'message', raw: 'inner   blanks  stay' },
  { name: 'message', raw: 'first line\n  second line, indented\n\nfourth line\n' },
  { name: 'message', raw: `${chr(0xa0)}a no-break space and an ideographic one${chr(0x3000)}` },
  { name: 'message', raw: `${chr(0x2028)}a line separator and a paragraph separator${chr(0x2029)}` },
  { name: 'message', raw: `${chr(0xfeff)}a byte order mark` },
  { name: 'message', raw: `${chr(0x200b)}a zero-width space stays${chr(0x200b)}` },
  { name: 'message', raw: `${chr(0x85)}a next-line character stays${chr(0x85)}` },
  { name: 'escape-env', raw: '\n  PR_TITLE\n  BRANCH\n' },
]

/**
 * The data of a command: debug(data).
 * @type {string[]}
 */
const DATA = [
  'plain words',
  '',
  '100% done',
  '%',
  '%25 is written again',
  'a%0Ab holds no line break',
  'first line\nsecond line',
  'first line\r\nsecond line',
  'a lone\rcarriage return',
  'a line break at the end\n',
  '\n\nline breaks at the start',
  'a colon: and a comma, stay',
  'all of them: %, \r, \n, :',
  `beyond ASCII: caf${chr(0xe9)} ${chr(0x2713)}`,
]

/**
 * A property of a command: notice('x', { title: property }).
 * @type {string[]}
 */
const PROPERTIES = [
  TITLE,
  'plain',
  'a colon: here',
  'a comma, here',
  '100%',
  '%3A is written again',
  'two\nlines',
  'two\r\nlines',
  'a lone\rcarriage return',
  'all of them: %, \r, \n',
  'an equals sign = stays; so does a semicolon',
  `beyond ASCII: caf${chr(0xe9)} ${chr(0x2713)}`,
]

/**
 * setSecret(value). Every value has eight characters or more.
 * @type {string[]}
 */
const MASKS = [
  '12345678',
  'correct-horse-battery',
  HEX,
  `https://gateway.test/api/hooks/WH-0007/${HEX}`,
  'first-line-of-a-secret\nsecond-line-of-a-secret',
  'first-line-of-a-secret\r\nsecond-line-of-a-secret',
  'three\nlines\nof-a-secret',
  'a-lone-carriage-return\rin-a-secret',
  'a-secret-that-ends-with-a-line-break\n',
  '100%-secret',
  '%0A-in-a-secret',
  'a-colon:a-comma,a-secret',
  'a secret with blanks',
  `beyond-ASCII-caf${chr(0xe9)}`,
]

/**
 * setOutput(name, value), with GITHUB_OUTPUT naming a file. The calls of one
 * case are made in one process, one after the other.
 * @type {{ name: string, value: string }[][]}
 */
const OUTPUTS = [
  [{ name: 'ok', value: 'true' }],
  [{ name: 'status', value: '' }],
  [{ name: 'message-id', value: 'MSG-000312' }],
  [{ name: 'result', value: 'rate_limited' }],
  [{ name: 'text', value: 'first line\nsecond line' }],
  [{ name: 'text', value: 'first line\r\nsecond line' }],
  [{ name: 'text', value: 'a lone\rcarriage return' }],
  [{ name: 'text', value: 'a line break at the end\n' }],
  [{ name: 'text', value: '\na line break at the start' }],
  [{ name: 'text', value: 'one\n\n\nfour' }],
  [{ name: 'text', value: '100% done, and %0A and %25 as written' }],
  [{ name: 'text', value: 'a colon: a comma, an equals sign = and << stay' }],
  [{ name: 'text', value: 'ghadelimiter_ alone is no delimiter' }],
  [{ name: 'text', value: `beyond ASCII: caf${chr(0xe9)} ${chr(0x2713)}` }],
  [
    { name: 'ok', value: 'false' },
    { name: 'status', value: '404' },
    { name: 'attempts', value: '2' },
    { name: 'result', value: 'no_service' },
    { name: 'message-id', value: '' },
  ],
]

/** notice, warning and error, each with a title. */
const ANNOTATION_COMMANDS = ['notice', 'warning', 'error']

/** @type {string[]} */
const ANNOTATION_MESSAGES = [
  'sender SN-0001: not posted (rate_limited)',
  '',
  'done 100%, really: yes',
  'a%0Ab holds no line break',
  `beyond ASCII: caf${chr(0xe9)} ${chr(0x2713)}`,
]

/**
 * info(message).
 * @type {string[]}
 */
const INFO = [
  'webhook WH-0007: posted as MSG-000312',
  '',
  '  two blanks at the start stay',
  'two blanks at the end stay  ',
  '100% and %0A are written as they are',
  `beyond ASCII: caf${chr(0xe9)} ${chr(0x2713)}`,
]

// ---------------------------------------------------------------------------
// One case, in a process of its own.
// ---------------------------------------------------------------------------

/**
 * @typedef {object} Call
 * @property {string} fn A function of the toolkit.
 * @property {unknown[]} args
 */

/**
 * The child: make the calls of one job and report what they returned and
 * which variables they read. What the toolkit prints is this process's stdout.
 * @param {string} entry The toolkit's entry file.
 * @param {string} jobFile
 */
async function runOneCase(entry, jobFile) {
  /** @type {{ calls: Call[], report: string }} */
  const job = JSON.parse(readFileSync(jobFile, 'utf8'))

  // Before the toolkit is loaded: its line end is the marker.
  Object.defineProperty(os, 'EOL', { value: EOL_MARK, enumerable: true, configurable: true })
  syncBuiltinESMExports()

  const loaded = await import(pathToFileURL(entry).href)
  const toolkit = typeof loaded.getInput === 'function' ? loaded : loaded.default

  const env = process.env
  /** @type {string[]} */
  const read = []
  process.env = new Proxy(env, {
    get(target, key) {
      if (typeof key === 'string') read.push(key)
      return Reflect.get(target, key)
    },
  })
  /** @type {unknown[]} */
  const returned = []
  try {
    for (const call of job.calls) returned.push(toolkit[call.fn](...call.args) ?? null)
  } finally {
    process.env = env
  }
  writeFileSync(job.report, JSON.stringify({ returned, read }))
}

/**
 * The parent's side of one case.
 * @param {string} entry
 * @param {Call[]} calls
 * @param {{ env?: Record<string, string>, outputs?: boolean }} [options] `outputs`: give the toolkit an outputs file.
 * @returns {{ stdout: string, returned: unknown[], read: string[], file: string }}
 */
function toolkitRun(entry, calls, options = {}) {
  const folder = mkdtempSync(join(os.tmpdir(), 'toolkit-vectors-'))
  try {
    const jobFile = join(folder, 'job.json')
    const report = join(folder, 'report.json')
    const outputs = join(folder, 'outputs')
    writeFileSync(jobFile, JSON.stringify({ calls, report }))

    /** @type {Record<string, string>} */
    const env = {}
    for (const name of KEPT) {
      const value = process.env[name]
      if (value !== undefined) env[name] = value
    }
    Object.assign(env, options.env ?? {})
    if (options.outputs) {
      writeFileSync(outputs, '')
      env['GITHUB_OUTPUT'] = outputs
    }

    const child = spawnSync(process.execPath, [SELF, CHILD, entry, jobFile], { env, encoding: 'utf8', windowsHide: true })
    if (child.error) throw child.error
    if (child.status !== 0 || child.stderr !== '') {
      throw new Error(`the toolkit failed on ${JSON.stringify(calls)} (exit ${child.status}): ${child.stderr}`)
    }
    /** @type {{ returned: unknown[], read: string[] }} */
    const { returned, read } = JSON.parse(readFileSync(report, 'utf8'))
    return { stdout: child.stdout, returned, read, file: options.outputs ? readFileSync(outputs, 'utf8') : '' }
  } finally {
    rmSync(folder, { recursive: true, force: true })
  }
}

// ---------------------------------------------------------------------------
// The document.
// ---------------------------------------------------------------------------

/**
 * @param {boolean} holds
 * @param {string} what
 * @returns {asserts holds}
 */
function check(holds, what) {
  if (!holds) throw new Error(what)
}

/**
 * The part of `text` between a known start and a known end.
 * @param {string} text
 * @param {string} head
 * @param {string} tail
 * @returns {string}
 */
function between(text, head, tail) {
  check(text.startsWith(head) && text.endsWith(tail) && text.length >= head.length + tail.length, `not of the form ${head}...${tail}: ${JSON.stringify(text)}`)
  return text.slice(head.length, text.length - tail.length)
}

/**
 * What one call printed: one line, ended by the marker and by nothing else.
 * @param {string} stdout
 * @returns {string} The same text.
 */
function oneLine(stdout) {
  check(stdout.endsWith(EOL_MARK) && stdout.indexOf(EOL_MARK) === stdout.length - EOL_MARK.length, `not one line: ${JSON.stringify(stdout)}`)
  return stdout
}

/**
 * @param {string} root The folder of the installed package.
 * @returns {{ name: string, version: string, entry: string }}
 */
function readPackage(root) {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  check(pkg.name === '@actions/core', `${root} holds ${JSON.stringify(pkg.name)}, not @actions/core`)
  const main = pkg.exports?.['.']?.import ?? pkg.main
  check(typeof main === 'string' && typeof pkg.version === 'string', `${root}: its package.json names no entry file or no version`)
  return { name: pkg.name, version: pkg.version, entry: join(root, main) }
}

/** @returns {string} Today, as the calendar on this machine has it. */
function today() {
  const now = new Date()
  const two = (/** @type {number} */ n) => String(n).padStart(2, '0')
  return `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}`
}

/**
 * JSON in ASCII: every other character as its escape.
 * @param {unknown} value
 * @returns {string}
 */
function asciiJson(value) {
  return JSON.stringify(value, null, 2).replace(/[^\n\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
}

/**
 * @param {string} root
 * @param {string} generated
 * @returns {Record<string, unknown>}
 */
function generate(root, generated) {
  const { name, version, entry } = readPackage(root)

  // No case may hold the marker: it would read as a line end.
  check(!JSON.stringify([INPUTS, DATA, PROPERTIES, MASKS, OUTPUTS, ANNOTATION_MESSAGES, INFO, TITLE]).includes(EOL_MARK), 'a case holds the line-end marker')

  // Inputs. First which variable the toolkit asks for, with nothing set; then
  // what it makes of the variable's value.
  const names = [...new Set(INPUTS.map((input) => input.name))]
  const asked = toolkitRun(entry, names.map((input) => ({ fn: 'getInput', args: [input] })))
  check(asked.read.length === names.length && asked.stdout === '', 'getInput read more than one variable for a name, or printed')
  check(asked.returned.every((value) => value === ''), 'getInput gave a value for a variable that is not set')
  const variableOf = new Map(names.map((input, i) => [input, asked.read[i] ?? '']))
  const inputs = INPUTS.map(({ name: input, raw }) => {
    const variable = variableOf.get(input) ?? ''
    const run = toolkitRun(entry, [{ fn: 'getInput', args: [input] }], { env: raw === null ? {} : { [variable]: raw } })
    check(run.read.length === 1 && run.read[0] === variable && run.stdout === '', `getInput(${JSON.stringify(input)}) read another variable, or printed`)
    return { name: input, variable, raw, value: run.returned[0] }
  })

  const data = DATA.map((text) => {
    const stdout = oneLine(toolkitRun(entry, [{ fn: 'debug', args: [text] }]).stdout)
    return { data: text, escaped: between(stdout, '::debug::', EOL_MARK), stdout }
  })

  const properties = PROPERTIES.map((property) => {
    const stdout = oneLine(toolkitRun(entry, [{ fn: 'notice', args: ['x', { title: property }] }]).stdout)
    return { property, escaped: between(stdout, '::notice title=', `::x${EOL_MARK}`), stdout }
  })

  const masks = MASKS.map((value) => {
    check(value.length >= 8, `a mask case is shorter than eight characters: ${JSON.stringify(value)}`)
    return { value, stdout: oneLine(toolkitRun(entry, [{ fn: 'setSecret', args: [value] }]).stdout) }
  })

  const outputs = OUTPUTS.map((calls) => {
    const run = toolkitRun(entry, calls.map((call) => ({ fn: 'setOutput', args: [call.name, call.value] })), { outputs: true })
    // The random part of each delimiter, in the order the toolkit drew them.
    const uuids = [...new Set([...run.file.matchAll(new RegExp(`ghadelimiter_(${UUID})`, 'g'))].map((match) => match[1] ?? ''))]
    check(uuids.length === calls.length, `not one delimiter for each output: ${JSON.stringify(run.file)}`)
    return { calls: calls.map((call, i) => ({ ...call, uuid: uuids[i] })), file: run.file, stdout: run.stdout }
  })

  const annotations = ANNOTATION_COMMANDS.flatMap((command) =>
    ANNOTATION_MESSAGES.map((message) => ({
      command,
      title: TITLE,
      message,
      stdout: oneLine(toolkitRun(entry, [{ fn: command, args: [message, { title: TITLE }] }]).stdout),
    })),
  )

  const info = INFO.map((message) => ({ message, stdout: oneLine(toolkitRun(entry, [{ fn: 'info', args: [message] }]).stdout) }))

  return {
    about: [
      'What @actions/core reads and writes, case by case. Made by test/fixtures/generate-toolkit-vectors.mjs and never edited by hand.',
      `Where the toolkit wrote the platform's line end (os.EOL), a text holds the marker named in "eol".`,
      'inputs: getInput(name), with "variable" holding "raw" (null: not set). "variable" is the one the toolkit asked for.',
      'data: debug(data). "escaped" is the data as the line carries it.',
      `properties: notice('x', { title: property }). "escaped" is the property as the line carries it.`,
      'masks: setSecret(value).',
      'outputs: setOutput(name, value) for each of "calls", in one process whose GITHUB_OUTPUT names an empty file. "file" is the file afterwards; "uuid" is the random part of the delimiter of a call.',
      'annotations: notice, warning or error(message, { title }).',
      'info: info(message).',
    ],
    toolkit: { name, version },
    generated,
    eol: EOL_MARK,
    inputs,
    data,
    properties,
    masks,
    outputs,
    annotations,
    info,
  }
}

// ---------------------------------------------------------------------------

const args = process.argv.slice(2)
if (args[0] === CHILD) {
  await runOneCase(args[1] ?? '', args[2] ?? '')
} else if (args.length === 0 && process.env['NODE_TEST_CONTEXT'] !== undefined) {
  // The test runner starts every file under test/ when it is given no
  // pattern. This is no test: there is nothing to do.
} else if (args.length < 1 || args.length > 2 || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(args[1] ?? today())) {
  process.stderr.write('usage: node test/fixtures/generate-toolkit-vectors.mjs <folder of an installed @actions/core> [YYYY-MM-DD] > test/fixtures/toolkit-vectors.json\n')
  process.exitCode = 2
} else {
  try {
    // Printed whole and last: a run that fails prints no document.
    const document = generate(resolve(args[0] ?? ''), args[1] ?? today())
    process.stdout.write(`${asciiJson(document)}\n`)
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 1
  }
}
