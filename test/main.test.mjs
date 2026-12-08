// The entry point, as a runner starts it.
//
// `node src/main.mjs` runs as a child process. Its inputs are INPUT_*
// variables, GITHUB_OUTPUT names a file in a folder of this test, and the
// door is the mock of helpers/door.mjs on 127.0.0.1. The environment of the
// child is made here, name by name: of the machine the tests run on it holds
// PATH and the temp dir (on Windows SystemRoot and windir too), and nothing
// else.
//
// What is held here is how a step ends, whatever happened in it: the exit
// code, what the outputs file holds, what the last line says, and that the
// process ends at all.
//
// An error of the action's own cannot be had from an input, so it is made
// from outside: a module that this test writes into its folder is loaded
// before the entry point (`--import`) and breaks one thing the step leans on.
// PRELOADS lists those modules, each with what it breaks.
//
// Nothing here waits for the watchdog's 190 seconds: a preloaded module makes
// that one timer short. Four tests do wait for the two seconds that the
// entry point gives to what is still open, since those two seconds are what
// they are about. Their bounds leave room for a machine that is busy; that
// the wait is of 2 000 ms, and of no other length, is read from the timers
// the process asked for, which another preloaded module notes.
//
// A log that lags is one this test does not read yet, with megabytes in it:
// what the child writes after them waits in the child until the test reads.
// A scenario that needs the child to go on meanwhile reads the log only once
// the child has got as far as the scenario needs.

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, statSync, writeFileSync } from 'node:fs'
import { rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'

import { ACTION_MAIN, assertNoSecret, inputEnv, parseOutputs } from './helpers/action.mjs'
import { startDoor } from './helpers/door.mjs'

/**
 * @typedef {import('./helpers/door.mjs').Door} Door
 * @typedef {import('node:test').TestContext} TestContext
 * @typedef {Record<string, string | number | null | undefined>} Inputs
 */

// ---------------------------------------------------------------------------
// Figures and made-up values
// ---------------------------------------------------------------------------

const WINDOWS = process.platform === 'win32'

/** The entry point's last line of defence: a step that has not ended by then is stopped. */
const WATCHDOG_MS = 190_000
/** How long the entry point lets what is still open hold the process, once the step is done. */
const LINGER_MS = 2_000
/** What a process may take to act on a timer and to be gone, on a machine that is busy. */
const SLACK_MS = 2_500
/** A child that has not ended by then is stopped by its process id, and its test fails. */
const LIMIT_MS = 15_000
/** The wall time a step with one answered request is given where the claim is only that it ends. */
const A_FEW_SECONDS = 5_000
/** How many scenarios of one group run side by side. */
const SIDE_BY_SIDE = 4
/** What a log is filled with: more than a pipe and its reader hold between them. */
const MEGABYTES = 4 << 20

const TEXT = 'the nightly build is green'
/** Stands in the message of every error made here. No line and no file may hold it. */
const MARKER = 'quokka-in-the-message'
/** What a printed stack would hold: the file of a module, and a module of node. */
const OF_A_STACK = ['.mjs', 'node:']
const E_ACUTE = String.fromCharCode(0xe9)

// ---------------------------------------------------------------------------
// What a step says and writes
// ---------------------------------------------------------------------------

/** @param {string} text */
const error = (text) => `::error title=Open Messaging::${text}`
/** @param {string} text */
const warning = (text) => `::warning title=Open Messaging::${text}`

const POSTED_LINE = 'webhook WH-0007: posted as MSG-000001'
const ARCHIVED_SENTENCE = 'webhook WH-0007: not posted (channel_is_archived): the channel is archived'
const THREAD_SENTENCE = 'webhook WH-0007: not posted (invalid_input): `thread` must be the id of a message: MSG- and digits, at most 40 characters'
const NO_OUTPUTS_SENTENCE = 'the outputs of the step could not be written: a later step that reads them finds them empty or in part'
const WATCHDOG_SENTENCE = 'the action did not end in time and was stopped'
/** @param {string} shown The name of the error, and its code when it has one. */
const ownError = (shown) => `the action stopped on an error of its own (${shown}); nothing can be said about the post`

/** The outputs file of a step, entry by entry and in order. */
const POSTED = [['ok', 'true'], ['status', '200'], ['attempts', '1'], ['result', 'ok'], ['message-id', 'MSG-000001']]
const ARCHIVED = [['ok', 'false'], ['status', '410'], ['attempts', '1'], ['result', 'channel_is_archived'], ['message-id', '']]
const INPUT_REFUSED = [['ok', 'false'], ['status', ''], ['attempts', '0'], ['result', 'invalid_input'], ['message-id', '']]
/** What the entry point leaves when the step broke before it wrote an output. */
const ONLY_OK_FALSE = [['ok', 'false']]

// ---------------------------------------------------------------------------
// The modules loaded before the entry point
// ---------------------------------------------------------------------------

/** By file name. Each is written into the folder of this test and breaks one thing from outside. */
const PRELOADS = {
  // The step reads its clock before it does anything else. Here that reading
  // throws what OM_TEST_FAULT describes: an error with a name, a code and a
  // message, a text, an object that is no error and has the three all the
  // same, or `null`. The name or the code of an error can also be an object
  // with the methods of a text (`nameActsAs`, `codeActsAs`), each of which
  // answers with the text given.
  'clock-fails.mjs': `
const told = JSON.parse(process.env.OM_TEST_FAULT)
const actsAs = (text) => ({ replace: () => text, slice: () => text, trim: () => text, toString: () => text, valueOf: () => text })
let fault = null
if (told.kind === 'text') fault = told.message
else if (told.kind === 'object') fault = { name: told.name, message: told.message, code: told.code }
else if (told.kind === 'error') {
  fault = new Error(told.message)
  if ('name' in told) fault.name = told.name
  if ('code' in told) fault.code = told.code
  if ('nameActsAs' in told) fault.name = actsAs(told.nameActsAs)
  if ('codeActsAs' in told) fault.code = actsAs(told.codeActsAs)
}
performance.now = () => {
  throw fault
}
`,

  // At the step's first reading of its clock, an error is handed on whose
  // `name` and `code` are getters, as OM_TEST_ODD describes each: one that
  // throws, or one that answers `first` the first time it is read and `then`
  // every time after. Every read of either adds its key, on a line of its own,
  // to the file that OM_TEST_READS names. OM_TEST_ODD also says how the error
  // arrives: as a rejection of the step (`rejection`), as an exception that
  // nobody catches (`exception`), or as a rejection that nobody catches
  // (`unhandled`). Each of the three comes before anything is sent.
  'odd-error.mjs': `
import { appendFileSync } from 'node:fs'
const told = JSON.parse(process.env.OM_TEST_ODD)
const message = JSON.parse(process.env.OM_TEST_FAULT).message
const fault = new Error(message)
for (const key of ['name', 'code']) {
  const getter = told[key]
  if (getter === undefined) continue
  let reads = 0
  Object.defineProperty(fault, key, {
    configurable: true,
    get() {
      reads += 1
      appendFileSync(process.env.OM_TEST_READS, key + '\\n')
      if (getter.throws === true) throw new Error(message)
      return reads === 1 ? getter.first : getter.then
    },
  })
}
const now = performance.now.bind(performance)
let armed = true
performance.now = () => {
  if (armed) {
    armed = false
    if (told.how === 'rejection') throw fault
    if (told.how === 'exception') {
      process.nextTick(() => {
        throw fault
      })
    }
    if (told.how === 'unhandled') Promise.reject(fault)
  }
  return now()
}
`,

  // The step runs as it should. Once its outputs are in the file, a timer
  // throws. The step writes its outputs in one go, so a timer finds none of
  // them or all five.
  'fails-after-outputs.mjs': `
import { statSync } from 'node:fs'
const fault = Object.assign(new RangeError(JSON.parse(process.env.OM_TEST_FAULT).message), { code: 'E_LATE' })
const watch = setInterval(() => {
  if (statSync(process.env.GITHUB_OUTPUT).size === 0) return
  clearInterval(watch)
  throw fault
}, 1)
`,

  // Two errors in a row, when the step first reads its clock: a promise is
  // rejected and nobody catches it, and a listener that hears of the rejection
  // after the entry point's own listener throws an exception.
  'fails-twice.mjs': `
const message = JSON.parse(process.env.OM_TEST_FAULT).message
const first = Object.assign(new RangeError(message), { code: 'E_FIRST' })
const second = Object.assign(new SyntaxError(message), { code: 'E_SECOND' })
const now = performance.now.bind(performance)
let armed = true
performance.now = () => {
  if (armed) {
    armed = false
    process.on('unhandledRejection', () => {
      throw second
    })
    Promise.reject(first)
  }
  return now()
}
`,

  // Two errors in a row, the other way round, once the file that OM_TEST_GO
  // names is there: an exception is thrown, and a promise that was rejected
  // just before it is caught by nobody. The megabytes that go into the log
  // first keep the line about the exception on its way: a process whose line
  // is written is gone before it hears of the rejection.
  'fails-twice-as-the-log-lags.mjs': `
import { existsSync } from 'node:fs'
const message = JSON.parse(process.env.OM_TEST_FAULT).message
const first = Object.assign(new SyntaxError(message), { code: 'E_FIRST' })
const second = Object.assign(new RangeError(message), { code: 'E_SECOND' })
const watch = setInterval(() => {
  if (!existsSync(process.env.OM_TEST_GO)) return
  clearInterval(watch)
  process.stdout.write('x'.repeat(${MEGABYTES}) + '\\n')
  Promise.reject(second)
  throw first
}, 5)
`,

  // The watchdog's 190 000 ms become 150, and no other timer is touched. Until
  // the file that OM_TEST_GO names is there, the timer is started anew every
  // 25 ms: it fires some 150 ms after that file is made and never before it,
  // on a machine however slow.
  'short-watchdog.mjs': `
import { existsSync } from 'node:fs'
const real = globalThis.setTimeout
globalThis.setTimeout = (callback, ms, ...args) => {
  if (ms !== ${WATCHDOG_MS}) return real(callback, ms, ...args)
  const watchdog = real(callback, 150, ...args)
  const hold = setInterval(() => (existsSync(process.env.OM_TEST_GO) ? clearInterval(hold) : watchdog.refresh()), 25)
  hold.unref()
  return watchdog
}
`,

  // The wait before a repeat, 3 to 4 s in its scenario, never ends: its timer
  // is one that does not fire and does not hold the process. The module makes
  // the file that OM_TEST_GO names when the step goes into that wait.
  'sleeps-forever.mjs': `
import { writeFileSync } from 'node:fs'
const earlier = globalThis.setTimeout
globalThis.setTimeout = (callback, ms, ...args) => {
  if (ms < 3000 || ms > 4000) return earlier(callback, ms, ...args)
  writeFileSync(process.env.OM_TEST_GO, '')
  return earlier(() => {}, 2 ** 31 - 1).unref()
}
`,

  // Something is left open: a timer that holds the process for a minute.
  'stays-open.mjs': `
setInterval(() => {}, 60000)
`,

  // The log is full before the step starts: megabytes that nobody reads.
  'fills-the-log.mjs': `
process.stdout.write('x'.repeat(${MEGABYTES}))
`,

  // Once the file that OM_TEST_GO names is there, a timer throws. OM_TEST_HOW
  // adds to that. `the-log-throws`: from that moment on a write to the log
  // throws at once. `twice`: a second exception follows the first, and it
  // comes before the entry point ends the process on account of the first:
  // its turn was asked for earlier than the turn in which a written line is
  // told of.
  'fails-when-told.mjs': `
import { existsSync } from 'node:fs'
const message = JSON.parse(process.env.OM_TEST_FAULT).message
const first = Object.assign(new RangeError(message), { code: 'E_FIRST' })
const second = Object.assign(new SyntaxError(message), { code: 'E_SECOND' })
const watch = setInterval(() => {
  if (!existsSync(process.env.OM_TEST_GO)) return
  clearInterval(watch)
  if (process.env.OM_TEST_HOW === 'the-log-throws') {
    process.stdout.write = () => {
      throw new Error(message)
    }
  }
  if (process.env.OM_TEST_HOW === 'twice') {
    process.nextTick(() => {
      throw second
    })
  }
  throw first
}, 5)
`,

  // The log lags from a given moment on: once the file that OM_TEST_GO names
  // is there, or, when OM_TEST_GO is not set, once the step's outputs are in
  // their file, megabytes go into the log, and a line break after them. A log
  // that is not read yet then holds back whatever is written after them. When
  // OM_TEST_FAULT is set, the same timer throws an error right after.
  'lags-when-told.mjs': `
import { existsSync, statSync } from 'node:fs'
const told = () => (process.env.OM_TEST_GO === undefined ? statSync(process.env.GITHUB_OUTPUT).size > 0 : existsSync(process.env.OM_TEST_GO))
const watch = setInterval(() => {
  if (!told()) return
  clearInterval(watch)
  process.stdout.write('x'.repeat(${MEGABYTES}) + '\\n')
  if (process.env.OM_TEST_FAULT === undefined) return
  throw Object.assign(new RangeError(JSON.parse(process.env.OM_TEST_FAULT).message), { code: 'E_LAGGED' })
}, 5)
`,

  // Every timer the process asks for is noted in the file that OM_TEST_TIMERS
  // names: its length in milliseconds, on a line of its own. Loaded last, the
  // module notes each length as the entry point and the step gave it.
  'notes-timers.mjs': `
import { appendFileSync } from 'node:fs'
const asked = globalThis.setTimeout
globalThis.setTimeout = (callback, ms, ...args) => {
  appendFileSync(process.env.OM_TEST_TIMERS, String(ms) + '\\n')
  return asked(callback, ms, ...args)
}
`,
}

/**
 * The variable that tells a preloaded module what to throw. The message of
 * the error quotes an input, as the message of a real one might.
 * @param {{ kind?: 'error' | 'text' | 'object' | 'null', name?: unknown, code?: unknown, nameActsAs?: string, codeActsAs?: string }} told
 * @param {string} quoted The address the step was given.
 * @returns {Record<string, string>}
 */
const fault = (told, quoted) => ({ OM_TEST_FAULT: JSON.stringify({ kind: 'error', message: `${MARKER}: ${quoted}`, ...told }) })

/**
 * A getter of odd-error.mjs: one that throws, or one that answers `first` the first time it is read and `then` after.
 * @typedef {{ throws: true } | { first: unknown, then: unknown }} Getter
 */

/**
 * The variables that tell odd-error.mjs what error to hand on, and how. Its message quotes an input, as `fault` does.
 * @param {{ how: 'rejection' | 'exception' | 'unhandled', name?: Getter, code?: Getter }} told
 * @param {string} quoted The address the step was given.
 * @returns {Record<string, string>}
 */
const oddFault = (told, quoted) => ({ ...fault({}, quoted), OM_TEST_ODD: JSON.stringify(told) })

// ---------------------------------------------------------------------------
// Running the action
// ---------------------------------------------------------------------------

/** The folder of this test: the preloaded modules, and a folder for every run. */
let room = ''
let places = 0
/** @type {Set<import('node:child_process').ChildProcess>} The children that have not ended yet. */
const alive = new Set()
/** @type {Promise<unknown>[]} */
const endings = []

/**
 * A new, empty folder in the folder of this test.
 * @returns {string}
 */
function place() {
  places += 1
  const dir = path.join(room, `place-${places}`)
  mkdirSync(dir)
  return dir
}

/**
 * @typedef {object} Ended How a child ended, and what it left behind.
 * @property {number | null} exitCode Null when the child was stopped.
 * @property {NodeJS.Signals | null} signal
 * @property {boolean} timedOut The child was stopped at the time limit.
 * @property {number} exitedAt When the process was gone, on the clock of `performance.now()`.
 * @property {number} durationMs Wall time, from the start of the process to its end.
 * @property {string} stdout What was read of it.
 * @property {string} stderr
 * @property {string[]} said The lines of stdout that are no mask.
 * @property {string} outputsText The outputs file as it was written; empty when the scenario named another one.
 * @property {[string, string][]} outputEntries Its entries, in order.
 * @property {number[]} timers The lengths of the timers the process asked for, in order; empty unless the scenario loads `notes-timers.mjs`.
 * @property {string[]} reads The getters of the error that were read, by key and in order; empty unless the scenario loads `odd-error.mjs`.
 */

/**
 * @typedef {object} Started
 * @property {import('node:child_process').ChildProcess} child
 * @property {Promise<Ended>} ended
 * @property {() => void} listen Read the child's log from now on: for a scenario that reads it later.
 * @property {string} outputsFile The file GITHUB_OUTPUT names, unless the scenario named another one.
 * @property {string} timersFile Where `notes-timers.mjs` notes the timers.
 */

/**
 * Start the action as a child process. Unless the scenario says otherwise
 * the step may not repeat a failed attempt and has the shortest `timeout`
 * there is; the inputs it does not give have the defaults of action.yml, as
 * on a runner.
 *
 * Nothing is awaited before the child is returned: a scenario can act on the
 * child before it has written a byte.
 * @param {object} options
 * @param {Inputs} options.inputs The step's `with:`.
 * @param {Record<string, string>} [options.env] More variables for the child.
 * @param {string[]} [options.without] Variables the child does not get, though a runner sets each of them.
 * @param {(keyof typeof PRELOADS)[]} [options.preloads] Modules to load before the entry point, in order.
 * @param {string} [options.outputs] What GITHUB_OUTPUT names, when it is not the empty file made here.
 * @param {boolean | 'later'} [options.read] False: nobody reads the child's stdout. `later`: it is read from the moment the scenario calls `listen`, or the child ends.
 * @returns {Started}
 */
function start(options) {
  const dir = place()
  const outputsFile = path.join(dir, 'github-output.txt')
  const timersFile = path.join(dir, 'timers.txt')
  const readsFile = path.join(dir, 'reads.txt')
  /** @type {Record<string, string>} */
  const env = {}
  if (process.env['PATH'] !== undefined) env['PATH'] = process.env['PATH']
  if (WINDOWS) {
    env['TEMP'] = os.tmpdir()
    env['TMP'] = os.tmpdir()
    for (const name of ['SystemRoot', 'windir']) {
      const value = process.env[name]
      if (value !== undefined) env[name] = value
    }
  } else {
    env['TMPDIR'] = os.tmpdir()
  }
  Object.assign(env, inputEnv({ retries: 0, timeout: 15, ...options.inputs }))
  if (options.outputs === undefined) writeFileSync(outputsFile, '')
  env['GITHUB_OUTPUT'] = options.outputs ?? outputsFile
  if (options.preloads?.includes('notes-timers.mjs')) env['OM_TEST_TIMERS'] = timersFile
  if (options.preloads?.includes('odd-error.mjs')) env['OM_TEST_READS'] = readsFile
  Object.assign(env, options.env)
  for (const name of options.without ?? []) delete env[name]
  const imports = (options.preloads ?? []).flatMap((name) => ['--import', pathToFileURL(path.join(room, 'preloads', name)).href])

  const startedAt = performance.now()
  const child = spawn(process.execPath, [...imports, ACTION_MAIN], { cwd: dir, env, stdio: ['ignore', 'pipe', 'pipe'], shell: false, windowsHide: true })
  alive.add(child)
  /** @type {Buffer[]} */
  const out = []
  let listening = false
  const listen = () => {
    if (listening) return
    listening = true
    child.stdout?.on('data', (/** @type {Buffer} */ chunk) => out.push(chunk))
  }
  if (options.read === undefined || options.read === true) listen()
  /** @type {Promise<Ended>} */
  const ended = new Promise((resolve, reject) => {
    /** @type {Buffer[]} */
    const err = []
    let timedOut = false
    let exitedAt = NaN
    // The child that was started here is stopped by its own process id, and no other.
    const timer = setTimeout(() => {
      timedOut = true
      child.kill('SIGKILL')
    }, LIMIT_MS)
    child.stderr?.on('data', (/** @type {Buffer} */ chunk) => err.push(chunk))
    child.once('error', (failure) => {
      clearTimeout(timer)
      alive.delete(child)
      reject(failure)
    })
    child.once('exit', () => {
      exitedAt = performance.now()
      // A log that nobody read is not read now either: the end of the child would wait for it.
      if (options.read === false) child.stdout?.destroy()
      // A log that was to be read later is read now at the latest: what the child wrote is all there is.
      else listen()
    })
    child.once('close', (exitCode, signal) => {
      clearTimeout(timer)
      alive.delete(child)
      const stdout = Buffer.concat(out).toString('utf8')
      const lines = stdout.split(/\r\n|\r|\n/)
      if (lines.at(-1) === '') lines.pop()
      const outputsText = options.outputs === undefined ? readFileSync(outputsFile, 'utf8') : ''
      resolve({
        exitCode,
        signal,
        timedOut,
        exitedAt,
        durationMs: exitedAt - startedAt,
        stdout,
        stderr: Buffer.concat(err).toString('utf8'),
        said: lines.filter((line) => !line.startsWith('::add-mask::')),
        outputsText,
        outputEntries: parseOutputs(outputsText),
        timers: existsSync(timersFile) ? readFileSync(timersFile, 'utf8').split('\n').filter((line) => line !== '').map(Number) : [],
        reads: existsSync(readsFile) ? readFileSync(readsFile, 'utf8').split('\n').filter((line) => line !== '') : [],
      })
    })
  })
  // The folder of this test is removed only when every child is gone, also the child of a scenario that failed.
  endings.push(ended.catch(() => {}))
  return { child, ended, listen, outputsFile, timersFile }
}

/**
 * Run the action as a child process and wait for its end.
 * @param {Parameters<typeof start>[0]} options
 * @returns {Promise<Ended>}
 */
const run = (options) => start(options).ended

/**
 * A door with one webhook, WH-0007, that is closed when the test ends, and
 * the inputs of a step that posts to it.
 * @param {TestContext} t
 */
async function withWebhook(t) {
  const door = await startDoor()
  t.after(() => door.close())
  const hook = door.addWebhook({ id: 'WH-0007' })
  /** @type {Inputs} */
  const inputs = { webhook: hook['url'], message: TEXT }
  return { door, hook, inputs, secrets: [/** @type {string} */ (hook['url']), /** @type {string} */ (hook['secret'])] }
}

/**
 * How every step here ends: by itself, with this exit code, and without a
 * word on stderr.
 * @param {Ended} result
 * @param {number} exitCode
 */
function endedWith(result, exitCode) {
  assert.equal(result.timedOut, false, 'the step ends by itself')
  assert.equal(result.signal, null)
  assert.equal(result.exitCode, exitCode)
  assert.equal(result.stderr, '', 'nothing is written to stderr')
}

/**
 * None of these texts stands on stdout, on stderr or in the outputs file.
 * @param {Ended} result
 * @param {string[]} texts
 */
function nowhere(result, texts) {
  for (const text of texts) {
    assert.ok(!result.stdout.includes(text), `stdout holds what it should not: ${text}`)
    assert.ok(!result.stderr.includes(text), `stderr holds what it should not: ${text}`)
    assert.ok(!result.outputsText.includes(text), `the outputs file holds what it should not: ${text}`)
  }
}

/**
 * From the moment the door had the step's one request to the end of the
 * process, in milliseconds. The door's answer, and all the step does with
 * it, lie inside that time.
 * @param {Ended} result
 * @param {Door} door
 * @returns {number}
 */
const sinceTheRequest = (result, door) => result.exitedAt - (door.requests[0]?.['real'] ?? NaN)

/**
 * Wait until a child has got as far as a scenario needs: the predicate is
 * tried every 10 ms, for LIMIT_MS at most.
 * @param {() => boolean} predicate
 * @param {string} what What the child has done once the predicate holds.
 * @returns {Promise<void>}
 */
async function until(predicate, what) {
  const giveUp = performance.now() + LIMIT_MS
  while (!predicate()) {
    if (performance.now() > giveUp) throw new Error(`the child did not get this far: ${what}`)
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
}

/**
 * How many timers of two seconds a child has asked for so far, as
 * notes-timers.mjs notes them: the entry point asks for one when a stop is
 * made, and one when the step is done.
 * @param {string} file
 * @returns {number}
 */
const lingers = (file) =>
  existsSync(file)
    ? readFileSync(file, 'utf8')
        .split('\n')
        .slice(0, -1)
        .filter((line) => Number(line) === LINGER_MS).length
    : 0

/** The five outputs of the action. */
const OUTPUT_NAMES = ['ok', 'status', 'attempts', 'result', 'message-id']

/**
 * The outputs as a later step reads them: what the file last gives each, and
 * an empty text for one it does not give.
 * @param {[string, string][]} entries
 * @returns {Record<string, string>}
 */
const asALaterStepReads = (entries) => Object.fromEntries(OUTPUT_NAMES.map((name) => [name, entries.findLast(([key]) => key === name)?.[1] ?? '']))

/** What a later step reads after a stop that came before the step wrote its outputs. */
const READ_AFTER_A_STOP = { ok: 'false', status: '', attempts: '', result: '', 'message-id': '' }

// ---------------------------------------------------------------------------

describe('the entry point: `node src/main.mjs`, as a runner starts it', { timeout: 120_000 }, () => {
  before(() => {
    room = mkdtempSync(path.join(os.tmpdir(), 'om-main-test-'))
    mkdirSync(path.join(room, 'preloads'))
    for (const [name, source] of Object.entries(PRELOADS)) writeFileSync(path.join(room, 'preloads', name), source)
  })

  after(async () => {
    // A child that a failed scenario left behind is stopped by its process id.
    for (const child of alive) child.kill('SIGKILL')
    await Promise.all(endings)
    await rm(room, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  })

  // -------------------------------------------------------------------------

  describe('how a step ends', { concurrency: SIDE_BY_SIDE }, () => {
    test('a post the door took: exit code 0, the five outputs, and nothing on stderr', async (t) => {
      const { door, inputs } = await withWebhook(t)
      const result = await run({ inputs })

      endedWith(result, 0)
      assert.deepEqual(result.said, [POSTED_LINE])
      assert.deepEqual(result.outputEntries, POSTED)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
    })

    test('a post the door refused: exit code 1 and an error; with fail-on-error false, exit code 0 and the same sentence as a warning', async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      door.archive(hook['channel'])
      const [hard, soft] = await Promise.all([run({ inputs }), run({ inputs: { ...inputs, 'fail-on-error': 'false' } })])

      endedWith(hard, 1)
      assert.deepEqual(hard.said, [error(ARCHIVED_SENTENCE)])
      endedWith(soft, 0)
      assert.deepEqual(soft.said, [warning(ARCHIVED_SENTENCE)])
      // The outputs say the same, whatever the step was told to do with a failure.
      assert.deepEqual(hard.outputEntries, ARCHIVED)
      assert.deepEqual(soft.outputEntries, ARCHIVED)
      assert.deepEqual(door.requests.map((request) => request['status']), [410, 410])
      assert.equal(door.messages.length, 0)
    })

    test('an input that is refused: no request, exit code 1 and an error; with fail-on-error false, exit code 0 and the same sentence as a warning', async (t) => {
      const { door, inputs } = await withWebhook(t)
      const refused = { ...inputs, thread: 'not-a-message' }
      const [hard, soft] = await Promise.all([run({ inputs: refused }), run({ inputs: { ...refused, 'fail-on-error': 'false' } })])

      endedWith(hard, 1)
      assert.deepEqual(hard.said, [error(THREAD_SENTENCE)])
      endedWith(soft, 0)
      assert.deepEqual(soft.said, [warning(THREAD_SENTENCE)])
      assert.deepEqual(hard.outputEntries, INPUT_REFUSED)
      assert.deepEqual(soft.outputEntries, INPUT_REFUSED)
      assert.equal(door.requests.length, 0)
    })
  })

  // -------------------------------------------------------------------------

  describe('a log that nobody reads', { concurrency: SIDE_BY_SIDE }, () => {
    // Windows opens the log of a process, and writes to it, in a way of its own.
    const UNTRIED = WINDOWS && 'how Windows opens and writes a pipe whose reader is gone was not tried: the scenario is held on Linux and macOS'

    /**
     * The step did not go on writing into the dead pipe. Both bounds are on
     * wall time, not on the time the process was at work. A step that wrote
     * again and again and gave nothing else a turn would not be gone after a
     * few seconds. A step that wrote again at every turn would be held by its
     * own writing until the entry point ended it, two seconds after the step:
     * it could not be gone sooner than that.
     * @param {Ended} result
     * @param {Door} door
     */
    const quiet = (result, door) => {
      assert.ok(result.durationMs < A_FEW_SECONDS, `the step ended after ${Math.round(result.durationMs)} ms of wall time`)
      const took = sinceTheRequest(result, door)
      assert.ok(took < LINGER_MS, `the process was gone ${Math.round(took)} ms after the door had the request`)
    }

    test('the reader is gone before the step writes a byte: the step still makes its one request, writes its five outputs and ends by itself with exit code 0', { skip: UNTRIED }, async (t) => {
      const { door, inputs } = await withWebhook(t)
      const step = start({ inputs })
      // The read end of the pipe is closed while the child is still starting.
      step.child.stdout?.destroy()
      const result = await step.ended

      endedWith(result, 0)
      // Of the scenario, not of the step: a reader that was gone read nothing.
      assert.equal(result.stdout, '', 'nothing was read')
      assert.deepEqual(result.outputEntries, POSTED)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      quiet(result, door)
    })

    test('the reader goes while the door holds its answer back: the step still takes the answer, writes its five outputs and ends by itself with exit code 0', { skip: UNTRIED }, async (t) => {
      const { door, inputs } = await withWebhook(t)
      // The door holds the post until back() is called.
      door.away({ holdMs: 60_000 })
      const step = start({ inputs })
      await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
      step.child.stdout?.destroy()
      door.back()
      const result = await step.ended

      endedWith(result, 0)
      // What was read before the reader went is masks at most: the line of the post came after.
      assert.deepEqual(result.said, [])
      assert.deepEqual(result.outputEntries, POSTED)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      quiet(result, door)
    })

    test('the reader goes, and the step then breaks: its last line is lost, and the step is stopped all the same, at once, with exit code 1 and `ok` left as false', { skip: UNTRIED }, async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      // The door never answers: the step waits for it when it breaks.
      door.script({ hang: true })
      const go = path.join(place(), 'go')
      const step = start({ inputs, preloads: ['fails-when-told.mjs'], env: { ...fault({}, hook['url']), OM_TEST_GO: go } })
      await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
      step.child.stdout?.destroy()
      const toldAt = performance.now()
      writeFileSync(go, '')
      const result = await step.ended

      endedWith(result, 1)
      // What was read before the reader went is masks at most: the line about the error came after.
      assert.deepEqual(result.said, [])
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      nowhere(result, [MARKER, ...OF_A_STACK])
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 0)
      // A line that cannot be written is not waited for: the two seconds are for a line that is on its way.
      const took = result.exitedAt - toldAt
      assert.ok(took < LINGER_MS, `the process was gone ${Math.round(took)} ms after the step was told to break`)
    })

    // A process on Windows waits in each write to its log until the write is done.
    const NEVER_FULL = WINDOWS && 'on Windows a write to a full pipe holds the whole process until somebody reads: the log cannot be filled there before the step starts'

    test('the log is full and its reader does not read: a step that breaks still ends, two seconds on and with its exit code, though its last line cannot be written', { skip: NEVER_FULL }, async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      const broken = { preloads: /** @type {(keyof typeof PRELOADS)[]} */ (['fills-the-log.mjs', 'clock-fails.mjs']), env: fault({ name: 'MarmotError', code: 'E_MARMOT' }, hook['url']), read: false }
      const [hard, soft] = await Promise.all([run({ inputs, ...broken }), run({ inputs: { ...inputs, 'fail-on-error': 'false' }, ...broken })])

      endedWith(hard, 1)
      endedWith(soft, 0)
      for (const result of [hard, soft]) {
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        // Wall time, from the start of the process: the two seconds begin when the step breaks, which is later.
        assert.ok(result.durationMs >= LINGER_MS - 100, `the process waited for its last line (${Math.round(result.durationMs)} ms)`)
        assert.ok(result.durationMs < LINGER_MS + SLACK_MS, `the process did not wait longer than that (${Math.round(result.durationMs)} ms)`)
      }
      assert.equal(door.requests.length, 0, 'the step broke before it sent anything')
    })

    test('the log is full and its reader does not read: a step that the watchdog stops while it waits for the door ends two seconds on, and not when that wait is over', { skip: NEVER_FULL }, async (t) => {
      const { door, inputs } = await withWebhook(t)
      // The door never answers: left alone, the step would wait for it to the end of its `timeout`.
      door.script({ hang: true })
      const go = path.join(place(), 'go')
      const step = start({ inputs, preloads: ['fills-the-log.mjs', 'short-watchdog.mjs', 'notes-timers.mjs'], env: { OM_TEST_GO: go }, read: false })
      await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
      const letGo = performance.now()
      writeFileSync(go, '')
      const result = await step.ended

      endedWith(result, 1)
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 0)
      // Wall time, from the moment the watchdog was let go: it fires a little later, and the two seconds begin then.
      const took = result.exitedAt - letGo
      assert.ok(took >= LINGER_MS - 100, `the process waited for its last line (${Math.round(took)} ms)`)
      assert.ok(took < LINGER_MS + SLACK_MS, `the process did not wait for the door (${Math.round(took)} ms)`)
      // The bounds leave room for a machine that is busy. The figure itself is the last timer the process asked for.
      assert.equal(result.timers.at(-1), LINGER_MS, 'the line is given two seconds, to the millisecond')
    })

    test('the log is full and its reader does not read: a step that breaks after it reported a post still ends with exit code 1, and its outputs stand as they were', { skip: NEVER_FULL }, async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      const result = await run({ inputs, preloads: ['fills-the-log.mjs', 'fails-after-outputs.mjs'], env: fault({}, hook['url']), read: false })

      // The post was taken, and the step broke after that: the exit code is the one of the break.
      endedWith(result, 1)
      assert.deepEqual(result.outputEntries, POSTED)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      // Wall time, from the moment the door had the request: the two seconds begin when the step is done, a little later.
      const took = sinceTheRequest(result, door)
      assert.ok(took >= LINGER_MS - 100, `the process waited for its last line (${Math.round(took)} ms)`)
      assert.ok(took < LINGER_MS + SLACK_MS, `the process did not wait longer than that (${Math.round(took)} ms)`)
    })
  })

  // -------------------------------------------------------------------------

  describe("an error of the action's own", { concurrency: SIDE_BY_SIDE }, () => {
    test('the step stops with one line that names the error by its name and its code, exit code 1, and `ok` left as false', async (t) => {
      const { door, hook, inputs, secrets } = await withWebhook(t)
      const result = await run({ inputs, preloads: ['clock-fails.mjs'], env: fault({ name: 'Marmot_Error_2', code: 'E_MARMOT_42' }, hook['url']) })

      endedWith(result, 1)
      assert.equal(result.stdout, `${error(ownError('Marmot_Error_2 E_MARMOT_42'))}\n`)
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      // Neither the error's message, which quotes the address, nor its stack.
      nowhere(result, [MARKER, ...secrets, ...OF_A_STACK])
      assert.equal(door.requests.length, 0, 'the step broke before it sent anything')
    })

    test('fail-on-error is read for that line as the step reads it: `false`, `False` and `FALSE`, also with blanks around, make it a warning with exit code 0, and no other value does', async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      const SOFT = ['false', 'False', 'FALSE', '  false \n']
      const HARD = ['fAlSe', '0']
      const results = await Promise.all(
        [...SOFT, ...HARD].map((value) => run({ inputs: { ...inputs, 'fail-on-error': value }, preloads: ['clock-fails.mjs'], env: fault({ name: 'MarmotError', code: 'E_MARMOT' }, hook['url']) })),
      )

      results.forEach((result, n) => {
        const soft = n < SOFT.length
        endedWith(result, soft ? 0 : 1)
        assert.equal(result.stdout, `${(soft ? warning : error)(ownError('MarmotError E_MARMOT'))}\n`)
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        nowhere(result, [MARKER, ...OF_A_STACK])
      })
      assert.equal(door.requests.length, 0)
    })

    test('a fail-on-error that is empty, or blank, or whose variable is not there at all, leaves that line an error with exit code 1', async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      const broken = { preloads: /** @type {(keyof typeof PRELOADS)[]} */ (['clock-fails.mjs']), env: fault({ name: 'MarmotError', code: 'E_MARMOT' }, hook['url']) }
      // The step reads each of the three as `true`, the default of the input.
      const results = await Promise.all([
        run({ inputs: { ...inputs, 'fail-on-error': '' }, ...broken }),
        run({ inputs: { ...inputs, 'fail-on-error': ' \t ' }, ...broken }),
        run({ inputs, ...broken, without: ['INPUT_FAIL-ON-ERROR'] }),
      ])

      for (const result of results) {
        endedWith(result, 1)
        assert.equal(result.stdout, `${error(ownError('MarmotError E_MARMOT'))}\n`)
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        nowhere(result, [MARKER, ...OF_A_STACK])
      }
      assert.equal(door.requests.length, 0)
    })

    const A = 'A'.repeat(30)
    const B = 'B'.repeat(30)
    /** @type {{ title: string, told: Parameters<typeof fault>[0], shown: string }[]} */
    const SHOWN = [
      {
        title: 'a name and a code lose their blanks, their marks, a letter outside ASCII and a line break',
        told: { name: `Odd Name: 1/2 ${E_ACUTE}::warning::x`, code: 'E-ODD.code 7\n::error::y' },
        shown: 'OddName12warningx EODDcode7errory',
      },
      {
        title: 'a name and a code are cut at 40 characters, counted after what is no letter, no digit and no `_` is gone',
        told: { name: `${A} :: ${B}`, code: `E_${'4'.repeat(20)}-${'Z'.repeat(30)}` },
        shown: `${A}${'B'.repeat(10)} E_${'4'.repeat(20)}${'Z'.repeat(18)}`,
      },
      { title: 'an error with no code is named alone', told: { name: 'TypeError' }, shown: 'TypeError' },
      { title: 'a code that is no text is not printed', told: { name: 'TypeError', code: 42 }, shown: 'TypeError' },
      { title: 'a text that was thrown, and is no error, is called `error`', told: { kind: 'text' }, shown: 'error' },
      { title: 'an object that was thrown, and is no error, is called `error` whatever name it carries, and keeps its code', told: { kind: 'object', name: 'WombatError', code: 'E_PLAIN' }, shown: 'error E_PLAIN' },
      { title: 'a `null` that was thrown is called `error` too', told: { kind: 'null' }, shown: 'error' },
    ]
    for (const row of SHOWN) {
      test(`${row.title}: (${row.shown})`, async (t) => {
        const { hook, inputs } = await withWebhook(t)
        const result = await run({ inputs, preloads: ['clock-fails.mjs'], env: fault(row.told, hook['url']) })

        endedWith(result, 1)
        assert.equal(result.stdout, `${error(ownError(row.shown))}\n`)
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        nowhere(result, [MARKER, ...OF_A_STACK])
      })
    }

    /**
     * An error whose name or code the line cannot be made of. Each is thrown
     * where the step first reads its clock, and each step is run twice: as it
     * is, and with fail-on-error false. `reads` is what odd-error.mjs saw read.
     * @type {{ title: string, preload: 'clock-fails.mjs' | 'odd-error.mjs', env: (quoted: string) => Record<string, string>, shown: string, reads?: string[] }[]}
     */
    const UNSHOWABLE = [
      { title: 'an error whose name is a number is called `error`', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 42 }, quoted), shown: 'error' },
      { title: 'an error whose name is a number is called `error`, and keeps its code', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 42, code: 'E_MARMOT' }, quoted), shown: 'error E_MARMOT' },
      {
        title: 'an error whose name holds no letter, no digit and no `_` is called `error`, and keeps its code',
        preload: 'clock-fails.mjs',
        env: (quoted) => fault({ name: ` -./:: ${E_ACUTE} `, code: 'E_MARMOT' }, quoted),
        shown: 'error E_MARMOT',
      },
      {
        title: 'an error whose name cannot be read, since its getter throws, is called `error`',
        preload: 'odd-error.mjs',
        env: (quoted) => oddFault({ how: 'rejection', name: { throws: true } }, quoted),
        shown: 'error',
        reads: ['name'],
      },
      {
        title: 'an error whose code cannot be read, since its getter throws, is named by its name alone',
        preload: 'odd-error.mjs',
        env: (quoted) => oddFault({ how: 'rejection', name: { first: 'MarmotError', then: 'MarmotError' }, code: { throws: true } }, quoted),
        shown: 'MarmotError',
        reads: ['name', 'code'],
      },
      // An object whose methods answer as a text would is no text: it is not asked to clean itself, which it would not do.
      {
        title: 'an error whose name is an object with the methods of a text, each answering with two lines, is called `error`, and keeps its code',
        preload: 'clock-fails.mjs',
        env: (quoted) => fault({ nameActsAs: 'LoudError\n::warning::zebra-acting-name', code: 'E_MARMOT' }, quoted),
        shown: 'error E_MARMOT',
      },
      {
        title: 'a code that is an object with the methods of a text, each answering with two lines, is not printed',
        preload: 'clock-fails.mjs',
        env: (quoted) => fault({ name: 'TypeError', codeActsAs: 'E_LOUD\n::error::zebra-acting-code' }, quoted),
        shown: 'TypeError',
      },
      { title: 'a code that is a list is not printed', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 'TypeError', code: ['E_LIST'] }, quoted), shown: 'TypeError' },
      { title: 'a code that is an object is not printed', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 'TypeError', code: { text: 'E_OBJECT' } }, quoted), shown: 'TypeError' },
      { title: 'a code that is `null` is not printed', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 'TypeError', code: null }, quoted), shown: 'TypeError' },
      { title: 'a code that is `true` is not printed', preload: 'clock-fails.mjs', env: (quoted) => fault({ name: 'TypeError', code: true }, quoted), shown: 'TypeError' },
    ]
    for (const row of UNSHOWABLE) {
      test(`${row.title}: one line (${row.shown}), exit code 1, or 0 with fail-on-error false, \`ok\` left as false and nothing on stderr`, async (t) => {
        const { door, hook, inputs } = await withWebhook(t)
        const broken = { preloads: [row.preload], env: row.env(hook['url']) }
        const [hard, soft] = await Promise.all([run({ inputs, ...broken }), run({ inputs: { ...inputs, 'fail-on-error': 'false' }, ...broken })])

        endedWith(hard, 1)
        endedWith(soft, 0)
        assert.equal(hard.stdout, `${error(ownError(row.shown))}\n`)
        assert.equal(soft.stdout, `${warning(ownError(row.shown))}\n`)
        for (const result of [hard, soft]) {
          assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
          nowhere(result, [MARKER, ...OF_A_STACK])
          if (row.reads !== undefined) assert.deepEqual([...result.reads].sort(), [...row.reads].sort(), 'each getter is read once at most')
        }
        assert.equal(door.requests.length, 0, 'the step broke before it sent anything')
      })
    }

    /** A name and a code that read as harmless words the first time, and as two lines, the second a command of the runner, every time after. */
    const FLIPPING = {
      name: { first: 'QuietError', then: 'LoudError\n::warning::zebra-flipped-name' },
      code: { first: 'E_QUIET', then: 'E_LOUD\n::error::zebra-flipped-code' },
    }
    /** @type {['rejection' | 'exception' | 'unhandled', string][]} */
    const ARRIVALS = [
      ['rejection', 'a rejection of the step'],
      ['exception', 'an exception that nobody catches'],
      ['unhandled', 'a rejection that nobody catches'],
    ]
    for (const [how, arriving] of ARRIVALS) {
      test(`an error whose name and code read otherwise the second time, arriving as ${arriving}: each is read once, and the one line names what was read; exit code 1, or 0 with fail-on-error false, \`ok\` left as false and nothing on stderr`, async (t) => {
        const { door, hook, inputs, secrets } = await withWebhook(t)
        const broken = { preloads: /** @type {(keyof typeof PRELOADS)[]} */ (['odd-error.mjs']), env: oddFault({ how, ...FLIPPING }, hook['url']) }
        const [hard, soft] = await Promise.all([run({ inputs, ...broken }), run({ inputs: { ...inputs, 'fail-on-error': 'false' }, ...broken })])

        endedWith(hard, 1)
        endedWith(soft, 0)
        assert.deepEqual(hard.said, [error(ownError('QuietError E_QUIET'))])
        assert.deepEqual(soft.said, [warning(ownError('QuietError E_QUIET'))])
        for (const result of [hard, soft]) {
          assert.deepEqual([...result.reads].sort(), ['code', 'name'], 'the name and the code are read once each')
          assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
          nowhere(result, [MARKER, ...OF_A_STACK, 'Loud', 'E_LOUD', 'zebra-flipped'])
          assertNoSecret(result, secrets)
        }
        assert.equal(door.requests.length, 0, 'the step broke before it sent anything')
      })
    }

    test('an error after the outputs were written appends nothing to them: a later step still reads the first `ok`', async (t) => {
      const { door, hook, inputs, secrets } = await withWebhook(t)
      const result = await run({ inputs, preloads: ['fails-after-outputs.mjs'], env: fault({}, hook['url']) })

      endedWith(result, 1)
      assert.deepEqual(result.said, [POSTED_LINE, error(ownError('RangeError E_LATE'))])
      assert.deepEqual(result.outputEntries, POSTED)
      nowhere(result, [MARKER, ...OF_A_STACK])
      assertNoSecret(result, secrets)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
    })

    test('two errors in a row, a rejection nobody caught and then an exception, give one line: the first is named, and `ok` is written once', async (t) => {
      const { door, hook, inputs, secrets } = await withWebhook(t)
      const result = await run({ inputs, preloads: ['fails-twice.mjs'], env: fault({}, hook['url']) })

      endedWith(result, 1)
      assert.deepEqual(result.said, [error(ownError('RangeError E_FIRST'))])
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      nowhere(result, [MARKER, ...OF_A_STACK])
      assertNoSecret(result, secrets)
      assert.equal(door.requests.length, 0, 'the step was stopped before it sent anything')
    })

    test('two errors in a row, an exception and then a second one before the process is ended, give one line: the first is named, `ok` is written once, and nothing of the second is printed', async (t) => {
      const { door, hook, inputs, secrets } = await withWebhook(t)
      // The door never answers: the step waits for it when the two errors come.
      door.script({ hang: true })
      const go = path.join(place(), 'go')
      const step = start({ inputs, preloads: ['fails-when-told.mjs'], env: { ...fault({}, hook['url']), OM_TEST_GO: go, OM_TEST_HOW: 'twice' } })
      await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
      writeFileSync(go, '')
      const result = await step.ended

      endedWith(result, 1)
      assert.deepEqual(result.said, [error(ownError('RangeError E_FIRST'))])
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      nowhere(result, [MARKER, ...OF_A_STACK])
      assertNoSecret(result, secrets)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 0)
    })

    test(
      'two errors in a row the other way round, an exception and then a rejection nobody caught, while the line about the first is still on its way into a slow log, give one line: the first is named, and `ok` is written once',
      { skip: WINDOWS && 'on Windows a write to the log is done before it returns: the process is gone before it hears of the second error, whatever the log holds' },
      async (t) => {
        const { door, hook, inputs, secrets } = await withWebhook(t)
        // The door never answers: the step waits for it when the two errors come, and nothing else ends it.
        door.script({ hang: true })
        const go = path.join(place(), 'go')
        const step = start({ inputs, preloads: ['fails-twice-as-the-log-lags.mjs'], env: { ...fault({}, hook['url']), OM_TEST_GO: go } })
        await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
        writeFileSync(go, '')
        const result = await step.ended

        endedWith(result, 1)
        // What went into the log ahead of the line arrives whole, and one line follows it.
        assert.equal(result.said.length, 2)
        assert.ok(result.said[0] === 'x'.repeat(MEGABYTES), 'the megabytes ahead of the line arrived whole')
        assert.equal(result.said[1], error(ownError('SyntaxError E_FIRST')))
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        nowhere(result, [MARKER, ...OF_A_STACK])
        assertNoSecret(result, secrets)
        assert.equal(door.requests.length, 1)
        assert.equal(door.messages.length, 0)
      },
    )

    test('with an outputs file that cannot be written either, the line is all that is said: exit code 1, and nothing on stderr', async (t) => {
      const { hook, inputs } = await withWebhook(t)
      const folder = path.join(place(), 'stoat-folder')
      mkdirSync(folder)
      const result = await run({ inputs, outputs: folder, preloads: ['clock-fails.mjs'], env: fault({ name: 'MarmotError', code: 'E_MARMOT' }, hook['url']) })

      endedWith(result, 1)
      assert.equal(result.stdout, `${error(ownError('MarmotError E_MARMOT'))}\n`)
      assert.deepEqual(readdirSync(folder), [])
    })

    test('with a log whose write throws at once, nothing can be said at all, and the step is stopped all the same: `ok` left as false, exit code 1 (0 with fail-on-error false), without a wait and with nothing on stderr', async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      // The door never answers: the two steps wait for it when they break.
      door.script({ hang: true, times: 2 })
      const go = path.join(place(), 'go')
      const broken = { preloads: /** @type {(keyof typeof PRELOADS)[]} */ (['fails-when-told.mjs']), env: { ...fault({}, hook['url']), OM_TEST_GO: go, OM_TEST_HOW: 'the-log-throws' } }
      const hardStep = start({ inputs, ...broken })
      const softStep = start({ inputs: { ...inputs, 'fail-on-error': 'false' }, ...broken })
      await door.waitFor(() => door.requests.length === 2, LIMIT_MS)
      const toldAt = performance.now()
      writeFileSync(go, '')
      const [hard, soft] = await Promise.all([hardStep.ended, softStep.ended])

      endedWith(hard, 1)
      endedWith(soft, 0)
      for (const result of [hard, soft]) {
        // The line could not be written: the log holds the masks, which came before.
        assert.deepEqual(result.said, [])
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        nowhere(result, [MARKER, ...OF_A_STACK])
        // Nothing is waited for: the two seconds are for a line that is on its way.
        const took = result.exitedAt - toldAt
        assert.ok(took < LINGER_MS, `the process was gone ${Math.round(took)} ms after the step was told to break`)
      }
      assert.equal(door.requests.length, 2)
      assert.equal(door.messages.length, 0)
    })
  })

  // -------------------------------------------------------------------------

  describe('the watchdog', { concurrency: SIDE_BY_SIDE }, () => {
    /** @type {{ title: string, value: string | undefined, exit: number, line: (text: string) => string }[]} */
    const WAYS = [
      { title: 'an error and exit code 1', value: undefined, exit: 1, line: error },
      { title: 'with fail-on-error false, a warning and exit code 0', value: 'false', exit: 0, line: warning },
    ]
    for (const way of WAYS) {
      test(`a step that still waits for the door when the watchdog fires is stopped at once, and \`ok\` is left as false: ${way.title}`, async (t) => {
        const { door, inputs } = await withWebhook(t)
        door.script({ hang: true })
        const go = path.join(place(), 'go')
        const step = start({ inputs: { ...inputs, 'fail-on-error': way.value }, preloads: ['short-watchdog.mjs'], env: { OM_TEST_GO: go } })
        // The watchdog is let go once the door has the request, which it never answers.
        await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
        const letGo = performance.now()
        writeFileSync(go, '')
        const result = await step.ended

        endedWith(result, way.exit)
        assert.deepEqual(result.said, [way.line(WATCHDOG_SENTENCE)])
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        assert.equal(door.requests.length, 1)
        assert.equal(door.requests[0]?.['fault'], 'hang')
        assert.equal(door.messages.length, 0)
        // A line that is written ends the process: the two seconds are for a line that is on its way.
        const took = result.exitedAt - letGo
        assert.ok(took < LINGER_MS, `the process was gone ${Math.round(took)} ms after the watchdog was let go`)
      })
    }

    test('a step whose wait never ends, with no timer and no connection left that would wake it, does not end without a word: the watchdog holds the process and stops the step', async (t) => {
      const { door, inputs } = await withWebhook(t)
      // The door asks for a wait of three seconds, and the step may repeat once: it goes into that wait.
      door.script({ word: 'try_again_later', retryAfter: 3 })
      const go = path.join(place(), 'go')
      const result = await run({ inputs: { ...inputs, retries: 1 }, preloads: ['short-watchdog.mjs', 'sleeps-forever.mjs'], env: { OM_TEST_GO: go } })

      endedWith(result, 1)
      assert.deepEqual(result.said, [error(WATCHDOG_SENTENCE)])
      assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
      // Of the scenario, not of the step: nothing but that wait lets the watchdog go.
      assert.ok(existsSync(go), 'the step went into the wait')
      assert.deepEqual(door.requests.map((request) => request['status']), [503])
    })
  })

  // -------------------------------------------------------------------------

  describe('a step that was stopped', { concurrency: SIDE_BY_SIDE }, () => {
    test('after a stop on an error of its own, and after the watchdog, a later step reads `ok` as false and the four other outputs as empty', async (t) => {
      const { door, hook, inputs } = await withWebhook(t)
      // The door never answers: the step that the watchdog stops waits for it.
      door.script({ hang: true })
      const go = path.join(place(), 'go')
      const watched = start({ inputs, preloads: ['short-watchdog.mjs'], env: { OM_TEST_GO: go } })
      const broken = run({ inputs, preloads: ['clock-fails.mjs'], env: fault({ name: 'MarmotError', code: 'E_MARMOT' }, hook['url']) })
      await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
      writeFileSync(go, '')
      const [stopped, failed] = await Promise.all([watched.ended, broken])

      endedWith(stopped, 1)
      assert.deepEqual(stopped.said, [error(WATCHDOG_SENTENCE)])
      endedWith(failed, 1)
      assert.deepEqual(failed.said, [error(ownError('MarmotError E_MARMOT'))])
      for (const result of [stopped, failed]) {
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        assert.deepEqual(asALaterStepReads(result.outputEntries), READ_AFTER_A_STOP)
      }
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 0)
    })

    // Windows writes the log of a process in a way of its own.
    const LAGS = WINDOWS && 'on Windows a write to a pipe that nobody reads holds the whole process until somebody reads: the log cannot lag behind a step that goes on'

    /**
     * The two ways a step is stopped while the door holds its post: an error
     * of its own, and the watchdog. In both the log lags from the stop on.
     * @type {{ title: string, preloads: (keyof typeof PRELOADS)[], fault: boolean, line: string }[]}
     */
    const IN_FLIGHT = [
      { title: 'stopped on an error of its own', preloads: ['lags-when-told.mjs', 'notes-timers.mjs'], fault: true, line: error(ownError('RangeError E_LAGGED')) },
      // The megabytes go into the log at once, and the watchdog fires some 150 ms later.
      { title: 'stopped by the watchdog', preloads: ['short-watchdog.mjs', 'lags-when-told.mjs', 'notes-timers.mjs'], fault: false, line: error(WATCHDOG_SENTENCE) },
    ]
    for (const way of IN_FLIGHT) {
      test(`${way.title} while the door holds the post, with a log that lags: when the door then takes the post, the step says and writes nothing more; the outputs file holds \`ok\` as false and nothing else, and no line follows the line of the stop`, { skip: LAGS }, async (t) => {
        const { door, hook, inputs, secrets } = await withWebhook(t)
        // The door holds the post until back() is called, and then takes it.
        door.away({ holdMs: 60_000 })
        const go = path.join(place(), 'go')
        const step = start({ inputs, preloads: way.preloads, env: { ...(way.fault ? fault({}, hook['url']) : {}), OM_TEST_GO: go }, read: 'later' })
        await door.waitFor(() => door.requests.length === 1, LIMIT_MS)
        writeFileSync(go, '')
        // The stop leaves `ok` as false. Only then does the door take the post and answer.
        await until(() => statSync(step.outputsFile).size > 0, 'the stop wrote `ok`')
        door.back()
        // Once the step is done with the answer, the entry point asks for its last timer of two seconds, after the one of the stop.
        await until(() => lingers(step.timersFile) === 2, 'the step was done with the answer')
        step.listen()
        const result = await step.ended

        endedWith(result, 1)
        assert.deepEqual(result.outputEntries, ONLY_OK_FALSE)
        assert.deepEqual(asALaterStepReads(result.outputEntries), READ_AFTER_A_STOP)
        // What went into the log ahead of the line arrives whole, and no line follows it.
        assert.equal(result.said.length, 2)
        assert.ok(result.said[0] === 'x'.repeat(MEGABYTES), 'the megabytes ahead of the line arrived whole')
        assert.equal(result.said[1], way.line)
        nowhere(result, [MARKER, ...OF_A_STACK, 'MSG-000001', 'posted'])
        assertNoSecret(result, secrets)
        // Of the scenario: the door took the post after the stop, and the step had its answer.
        assert.equal(door.requests.length, 1)
        assert.equal(door.messages.length, 1)
      })
    }

    test('stopped on an error of its own after the five outputs were written, with a log that lags: the outputs stand as they were, no `ok` is added, and no line follows the line of the stop', { skip: LAGS }, async (t) => {
      const { door, hook, inputs, secrets } = await withWebhook(t)
      // Without OM_TEST_GO, the megabytes and the error after them come once the outputs are in their file.
      const step = start({ inputs, preloads: ['lags-when-told.mjs', 'notes-timers.mjs'], env: fault({}, hook['url']), read: 'later' })
      // The entry point asks for a timer of two seconds once the step is done, and one more for the stop.
      await until(() => lingers(step.timersFile) === 2, 'the step was stopped after its outputs')
      step.listen()
      const result = await step.ended

      // The post was taken, and the step broke after that: the exit code is the one of the break.
      endedWith(result, 1)
      assert.deepEqual(result.outputEntries, POSTED)
      assert.equal(result.said.length, 3)
      assert.equal(result.said[0], POSTED_LINE)
      assert.ok(result.said[1] === 'x'.repeat(MEGABYTES), 'the megabytes ahead of the line arrived whole')
      assert.equal(result.said[2], error(ownError('RangeError E_LAGGED')))
      nowhere(result, [MARKER, ...OF_A_STACK])
      assertNoSecret(result, secrets)
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
    })
  })

  // -------------------------------------------------------------------------

  describe('an outputs file that cannot be written', { concurrency: SIDE_BY_SIDE }, () => {
    /** What the system says of such a file. Nothing of it is printed. */
    const OF_THE_SYSTEM = ['EISDIR', 'ENOENT', 'EACCES', 'EPERM', 'no such file', 'directory', 'permission', 'not permitted']

    /**
     * @type {{ title: string, skip?: string | false, make: () => string, untouched: (target: string) => boolean }[]}
     * `make` gives what GITHUB_OUTPUT names; `untouched` tells that nothing was written there.
     */
    const KINDS = [
      {
        title: 'GITHUB_OUTPUT names a folder',
        make: () => {
          const target = path.join(place(), 'stoat-folder')
          mkdirSync(target)
          return target
        },
        untouched: (target) => readdirSync(target).length === 0,
      },
      {
        title: 'GITHUB_OUTPUT names a file in a folder that is gone',
        make: () => {
          const folder = path.join(place(), 'stoat-folder')
          mkdirSync(folder)
          rmdirSync(folder)
          return path.join(folder, 'stoat-outputs.txt')
        },
        untouched: (target) => !existsSync(path.dirname(target)),
      },
      {
        title: 'GITHUB_OUTPUT names a file that may not be written',
        skip: WINDOWS && 'Windows keeps no mode that forbids the owner of a file to write to it',
        make: () => {
          const target = path.join(place(), 'stoat-outputs.txt')
          writeFileSync(target, '')
          chmodSync(target, 0o444)
          return target
        },
        untouched: (target) => statSync(target).size === 0,
      },
    ]
    for (const kind of KINDS) {
      test(`${kind.title}: a post the door took ends with exit code 0, its line and one warning; a refused post with exit code 1, the warning and the door's code and sentence`, { skip: kind.skip }, async (t) => {
        const target = kind.make()
        if (kind.title.endsWith('may not be written')) {
          let writable = true
          try {
            appendFileSync(target, '')
          } catch {
            writable = false
          }
          if (writable) {
            t.skip('this user writes to a file whatever its mode says')
            return
          }
        }
        const { door, hook, inputs, secrets } = await withWebhook(t)
        const took = await run({ inputs, outputs: target })
        door.archive(hook['channel'])
        const refused = await run({ inputs, outputs: target })

        endedWith(took, 0)
        assert.deepEqual(took.said, [POSTED_LINE, warning(NO_OUTPUTS_SENTENCE)])
        endedWith(refused, 1)
        assert.deepEqual(refused.said, [warning(NO_OUTPUTS_SENTENCE), error(ARCHIVED_SENTENCE)])
        for (const result of [took, refused]) {
          // No path and no word of the system's error.
          nowhere(result, ['stoat', path.basename(room), 'github-output', ...OF_THE_SYSTEM])
          assertNoSecret(result, secrets)
        }
        assert.ok(kind.untouched(target), 'nothing was written where GITHUB_OUTPUT points')
        assert.deepEqual(door.requests.map((request) => request['status']), [200, 410])
        assert.equal(door.messages.length, 1)
      })
    }
  })

  // -------------------------------------------------------------------------

  describe('the end of the process', { concurrency: SIDE_BY_SIDE }, () => {
    test('after a step the process ends by itself, sooner than the two seconds after which it would be ended', async (t) => {
      const { door, inputs } = await withWebhook(t)
      const result = await run({ inputs })

      endedWith(result, 0)
      assert.deepEqual(result.outputEntries, POSTED)
      const took = sinceTheRequest(result, door)
      assert.ok(took < LINGER_MS, `the process was gone ${Math.round(took)} ms after the door had the request`)
    })

    test("a process that still has something open is ended two seconds after the step, not later, and with the step's exit code", async (t) => {
      const [taken, refused] = await Promise.all([withWebhook(t), withWebhook(t)])
      refused.door.archive(refused.hook['channel'])
      const [posted, notPosted] = await Promise.all([
        run({ inputs: taken.inputs, preloads: ['stays-open.mjs', 'notes-timers.mjs'] }),
        run({ inputs: refused.inputs, preloads: ['stays-open.mjs', 'notes-timers.mjs'] }),
      ])

      endedWith(posted, 0)
      assert.deepEqual(posted.said, [POSTED_LINE])
      assert.deepEqual(posted.outputEntries, POSTED)
      endedWith(notPosted, 1)
      assert.deepEqual(notPosted.said, [error(ARCHIVED_SENTENCE)])
      assert.deepEqual(notPosted.outputEntries, ARCHIVED)
      for (const [result, door] of /** @type {[Ended, Door][]} */ ([[posted, taken.door], [notPosted, refused.door]])) {
        const took = sinceTheRequest(result, door)
        assert.ok(took >= LINGER_MS - 100, `what was open held the process (${Math.round(took)} ms after the door had the request)`)
        assert.ok(took < LINGER_MS + SLACK_MS, `and held it no longer than two seconds (${Math.round(took)} ms after the door had the request)`)
        // The bounds leave room for a machine that is busy. The figure itself is the last timer the process asked for.
        assert.equal(result.timers.at(-1), LINGER_MS, 'what is open is given two seconds, to the millisecond')
      }
    })
  })
})
