// Run the action the way a runner does: `node src/main.mjs` as a child
// process, with its inputs as INPUT_* variables, an outputs file of its own,
// and an environment that holds nothing of the machine it runs on.
//
//   import { assertNoSecret, runAction } from './helpers/action.mjs'
//
//   const result = await runAction({
//     inputs: { webhook: hook.url, message: 'the nightly build is green', retries: 0, timeout: 15 },
//   })
//   // result.exitCode === 0, result.outputs.ok === 'true', result.outputs['message-id'] === 'MSG-000001'
//   assertNoSecret(result, [hook.url, hook.secret])
//
// runAction({ inputs, env, defaults, outputs, extraCaCerts, timeoutMs, main, args })
//   inputs         the step's `with:`. Each becomes INPUT_<NAME>: the name in upper case, blanks as
//                  underscores, hyphens kept (`fail-on-error` is INPUT_FAIL-ON-ERROR). A value that
//                  is null or undefined is not set.
//   defaults       true: an input that is not given gets the default action.yml states, as on a
//                  runner. false: only what `inputs` holds is set.
//   env            more variables for the child (ACTIONS_ID_TOKEN_REQUEST_URL, https_proxy,
//                  NODE_TLS_REJECT_UNAUTHORIZED, a value for `${env:NAME}`, ...). A value of null or
//                  undefined takes a variable out.
//   outputs        false: no GITHUB_OUTPUT file is given.
//   extraCaCerts   a PEM certificate: written to a file that NODE_EXTRA_CA_CERTS names.
//   timeoutMs      the child is stopped after this long (20 000), by its process id.
//   main, args     another entry point than src/main.mjs, and arguments for it.
//   The child's environment is PATH, the temp dir, GITHUB_OUTPUT, the inputs and `env`, and nothing
//   else of the machine the tests run on: no HOME, no proxy variable, no NODE_OPTIONS. (On Windows
//   SystemRoot and windir are passed too, and node itself hands a child a few more of the system's
//   variables, such as USERPROFILE; on macOS the system adds __CF_USER_TEXT_ENCODING.)
//   Its working directory is a temporary directory that is removed afterwards.
//
//   -> { exitCode, signal, timedOut, durationMs,
//        stdout, stderr, lines (of stdout),
//        outputs (name -> value, the last of a name), outputEntries ([name, value] in order),
//        outputsText (the file as written),
//        masks (the value of every ::add-mask:: line),
//        annotations ([{ kind, title, message }]), errors, warnings, notices (their messages) }
//
// assertNoSecret(result, secrets)   each secret shows on stdout only in a line that starts with
//                                   `::add-mask::`, and never on stderr or in the outputs file
//                                   (a line ends at a line feed, a carriage return, or the two)
// assertMasked(result, secrets)     each secret has an `::add-mask::` line of its own
// inputEnv(inputs, { defaults })    the INPUT_* variables alone, for a run in this process
// actionDefaults()                  the defaults action.yml states, by input name
// parseOutputs(text)                an outputs file -> [name, value] pairs, read as the runner reads it
// ACTION_ROOT, ACTION_MAIN          the action's folder and its entry point

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

/** The action's folder. */
export const ACTION_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
/** The entry point the runner starts. */
export const ACTION_MAIN = path.join(ACTION_ROOT, 'src', 'main.mjs')

/** @type {Record<string, string> | null} */
let defaults = null

/**
 * The defaults `action.yml` states for its inputs, by input name. The file
 * is read line by line: an input is a key two blanks deep under `inputs:`,
 * its default a `default:` four blanks deep.
 * @returns {Record<string, string>}
 */
export function actionDefaults() {
  if (defaults !== null) return { ...defaults }
  /** @type {Record<string, string>} */
  const out = {}
  let inInputs = false
  /** @type {string | null} */
  let name = null
  for (const line of readFileSync(path.join(ACTION_ROOT, 'action.yml'), 'utf8').split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inInputs = /^inputs:\s*$/.test(line)
      name = null
      continue
    }
    if (!inInputs) continue
    const input = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line)
    if (input !== null) {
      name = input[1] ?? null
      continue
    }
    const value = /^ {4}default:\s*(.*?)\s*$/.exec(line)
    if (value !== null && name !== null) {
      const text = value[1] ?? ''
      const quoted = /^'(.*)'$/.exec(text) ?? /^"(.*)"$/.exec(text)
      out[name] = quoted !== null ? (quoted[1] ?? '') : text
    }
  }
  defaults = out
  return { ...out }
}

/**
 * The variables a runner sets for a step's inputs: `INPUT_` and the name in
 * upper case, with blanks as underscores and hyphens kept.
 * @param {Record<string, unknown>} [inputs] A value that is null or undefined is not set.
 * @param {{ defaults?: boolean }} [options] `defaults: false` leaves out the defaults of action.yml.
 * @returns {Record<string, string>}
 */
export function inputEnv(inputs = {}, options = {}) {
  /** @type {Record<string, unknown>} */
  const all = options.defaults === false ? {} : actionDefaults()
  for (const [name, value] of Object.entries(inputs)) if (value !== undefined && value !== null) all[name] = value
  /** @type {Record<string, string>} */
  const env = {}
  for (const [name, value] of Object.entries(all)) env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] = String(value)
  return env
}

/**
 * Read an outputs file as the runner reads it: `name=value` lines, and
 * `name<<delimiter`, the value's lines, then the delimiter on a line of its
 * own. A file the runner would refuse throws.
 * @param {string} text
 * @returns {[string, string][]} Every entry, in order.
 */
export function parseOutputs(text) {
  /** @type {[string, string][]} */
  const entries = []
  let index = 0
  /** @returns {{ line: string, newline: string } | null} */
  const readLine = () => {
    if (index >= text.length) return null
    const rest = /\r\n|\n|\r/.exec(text.slice(index))
    const end = rest === null ? text.length : index + rest.index
    const line = text.slice(index, end)
    const newline = rest === null ? '' : rest[0]
    index = end + newline.length
    return { line, newline }
  }
  for (let read = readLine(); read !== null; read = readLine()) {
    const { line } = read
    if (line === '') continue
    const equals = line.indexOf('=')
    const heredoc = line.indexOf('<<')
    if (equals >= 0 && (heredoc < 0 || equals < heredoc)) {
      entries.push([line.slice(0, equals), line.slice(equals + 1)])
    } else if (heredoc >= 0) {
      const name = line.slice(0, heredoc)
      const delimiter = line.slice(heredoc + 2)
      if (name === '' || delimiter === '') throw new Error('the outputs file has an entry with no name or no delimiter')
      const start = index
      let end = index
      for (;;) {
        const next = readLine()
        if (next === null) throw new Error('the outputs file has a value whose delimiter never comes')
        if (next.line === delimiter) break
        if (next.newline === '') throw new Error('the outputs file ends inside a value')
        end = index - next.newline.length
      }
      entries.push([name, end > start ? text.slice(start, end) : ''])
    } else {
      throw new Error('the outputs file has a line that is no entry')
    }
  }
  return entries
}

/**
 * The lines of a log. A line ends at a line feed, at a carriage return, or
 * at the two together: a text after a lone carriage return is a line of its
 * own, and is read as one.
 * @param {string} text
 * @returns {string[]}
 */
function logLines(text) {
  return text.split(/\r\n|\r|\n/)
}

/**
 * @param {string} data The data of a workflow command.
 * @returns {string}
 */
function unescapeData(data) {
  return data.replace(/%0D/g, '\r').replace(/%0A/g, '\n').replace(/%25/g, '%')
}

/**
 * @typedef {object} ActionResult What a run of the action left behind.
 * @property {number | null} exitCode Null when the child was stopped.
 * @property {NodeJS.Signals | null} signal
 * @property {boolean} timedOut The child was stopped at the time limit.
 * @property {number} durationMs
 * @property {string} stdout
 * @property {string} stderr
 * @property {string[]} lines The lines of stdout.
 * @property {Record<string, string>} outputs Name to value; of a name written twice, the last.
 * @property {[string, string][]} outputEntries Every entry of the outputs file, in order.
 * @property {string} outputsText The outputs file as it was written.
 * @property {string[]} masks The value of every `::add-mask::` line.
 * @property {{ kind: string, title: string, message: string }[]} annotations
 * @property {string[]} errors The messages of the `::error::` lines.
 * @property {string[]} warnings
 * @property {string[]} notices
 */

/**
 * Run the action as a child process. The header of this file lists the
 * options and the result.
 * @param {object} [options]
 * @param {Record<string, unknown>} [options.inputs]
 * @param {Record<string, string | null | undefined>} [options.env]
 * @param {boolean} [options.defaults]
 * @param {boolean} [options.outputs]
 * @param {string | Buffer} [options.extraCaCerts]
 * @param {number} [options.timeoutMs]
 * @param {string} [options.main]
 * @param {string[]} [options.args]
 * @returns {Promise<ActionResult>}
 */
export async function runAction(options = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'om-action-'))
  try {
    /** @type {Record<string, string>} */
    const env = {}
    if (process.env['PATH'] !== undefined) env['PATH'] = process.env['PATH']
    if (process.platform === 'win32') {
      env['TEMP'] = os.tmpdir()
      env['TMP'] = os.tmpdir()
      for (const name of ['SystemRoot', 'windir']) {
        const value = process.env[name]
        if (value !== undefined) env[name] = value
      }
    } else {
      env['TMPDIR'] = os.tmpdir()
    }
    Object.assign(env, inputEnv(options.inputs, { defaults: options.defaults }))
    const outputsFile = path.join(dir, 'github-output.txt')
    if (options.outputs !== false) {
      await writeFile(outputsFile, '')
      env['GITHUB_OUTPUT'] = outputsFile
    }
    if (options.extraCaCerts !== undefined) {
      const file = path.join(dir, 'extra-ca.pem')
      await writeFile(file, options.extraCaCerts)
      env['NODE_EXTRA_CA_CERTS'] = file
    }
    for (const [name, value] of Object.entries(options.env ?? {})) {
      if (value === undefined || value === null) delete env[name]
      else env[name] = String(value)
    }

    const started = performance.now()
    const ended = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [options.main ?? ACTION_MAIN, ...(options.args ?? [])], {
        cwd: dir,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
        shell: false,
        windowsHide: true,
      })
      /** @type {Buffer[]} */
      const out = []
      /** @type {Buffer[]} */
      const err = []
      let timedOut = false
      // The child that was started here is stopped by its own process id, and no other.
      const timer = setTimeout(() => {
        timedOut = true
        child.kill('SIGKILL')
      }, options.timeoutMs ?? 20_000)
      child.stdout.on('data', (/** @type {Buffer} */ chunk) => out.push(chunk))
      child.stderr.on('data', (/** @type {Buffer} */ chunk) => err.push(chunk))
      child.once('error', (error) => {
        clearTimeout(timer)
        reject(error)
      })
      child.once('close', (exitCode, signal) => {
        clearTimeout(timer)
        resolve({ exitCode, signal, timedOut, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') })
      })
    })
    const durationMs = performance.now() - started

    const outputsText = options.outputs === false ? '' : await readFile(outputsFile, 'utf8')
    const outputEntries = parseOutputs(outputsText)
    const lines = logLines(ended.stdout)
    if (lines.at(-1) === '') lines.pop()
    /** @type {{ kind: string, title: string, message: string }[]} */
    const annotations = []
    /** @type {string[]} */
    const masks = []
    for (const line of lines) {
      if (line.startsWith('::add-mask::')) {
        masks.push(unescapeData(line.slice('::add-mask::'.length)))
        continue
      }
      const command = /^::(debug|notice|warning|error)(?: ([^:]*))?::(.*)$/.exec(line)
      if (command === null) continue
      const title = /(?:^|,)title=([^,]*)/.exec(command[2] ?? '')
      annotations.push({
        kind: command[1] ?? '',
        title: title === null ? '' : unescapeData((title[1] ?? '').replace(/%3A/g, ':').replace(/%2C/g, ',')),
        message: unescapeData(command[3] ?? ''),
      })
    }
    /** @param {string} kind */
    const of = (kind) => annotations.filter((annotation) => annotation.kind === kind).map((annotation) => annotation.message)
    return {
      ...ended,
      durationMs,
      lines,
      outputs: Object.fromEntries(outputEntries),
      outputEntries,
      outputsText,
      masks,
      annotations,
      errors: of('error'),
      warnings: of('warning'),
      notices: of('notice'),
    }
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
}

/**
 * Assert that no secret reached a log or an output. On stdout a secret may
 * stand only in a line that starts with `::add-mask::`; on stderr and in the
 * outputs file it may not stand at all.
 * @param {{ stdout: string, stderr: string, outputsText: string }} result What `runAction` returned.
 * @param {string[]} secrets
 */
export function assertNoSecret(result, secrets) {
  const lines = logLines(result.stdout)
  const outside = lines.filter((line) => !line.startsWith('::add-mask::')).join('\n')
  secrets.forEach((secret, index) => {
    assert.equal(typeof secret, 'string', `secret ${index + 1} is not a text`)
    assert.notEqual(secret, '', `secret ${index + 1} is empty`)
    lines.forEach((line, n) => {
      if (line.startsWith('::add-mask::')) return
      assert.ok(!line.includes(secret), `secret ${index + 1} shows on stdout, in line ${n + 1}, outside ::add-mask::`)
    })
    // A secret of several lines never fits in one line: it is looked for across the lines that are no mask.
    assert.ok(!outside.includes(secret.replace(/\r\n|\r/g, '\n')), `secret ${index + 1} shows on stdout, over several lines, outside ::add-mask::`)
    assert.ok(!result.stderr.includes(secret), `secret ${index + 1} shows on stderr`)
    assert.ok(!result.outputsText.includes(secret), `secret ${index + 1} shows in the outputs file`)
  })
}

/**
 * Assert that each secret was registered with the runner: a line of stdout
 * is `::add-mask::` and that secret.
 * @param {{ masks: string[] }} result What `runAction` returned.
 * @param {string[]} secrets
 */
export function assertMasked(result, secrets) {
  secrets.forEach((secret, index) => {
    assert.ok(result.masks.includes(secret), `secret ${index + 1} has no ::add-mask:: line of its own`)
  })
}
