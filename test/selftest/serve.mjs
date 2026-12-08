// The doors of the self-test, in a process of their own.
//
//   node test/selftest/serve.mjs start [--keyless]
//       Starts the doors in a process that outlives the step, registers the
//       addresses that hold a secret as masks (as GitHub does for a secret
//       of the repository, before a step can print it) and writes every
//       address to the step's outputs.
//   node test/selftest/serve.mjs stop
//       Ends that process. `check.mjs` does the same when it is done.
//
// What listens, each on 127.0.0.1 and a port the system picks:
//   main      a webhook, and a sender that the channel `selftest` accepted
//   flaky     a webhook whose first post is answered `503 try_again_later`
//   hostile   a webhook whose every post is answered 200 with lines a runner
//             would obey if a step printed them
//   control   GET /records: what the doors saw, without an address or a
//             token; POST /stop
//
// With --keyless the sender of `main` also trusts this very run (its
// owner, repository, workflow file and event, as the runner's environment
// states them), a second sender trusts another repository, and the door
// verifies identity tokens with the keys GitHub publishes. The list of keys
// is asked for up to three times: one answer that fails does not fail the
// job.
//
// The secrets are worked out from the run's id (scenarios.mjs): they open
// nothing but these doors.

import { spawn } from 'node:child_process'
import { appendFileSync, closeSync, existsSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import { fileURLToPath } from 'node:url'

import { workflowFileOf } from '../../src/oidc.mjs'
import { startDoor } from '../helpers/door.mjs'
import { CHANNEL, HOSTILE_ANSWER, SECRET_OUTPUTS, isMain, runName, secretOf, statePath } from './scenarios.mjs'

/** Where GitHub publishes the keys its identity tokens are signed with. */
const GITHUB_KEYS = 'https://token.actions.githubusercontent.com/.well-known/jwks'
/** How often the list of keys is asked for, how long one try may take, and the wait before the next. */
const KEYS_TRIES = 3
const KEYS_TRY_MS = 20_000
const KEYS_WAIT_MS = 2_000
/** How long `start` waits for the doors: longer than three tries for the keys can take. */
const START_MAX_MS = 90_000
/** The doors never outlive a job by more than this. */
const LIFE_MAX_MS = 30 * 60_000

/**
 * @typedef {object} State What the doors' process tells the steps.
 * @property {number} pid
 * @property {number} control The port of the control address.
 * @property {string} channel The id of the channel `selftest`.
 * @property {Record<string, string>} outputs The addresses, by output name.
 */

/**
 * @param {string} path
 * @returns {State | null}
 */
export function readState(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
}

/**
 * One request to the doors' control address.
 * @param {State} state
 * @param {'GET' | 'POST'} method
 * @param {string} path
 * @returns {Promise<{ status: number, text: string }>}
 */
export function control(state, method, path) {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port: state.control, method, path, agent: false, timeout: 10_000 }, (answer) => {
      /** @type {Buffer[]} */
      const chunks = []
      answer.on('data', (chunk) => chunks.push(chunk))
      answer.on('end', () => resolve({ status: answer.statusCode ?? 0, text: Buffer.concat(chunks).toString('utf8') }))
      answer.on('error', reject)
    })
    request.on('timeout', () => request.destroy(new Error('the doors did not answer in time')))
    request.on('error', reject)
    request.end()
  })
}

/**
 * Ask the doors' process to end. True when it was there to be asked. The
 * state file is gone afterwards, whatever it held: a start that follows
 * waits for a file of its own doors.
 * @param {string} path The state file.
 * @returns {Promise<boolean>}
 */
export async function stop(path) {
  const state = readState(path)
  if (state === null) {
    rmSync(path, { force: true })
    return false
  }
  try {
    await control(state, 'POST', '/stop')
    return true
  } catch {
    return false
  } finally {
    rmSync(path, { force: true })
  }
}

/**
 * The text a post's body carries, when the body is a JSON object with one.
 * @param {Buffer} body
 * @returns {string | null}
 */
function textOf(body) {
  try {
    const doc = JSON.parse(body.toString('utf8'))
    return doc !== null && typeof doc === 'object' && typeof doc.text === 'string' ? doc.text : null
  } catch {
    return null
  }
}

/**
 * What a door saw, with nothing that opens it: no path, no credential, no token.
 * @param {import('../helpers/door.mjs').Door} door
 */
function recordsOf(door) {
  /** @param {unknown} value */
  const header = (value) => (typeof value === 'string' ? value : null)
  return {
    requests: door.requests.map((r) => ({
      n: r['n'],
      method: r['method'],
      route: r['route'],
      status: r['status'],
      outcome: r['outcome'],
      posted: r['posted'],
      message: r['message'],
      key: header(r['headers']['idempotency-key']),
      agent: header(r['headers']['user-agent']),
      accept: header(r['headers']['accept']),
      type: header(r['headers']['content-type']),
      bearer: typeof r['headers']['authorization'] === 'string',
      text: textOf(r['body']),
    })),
    messages: door.messages.map((m) => ({
      id: m['id'],
      conversation: m['conversation'],
      thread: m['thread'],
      via: m['via'],
      key: m['key'],
      text: typeof m['payload']?.text === 'string' ? m['payload'].text : null,
    })),
  }
}

/**
 * The keys of a published list that a door can verify a token with.
 * @param {any} doc The list, as its JSON reads.
 * @returns {Record<string, any>[]}
 */
function keysIn(doc) {
  const keys = Array.isArray(doc?.keys) ? doc.keys.filter((/** @type {any} */ key) => key?.kty === 'RSA' && typeof key.kid === 'string') : []
  if (keys.length === 0) throw new Error('the list of keys holds no RSA key with a key id')
  return keys
}

/**
 * One try for the keys an address publishes. A redirect is not followed,
 * and the whole answer must come in time, be a 2xx, read as JSON and hold a
 * key.
 * @param {string} url
 * @param {number} tryMs
 * @returns {Promise<Record<string, any>[]>}
 */
async function keysOnce(url, tryMs) {
  const signal = AbortSignal.timeout(tryMs)
  let status = 0
  let text = ''
  try {
    const answer = await fetch(url, { redirect: 'manual', signal })
    status = answer.status
    if (answer.ok) text = await answer.text()
    else await answer.body?.cancel()
  } catch {
    throw new Error(signal.aborted ? 'no answer came in time' : 'no answer came')
  }
  if (status < 200 || status > 299) throw new Error(`the answer was ${status}`)
  /** @type {unknown} */
  let doc
  try {
    doc = JSON.parse(text)
  } catch {
    throw new Error('the answer is not JSON')
  }
  return keysIn(doc)
}

/** @param {number} ms */
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * The keys an address publishes. One answer that fails must not fail the
 * job, so the list is asked for up to three times, two seconds apart, each
 * try with the limits of a single one.
 * @param {string} url
 * @param {{ tries?: number, tryMs?: number, waitMs?: number, sleep?: (ms: number) => Promise<unknown> }} [limits] A test's own; the doors give none.
 * @returns {Promise<Record<string, any>[]>}
 */
export async function fetchKeys(url, { tries = KEYS_TRIES, tryMs = KEYS_TRY_MS, waitMs = KEYS_WAIT_MS, sleep = pause } = {}) {
  let why = 'it was not asked for'
  for (let n = 1; n <= tries; n += 1) {
    if (n > 1) await sleep(waitMs)
    try {
      return await keysOnce(url, tryMs)
    } catch (error) {
      why = error instanceof Error ? error.message : 'an error'
    }
  }
  throw new Error(`the list of keys could not be read in ${tries} tries (the last: ${why})`)
}

/**
 * The keys identity tokens are verified with: GitHub's, or those of the
 * file SELFTEST_JWKS names (a test's own issuer).
 * @param {Record<string, string | undefined>} env
 * @returns {Promise<Record<string, any>[]>}
 */
async function signingKeys(env) {
  if (env['SELFTEST_JWKS']) return keysIn(JSON.parse(readFileSync(env['SELFTEST_JWKS'], 'utf8')))
  return fetchKeys(GITHUB_KEYS)
}

/**
 * The doors' process: start them, say where they listen, and stay.
 * @param {string} path The state file.
 * @param {boolean} keyless
 * @param {Record<string, string | undefined>} env
 */
async function serve(path, keyless, env) {
  const run = runName(env)
  const main = await startDoor()
  const flaky = await startDoor()
  const hostile = await startDoor()

  const channel = main.addChannel({ name: CHANNEL })
  const webhook = main.addWebhook({ secret: secretOf(run, 'webhook') })
  const sender = main.addSender({ credential: secretOf(run, 'sender'), channels: [channel] })
  const flakyHook = flaky.addWebhook({ secret: secretOf(run, 'flaky') })
  const hostileHook = hostile.addWebhook({ secret: secretOf(run, 'hostile') })
  flaky.script({ word: 'try_again_later', retryAfter: 1 })
  hostile.script({ times: Infinity, status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: HOSTILE_ANSWER })

  /** @type {Record<string, string>} */
  const outputs = {
    webhook: webhook['url'],
    sender: sender['url'],
    flaky: flakyHook['url'],
    hostile: hostileHook['url'],
    // An address of the right shape that no webhook has.
    gone: `${main.origin}/api/hooks/WH-0404/${secretOf(run, 'gone')}`,
  }

  if (keyless) {
    for (const key of await signingKeys(env)) main.addKey(key.kid, key)
    const ownerId = env['GITHUB_REPOSITORY_OWNER_ID'] ?? ''
    const repositoryId = env['GITHUB_REPOSITORY_ID'] ?? ''
    const workflow = workflowFileOf(env['GITHUB_WORKFLOW_REF'])
    const event = env['GITHUB_EVENT_NAME'] ?? ''
    if (!/^[0-9]+$/.test(ownerId) || !/^[0-9]+$/.test(repositoryId) || workflow === '' || event === '') {
      throw new Error('the environment does not state the run: GITHUB_REPOSITORY_OWNER_ID, GITHUB_REPOSITORY_ID, GITHUB_WORKFLOW_REF and GITHUB_EVENT_NAME')
    }
    main.addRule(sender, { ownerId, repositoryId, workflow, event })
    // A sender of the same owner that trusts another repository.
    const stranger = main.addSender({ channels: [channel], rules: [{ ownerId, repositoryId: String(BigInt(repositoryId) + 1n) }] })
    outputs['keyless'] = sender['keylessUrl']
    outputs['stranger'] = stranger['keylessUrl']
  }

  const doors = { main, flaky, hostile }
  const server = http.createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method === 'GET' && req.url === '/records') {
        const body = JSON.stringify({ doors: Object.fromEntries(Object.entries(doors).map(([name, door]) => [name, recordsOf(door)])) })
        res.writeHead(200, { 'content-type': 'application/json' }).end(body)
        return
      }
      if (req.method === 'POST' && req.url === '/stop') {
        res.on('finish', () => process.exit(0))
        res.writeHead(200, { 'content-type': 'application/json', connection: 'close' }).end('{"stopped":true}')
        return
      }
      res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"not_found"}')
    })
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(undefined))
  })
  const address = server.address()
  if (address === null || typeof address === 'string') throw new Error('the control address has no port')

  /** @type {State} */
  const state = { pid: process.pid, control: address.port, channel: channel['id'], outputs }
  writeFileSync(`${path}.tmp`, JSON.stringify(state), { mode: 0o600 })
  renameSync(`${path}.tmp`, path)
  setTimeout(() => process.exit(0), LIFE_MAX_MS)
}

/**
 * Start the doors' process, wait for it, mask and write the outputs.
 * @param {string} path The state file.
 * @param {boolean} keyless
 * @param {Record<string, string | undefined>} env
 * @returns {Promise<number>} The exit code.
 */
async function start(path, keyless, env) {
  await stop(path)
  const logPath = `${path}.log`
  const log = openSync(logPath, 'w')
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), 'serve', path, ...(keyless ? ['--keyless'] : [])], {
    detached: true,
    stdio: ['ignore', log, log],
    windowsHide: true,
  })
  closeSync(log)
  /** @type {number | null} */
  let ended = null
  child.on('exit', (code) => {
    ended = code ?? 1
  })
  child.unref()

  const until = Date.now() + START_MAX_MS
  while (!existsSync(path) && ended === null && Date.now() < until) await pause(50)
  const state = readState(path)
  if (state === null) {
    // A process that did not say where it listens is of no use to a step, and is not left behind.
    if (ended === null) child.kill()
    console.log(`selftest door: the doors did not start${ended === null ? ' in time' : ` (exit code ${ended})`}`)
    try {
      console.log(readFileSync(logPath, 'utf8').slice(0, 4000))
    } catch {
      // No log to show.
    }
    return 1
  }

  // The masks stand before any step can be given an address.
  for (const name of SECRET_OUTPUTS) console.log(`::add-mask::${state.outputs[name]}`)
  const file = env['GITHUB_OUTPUT']
  if (file) for (const [name, value] of Object.entries(state.outputs)) appendFileSync(file, `${name}=${value}${os.EOL}`)
  console.log(`selftest door: ${Object.keys(state.outputs).length} addresses, in a process of their own`)
  return 0
}

/** @param {string[]} argv */
async function main(argv) {
  const [command, ...rest] = argv
  const env = process.env
  const keyless = rest.includes('--keyless')
  if (command === 'start') return start(statePath(env, os.tmpdir()), keyless, env)
  if (command === 'stop') {
    await stop(statePath(env, os.tmpdir()))
    return 0
  }
  if (command === 'serve' && rest[0] !== undefined) {
    await serve(rest[0], keyless, env)
    return null // stays until it is stopped
  }
  console.log('usage: serve.mjs start [--keyless] | stop')
  return 2
}

if (isMain(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      if (code !== null) process.exit(code)
    },
    (error) => {
      console.error(error instanceof Error ? `${error.name}: ${error.message}` : 'the doors failed')
      process.exit(1)
    },
  )
}
