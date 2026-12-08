// The step as a whole, with everything handed in: the environment, the log,
// the transport, the clock, the waits, the dice, the ids and the outputs
// file. No socket is opened and nothing is waited for.
//
// Every scenario runs through play(), and play() ends with inspect(), the one
// place that holds what the step wrote, sent and reported to the rules every
// run keeps: the secrets stay inside the masks, the outputs are the five the
// action declares, the result is a closed code, every repeat sends the same
// bytes under the same key, and the step stays inside its time.

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'

import { CLIP_NOTE } from '../src/message.mjs'
import { ISSUER } from '../src/oidc.mjs'
import { pinned, run } from '../src/run.mjs'
import { USER_AGENT } from '../src/transport.mjs'

// ---------------------------------------------------------------------------
// Made-up values
// ---------------------------------------------------------------------------

const SECOND = 1000
/** The first reading of the clock. It is not zero, so a step that counted from zero would show. */
const START = 7_250_000
/** Where the outputs would go. Nothing is written there: the file is handed in. */
const OUTPUT_FILE = path.join(os.tmpdir(), 'open-messaging-action-run-test', 'outputs.txt')
/** A word of the error that a write to the outputs file ends with, in the scenarios where that file cannot be written. */
const WRITE_ERROR_MARK = 'zebra-write-error-4417'

const FULL_SHA = '9c2f4e6a8b0d1f3a5c7e9b1d3f5a7c9e1b3d5f7a'
const LONG_SHA = `${FULL_SHA}0a1b2c3d4e5f60718293a4b5`

const WEBHOOK_SECRET = ['3e7a91c5', 'd20b48f6', 'a1e4c709', '3b5d8f2e', '6c1a4b7d', '9e0f2358', '1a6c4e7b', '9d0f1a2c'].join('')
const SENDER_CREDENTIAL = ['b84f1e6d', '0c3a5972', 'e1d4b7a0', '6f2c8e35', '9a1b4d7c', '0e3f6a82', '5c7d9b1e', '4f0a2c6d'].join('')
const HOST = 'chat.example.test'
const WEBHOOK = `https://${HOST}/api/hooks/WH-0007/${WEBHOOK_SECRET}`
const SENDER = `https://${HOST}/api/senders/SN-0001/${SENDER_CREDENTIAL}`

// These two are the ids of two well-known system canisters, standing in for a gateway's; any canister id will do.
const GATEWAY_ID = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
const OTHER_GATEWAY_ID = 'rrkah-fqaaa-aaaaa-aaaaq-cai'
const KEYLESS_HOST = `${GATEWAY_ID}.gateway.example.test`
const KEYLESS = `https://${KEYLESS_HOST}/api/senders/SN-0001`
const REQUEST_TOKEN = 'runner-request-token-7c1e94ab52d06f38'
const TOKEN_HOST = 'id-tokens.runner.test'
const TOKEN_PATH = '/issue/41c3?api-version=2.0'
const TOKEN_URL = `https://${TOKEN_HOST}${TOKEN_PATH}`
const KEYLESS_ENV = { ACTIONS_ID_TOKEN_REQUEST_URL: TOKEN_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN: REQUEST_TOKEN }

const MESSAGE = 'Nightly run 4471 finished: every check passed'
const CHANNEL = 'ci-alerts'

/** When the stand-in says a token was issued, in seconds. The step judges no clock. */
const ISSUED_AT = 1_796_600_000

/** What the stand-in's tokens state of the run. */
const FACTS = {
  owner: '7700001',
  repository: '8800002',
  workflow: '.github/workflows/notify.yml',
  event: 'workflow_run',
  environment: 'chat-posting',
}
const WORKFLOW_REF = `made_up_owner/made_up_repo/${FACTS.workflow}@refs/heads/trunk`

/** Other values, which only an answer's body states. The step never reads them. */
const LURES = ['1111111', '2222222', '.github/workflows/elsewhere.yml', 'lure_event_zz', 'lure-env-zz']
const LURE_LINES = [
  `repository_owner_id: ${LURES[0]}`,
  `repository_id: ${LURES[1]}`,
  `workflow: ${LURES[2]}`,
  `event: ${LURES[3]}`,
  `environment: ${LURES[4]}`,
]

const FOREIGN_JSON = { made_up_code: 'not_the_door', note: 'an answer the door did not write' }
const FOREIGN_PAGE = '<html><body>a page the door did not write</body></html>'

/** The door's words about the form that a button of the payload carries. Each comes with 400. */
const FORM_WORDS = [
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

/** The door's words for a post that is not made, each with its status. */
const FINAL_WORDS = [
  [400, 'invalid_payload'],
  [400, 'no_text'],
  [400, 'content_blocked'],
  [400, 'button_text_too_long'],
  [400, 'action_id_too_long'],
  [400, 'button_value_too_long'],
  [400, 'confirm_too_long'],
  [400, 'too_many_buttons'],
  [400, 'duplicate_action_id'],
  ...FORM_WORDS.map((word) => [400, word]),
  [403, 'forbidden'],
  [404, 'no_service'],
  [404, 'channel_not_found'],
  [404, 'thread_not_found'],
  [410, 'channel_is_archived'],
]

/** Every code the `result` output can hold. */
const DOOR_WORDS = ['ok', 'not_trusted', 'rate_limited', 'try_again_later', ...FINAL_WORDS.map(([, word]) => word)]
const OWN_CODES = ['refused', 'unexpected', 'redirect', 'tls_error', 'network_error', 'timeout', 'no_token', 'bad_token', 'invalid_input']

/**
 * @param {string} code
 * @returns {boolean}
 */
function isClosedCode(code) {
  return DOOR_WORDS.includes(code) || OWN_CODES.includes(code) || /^platform_(?:429|5[0-9]{2})$/.test(code)
}

// ---------------------------------------------------------------------------
// The lines of a scenario: what the door, or the ID-token service, answers
// ---------------------------------------------------------------------------

/** @param {string} text */
const bytes = (text) => new Uint8Array(Buffer.from(text, 'utf8'))

/**
 * @param {number} status
 * @param {unknown} doc
 * @param {object} [more]
 */
const json = (status, doc, more = {}) => ({ status, body: JSON.stringify(doc), ...more })

/**
 * @param {number} status
 * @param {string} text
 * @param {object} [more]
 */
const plain = (status, text, more = {}) => ({ status, body: text, ...more })

/** A post that was made. @param {string} [id] */
const posted = (id) => json(200, id === undefined ? { ok: true } : { ok: true, id })

/**
 * A post that was not made, in one of the two forms the door answers in.
 * @param {number} status
 * @param {string} word
 * @param {'json' | 'plain'} [form]
 * @param {object} [more]
 */
const refusal = (status, word, form = 'json', more = {}) =>
  form === 'json' ? json(status, { ok: false, error: word }, more) : plain(status, word, more)

/**
 * No answer at all. `proxy_error` is what a transport answers when the
 * runner's proxy variable names a proxy that it cannot go through.
 * @param {'timeout' | 'tls_error' | 'network_error' | 'proxy_error'} code
 * @param {boolean} sent Had the request left?
 * @param {object} [more]
 */
const lost = (code, sent, more = {}) => ({ failure: code, sent, ...more })

/** @param {'json' | 'plain'} form */
const notTrusted = (form) =>
  form === 'json'
    ? json(403, { ok: false, error: 'not_trusted', detail: LURE_LINES.join('\n') })
    : plain(403, ['not_trusted', ...LURE_LINES].join('\n'))

/** @param {'json' | 'plain'} form */
const noService = (form) =>
  form === 'json' ? json(404, { ok: false, error: 'no_service', detail: LURE_LINES.join('\n') }) : plain(404, 'no_service')

// ---------------------------------------------------------------------------
// The stand-in for the runner's ID-token service
// ---------------------------------------------------------------------------

/** @param {unknown} value */
const part = (value) => Buffer.from(JSON.stringify(value), 'utf8').toString('base64url')

/**
 * A token as the service hands one out. A key whose value is undefined is left out.
 * @param {string} audience
 * @param {number} serial
 * @param {{ header?: Record<string, unknown>, claims?: Record<string, unknown> }} [more]
 * @returns {string}
 */
function tokenFor(audience, serial, more = {}) {
  const header = { alg: 'RS256', typ: 'JWT', kid: 'test-key-a1', ...more.header }
  const claims = {
    iss: ISSUER,
    aud: audience,
    iat: ISSUED_AT,
    exp: ISSUED_AT + 300,
    jti: `test-token-${serial}`,
    repository_owner_id: FACTS.owner,
    repository_id: FACTS.repository,
    workflow_ref: WORKFLOW_REF,
    event_name: FACTS.event,
    environment: FACTS.environment,
    ...more.claims,
  }
  const signature = Buffer.from(`made-up signature of test token ${serial}`, 'utf8').toString('base64url')
  return `${part(header)}.${part(claims)}.${signature}`
}

/**
 * Ids as the step draws them: distinct, and each a valid UUID.
 * @returns {(() => string) & { issued: string[] }}
 */
function uuidCounter() {
  /** @type {string[]} */
  const issued = []
  const next = () => {
    const id = `6f1e2d3c-4b5a-4678-9abc-${(issued.length + 1).toString(16).padStart(12, '0')}`
    issued.push(id)
    return id
  }
  return Object.assign(next, { issued })
}

// ---------------------------------------------------------------------------
// One run of the step
// ---------------------------------------------------------------------------

/**
 * The inputs as the runner hands them over: INPUT_<NAME>, in capitals, a
 * blank as an underscore, a hyphen kept.
 * @param {Record<string, string>} inputs
 * @returns {Record<string, string>}
 */
function inputsAsEnv(inputs) {
  /** @type {Record<string, string>} */
  const env = {}
  for (const [name, value] of Object.entries(inputs)) env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] = value
  return env
}

/** @param {string} line */
const isMask = (line) => line.startsWith('::add-mask::')

/**
 * @param {string} line
 * @returns {{ kind: string, text: string } | null}
 */
function annotation(line) {
  const match = /^::(debug|notice|warning|error)(?: [^:]*)?::(.*)$/.exec(line)
  return match ? { kind: match[1] ?? '', text: match[2] ?? '' } : null
}

/**
 * Read the outputs file as the runner does: `name<<delimiter`, the value's
 * lines, and the delimiter on a line of its own.
 * @param {string} text
 * @returns {[string, string][]}
 */
function parseOutputs(text) {
  const rows = text.split(/\r?\n/)
  /** @type {[string, string][]} */
  const entries = []
  let i = 0
  while (i < rows.length) {
    const row = rows[i] ?? ''
    if (row === '') {
      i += 1
      continue
    }
    const at = row.indexOf('<<')
    assert.ok(at > 0, 'an entry of the outputs file starts with name<<delimiter')
    const delimiter = row.slice(at + 2)
    assert.ok(delimiter.length >= 16, 'the delimiter of an output is long enough to be random')
    /** @type {string[]} */
    const value = []
    i += 1
    while (i < rows.length && rows[i] !== delimiter) {
      value.push(rows[i] ?? '')
      i += 1
    }
    assert.ok(i < rows.length, 'an entry of the outputs file ends with its delimiter')
    entries.push([row.slice(0, at), value.join('\n')])
    i += 1
  }
  return entries
}

/**
 * The pieces of an address input that are secret: what stands in its path
 * and is long.
 * @param {string} value
 * @returns {string[]}
 */
function secretPieces(value) {
  const rest = value.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '')
  return rest.split(/[/?#]/).filter((piece) => piece.length >= 40)
}

/**
 * @param {string} value An address.
 * @returns {string} Its host, without a port and without the brackets of an IPv6 literal.
 */
function hostOf(value) {
  const match = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:]*)/i.exec(value)
  return (match?.[1] ?? '').replace(/^\[|\]$/g, '')
}

/**
 * @typedef {object} Options
 * @property {Record<string, string>} [inputs]
 * @property {Record<string, string | undefined>} [env]
 * @property {object[] | ((request: object, n: number) => object)} [door] What each POST is answered, in order.
 * @property {unknown[] | ((request: object, n: number) => unknown)} [tokens] What each GET is answered; a token for the audience asked when not given.
 * @property {{ header?: Record<string, unknown>, claims?: Record<string, unknown> }} [token] What every token of the stand-in states beside its defaults.
 * @property {number | (() => number)} [random]
 * @property {(() => string) | null} [uuid] Null: the step draws its own ids.
 * @property {boolean} [defaults] The step uses its own clock, waits and dice.
 * @property {number} [oversleep] How many milliseconds longer every wait takes than was asked.
 * @property {Record<string, number>} [slow] How long the step is kept by a variable of its environment, by name: the clock moves by as many milliseconds the first time the step reads it.
 * @property {number} [full] How many outputs the runner's file takes before it cannot be written: every write after them throws.
 * @property {string} [fullError] What such a write ends with: one of WRITE_ERRORS by its code (`EACCES` when not given), or `none` for an error that carries no code.
 * @property {string[]} [private] What may stand nowhere in what the step writes.
 * @property {string[]} [secrets] What may stand only in a mask.
 */

/** What the file system says of a write that failed, by the code of its error. */
const WRITE_ERRORS = /** @type {Record<string, string>} */ ({
  EACCES: 'permission denied',
  ENOSPC: 'no space left on device',
  EROFS: 'read-only file system',
  EISDIR: 'illegal operation on a directory',
})

/**
 * The error a write ends with when the outputs file cannot be written. Its
 * words are the file system's, and they name the file: none of them is the step's to print.
 * @param {string} file
 * @param {string} [code] One of WRITE_ERRORS, or `none` for an error that carries no code.
 * @returns {Error}
 */
const writeError = (file, code = 'EACCES') =>
  code === 'none'
    ? new Error(`a write that ended with no code, open '${file}' (${WRITE_ERROR_MARK})`)
    : Object.assign(new Error(`${code}: ${WRITE_ERRORS[code]}, open '${file}' (${WRITE_ERROR_MARK})`), { code })

/**
 * Run the step once and hold it to what every run keeps.
 * @param {Options} options
 */
async function play(options = {}) {
  const clock = { t: START }
  /** @type {string[]} */
  const written = []
  /** @type {{ file: string, text: string }[]} */
  const appended = []
  /** @type {any[]} */
  const requests = []
  /** @type {number[]} */
  const sleeps = []
  /** @type {{ token: string, linesBefore: number, request: number }[]} */
  const arrivals = []
  /** How many outputs were in the file each time the step said that one was. @type {number[]} */
  const noted = []

  /** @type {Record<string, string | undefined>} */
  const env = { GITHUB_OUTPUT: OUTPUT_FILE, GITHUB_ACTION_REF: FULL_SHA, ...inputsAsEnv(options.inputs ?? {}), ...(options.env ?? {}) }
  for (const name of Object.keys(env)) if (env[name] === undefined) delete env[name]

  // A variable that keeps the step: the clock moves while the step reads it, once.
  const unread = new Set(Object.keys(options.slow ?? {}))
  for (const [name, ms] of Object.entries(options.slow ?? {})) {
    const value = env[name]
    Object.defineProperty(env, name, {
      configurable: true,
      enumerable: true,
      get: () => {
        if (unread.delete(name)) clock.t += ms
        return value
      },
    })
  }

  const lineCount = () => written.join('').split(/\r?\n/).length - 1
  let posts = 0
  let asks = 0

  /**
   * @param {any} script
   * @param {number} n
   * @param {object} request
   * @param {string} what
   */
  const next = (script, n, request, what) => {
    const step = typeof script === 'function' ? script(request, n) : script[n]
    if (step === undefined) throw new Error(`the scenario has no answer for ${what} number ${n + 1}: the step made a request it should not make`)
    return step
  }

  /** @param {any} request */
  const transport = async (request) => {
    const seen = {
      method: request.method,
      target: { ...request.target },
      names: Object.keys(request.headers),
      headers: Object.fromEntries(Object.entries(request.headers).map(([name, value]) => [name.toLowerCase(), value])),
      body: request.body === null ? null : Buffer.from(request.body),
      deadlineMs: request.deadlineMs,
      maxBytes: request.maxBytes,
      env: request.env,
      at: clock.t - START,
      audience: '',
    }
    requests.push(seen)

    /** @type {any} */
    let step
    if (request.method === 'GET') {
      const audience = new URL(`https://unused.test${request.target.path}`).searchParams.get('audience') ?? ''
      seen.audience = audience
      asks += 1
      step = options.tokens === undefined ? 'grant' : next(options.tokens, asks - 1, request, 'GET')
      if (step === 'grant') step = { grant: {} }
      if (step.grant !== undefined) {
        const more = typeof step.grant === 'function' ? step.grant(audience) : step.grant
        const stated = {
          header: { ...options.token?.header, ...more.header },
          claims: { ...options.token?.claims, ...more.claims },
        }
        step = { value: tokenFor(audience, step.serial ?? asks, stated), took: step.took }
      }
      if (Object.hasOwn(step, 'value')) step = { status: 200, body: JSON.stringify({ value: step.value }), took: step.took, issued: step.value }
    } else {
      posts += 1
      step = next(options.door ?? [], posts - 1, request, 'POST')
    }

    // An exchange that would outlast its deadline is cut there, as a transport cuts it.
    const took = step.took === 'deadline' ? request.deadlineMs : (step.took ?? 0)
    if (took > 0 && took >= request.deadlineMs) {
      clock.t += Math.max(0, request.deadlineMs)
      return { kind: 'failure', code: 'timeout', sent: true }
    }
    clock.t += took
    if (step.failure !== undefined) return { kind: 'failure', code: step.failure, sent: step.sent === true }
    if (typeof step.issued === 'string') arrivals.push({ token: step.issued, linesBefore: lineCount(), request: requests.length - 1 })
    return {
      kind: 'answer',
      status: step.status,
      retryAfter: step.retryAfter,
      body: step.body instanceof Uint8Array ? step.body : bytes(step.body ?? ''),
      truncated: step.truncated === true,
    }
  }

  const ids = options.uuid === null ? null : (options.uuid ?? uuidCounter())
  /** @type {any} */
  const deps = {
    env,
    write: (/** @type {string} */ text) => {
      assert.equal(typeof text, 'string')
      written.push(text)
    },
    transport,
    appendFile: (/** @type {string} */ file, /** @type {string} */ text) => {
      if (options.full !== undefined && appended.length >= options.full) throw writeError(file, options.fullError)
      appended.push({ file, text })
    },
    onOutput: () => {
      noted.push(appended.length)
    },
  }
  if (options.defaults !== true) {
    const { random } = options
    deps.now = () => clock.t
    deps.sleep = async (/** @type {number} */ ms) => {
      sleeps.push(ms)
      clock.t += ms + (options.oversleep ?? 0)
    }
    deps.random = typeof random === 'function' ? random : () => random ?? 0.5
  }
  if (ids !== null) deps.uuid = ids

  const ended = await run(deps)
  assert.deepEqual([...unread], [], 'the step never read a variable that the scenario made slow: there the clock of the scenario did not move')

  const lines = written.join('').split(/\r?\n/)
  assert.equal(lines.pop(), '', 'everything the step writes ends with a line break')
  const outputText = appended.map((entry) => entry.text).join('')
  const outputs = parseOutputs(outputText)
  const annotations = lines.map(annotation).filter((found) => found !== null)
  const s = {
    options,
    env,
    exitCode: ended.exitCode,
    result: ended.result,
    lines,
    /** Every line that is no mask: what a reader of the log sees. */
    said: lines.filter((line) => !isMask(line)),
    masks: lines.filter(isMask).map((line) => line.slice('::add-mask::'.length)),
    annotations,
    warnings: annotations.filter((found) => found.kind === 'warning').map((found) => found.text),
    errors: annotations.filter((found) => found.kind === 'error').map((found) => found.text),
    appended,
    noted,
    outputText,
    outputs,
    /** @type {Record<string, string>} */
    out: Object.fromEntries(outputs),
    requests,
    posts: requests.filter((request) => request.method === 'POST'),
    gets: requests.filter((request) => request.method === 'GET'),
    sleeps,
    arrivals,
    tokens: arrivals.map((arrival) => arrival.token),
    elapsed: clock.t - START,
    ids,
    /** The key the posts went out under. @type {string | undefined} */
    key: requests.find((request) => request.method === 'POST')?.headers['idempotency-key'],
  }
  inspect(s)
  return s
}

/**
 * What every run of the step keeps, whatever happened in it.
 * @param {Awaited<ReturnType<typeof play>> extends infer S ? S : never} s
 */
function inspect(s) {
  const { env, lines } = s
  const address = { webhook: (env['INPUT_WEBHOOK'] ?? '').trim(), sender: (env['INPUT_SENDER'] ?? '').trim() }
  const addresses = [address.webhook, address.sender].filter((value) => value.length >= 8)
  const pieces = addresses.flatMap(secretPieces)
  const requestToken = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'] ?? ''
  const tokenUrl = env['ACTIONS_ID_TOKEN_REQUEST_URL'] ?? ''
  const identityTokens = s.tokens.filter((token) => token.length >= 8)

  // --- What the runner would read as a command is one of the step's own.
  for (const line of lines) {
    assert.ok(!line.includes('##['), 'no line holds what the runner reads as a command anywhere in a line')
    if (/^\s*::/.test(line)) {
      assert.match(line, /^::(?:add-mask::|debug::|(?:notice|warning|error)(?: [^:]*)?::)/, 'a line that starts a command is one of the step\'s own')
    }
  }

  // --- A mask is registered for a secret of the step, and for nothing else.
  const maskable = [env['INPUT_WEBHOOK'] ?? '', env['INPUT_SENDER'] ?? '', requestToken, ...identityTokens]
  for (const mask of s.masks) {
    assert.ok(mask.length >= 8 && maskable.some((value) => value.includes(mask)), 'a mask is registered for something that is no secret of the step')
  }

  // --- The masks come first: the address, its secret segment, the runner's request token.
  const firstOther = lines.findIndex((line) => !isMask(line))
  const head = firstOther === -1 ? lines : lines.slice(0, firstOther)
  const maskedFirst = [...addresses.filter((value) => secretPieces(value).length > 0), ...pieces]
  if (requestToken.length >= 8) maskedFirst.push(requestToken)
  for (const secret of maskedFirst) {
    assert.ok(head.includes(`::add-mask::${secret}`), 'every secret the step starts with is masked before any other line is written')
  }

  // --- An identity token is masked the moment it arrives.
  for (const arrival of s.arrivals) {
    if (arrival.token.length < 8) continue
    assert.ok(
      lines.slice(0, arrival.linesBefore + 1).includes(`::add-mask::${arrival.token}`),
      'the first line written after an identity token arrived is its mask',
    )
  }

  // --- The secret parts stand in masks only; the message stands nowhere.
  const hosts = [...addresses.map(hostOf), hostOf(tokenUrl)].filter((host) => host.length >= 4)
  const guarded = [...addresses, ...pieces, ...hosts, ...hosts.map((host) => host.toLowerCase()), ...identityTokens, ...(s.options.secrets ?? [])]
  if (requestToken.length >= 8) guarded.push(requestToken)
  const banned = [...(s.options.private ?? [])]
  const message = (env['INPUT_MESSAGE'] ?? '').trim()
  if (message.length >= 12) banned.push(message)
  // Of a write that failed, nothing is printed: neither the words of its error nor the file it names.
  if (s.options.full !== undefined) banned.push(WRITE_ERROR_MARK, OUTPUT_FILE)
  for (const line of lines) {
    if (!isMask(line)) for (const value of guarded) assert.ok(!line.includes(value), 'a secret part stands in a line that is no mask')
    for (const value of banned) assert.ok(!line.includes(value), 'the log holds what it never holds: the message, or text that is not the step\'s own')
  }
  for (const value of [...guarded, ...banned]) {
    assert.ok(!s.outputText.includes(value), 'the outputs hold a secret part, the message, or text that is not the step\'s own')
  }

  // --- The outputs: the five of the action, each once, in the file the runner named.
  for (const entry of s.appended) assert.equal(entry.file, OUTPUT_FILE)
  if ((env['GITHUB_OUTPUT'] ?? '') === '') {
    // A runner that names no file gets no output: there is nowhere to write one.
    assert.deepEqual(s.appended, [], 'nothing is written when the runner names no file for the outputs')
  } else if (s.options.full === undefined) {
    assert.deepEqual(s.outputs.map(([name]) => name).sort(), ['attempts', 'message-id', 'ok', 'result', 'status'])
    assert.equal(s.out['ok'], s.result.ok ? 'true' : 'false')
    assert.equal(s.out['status'], s.result.status === null ? '' : String(s.result.status))
    assert.equal(s.out['attempts'], String(s.result.attempts))
    assert.equal(s.out['result'], s.result.code)
    assert.equal(s.out['message-id'], s.result.messageId)
    assert.match(s.out['attempts'] ?? '', /^[0-9]+$/)
    assert.match(s.out['status'] ?? '', /^(?:[0-9]{3})?$/)
    assert.match(s.out['message-id'] ?? '', /^(?:MSG-[0-9]+)?$/)
  } else {
    // A file that cannot be written holds what it took before: some of the five, each once, and each as the step ended.
    /** @type {Record<string, string>} */
    const ended = {
      ok: s.result.ok ? 'true' : 'false',
      status: s.result.status === null ? '' : String(s.result.status),
      attempts: String(s.result.attempts),
      result: s.result.code,
      'message-id': s.result.messageId,
    }
    assert.equal(s.outputs.length, Math.min(s.options.full, 5), 'the file holds as many outputs as it took')
    assert.equal(new Set(s.outputs.map(([name]) => name)).size, s.outputs.length, 'no output is written twice')
    for (const [name, value] of s.outputs) {
      assert.ok(Object.hasOwn(ended, name), 'an output is one of the five of the action')
      assert.equal(value, ended[name])
    }
  }
  // --- The step says so each time an output is in the file, and at no other time.
  assert.deepEqual(
    s.noted,
    s.appended.map((_, index) => index + 1),
    'the step tells its caller of every output that reached the file, as it reaches it, and of no other',
  )
  assert.ok(isClosedCode(s.result.code), `the result is a closed code, not ${s.result.code}`)
  assert.equal(s.result.ok, s.result.code === 'ok')
  if (!s.result.ok) assert.equal(s.result.messageId, '')

  // --- How the step ends: an error and exit code 1, or, when the workflow asked, a warning and 0.
  const lenient = ['false', 'False', 'FALSE'].includes((env['INPUT_FAIL-ON-ERROR'] ?? '').trim())
  assert.equal(s.exitCode, s.result.ok || lenient ? 0 : 1)
  if (s.result.ok || lenient) assert.deepEqual(s.errors, [])
  if (!s.result.ok) {
    const verdicts = (lenient ? s.warnings : s.errors).filter((text) => text.includes(s.result.code))
    assert.ok(verdicts.length >= 1, 'a post that was not made is reported with its code')
    const id = /\/((?:WH|SN)-[0-9]{4,9})(?:\/[0-9a-f]{64})?$/.exec(address.webhook !== '' ? address.webhook : address.sender)?.[1]
    if (id !== undefined && s.result.code !== 'invalid_input') {
      assert.ok(verdicts.some((text) => text.includes(id)), 'a failure names the webhook or the sender by its id')
    }
  }

  // --- The requests.
  for (const ms of s.sleeps) assert.ok(Number.isFinite(ms) && ms >= 0, 'a wait is a time')
  if (s.requests.length === 0) return
  const keyless = address.webhook === '' && /\/api\/senders\/SN-[0-9]{4,9}$/.test(address.sender)
  const doorHost = hostOf(address.webhook !== '' ? address.webhook : address.sender).toLowerCase()
  // The audience names the install by the first label of the host, and the sender by the id of the path.
  const gatewayId = doorHost.split('.')[0] ?? ''
  const senderId = /SN-[0-9]{4,9}$/.exec(address.sender)?.[0] ?? ''
  const budgetMs = Number((env['INPUT_TIMEOUT'] ?? '').trim() || '60') * SECOND
  if (!keyless) assert.equal(s.gets.length, 0, 'only a keyless post asks for a token')

  /** @type {Buffer | null} */
  let firstBody = null
  for (const [index, request] of s.requests.entries()) {
    const left = budgetMs - request.at
    assert.equal(new Set(request.names.map((/** @type {string} */ name) => name.toLowerCase())).size, request.names.length, 'no header is stated twice')
    for (const value of Object.values(request.headers)) assert.match(String(value), /^[\x20-\x7e]*$/, 'a header value is one line of plain characters')
    assert.equal(request.headers['user-agent'], USER_AGENT, 'every request goes out under the one name')

    if (request.method === 'GET') {
      assert.equal(request.body, null)
      assert.equal(request.target.hostname, hostOf(tokenUrl).toLowerCase(), 'a token is asked of the runner\'s service and nowhere else')
      assert.equal(request.headers['authorization'], `Bearer ${requestToken}`)
      assert.ok(request.deadlineMs > 0 && request.deadlineMs <= Math.min(10 * SECOND, left), 'asking for a token takes 10 s at most, and never more than is left')
      assert.ok((request.maxBytes ?? 4096) > 8192, 'a token of full length can be read')
      assert.match(request.audience, new RegExp(`^open-messaging:${gatewayId}:${senderId}:[0-9a-f]{64}$`))
      continue
    }

    assert.equal(request.method, 'POST')
    assert.equal(request.target.hostname, doorHost, 'a post goes to the host of the address and nowhere else')
    assert.deepEqual(
      Object.keys(request.headers).sort(),
      keyless ? ['accept', 'authorization', 'content-type', 'idempotency-key', 'user-agent'] : ['accept', 'content-type', 'idempotency-key', 'user-agent'],
    )
    assert.equal(request.headers['content-type'], 'application/json')
    assert.equal(request.headers['accept'], 'application/json')
    assert.equal(request.headers['idempotency-key'], s.key, 'every repeat carries the key of the first attempt')
    assert.match(request.headers['idempotency-key'], /^[\x21-\x7e][\x20-\x7e]{0,126}[\x21-\x7e]$/, 'the key is one the door reads as a key')
    assert.ok((request.maxBytes ?? 4096) <= 4096, 'at most 4 KB of the door\'s answer are read')
    if (requestToken !== '') {
      for (const value of Object.values(request.headers)) assert.ok(!String(value).includes(requestToken), 'the request token goes to the runner\'s service only')
      assert.ok(!request.body.includes(requestToken))
    }

    // The body: UTF-8 JSON, one object, no raw ampersand, inside the size, the same on every attempt.
    assert.ok(request.body.length <= 16_384)
    assert.equal(request.body[0], 0x7b)
    assert.ok(!request.body.includes(0x26))
    const doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(request.body))
    assert.ok(doc !== null && typeof doc === 'object' && !Array.isArray(doc))
    if (firstBody === null) firstBody = request.body
    assert.ok(firstBody.equals(request.body), 'every repeat sends the bytes of the first attempt')

    // The deadline: the smaller of 15 s and what is left of the step.
    const before = s.requests[index - 1]
    const began = keyless && before?.method === 'GET' ? before.at : request.at
    const most = Math.min(15 * SECOND, left)
    assert.ok(
      request.deadlineMs > 0 && request.deadlineMs <= most && request.deadlineMs >= most - (request.at - began),
      `the deadline of an attempt is the smaller of 15 s and what is left: ${request.deadlineMs} ms with ${left} ms left`,
    )

    if (keyless) {
      // One token per attempt: the one that just arrived, asked for these bytes.
      const arrival = s.arrivals.find((found) => found.request === index - 1)
      assert.ok(arrival !== undefined, 'a keyless post follows the token it was asked for')
      assert.equal(request.headers['authorization'], `Bearer ${arrival.token}`)
      const digest = createHash('sha256').update(request.body).digest('hex')
      assert.equal(before.audience, `open-messaging:${gatewayId}:${senderId}:${digest}`)
    }
  }
  assert.equal(new Set(s.gets.map((request) => request.audience)).size <= 1, true, 'every token of a step is asked for the same bytes')

  // --- One time budget: every attempt and every wait. A wait that overslept is not the step's doing.
  const overslept = (s.options.oversleep ?? 0) * s.sleeps.length
  assert.ok(s.elapsed <= budgetMs + overslept, `the step took ${s.elapsed} ms of its ${budgetMs} ms`)
}

// ---------------------------------------------------------------------------
// Small assertions
// ---------------------------------------------------------------------------

/**
 * @param {Awaited<ReturnType<typeof play>>} s
 * @param {{ attempts?: number, id?: string }} [expected]
 */
function assertPosted(s, { attempts = 1, id = '' } = {}) {
  assert.deepEqual(s.out, { ok: 'true', status: '200', attempts: String(attempts), result: 'ok', 'message-id': id })
  assert.deepEqual(s.result, { ok: true, code: 'ok', status: 200, attempts, messageId: id })
  assert.equal(s.exitCode, 0)
}

/**
 * @param {Awaited<ReturnType<typeof play>>} s
 * @param {{ code: string, status?: number | null, attempts?: number }} expected
 */
function assertFailed(s, { code, status = null, attempts }) {
  assert.equal(s.out['result'], code)
  assert.equal(s.out['ok'], 'false')
  assert.equal(s.out['status'], status === null ? '' : String(status))
  if (attempts !== undefined) assert.equal(s.out['attempts'], String(attempts))
  assert.equal(s.out['message-id'], '')
}

/**
 * @param {number} value
 * @param {number} low
 * @param {number} high
 * @param {string} what
 */
function within(value, low, high, what) {
  assert.ok(typeof value === 'number' && value >= low && value <= high, `${what}: ${value} ms is not between ${low} and ${high} ms`)
}

/**
 * "About" a time: the backoff has jitter.
 * @param {number | undefined} value
 * @param {number} nominal
 * @param {string} what
 */
function about(value, nominal, what) {
  within(value ?? Number.NaN, nominal * 0.5, nominal * 1.5, what)
}

/** @param {Awaited<ReturnType<typeof play>>} s */
function assertBackoff(s) {
  const names = ['the first backoff', 'the second backoff', 'the third backoff']
  const nominal = [2 * SECOND, 4 * SECOND, 8 * SECOND]
  for (const [index, wait] of s.sleeps.slice(0, 3).entries()) about(wait, nominal[index] ?? 0, names[index] ?? '')
  for (let index = 1; index < Math.min(3, s.sleeps.length); index += 1) {
    assert.ok((s.sleeps[index] ?? 0) > (s.sleeps[index - 1] ?? 0), 'each backoff is longer than the one before')
  }
}

/** @param {Awaited<ReturnType<typeof play>>} s */
const bodyOf = (s) => JSON.parse(s.posts[0].body.toString('utf8'))

/** @param {string} text */
const digits = (text) => text.replace(/[0-9]+/g, '#')

// ---------------------------------------------------------------------------
// What the step says, word for word
// ---------------------------------------------------------------------------

/**
 * The closing line of a step whose post was not made.
 * @param {string} who The webhook or the sender by its id, or the name of the product.
 * @param {string} code
 * @param {string} sentence
 * @returns {string}
 */
const notPosted = (who, code, sentence) => `${who}: not posted (${code}): ${sentence}`

/**
 * The closing line of a step that cannot tell: a request of it left the
 * runner, and nothing tells what became of it.
 * @param {string} who
 * @param {string} code
 * @param {string} sentence
 * @returns {string}
 */
const notKnown = (who, code, sentence) =>
  `${who}: not known to be posted (${code}): ${sentence}. A request of this step left the runner and nothing tells what became of it: look in the channel before the job is run again`

/** The sentence of a result code, for the codes the scenarios below end with. */
const SAYS = {
  network_error: 'the request could not be delivered',
  /** In place of the sentence of `network_error`, when the last attempt had left the runner. */
  lost: 'the connection was lost before an answer came',
  timeout: 'no answer came in time',
  /** In place of the sentence of `timeout`, when the step's own work took the time. */
  outOfTime: 'the time of the step ran out before anything was sent',
  tls_error: "the server's certificate was not accepted",
  platform: 'the platform in front of the door answered with an error of its own',
  platform_429: 'something in front of the door answered that it is asked too often, and the wait did not fit in the time this step has left',
  unexpected: 'the answer is not one the door gives: the address may lead somewhere else',
  refused: 'the gateway refused the request before it reached a webhook or a sender: the address, the method or the size is not what it takes',
  redirect: 'the address answered with a redirect, which is never followed',
  no_text: 'the payload holds nothing to show',
  channel_is_archived: 'the channel is archived',
  not_trusted: 'no trust rule of the sender matches this run',
  try_again_later: 'the install was away (an update, most likely) and did not come back within the repeats and the time this step has',
  webhookOverRate: 'the webhook is over its rate, and the wait it asked for did not fit in the time this step has left',
  /** `404 no_service` has a sentence for each kind of address: a webhook, a sender with a credential, and a keyless sender. */
  noWebhook: "no webhook answers at this address: it was deleted, its address was replaced, the secret is wrong, its channel is gone, or the install's gateway is wired to no backend. Running the job again will not help",
  noSender: "no sender answers at this address: it was deleted, its address was replaced, the secret is wrong, or the install's gateway is wired to no backend. Running the job again will not help",
  notAccepted: "the sender did not accept the identity token: the sender id is wrong, or the sender has no trust rule yet, or the host of the address is not the install's gateway, or the install does not hold the key GitHub signed with, or the body was changed on the way",
  /** Keyless: the sentence of `no_token` itself, where the step ends on that code and has no more to say of it. */
  no_token: 'the run has no identity token to prove the sender with',
  /** Keyless: the repeats ran out, and the runner's service gave no token. */
  noTokenGiven: "the runner's ID-token service gave no token",
  /** Keyless: the certificate of the runner's service does not hold. */
  noCertificate: "the runner's ID-token service showed no certificate that holds, so no token was asked of it",
  /** The runner's proxy variable names a proxy that cannot be gone through. */
  noRoute: "the runner's proxy variable is set and names no http or https proxy: the action does not go through it and does not go past it, so the post was not sent",
  /** The nine words about the form that a button carries. */
  buttonForm: 'the form that a button of the payload carries breaks a rule of the door, which the result code names',
  /** In place of the sentence of `refused` or `unexpected`, when the door refused the post with a word this version does not know. */
  unknownWord: 'the request was refused with an answer that this version of the action does not know: a newer version may name the reason',
}

/** The warnings of the step that the scenarios below hold to their words. */
const WARNS = {
  outputs: 'the outputs of the step could not be written: a later step that reads them finds them empty or in part',
  pinning: 'this action is referenced by a branch or a moving tag: pin it by the full SHA of a released commit, or by a released version',
  label: "a value inserted into a button's label was shortened, so that the label keeps to 75 characters",
  values: 'the payload was over the size the door takes: the values it inserts were shortened',
}

/** @param {Awaited<ReturnType<typeof play>>} s */
const methodsOf = (s) => s.requests.map((/** @type {any} */ request) => request.method)

// ---------------------------------------------------------------------------
// The scenarios
// ---------------------------------------------------------------------------

describe('the made-up values of this file', () => {
  it('have the shape of the real ones', () => {
    assert.match(WEBHOOK_SECRET, /^[0-9a-f]{64}$/)
    assert.match(SENDER_CREDENTIAL, /^[0-9a-f]{64}$/)
    assert.notEqual(WEBHOOK_SECRET, SENDER_CREDENTIAL)
    assert.match(FULL_SHA, /^[0-9a-f]{40}$/)
    assert.match(LONG_SHA, /^[0-9a-f]{64}$/)
    const ids = uuidCounter()
    const drawn = [ids(), ids(), ids()]
    assert.equal(new Set(drawn).size, 3)
    for (const id of drawn) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  })
})

describe('a webhook post that succeeds', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE }

  it('makes one request: a POST to the address', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    assert.equal(s.requests.length, 1)
    const [post] = s.posts
    assert.equal(post.method, 'POST')
    assert.equal(post.target.protocol, 'https:')
    assert.equal(post.target.hostname, HOST)
    assert.equal(post.target.port, 443)
    assert.equal(post.target.hostHeader, HOST)
    assert.equal(post.target.path, `/api/hooks/WH-0007/${WEBHOOK_SECRET}`)
    assert.equal(post.target.local, false)
  })

  it('sends content-type, accept, user-agent and idempotency-key, and no other header', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    const { headers } = s.posts[0]
    assert.deepEqual(Object.keys(headers).sort(), ['accept', 'content-type', 'idempotency-key', 'user-agent'])
    assert.equal(headers['content-type'], 'application/json')
    assert.equal(headers['accept'], 'application/json')
    assert.equal(headers['user-agent'], USER_AGENT)
    assert.match(headers['user-agent'], /^[!-~]+$/)
    assert.ok(headers['idempotency-key'].length > 0)
  })

  it('sends the message as the text of one JSON object, in UTF-8', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    const sent = s.posts[0].body
    assert.ok(Buffer.isBuffer(sent))
    assert.equal(sent[0], 0x7b)
    assert.deepEqual(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(sent)), { text: MESSAGE })
  })

  it('reports ok, the status, one attempt, the result and the id of the message', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    assert.deepEqual(s.out, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
    assert.deepEqual(s.result, { ok: true, code: 'ok', status: 200, attempts: 1, messageId: 'MSG-000312' })
  })

  it('ends with exit code 0, with no warning, no error and no wait', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    assert.equal(s.exitCode, 0)
    assert.deepEqual(s.warnings, [])
    assert.deepEqual(s.errors, [])
    assert.deepEqual(s.sleeps, [])
  })

  it('writes the masks of the address and of its secret first, and no later line holds either', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    const firstOther = s.lines.findIndex((line) => !isMask(line))
    assert.ok(firstOther >= 2, 'the log says something after the masks')
    const head = s.lines.slice(0, firstOther)
    assert.ok(head.includes(`::add-mask::${WEBHOOK}`))
    assert.ok(head.includes(`::add-mask::${WEBHOOK_SECRET}`))
    for (const line of s.lines.slice(firstOther)) {
      assert.ok(!line.includes(WEBHOOK_SECRET))
      assert.ok(!line.includes(WEBHOOK))
      assert.ok(!line.includes(HOST))
    }
  })

  it('writes the outputs to the file the runner named, each under a delimiter of its own', async () => {
    const s = await play({ inputs, door: [posted('MSG-000312')] })
    assert.equal(s.appended.length, 5)
    for (const entry of s.appended) assert.equal(entry.file, OUTPUT_FILE)
    const delimiters = s.outputText.split(/\r?\n/).filter((row) => row.includes('<<')).map((row) => row.slice(row.indexOf('<<') + 2))
    assert.equal(new Set(delimiters).size, 5)
  })

  it('takes a plain ok for a post that was made, and reports no id', async () => {
    const s = await play({ inputs, door: [plain(200, 'ok')] })
    assertPosted(s, { id: '' })
    assert.deepEqual(s.warnings, [])
  })

  it('takes {"ok":true} with no id for a post that was made, and reports no id', async () => {
    const s = await play({ inputs, door: [posted()] })
    assertPosted(s, { id: '' })
    assert.deepEqual(s.warnings, [])
  })

  it('writes an ampersand of the message as a JSON escape, never raw', async () => {
    const message = 'Build & test of R&D finished'
    const s = await play({ inputs: { webhook: WEBHOOK, message }, door: [posted('MSG-000312')] })
    const sent = s.posts[0].body
    const escape = '\\' + 'u0026'
    assert.equal(sent.includes(0x26), false)
    assert.ok(sent.toString('utf8').includes(`Build ${escape} test of R${escape}D finished`))
    assert.deepEqual(JSON.parse(sent.toString('utf8')), { text: message })
  })

  it('reads the address with blanks and a line break around it', async () => {
    const s = await play({ inputs: { webhook: `  ${WEBHOOK}\n`, message: MESSAGE }, door: [posted('MSG-000312')] })
    assertPosted(s, { id: 'MSG-000312' })
    assert.equal(s.posts[0].target.path, `/api/hooks/WH-0007/${WEBHOOK_SECRET}`)
    assert.ok(s.masks.includes(WEBHOOK))
    assert.ok(s.masks.includes(WEBHOOK_SECRET))
  })

  it('posts to the port the address names', async () => {
    const webhook = `https://${HOST}:8443/api/hooks/WH-0007/${WEBHOOK_SECRET}`
    const s = await play({ inputs: { webhook, message: MESSAGE }, door: [posted('MSG-000312')] })
    assertPosted(s, { id: 'MSG-000312' })
    assert.equal(s.posts[0].target.hostname, HOST)
    assert.equal(s.posts[0].target.port, 8443)
    assert.equal(s.posts[0].target.hostHeader, `${HOST}:8443`)
  })

  it('prints nothing of an address whose host is written in capitals', async () => {
    const webhook = `https://CHAT.Example.TEST/api/hooks/WH-0007/${WEBHOOK_SECRET}`
    const s = await play({ inputs: { webhook, message: MESSAGE }, door: [refusal(404, 'no_service')] })
    assertFailed(s, { code: 'no_service', status: 404, attempts: 1 })
    assert.equal(s.posts[0].target.hostname, HOST)
  })

  it('hands the environment to the transport, where the proxy variables are read', async () => {
    const proxy = 'http://proxy.internal.test:3128'
    const s = await play({ inputs, env: { https_proxy: proxy, no_proxy: 'made-up.test' }, door: [posted('MSG-000312')] })
    assert.equal(s.posts[0].env['https_proxy'], proxy)
    assert.equal(s.posts[0].env['no_proxy'], 'made-up.test')
  })

  it('masks the request token of the runner on a webhook run too, and asks for no token', async () => {
    const s = await play({ inputs, env: KEYLESS_ENV, door: [posted('MSG-000312')] })
    assertPosted(s, { id: 'MSG-000312' })
    assert.deepEqual(s.requests.map((request) => request.method), ['POST'])
    assert.ok(s.masks.includes(REQUEST_TOKEN))
    assert.equal(s.posts[0].headers['authorization'], undefined)
  })

  it('runs on its own clock, waits and dice when none are handed in', async () => {
    const s = await play({ inputs, defaults: true, uuid: null, door: [posted('MSG-000312')] })
    assert.deepEqual(s.out, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
    assert.equal(s.posts[0].deadlineMs, 15 * SECOND)
  })

  it('posts a payload as the object it holds', async () => {
    const payload = JSON.stringify({ text: 'Run 4471', attachments: [{ color: '#2eb886', title: 'All checks passed', text: 'in 12 minutes' }] })
    const s = await play({ inputs: { webhook: WEBHOOK, payload }, private: ['All checks passed'], door: [posted('MSG-000312')] })
    assertPosted(s, { id: 'MSG-000312' })
    assert.deepEqual(bodyOf(s), JSON.parse(payload))
  })
})

describe('a sender with its credential', () => {
  const inputs = { sender: SENDER, channel: CHANNEL, message: MESSAGE }

  it('posts to the sender\'s address, with the channel in the body', async () => {
    const s = await play({ inputs, door: [posted('MSG-000313')] })
    assertPosted(s, { id: 'MSG-000313' })
    assert.equal(s.requests.length, 1)
    assert.equal(s.posts[0].target.hostname, HOST)
    assert.equal(s.posts[0].target.path, `/api/senders/SN-0001/${SENDER_CREDENTIAL}`)
    assert.deepEqual(bodyOf(s), { text: MESSAGE, channel: CHANNEL })
  })

  it('names the channel by its id as well', async () => {
    const s = await play({ inputs: { ...inputs, channel: 'CH-000012' }, door: [posted('MSG-000313')] })
    assert.deepEqual(bodyOf(s), { text: MESSAGE, channel: 'CH-000012' })
  })

  it('sends the four headers of a post and no authorization', async () => {
    const s = await play({ inputs, door: [posted('MSG-000313')] })
    assert.deepEqual(Object.keys(s.posts[0].headers).sort(), ['accept', 'content-type', 'idempotency-key', 'user-agent'])
  })

  it('masks the address and the credential first', async () => {
    const s = await play({ inputs, door: [posted('MSG-000313')] })
    const head = s.lines.slice(0, s.lines.findIndex((line) => !isMask(line)))
    assert.ok(head.includes(`::add-mask::${SENDER}`))
    assert.ok(head.includes(`::add-mask::${SENDER_CREDENTIAL}`))
  })

  it('puts the thread into the body beside the channel', async () => {
    const s = await play({ inputs: { ...inputs, thread: 'MSG-000130' }, door: [posted('MSG-000125')] })
    assertPosted(s, { id: 'MSG-000125' })
    assert.deepEqual(bodyOf(s), { text: MESSAGE, channel: CHANNEL, thread_ts: 'MSG-000130' })
  })

  it('takes the channel from the input, not from the payload', async () => {
    const payload = JSON.stringify({ text: 'Run 4471 is green', channel: '#lure-room-zz', thread_ts: 'MSG-999999' })
    const s = await play({ inputs: { sender: SENDER, channel: CHANNEL, payload }, private: ['lure-room-zz', 'MSG-999999'], door: [posted('MSG-000126')] })
    assertPosted(s, { id: 'MSG-000126' })
    assert.deepEqual(bodyOf(s), { text: 'Run 4471 is green', channel: CHANNEL })
  })
})

describe('an answer that ends the step at once', () => {
  const inputs = { sender: SENDER, channel: CHANNEL, message: MESSAGE, retries: '5', timeout: '180' }

  for (const [status, word] of FINAL_WORDS) {
    for (const form of /** @type {const} */ (['json', 'plain'])) {
      it(`${status} ${word}, ${form === 'json' ? 'as JSON' : 'as a plain word'}: one attempt, and the word is the result`, async () => {
        const s = await play({ inputs, door: [refusal(status, word, form)] })
        assertFailed(s, { code: word, status, attempts: 1 })
        assert.equal(s.posts.length, 1)
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.equal(s.errors.length, 1)
        assert.ok(s.errors[0]?.includes('SN-0001') && s.errors[0]?.includes(word))
      })
    }
  }

  it('404 no_service at a webhook: one attempt', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '5', timeout: '180' }, door: [refusal(404, 'no_service')] })
    assertFailed(s, { code: 'no_service', status: 404, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
    assert.ok(s.errors[0]?.includes('WH-0007'))
  })

  // What the door says beside one of these words is its own: the step reads the word, and prints nothing else of the answer.
  const FORM_DETAIL = 'Zebra form detail, which the step never prints'
  for (const word of FORM_WORDS) {
    it(`400 ${word}, in JSON with a detail beside it and as a plain word: one attempt, the word is the result, the sentence of a button's form, and nothing of the detail`, async () => {
      const answers = [json(400, { ok: false, error: word, detail: FORM_DETAIL }), plain(400, word)]
      for (const answer of answers) {
        const s = await play({ inputs, private: [FORM_DETAIL, 'Zebra form', 'zebra-form-line'], door: [answer] })
        assert.deepEqual(s.result, { ok: false, code: word, status: 400, attempts: 1, messageId: '' })
        assert.deepEqual(s.out, { ok: 'false', status: '400', attempts: '1', result: word, 'message-id': '' })
        assert.deepEqual(methodsOf(s), ['POST'])
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.deepEqual(s.errors, [notPosted('sender SN-0001', word, SAYS.buttonForm)])
        assert.deepEqual(s.warnings, [])
      }
    })
  }

  // Only `not_trusted` comes with lines of its own. Any other word with a line after it is an answer the door did not
  // write, and its status decides.
  for (const [status, word] of FINAL_WORDS) {
    const code = status === 400 || status === 404 ? 'refused' : 'unexpected'
    it(`${status} ${word} as a plain word with a line after it is no answer of the door: one attempt, and the status makes it ${code}`, async () => {
      const s = await play({ inputs, private: ['zebra-line-after'], door: [plain(status, `${word}\nzebra-line-after`)] })
      assert.deepEqual(s.result, { ok: false, code, status, attempts: 1, messageId: '' })
      assert.deepEqual(methodsOf(s), ['POST'])
      assert.deepEqual(s.sleeps, [])
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', code, SAYS[code])])
      assert.deepEqual(s.warnings, [])
    })
  }

  for (const status of [400, 404, 405]) {
    for (const [name, body] of /** @type {const} */ ([['a JSON body that is not the door\'s', JSON.stringify({ error: 'a sentence made up for this test' })], ['a page', FOREIGN_PAGE], ['no body', '']])) {
      it(`a ${status} with ${name} is refused: one attempt`, async () => {
        const s = await play({ inputs, door: [plain(status, body)] })
        assertFailed(s, { code: 'refused', status, attempts: 1 })
        assert.deepEqual(s.sleeps, [])
      })
    }
  }

  it('a word the step does not know is coded by the status alone', async () => {
    const refused = await play({ inputs, private: ['brand_new_word'], door: [refusal(400, 'brand_new_word')] })
    assertFailed(refused, { code: 'refused', status: 400, attempts: 1 })
    const unexpected = await play({ inputs, private: ['brand_new_word'], door: [refusal(403, 'brand_new_word')] })
    assertFailed(unexpected, { code: 'unexpected', status: 403, attempts: 1 })
  })

  const ODD = /** @type {const} */ ([
    ['a 200 with a page', plain(200, FOREIGN_PAGE)],
    ['a 200 with no body', plain(200, '')],
    ['a 200 with OK in capitals', plain(200, 'OK')],
    ['a 200 with JSON that has no ok', json(200, { status: 'success' })],
    ['a 201 that says ok', json(201, { ok: true, id: 'MSG-000312' })],
    ['a 204', plain(204, '')],
    ['a 401', plain(401, 'made-up words')],
    ['a 403 with a page', plain(403, FOREIGN_PAGE)],
    ['a 410 with a page', plain(410, FOREIGN_PAGE)],
    ['a 413', plain(413, '')],
    ['a 418', json(418, FOREIGN_JSON)],
  ])
  for (const [name, step] of ODD) {
    it(`${name} is unexpected: one attempt`, async () => {
      const s = await play({ inputs, door: [step] })
      assertFailed(s, { code: 'unexpected', status: step.status, attempts: 1 })
      assert.deepEqual(s.sleeps, [])
    })
  }

  for (const status of [301, 302, 303, 307, 308]) {
    it(`a redirect (${status}) is never followed: one attempt`, async () => {
      const s = await play({ inputs, private: ['elsewhere.example.test'], door: [plain(status, '<a href="https://elsewhere.example.test/x">moved</a>')] })
      assertFailed(s, { code: 'redirect', status, attempts: 1 })
      assert.equal(s.requests.length, 1)
      assert.deepEqual(s.sleeps, [])
    })
  }

  it('a redirect that says ok is a redirect all the same', async () => {
    const s = await play({ inputs, door: [json(302, { ok: true, id: 'MSG-000999' })] })
    assertFailed(s, { code: 'redirect', status: 302, attempts: 1 })
  })

  it('a certificate that is not accepted is final: one attempt, and no status', async () => {
    const s = await play({ inputs, door: [lost('tls_error', false)] })
    assertFailed(s, { code: 'tls_error', status: null, attempts: 1 })
    assert.equal(s.posts.length, 1)
    assert.deepEqual(s.sleeps, [])
  })

  it('an answer longer than what is read is not the door\'s', async () => {
    const start = `{"ok":true,"id":"MSG-000312","pad":"${'x'.repeat(4000)}`
    const s = await play({ inputs, door: [{ status: 200, body: start, truncated: true }] })
    assertFailed(s, { code: 'unexpected', status: 200, attempts: 1 })
  })

  it('an answer that is not UTF-8 is not the door\'s', async () => {
    const s = await play({ inputs, door: [{ status: 200, body: new Uint8Array([0x6f, 0x6b, 0xff, 0xfe]) }] })
    assertFailed(s, { code: 'unexpected', status: 200, attempts: 1 })
  })
})

describe('a refusal in the door\'s JSON with a word this version does not know', () => {
  /** A word written as the door writes its words, and none that this version knows. It stands in no line and no output. */
  const WORD = 'brand_new_word'
  const WHO = 'sender SN-0001'
  /** @param {string} retries */
  const inputs = (retries) => ({ sender: SENDER, channel: CHANNEL, message: MESSAGE, retries, timeout: '180' })
  /** The status of a refusal decides the code: `refused` for 400 and 404, `unexpected` for the others. @type {[number, string][]} */
  const REFUSALS = [
    [400, 'refused'],
    [404, 'refused'],
    [403, 'unexpected'],
    [410, 'unexpected'],
  ]

  for (const [status, code] of REFUSALS) {
    for (const retries of ['0', '5']) {
      it(`under ${status}: one attempt, the code ${code}, and a closing line that says this version does not know the answer (retries ${retries})`, async () => {
        const s = await play({ inputs: inputs(retries), private: [WORD], door: [refusal(status, WORD)] })
        assert.deepEqual(s.result, { ok: false, code, status, attempts: 1, messageId: '' })
        assert.deepEqual(s.out, { ok: 'false', status: String(status), attempts: '1', result: code, 'message-id': '' })
        assert.deepEqual(methodsOf(s), ['POST'])
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.deepEqual(s.errors, [notPosted(WHO, code, SAYS.unknownWord)])
        assert.deepEqual(s.warnings, [])
      })
    }
  }

  it('says the same under fail-on-error false, as a warning in a step that ends with exit code 0', async () => {
    const s = await play({ inputs: { ...inputs('5'), 'fail-on-error': 'false' }, private: [WORD], door: [refusal(403, WORD)] })
    assert.deepEqual(s.result, { ok: false, code: 'unexpected', status: 403, attempts: 1, messageId: '' })
    assert.equal(s.exitCode, 0)
    assert.deepEqual(s.errors, [])
    assert.deepEqual(s.warnings, [notPosted(WHO, 'unexpected', SAYS.unknownWord)])
  })

  it('under 405 the same answer is the gateway\'s refusal, in the sentence of `refused`', async () => {
    const s = await play({ inputs: inputs('5'), private: [WORD], door: [refusal(405, WORD)] })
    assert.deepEqual(s.result, { ok: false, code: 'refused', status: 405, attempts: 1, messageId: '' })
    assert.deepEqual(s.sleeps, [])
    assert.deepEqual(s.errors, [notPosted(WHO, 'refused', SAYS.refused)])
  })

  it('under 429 the same answer is waited out like any 429 the door did not write, without counting against retries, and ends as platform_429 once ten were waited out', async () => {
    const asksToWait = refusal(429, WORD, 'json', { retryAfter: '1' })
    const once = await play({ inputs: inputs('0'), private: [WORD], door: [asksToWait, posted('MSG-000312')] })
    assertPosted(once, { attempts: 2, id: 'MSG-000312' })
    // Retry-After 1, drawn at one half, makes a wait of 4 s to the millisecond.
    assert.deepEqual(once.sleeps, [4 * SECOND])
    const always = await play({ inputs: inputs('0'), private: [WORD], door: () => asksToWait })
    assert.deepEqual(always.result, { ok: false, code: 'platform_429', status: 429, attempts: 11, messageId: '' })
    assert.equal(always.sleeps.length, 10)
    assert.deepEqual(always.errors, [notPosted(WHO, 'platform_429', '10 answers that asked for a wait were waited out, and the next asked again')])
  })

  it('under 503 the same answer is repeated like any 5xx the door did not write, and a step that ends on it cannot tell whether the post was made', async () => {
    const away = refusal(503, WORD)
    const repeated = await play({ inputs: inputs('1'), private: [WORD], door: [away, posted('MSG-000313')] })
    assertPosted(repeated, { attempts: 2, id: 'MSG-000313' })
    assert.deepEqual(repeated.sleeps, [2 * SECOND])
    const ended = await play({ inputs: inputs('0'), private: [WORD], door: [away] })
    assert.deepEqual(ended.result, { ok: false, code: 'platform_503', status: 503, attempts: 1, messageId: '' })
    assert.deepEqual(ended.sleeps, [])
    assert.deepEqual(ended.errors, [notKnown(WHO, 'platform_503', SAYS.platform)])
  })

  // A word begins with a small letter, holds small letters, digits and `_` after it, and has 64 characters at most.
  for (const word of ['q', `q${'x'.repeat(63)}`]) {
    it(`a word of ${word.length} character${word.length === 1 ? '' : 's'} is a word: under 400 the closing line says that this version does not know the answer`, async () => {
      const s = await play({ inputs: inputs('5'), private: word.length > 1 ? [word] : [], door: [refusal(400, word)] })
      assert.deepEqual(s.result, { ok: false, code: 'refused', status: 400, attempts: 1, messageId: '' })
      assert.deepEqual(s.errors, [notPosted(WHO, 'refused', SAYS.unknownWord)])
    })
  }

  /**
   * Answers that hold no word this version does not know, though they come close: the closing line is the sentence of
   * the code the answer gets. Each by its name, the answer, its status, its code, and the form of the closing line.
   * @type {[string, object, number, string, typeof notPosted][]}
   */
  const NO_UNKNOWN_WORD = [
    ["under 200, in the door's JSON", json(200, { ok: false, error: WORD }), 200, 'unexpected', notKnown],
    ["under 302, in the door's JSON", json(302, { ok: false, error: WORD }), 302, 'redirect', notPosted],
    ['under 400, with no error', json(400, { ok: false }), 400, 'refused', notPosted],
    ['under 400, with an error that is null', json(400, { ok: false, error: null }), 400, 'refused', notPosted],
    ['under 400, with an error that is true', json(400, { ok: false, error: true }), 400, 'refused', notPosted],
    ['under 400, with an error that is a list of the word', json(400, { ok: false, error: [WORD] }), 400, 'refused', notPosted],
    ['under 400, with an error of three words and a capital letter', json(400, { ok: false, error: 'Brand new word' }), 400, 'refused', notPosted],
    ['under 400, with an error of words joined by hyphens', json(400, { ok: false, error: 'brand-new-word' }), 400, 'refused', notPosted],
    ['under 400, with an error that begins with a digit', json(400, { ok: false, error: `7${WORD}` }), 400, 'refused', notPosted],
    ['under 400, with an error of 65 characters', json(400, { ok: false, error: `q${'x'.repeat(64)}` }), 400, 'refused', notPosted],
    ['under 404, with a word that this version knows to come with 400', json(404, { ok: false, error: 'no_text' }), 404, 'refused', notPosted],
    ['under 403, with a word that this version knows to come with 410', json(403, { ok: false, error: 'channel_is_archived' }), 403, 'unexpected', notPosted],
    ['under 400, with the word of a post that was made', json(400, { ok: false, error: 'ok' }), 400, 'refused', notPosted],
    ['under 400, in JSON with no `ok`', json(400, { error: WORD }), 400, 'refused', notPosted],
    ['under 400, in JSON whose `ok` is the text false', json(400, { ok: 'false', error: WORD }), 400, 'refused', notPosted],
    ['under 400, as a plain word', plain(400, WORD), 400, 'refused', notPosted],
    ['under 403, as a plain word', plain(403, WORD), 403, 'unexpected', notPosted],
  ]
  /** Pieces of those answers that stand in no line and no output. */
  const PIECES = [WORD, 'Brand new word', 'brand-new-word', 'no_text', 'channel_is_archived', 'qxxxxxxx']
  for (const [name, answer, status, code, line] of NO_UNKNOWN_WORD) {
    it(`${name}: no word that this version does not know, so the closing line is the sentence of ${code}`, async () => {
      const s = await play({ inputs: inputs('5'), private: PIECES, door: [answer] })
      assert.deepEqual(s.result, { ok: false, code, status, attempts: 1, messageId: '' })
      assert.deepEqual(methodsOf(s), ['POST'])
      assert.deepEqual(s.sleeps, [])
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [line(WHO, code, SAYS[code])])
      assert.deepEqual(s.warnings, [])
    })
  }
})

describe('503 try_again_later: the install is away', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })
  /** @param {object} [more] */
  const away = (more = {}) => refusal(503, 'try_again_later', 'json', { retryAfter: '30', ...more })

  it('waits the Retry-After of the answer, then posts again', async () => {
    const s = await play({ inputs: inputs(), door: [away({ took: 6 * SECOND }), posted('MSG-000201')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000201' })
    assert.equal(s.sleeps.length, 1)
    within(s.sleeps[0] ?? 0, 30 * SECOND, 35 * SECOND, 'the wait')
  })

  it('reads the plain word the same way', async () => {
    const s = await play({ inputs: inputs(), door: [refusal(503, 'try_again_later', 'plain', { retryAfter: '30' }), plain(200, 'ok')] })
    assertPosted(s, { attempts: 2 })
    within(s.sleeps[0] ?? 0, 30 * SECOND, 35 * SECOND, 'the wait')
  })

  it('follows the header: another Retry-After is another wait', async () => {
    const s = await play({ inputs: inputs(), door: [away({ retryAfter: '7' }), posted('MSG-000201')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000201' })
    within(s.sleeps[0] ?? 0, 7 * SECOND, 12 * SECOND, 'the wait')
  })

  it('waits what the answer names and up to a second more, drawn at random', async () => {
    for (const [random, wait] of /** @type {const} */ ([[0, 7000], [0.5, 7500], [0.999999, 8000]])) {
      const s = await play({ inputs: inputs(), random, door: [away({ retryAfter: '7' }), posted('MSG-000202')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000202' })
      assert.deepEqual(s.sleeps, [wait])
    }
  })

  it('repeats within retries: with 2, three attempts', async () => {
    const s = await play({ inputs: inputs({ retries: '2', timeout: '180' }), door: [away(), away(), away()] })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 3 })
    assert.equal(s.sleeps.length, 2)
    for (const wait of s.sleeps) within(wait, 30 * SECOND, 35 * SECOND, 'each wait')
  })

  it('repeats within retries: with 3, four attempts when the time allows', async () => {
    const s = await play({ inputs: inputs({ retries: '3', timeout: '180' }), door: () => away() })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 4 })
    assert.equal(s.sleeps.length, 3)
  })

  it('does not repeat with retries 0', async () => {
    const s = await play({ inputs: inputs({ retries: '0', timeout: '180' }), door: [away()] })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
  })

  it('under the default timeout, waits out one such answer and not a second', async () => {
    const s = await play({ inputs: inputs(), door: () => away({ took: 6 * SECOND }) })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 2 })
    assert.equal(s.sleeps.length, 1)
  })

  it('backs off about 2 s when the answer names no Retry-After', async () => {
    const s = await play({ inputs: inputs(), door: [refusal(503, 'try_again_later'), posted('MSG-000201')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000201' })
    assert.equal(s.sleeps.length, 1)
    about(s.sleeps[0], 2 * SECOND, 'the backoff')
  })

  for (const value of ['30.5', '-30', '+30', '30s', 'soon', 'Fri, 11 Dec 2026 07:28:00 GMT', '']) {
    it(`reads Retry-After as whole seconds only: "${value}" is no value`, async () => {
      const s = await play({ inputs: inputs(), door: [away({ retryAfter: value }), posted('MSG-000201')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000201' })
      about(s.sleeps[0], 2 * SECOND, 'the backoff')
    })
  }

  it('reads Retry-After as whole seconds, however many: 99999 s does not fit, and the step ends without waiting', async () => {
    const s = await play({ inputs: inputs({ timeout: '180' }), door: () => away({ retryAfter: '99999' }) })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 1 })
    assert.equal(s.posts.length, 1)
    assert.deepEqual(s.sleeps, [])
  })
})

describe('another 5xx: whether the post was made is not known', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })
  const UNKNOWN = /** @type {const} */ ([
    ['a 500 with a page', 500, plain(500, FOREIGN_PAGE)],
    ['a 502 with no body', 502, plain(502, '')],
    ['a 504 with words', 504, plain(504, 'made-up words')],
    ['the platform\'s own 503, in JSON and with no Retry-After', 503, json(503, FOREIGN_JSON)],
    ['a 503 with a word the step does not know', 503, refusal(503, 'brand_new_word')],
  ])

  for (const [name, status, step] of UNKNOWN) {
    it(`${name}: backs off about 2, 4 and 8 s, and ends after the repeats as platform_${status}`, async () => {
      const s = await play({ inputs: inputs({ retries: '3' }), door: () => step })
      assertFailed(s, { code: `platform_${status}`, status, attempts: 4 })
      assert.equal(s.posts.length, 4)
      assert.equal(s.sleeps.length, 3)
      assertBackoff(s)
    })

    it(`${name}: a repeat that is answered 200 ends the step well`, async () => {
      const s = await play({ inputs: inputs(), door: [step, posted('MSG-000300')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000300' })
      assert.equal(s.sleeps.length, 1)
      about(s.sleeps[0], 2 * SECOND, 'the backoff')
    })
  }

  for (const retries of ['0', '1', '2', '5']) {
    it(`repeats within retries: with ${retries}, ${Number(retries) + 1} attempt(s)`, async () => {
      const s = await play({ inputs: inputs({ retries, timeout: '180' }), door: () => plain(502, FOREIGN_PAGE) })
      assertFailed(s, { code: 'platform_502', status: 502, attempts: Number(retries) + 1 })
      assert.equal(s.sleeps.length, Number(retries))
      assertBackoff(s)
    })
  }

  it('repeats three times when retries is not given', async () => {
    const s = await play({ inputs: inputs(), door: () => plain(500, '') })
    assertFailed(s, { code: 'platform_500', status: 500, attempts: 4 })
  })

  const WITH_HEADER = /** @type {const} */ ([
    ['a 502', plain(502, FOREIGN_PAGE, { retryAfter: '30' })],
    ['the platform\'s own 503', json(503, FOREIGN_JSON, { retryAfter: '30' })],
    ['a 503 with a word the step does not know', refusal(503, 'brand_new_word', 'json', { retryAfter: '30' })],
  ])
  for (const [name, step] of WITH_HEADER) {
    it(`${name} that names a Retry-After is repeated after the backoff of about 2 s all the same`, async () => {
      const s = await play({ inputs: inputs(), door: [step, posted('MSG-000303')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000303' })
      assert.equal(s.sleeps.length, 1)
      about(s.sleeps[0], 2 * SECOND, 'the backoff')
    })
  }

  it('backs off with jitter: the dice move the wait, and it stays about 2, 4 and 8 s', async () => {
    const low = await play({ inputs: inputs(), random: 0, door: () => plain(500, '') })
    const high = await play({ inputs: inputs(), random: 0.999999, door: () => plain(500, '') })
    assertBackoff(low)
    assertBackoff(high)
    assert.equal(low.sleeps.length, 3)
    assert.equal(high.sleeps.length, 3)
    for (let index = 0; index < 3; index += 1) assert.notEqual(low.sleeps[index], high.sleeps[index])
  })
})

describe('no answer at all', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })
  const LOST = /** @type {const} */ ([
    ['a failure before the request left', lost('network_error', false), 'network_error'],
    ['no connection in time, before the request left', lost('timeout', false), 'timeout'],
    ['a connection lost after the request left', lost('network_error', true), 'network_error'],
    ['no answer in time after the request left', lost('timeout', true), 'timeout'],
  ])

  for (const [name, step, code] of LOST) {
    it(`${name}: backs off about 2, 4 and 8 s and repeats within retries, as ${code}`, async () => {
      const s = await play({ inputs: inputs({ retries: '3' }), door: () => step })
      assertFailed(s, { code, status: null, attempts: 4 })
      assert.equal(s.posts.length, 4)
      assert.equal(s.sleeps.length, 3)
      assertBackoff(s)
    })

    it(`${name}: does not repeat with retries 0`, async () => {
      const s = await play({ inputs: inputs({ retries: '0' }), door: [step] })
      assertFailed(s, { code, status: null, attempts: 1 })
      assert.deepEqual(s.sleeps, [])
    })

    it(`${name}: the repeat carries the same key and can end the step well`, async () => {
      const s = await play({ inputs: inputs(), door: [step, posted('MSG-000301')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000301' })
      assert.equal(s.posts[0].headers['idempotency-key'], s.posts[1].headers['idempotency-key'])
      assert.ok(s.posts[0].body.equals(s.posts[1].body))
    })
  }

  it('an attempt cut short by its deadline is repeated with the same key', async () => {
    const s = await play({ inputs: inputs({ retries: '1' }), door: [lost('timeout', true, { took: 'deadline' }), posted('MSG-000302')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000302' })
    assert.equal(s.posts[0].deadlineMs, 15 * SECOND)
    assert.equal(s.posts[1].at, 15 * SECOND + (s.sleeps[0] ?? 0))
    assert.equal(s.posts[0].headers['idempotency-key'], s.posts[1].headers['idempotency-key'])
  })

  it('the status reported is that of the last answer, also when a later attempt got none', async () => {
    const door = [refusal(503, 'try_again_later', 'json', { retryAfter: '2' }), lost('network_error', false)]
    const s = await play({ inputs: inputs({ retries: '1' }), door })
    assertFailed(s, { code: 'network_error', status: 503, attempts: 2 })
  })

  it('the kinds of failure share the one count of repeats', async () => {
    const door = [plain(500, ''), refusal(503, 'try_again_later', 'json', { retryAfter: '5' }), lost('network_error', false)]
    const s = await play({ inputs: inputs({ retries: '2' }), door })
    assertFailed(s, { code: 'network_error', status: 503, attempts: 3 })
    assert.equal(s.sleeps.length, 2)
  })
})

describe('429: over the rate', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })
  /** @param {string} [retryAfter] */
  const limited = (retryAfter = '1') => refusal(429, 'rate_limited', 'json', { retryAfter })

  it('waits the Retry-After plus 1 to 5 s, then posts again', async () => {
    const s = await play({ inputs: inputs(), door: [limited('1'), posted('MSG-000401')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000401' })
    assert.equal(s.sleeps.length, 1)
    within(s.sleeps[0] ?? 0, 2 * SECOND, 6 * SECOND, 'the wait')
  })

  it('reads the plain word the same way', async () => {
    const s = await play({ inputs: inputs(), door: [refusal(429, 'rate_limited', 'plain', { retryAfter: '3' }), plain(200, 'ok')] })
    assertPosted(s, { attempts: 2 })
    within(s.sleeps[0] ?? 0, 4 * SECOND, 8 * SECOND, 'the wait')
  })

  it('draws the 1 to 5 s at random: the dice move the wait across that span', async () => {
    const low = await play({ inputs: inputs(), random: 0, door: [limited('2'), posted('MSG-000401')] })
    const high = await play({ inputs: inputs(), random: 0.999999, door: [limited('2'), posted('MSG-000401')] })
    within(low.sleeps[0] ?? 0, 3 * SECOND, 7 * SECOND, 'the shortest wait')
    within(high.sleeps[0] ?? 0, 3 * SECOND, 7 * SECOND, 'the longest wait')
    assert.ok(Math.abs((high.sleeps[0] ?? 0) - (low.sleeps[0] ?? 0)) >= 3 * SECOND)
  })

  it('does not count against retries: with retries 0 the post is made again', async () => {
    const s = await play({ inputs: inputs({ retries: '0' }), door: [limited(), limited(), posted('MSG-000401')] })
    assertPosted(s, { attempts: 3, id: 'MSG-000401' })
    assert.equal(s.sleeps.length, 2)
  })

  it('does not count against retries: a 429 between two failures uses up no repeat', async () => {
    const s = await play({ inputs: inputs({ retries: '1', timeout: '180' }), door: [limited(), plain(500, ''), limited(), plain(500, '')] })
    assertFailed(s, { code: 'platform_500', status: 500, attempts: 4 })
    assert.equal(s.sleeps.length, 3)
  })

  for (const retries of ['0', '3']) {
    it(`waits out ten and no more, with retries ${retries}: the eleventh ends the step as rate_limited`, async () => {
      const s = await play({ inputs: inputs({ retries, timeout: '180' }), door: () => limited() })
      assertFailed(s, { code: 'rate_limited', status: 429, attempts: 11 })
      assert.equal(s.posts.length, 11)
      assert.equal(s.sleeps.length, 10)
      for (const wait of s.sleeps) within(wait, 2 * SECOND, 6 * SECOND, 'each wait')
    })
  }

  it('posts at the eleventh attempt when ten were waited out', async () => {
    const door = [...Array.from({ length: 10 }, () => limited()), posted('MSG-000402')]
    const s = await play({ inputs: inputs({ retries: '0', timeout: '180' }), door })
    assertPosted(s, { attempts: 11, id: 'MSG-000402' })
    assert.equal(s.sleeps.length, 10)
  })

  it('a 429 the door did not write is waited out the same way, as platform_429', async () => {
    const page = plain(429, FOREIGN_PAGE, { retryAfter: '2' })
    const once = await play({ inputs: inputs({ retries: '0' }), door: [page, posted('MSG-000403')] })
    assertPosted(once, { attempts: 2, id: 'MSG-000403' })
    within(once.sleeps[0] ?? 0, 3 * SECOND, 7 * SECOND, 'the wait')
    const always = await play({ inputs: inputs({ retries: '0', timeout: '180' }), door: () => page })
    assertFailed(always, { code: 'platform_429', status: 429, attempts: 11 })
    assert.equal(always.sleeps.length, 10)
  })

  it('backs off when a 429 names no Retry-After', async () => {
    const s = await play({ inputs: inputs({ retries: '0' }), door: [refusal(429, 'rate_limited'), posted('MSG-000404')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000404' })
    within(s.sleeps[0] ?? 0, 1 * SECOND, 8 * SECOND, 'the wait')
  })

  it('ends as rate_limited, without waiting, when the wait does not fit in the time left', async () => {
    const s = await play({ inputs: inputs({ timeout: '15' }), door: [limited('20')] })
    assertFailed(s, { code: 'rate_limited', status: 429, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
  })

  for (const value of ['600', '86400', '99999', '100000']) {
    it(`ends as rate_limited, without waiting, when the answer asks for ${value} s`, async () => {
      const s = await play({ inputs: inputs({ timeout: '180' }), door: () => limited(value) })
      assertFailed(s, { code: 'rate_limited', status: 429, attempts: 1 })
      assert.equal(s.posts.length, 1)
      assert.deepEqual(s.sleeps, [])
    })
  }
})

describe('one time budget', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, ...more })

  it('the first attempt has 15 s, also when more is left', async () => {
    for (const timeout of ['15', '60', '180']) {
      const s = await play({ inputs: inputs({ timeout }), door: [posted('MSG-000500')] })
      assert.equal(s.posts[0].deadlineMs, 15 * SECOND)
    }
  })

  it('a later attempt has what is left when that is less than 15 s', async () => {
    const s = await play({ inputs: inputs({ timeout: '20' }), door: [lost('timeout', true, { took: 'deadline' }), posted('MSG-000500', )] })
    assertPosted(s, { attempts: 2, id: 'MSG-000500' })
    const [first, second] = s.posts
    assert.equal(first.deadlineMs, 15 * SECOND)
    assert.equal(second.at, 15 * SECOND + (s.sleeps[0] ?? 0))
    assert.equal(second.deadlineMs, 20 * SECOND - second.at)
    assert.ok(second.deadlineMs < 15 * SECOND)
  })

  it('a wait that does not fit ends the step with the last code and without waiting: Retry-After 30 in 15 s', async () => {
    const s = await play({ inputs: inputs({ timeout: '15' }), door: [refusal(503, 'try_again_later', 'json', { retryAfter: '30' })] })
    assertFailed(s, { code: 'try_again_later', status: 503, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
  })

  it('a wait that does not fit ends the step with the last code and without waiting: a backoff with 1 s left', async () => {
    const s = await play({ inputs: inputs({ timeout: '15' }), door: [plain(502, '', { took: 14 * SECOND })] })
    assertFailed(s, { code: 'platform_502', status: 502, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
  })

  it('a wait that does not fit ends the step with the last code and without waiting: no connection, with 1 s left', async () => {
    const s = await play({ inputs: inputs({ timeout: '15' }), door: [lost('network_error', false, { took: 14 * SECOND })] })
    assertFailed(s, { code: 'network_error', status: null, attempts: 1 })
    assert.deepEqual(s.sleeps, [])
  })

  it('a wait that fits is waited: Retry-After 30 with 54 s left', async () => {
    const s = await play({ inputs: inputs({ timeout: '60' }), door: [refusal(503, 'try_again_later', 'json', { retryAfter: '30', took: 6 * SECOND }), posted('MSG-000501')] })
    assertPosted(s, { attempts: 2, id: 'MSG-000501' })
    assert.equal(s.sleeps.length, 1)
  })

  it('a wait fits when it leaves the next attempt its second, and not when it leaves a millisecond less: a backoff', async () => {
    // Drawn at one half, as this file draws when a scenario says nothing else, the first backoff is 2 s to the millisecond.
    const fits = await play({ inputs: inputs({ timeout: '15' }), door: [plain(502, '', { took: 12 * SECOND }), posted('MSG-000502')] })
    assertPosted(fits, { attempts: 2, id: 'MSG-000502' })
    assert.deepEqual(fits.sleeps, [2 * SECOND])
    assert.equal(fits.posts[1].at, 14 * SECOND)
    assert.equal(fits.posts[1].deadlineMs, SECOND)

    const short = await play({ inputs: inputs({ timeout: '15' }), door: [plain(502, '', { took: 12 * SECOND + 1 }), posted('MSG-000502')] })
    assertFailed(short, { code: 'platform_502', status: 502, attempts: 1 })
    assert.equal(short.posts.length, 1)
    assert.deepEqual(short.sleeps, [])
  })

  it('a wait fits when it leaves the next attempt its second, and not when it leaves a millisecond less: the wait after a 429', async () => {
    // Retry-After 1, drawn at one half, makes a wait of 4 s to the millisecond.
    /** @param {number} took */
    const over = (took) => refusal(429, 'rate_limited', 'json', { retryAfter: '1', took })
    const fits = await play({ inputs: inputs({ timeout: '15' }), door: [over(10 * SECOND), posted('MSG-000503')] })
    assertPosted(fits, { attempts: 2, id: 'MSG-000503' })
    assert.deepEqual(fits.sleeps, [4 * SECOND])
    assert.equal(fits.posts[1].at, 14 * SECOND)
    assert.equal(fits.posts[1].deadlineMs, SECOND)

    const short = await play({ inputs: inputs({ timeout: '15' }), door: [over(10 * SECOND + 1), posted('MSG-000503')] })
    assertFailed(short, { code: 'rate_limited', status: 429, attempts: 1 })
    assert.equal(short.posts.length, 1)
    assert.deepEqual(short.sleeps, [])
  })

  it('makes no request once the time is up: a wait that took far longer than asked ends the step with the last code', async () => {
    const s = await play({ inputs: inputs({ timeout: '15', retries: '3' }), oversleep: 20 * SECOND, door: [plain(502, FOREIGN_PAGE)] })
    assertFailed(s, { code: 'platform_502', status: 502, attempts: 1 })
    assert.equal(s.posts.length, 1)
    assert.equal(s.sleeps.length, 1)
  })

  const ENDLESS = /** @type {const} */ ([
    ['the install away, asking for 30 s after 6 s', () => refusal(503, 'try_again_later', 'json', { retryAfter: '30', took: 6 * SECOND }), 'counted'],
    ['a 502 after 3 s', () => plain(502, FOREIGN_PAGE, { took: 3 * SECOND }), 'counted'],
    ['attempts that run into their deadline', () => lost('timeout', true, { took: 'deadline' }), 'counted'],
    ['no connection, after a quarter of a second', () => lost('network_error', false, { took: 250 }), 'counted'],
    ['over the rate, asking for 1 s', () => refusal(429, 'rate_limited', 'json', { retryAfter: '1', took: 100 }), '429'],
    ['over the rate, asking for 20 s', () => refusal(429, 'rate_limited', 'json', { retryAfter: '20', took: 100 }), '429'],
  ])
  for (const [name, step, kind] of ENDLESS) {
    for (const timeout of ['15', '60', '180']) {
      for (const retries of ['0', '3', '5']) {
        it(`bounds every attempt and every wait: ${name}, timeout ${timeout}, retries ${retries}`, async () => {
          const s = await play({ inputs: inputs({ timeout, retries }), door: step })
          assert.equal(s.out['ok'], 'false')
          assert.ok(s.elapsed <= Number(timeout) * SECOND)
          assert.equal(s.posts.length, Number(s.out['attempts']))
          assert.ok(s.posts.length <= (kind === '429' ? 11 : Number(retries) + 1))
          assert.equal(s.sleeps.length, s.posts.length - 1)
        })
      }
    }
  }
})

describe('the time the step spends on its own work', () => {
  const VALUE = 'quokka-branch-91'
  /**
   * A message that inserts a value: the body is built from both.
   * @param {Record<string, string>} [more]
   */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: 'Run of ${env:QUOKKA_BRANCH} finished', 'escape-env': 'QUOKKA_BRANCH', ...more })
  const env = { QUOKKA_BRANCH: VALUE }
  const keyless = { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, timeout: '15' }
  /** Where the step is kept before it asks anything of anyone: the variable it reads there. */
  const PLACES = /** @type {const} */ ([
    ['while the address is read', 'INPUT_WEBHOOK'],
    ['while the message is read', 'INPUT_MESSAGE'],
    ['while a value is put into the body', 'QUOKKA_BRANCH'],
  ])

  for (const [where, variable] of PLACES) {
    it(`is part of the time of the step: 9 of 15 s gone ${where} leave the first attempt 6 s, not 15`, async () => {
      const s = await play({ inputs: inputs({ timeout: '15' }), env, slow: { [variable]: 9 * SECOND }, private: [VALUE], door: [posted('MSG-001500')] })
      assertPosted(s, { id: 'MSG-001500' })
      assert.deepEqual(bodyOf(s), { text: `Run of ${VALUE} finished` })
      assert.equal(s.posts.length, 1)
      assert.equal(s.posts[0].at, 9 * SECOND)
      assert.equal(s.posts[0].deadlineMs, 6 * SECOND)
    })

    it(`makes no request when the whole time went ${where}: timeout, no attempt, and one fixed sentence`, async () => {
      for (const ms of [15 * SECOND, 40 * SECOND]) {
        const s = await play({ inputs: inputs({ timeout: '15' }), env, slow: { [variable]: ms }, private: [VALUE], door: [] })
        assert.deepEqual(s.result, { ok: false, code: 'timeout', status: null, attempts: 0, messageId: '' })
        assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '0', result: 'timeout', 'message-id': '' })
        assert.equal(s.requests.length, 0)
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.deepEqual(s.errors, [notPosted('webhook WH-0007', 'timeout', SAYS.outOfTime)])
        assert.deepEqual(s.warnings, [])
      }
    })
  }

  it('gives the first attempt 15 s at most, and less when its own work left less', async () => {
    const early = await play({ inputs: inputs({ timeout: '60' }), env, slow: { QUOKKA_BRANCH: 9 * SECOND }, private: [VALUE], door: [posted('MSG-001501')] })
    assertPosted(early, { id: 'MSG-001501' })
    assert.equal(early.posts[0].at, 9 * SECOND)
    assert.equal(early.posts[0].deadlineMs, 15 * SECOND)
    const late = await play({ inputs: inputs({ timeout: '60' }), env, slow: { QUOKKA_BRANCH: 50 * SECOND }, private: [VALUE], door: [posted('MSG-001501')] })
    assertPosted(late, { id: 'MSG-001501' })
    assert.equal(late.posts[0].at, 50 * SECOND)
    assert.equal(late.posts[0].deadlineMs, 10 * SECOND)
  })

  it('starts an attempt when its own work left a second, and none when it left less', async () => {
    const second = await play({ inputs: inputs({ timeout: '15' }), env, slow: { QUOKKA_BRANCH: 14 * SECOND }, private: [VALUE], door: [posted('MSG-001502')] })
    assertPosted(second, { id: 'MSG-001502' })
    assert.equal(second.posts[0].deadlineMs, 1 * SECOND)
    const less = await play({ inputs: inputs({ timeout: '15' }), env, slow: { QUOKKA_BRANCH: 14 * SECOND + 1 }, private: [VALUE], door: [] })
    assert.deepEqual(less.result, { ok: false, code: 'timeout', status: null, attempts: 0, messageId: '' })
    assert.equal(less.requests.length, 0)
    assert.deepEqual(less.errors, [notPosted('webhook WH-0007', 'timeout', SAYS.outOfTime)])
  })

  it('counts in the time that a wait must fit in: a wait that fits a fresh step does not fit one that was kept 9 s', async () => {
    const door = [refusal(503, 'try_again_later', 'json', { retryAfter: '5' }), posted('MSG-001503')]
    const fresh = await play({ inputs: inputs({ timeout: '15' }), env, private: [VALUE], door })
    assertPosted(fresh, { attempts: 2, id: 'MSG-001503' })
    assert.deepEqual(fresh.sleeps, [5500])
    const kept = await play({ inputs: inputs({ timeout: '15' }), env, slow: { QUOKKA_BRANCH: 9 * SECOND }, private: [VALUE], door })
    assertFailed(kept, { code: 'try_again_later', status: 503, attempts: 1 })
    assert.equal(kept.posts.length, 1)
    assert.deepEqual(kept.sleeps, [])
  })

  it('counts in the time that the wait after a 429 must fit in: one that fits a fresh step does not fit one that was kept 9 s', async () => {
    const door = [refusal(429, 'rate_limited', 'json', { retryAfter: '5' }), posted('MSG-001505')]
    const fresh = await play({ inputs: inputs({ timeout: '15' }), env, private: [VALUE], door })
    assertPosted(fresh, { attempts: 2, id: 'MSG-001505' })
    assert.deepEqual(fresh.sleeps, [8000])
    const kept = await play({ inputs: inputs({ timeout: '15' }), env, slow: { QUOKKA_BRANCH: 9 * SECOND }, private: [VALUE], door })
    assertFailed(kept, { code: 'rate_limited', status: 429, attempts: 1 })
    assert.equal(kept.posts.length, 1)
    assert.deepEqual(kept.sleeps, [])
    assert.deepEqual(kept.errors, [notPosted('webhook WH-0007', 'rate_limited', SAYS.webhookOverRate)])
  })

  it('keyless: counts in the time that the wait before the one repeat of a 404 no_service must fit in: one that fits a fresh step does not fit one that was kept 20 s', async () => {
    const door = [noService('json'), posted('MSG-001506')]
    const fresh = await play({ inputs: { ...keyless, timeout: '30' }, env: KEYLESS_ENV, door })
    assertPosted(fresh, { attempts: 2, id: 'MSG-001506' })
    assert.deepEqual(methodsOf(fresh), ['GET', 'POST', 'GET', 'POST'])
    assert.equal(fresh.sleeps.length, 1)
    within(fresh.sleeps[0] ?? 0, 12 * SECOND, 18 * SECOND, 'the wait')
    const kept = await play({ inputs: { ...keyless, timeout: '30' }, env: KEYLESS_ENV, slow: { INPUT_SENDER: 20 * SECOND }, door })
    assertFailed(kept, { code: 'no_service', status: 404, attempts: 1 })
    assert.deepEqual(methodsOf(kept), ['GET', 'POST'])
    assert.equal(kept.posts[0].at, 20 * SECOND)
    assert.deepEqual(kept.sleeps, [])
  })

  it('ends the same way under fail-on-error false: the sentence as a warning, and exit code 0', async () => {
    const s = await play({ inputs: inputs({ timeout: '15', 'fail-on-error': 'false' }), env, slow: { QUOKKA_BRANCH: 15 * SECOND }, private: [VALUE], door: [] })
    assert.deepEqual(s.result, { ok: false, code: 'timeout', status: null, attempts: 0, messageId: '' })
    assert.equal(s.requests.length, 0)
    assert.equal(s.exitCode, 0)
    assert.deepEqual(s.errors, [])
    assert.deepEqual(s.warnings, [notPosted('webhook WH-0007', 'timeout', SAYS.outOfTime)])
  })

  it('keyless: asks for no token when the whole time went on its own work', async () => {
    const s = await play({ inputs: keyless, env: KEYLESS_ENV, slow: { INPUT_SENDER: 15 * SECOND }, tokens: [], door: [] })
    assert.deepEqual(s.result, { ok: false, code: 'timeout', status: null, attempts: 0, messageId: '' })
    assert.equal(s.requests.length, 0)
    assert.deepEqual(s.sleeps, [])
    assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'timeout', SAYS.outOfTime)])
  })

  it('keyless: gives the request for the token and the post what its own work left', async () => {
    const s = await play({ inputs: keyless, env: KEYLESS_ENV, slow: { INPUT_SENDER: 9 * SECOND }, door: [posted('MSG-001504')] })
    assertPosted(s, { id: 'MSG-001504' })
    assert.deepEqual(methodsOf(s), ['GET', 'POST'])
    assert.equal(s.gets[0].at, 9 * SECOND)
    assert.equal(s.gets[0].deadlineMs, 6 * SECOND)
    assert.equal(s.posts[0].deadlineMs, 6 * SECOND)
  })
})

describe('the key of a post', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE }
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

  it('is a random UUID when the step draws it itself', async () => {
    const s = await play({ inputs, uuid: null, door: [posted('MSG-000600')] })
    assert.match(s.key ?? '', UUID)
  })

  it('is drawn from the ids handed in', async () => {
    const s = await play({ inputs, door: [posted('MSG-000600')] })
    assert.ok(s.ids !== null && s.ids.issued.includes(s.key ?? ''))
    assert.match(s.key ?? '', UUID)
  })

  it('is the same on every repeat of one step', async () => {
    const door = [plain(500, ''), lost('timeout', true), refusal(429, 'rate_limited', 'json', { retryAfter: '1' }), refusal(503, 'try_again_later', 'json', { retryAfter: '1' }), posted('MSG-000601')]
    const s = await play({ inputs: { ...inputs, retries: '5', timeout: '180' }, uuid: null, door })
    assertPosted(s, { attempts: 5, id: 'MSG-000601' })
    assert.equal(new Set(s.posts.map((post) => post.headers['idempotency-key'])).size, 1)
    assert.match(s.key ?? '', UUID)
  })

  it('differs between two runs of the step, also when they are runs of the same job', async () => {
    const env = { GITHUB_RUN_ID: '4471000001', GITHUB_RUN_ATTEMPT: '1', GITHUB_JOB: 'notify', GITHUB_SHA: FULL_SHA }
    const first = await play({ inputs, env, uuid: null, door: [posted('MSG-000602')] })
    const second = await play({ inputs, env, uuid: null, door: [posted('MSG-000603')] })
    assert.notEqual(first.key, second.key)
  })

  it('is never shared by twenty runs', async () => {
    const keys = new Set()
    for (let n = 0; n < 20; n += 1) keys.add((await play({ inputs, uuid: null, door: [posted('MSG-000604')] })).key)
    assert.equal(keys.size, 20)
  })

  it('is drawn anew by each run from one source of ids', async () => {
    const ids = uuidCounter()
    const first = await play({ inputs, uuid: ids, door: [posted('MSG-000605')] })
    const second = await play({ inputs, uuid: ids, door: [plain(500, ''), posted('MSG-000606')] })
    assert.notEqual(first.key, second.key)
    assert.equal(second.posts[0].headers['idempotency-key'], second.posts[1].headers['idempotency-key'])
  })
})

describe('keyless: the run\'s identity token proves the sender', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ sender: KEYLESS, channel: CHANNEL, message: MESSAGE, ...more })
  const env = KEYLESS_ENV

  /**
   * @param {Awaited<ReturnType<typeof play>>} s
   * @param {string} [senderId]
   * @param {string} [gatewayId]
   */
  const expectedAudience = (s, senderId = 'SN-0001', gatewayId = GATEWAY_ID) =>
    `open-messaging:${gatewayId}:${senderId}:${createHash('sha256').update(s.posts[0].body).digest('hex')}`

  describe('a post that succeeds', () => {
    it('asks the ID-token service first, then posts with the token as its bearer', async () => {
      const s = await play({ inputs: inputs(), env, door: [posted('MSG-000700')] })
      assertPosted(s, { id: 'MSG-000700' })
      assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST'])
      const [get, post] = s.requests
      assert.equal(get.target.protocol, 'https:')
      assert.equal(get.target.hostname, TOKEN_HOST)
      assert.equal(get.target.port, 443)
      assert.equal(get.body, null)
      assert.equal(get.headers['authorization'], `Bearer ${REQUEST_TOKEN}`)
      assert.equal(s.tokens.length, 1)
      assert.equal(post.headers['authorization'], `Bearer ${s.tokens[0]}`)
      assert.equal(post.target.hostname, KEYLESS_HOST)
      assert.equal(post.target.path, '/api/senders/SN-0001')
    })

    it('adds authorization to the four headers of a post, and nothing else', async () => {
      const s = await play({ inputs: inputs(), env, door: [posted('MSG-000700')] })
      assert.deepEqual(Object.keys(s.posts[0].headers).sort(), ['accept', 'authorization', 'content-type', 'idempotency-key', 'user-agent'])
    })

    it('posts the channel and the text', async () => {
      const s = await play({ inputs: inputs({ thread: 'MSG-000130' }), env, door: [posted('MSG-000700')] })
      assert.deepEqual(bodyOf(s), { text: MESSAGE, channel: CHANNEL, thread_ts: 'MSG-000130' })
    })

    it('asks for the audience open-messaging:<gateway id>:<sender id>:<SHA-256 of the body bytes, in hex>', async () => {
      const s = await play({ inputs: inputs(), env, door: [posted('MSG-000700')] })
      assert.equal(s.gets[0].audience, expectedAudience(s))
      assert.match(s.gets[0].audience, new RegExp(`^open-messaging:${GATEWAY_ID}:SN-0001:[0-9a-f]{64}$`))
    })

    it('adds the audience, percent-encoded, at the end of the service\'s address, after its own query', async () => {
      const s = await play({ inputs: inputs(), env, door: [posted('MSG-000700')] })
      const head = `${TOKEN_PATH}&audience=`
      const asked = s.gets[0].target.path
      assert.ok(asked.startsWith(head))
      const encoded = asked.slice(head.length)
      assert.match(encoded, /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$/)
      assert.equal(decodeURIComponent(encoded), expectedAudience(s))
    })

    it('builds the audience from the sender id and the gateway id of the address', async () => {
      const sender = `https://${OTHER_GATEWAY_ID}.gateway.example.test/api/senders/SN-000042`
      const s = await play({ inputs: inputs({ sender }), env, door: [posted('MSG-000700')] })
      assertPosted(s, { id: 'MSG-000700' })
      assert.equal(s.gets[0].audience, expectedAudience(s, 'SN-000042', OTHER_GATEWAY_ID))
      assert.equal(s.posts[0].target.path, '/api/senders/SN-000042')
    })

    it('asks for another audience when the message is another', async () => {
      const first = await play({ inputs: inputs(), env, door: [posted('MSG-000700')] })
      const second = await play({ inputs: inputs({ message: `${MESSAGE}!` }), env, door: [posted('MSG-000701')] })
      assert.notEqual(first.gets[0].audience, second.gets[0].audience)
      assert.equal(second.gets[0].audience, expectedAudience(second))
    })

    it('masks the request token before any other line, and the identity token as the first line after it arrived', async () => {
      const s = await play({ inputs: inputs(), env: { ...env, GITHUB_ACTION_REF: 'main' }, door: [notTrusted('json')] })
      const firstOther = s.lines.findIndex((line) => !isMask(line))
      const requestMask = s.lines.indexOf(`::add-mask::${REQUEST_TOKEN}`)
      assert.ok(requestMask !== -1 && requestMask < firstOther)
      const [arrival] = s.arrivals
      assert.ok(arrival !== undefined)
      assert.equal(s.lines[arrival.linesBefore], `::add-mask::${arrival.token}`)
      for (const line of s.lines.slice(arrival.linesBefore + 1)) assert.ok(!line.includes(arrival.token))
      for (const line of s.said) assert.ok(!line.includes(REQUEST_TOKEN))
    })

    it('sends the request token to the service only, and the identity token to the door only', async () => {
      const s = await play({ inputs: inputs(), env, door: [plain(500, ''), posted('MSG-000700')] })
      for (const get of s.gets) {
        assert.equal(get.target.hostname, TOKEN_HOST)
        for (const token of s.tokens) assert.ok(!JSON.stringify(get.headers).includes(token) && !get.target.path.includes(token))
      }
      for (const post of s.posts) {
        assert.equal(post.target.hostname, KEYLESS_HOST)
        assert.ok(!JSON.stringify(post.headers).includes(REQUEST_TOKEN))
        assert.ok(!post.body.includes(REQUEST_TOKEN))
      }
    })

    it('takes a slow answer of the service out of the same budget', async () => {
      const s = await play({ inputs: inputs(), env, tokens: [{ grant: {}, took: 4 * SECOND }], door: [posted('MSG-000700')] })
      assertPosted(s, { id: 'MSG-000700' })
      assert.equal(s.posts[0].at, 4 * SECOND)
    })

    it('asks at a service on this machine over plain http', async () => {
      for (const address of ['http://127.0.0.1:8123/issue?api-version=2.0', 'http://localhost:8123/issue?api-version=2.0']) {
        const s = await play({ inputs: inputs(), env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: address }, door: [posted('MSG-000700')] })
        assertPosted(s, { id: 'MSG-000700' })
        assert.equal(s.gets[0].target.protocol, 'http:')
        assert.equal(s.gets[0].target.port, 8123)
      }
    })
  })

  describe('one token per attempt', () => {
    it('a repeat asks again, for the same bytes, and sends the new token under the same key', async () => {
      const s = await play({ inputs: inputs(), env, door: [plain(502, ''), lost('timeout', true), posted('MSG-000710')] })
      assertPosted(s, { attempts: 3, id: 'MSG-000710' })
      assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST', 'GET', 'POST', 'GET', 'POST'])
      assert.equal(new Set(s.tokens).size, 3)
      assert.deepEqual(s.posts.map((post) => post.headers['authorization']), s.tokens.map((token) => `Bearer ${token}`))
      assert.equal(new Set(s.gets.map((get) => get.audience)).size, 1)
      assert.equal(s.gets[0].audience, expectedAudience(s))
      assert.equal(new Set(s.posts.map((post) => post.headers['idempotency-key'])).size, 1)
      for (const token of s.tokens) assert.ok(s.masks.includes(token))
    })

    it('a 429 that is waited out costs a new token too', async () => {
      const s = await play({ inputs: inputs({ retries: '0' }), env, door: [refusal(429, 'rate_limited', 'json', { retryAfter: '1' }), posted('MSG-000711')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000711' })
      assert.equal(s.gets.length, 2)
      assert.equal(new Set(s.tokens).size, 2)
    })

    it('a 503 that is waited out costs a new token too', async () => {
      const s = await play({ inputs: inputs(), env, door: [refusal(503, 'try_again_later', 'json', { retryAfter: '30' }), posted('MSG-000712')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000712' })
      assert.equal(s.gets.length, 2)
      assert.equal(new Set(s.tokens).size, 2)
    })
  })

  describe('no token to ask for', () => {
    const MISSING = /** @type {const} */ ([
      ['neither variable is set', {}],
      ['the request token is missing', { ACTIONS_ID_TOKEN_REQUEST_URL: TOKEN_URL }],
      ['the address of the service is missing', { ACTIONS_ID_TOKEN_REQUEST_TOKEN: REQUEST_TOKEN }],
      ['both variables are empty', { ACTIONS_ID_TOKEN_REQUEST_URL: '', ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }],
    ])
    for (const [name, variables] of MISSING) {
      it(`${name}: no_token, and no request to the door or to anyone`, async () => {
        const s = await play({ inputs: inputs(), env: variables, door: [], tokens: [] })
        assertFailed(s, { code: 'no_token', status: null })
        assert.equal(s.requests.length, 0)
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.ok(s.errors[0]?.includes('SN-0001'))
      })
    }

    it('says what the job lacks', async () => {
      const s = await play({ inputs: inputs(), env: {}, door: [], tokens: [] })
      assert.match(s.errors[0] ?? '', /id-token: write/)
      assert.match(s.errors[0] ?? '', /fork/)
    })

    it('counts no attempt when nothing was asked of anyone', async () => {
      const missing = await play({ inputs: inputs(), env: {}, door: [], tokens: [] })
      assertFailed(missing, { code: 'no_token', status: null, attempts: 0 })
      const elsewhere = await play({ inputs: inputs(), env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: `http://${TOKEN_HOST}${TOKEN_PATH}` }, door: [], tokens: [] })
      assertFailed(elsewhere, { code: 'no_token', status: null, attempts: 0 })
    })

    for (const address of [`http://${TOKEN_HOST}${TOKEN_PATH}`, `ftp://${TOKEN_HOST}/issue`, 'made-up words that are no address']) {
      it(`asks nothing of a service that is neither https nor this machine (${address.slice(0, 12)}...)`, async () => {
        const s = await play({ inputs: inputs(), env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: address }, door: [], tokens: [] })
        assertFailed(s, { code: 'no_token', status: null })
        assert.equal(s.requests.length, 0)
      })
    }
  })

  describe('a token that fails a check before it is sent', () => {
    /** @type {[string, unknown, RegExp][]} */
    const BAD = [
      ['issued for another sender', { grant: (/** @type {string} */ audience) => ({ claims: { aud: audience.replace(':SN-0001:', ':SN-0002:') } }) }, /audience/i],
      ['issued for other bytes', { grant: (/** @type {string} */ audience) => ({ claims: { aud: `${audience.slice(0, -64)}${'0'.repeat(64)}` } }) }, /audience/i],
      ['issued for another install', { grant: (/** @type {string} */ audience) => ({ claims: { aud: audience.replace(GATEWAY_ID, OTHER_GATEWAY_ID) } }) }, /audience/i],
      ['with a list as its audience', { grant: (/** @type {string} */ audience) => ({ claims: { aud: [audience] } }) }, /audience/i],
      ['with no audience', { grant: { claims: { aud: undefined } } }, /audience/i],
      ['of another issuer', { grant: { claims: { iss: 'https://tokens.other-issuer.test' } } }, /issuer/i],
      ['with no issuer', { grant: { claims: { iss: undefined } } }, /issuer/i],
      ['of an enterprise\'s own issuer', { grant: { claims: { iss: `${ISSUER}/made-up-enterprise` } } }, /enterprise/i],
      ['with a life of 601 seconds', { grant: { claims: { exp: ISSUED_AT + 601 } } }, /600|life/i],
      ['with a life of an hour', { grant: { claims: { exp: ISSUED_AT + 3600 } } }, /600|life/i],
      ['that ends before it starts', { grant: { claims: { exp: ISSUED_AT - 10 } } }, /600|life/i],
      ['with no end', { grant: { claims: { exp: undefined } } }, /600|life/i],
      ['with no jti', { grant: { claims: { jti: undefined } } }, /jti/i],
      ['with no repository_owner_id', { grant: { claims: { repository_owner_id: undefined } } }, /repository_owner_id|repository_id/],
      ['with no repository_id', { grant: { claims: { repository_id: undefined } } }, /repository_owner_id|repository_id/],
      ['with a repository_id that is no number', { grant: { claims: { repository_id: 'made-up' } } }, /repository_owner_id|repository_id/],
      ['signed with another algorithm', { grant: { header: { alg: 'ES256' } } }, /RS256|sign|header|alg/i],
      ['not signed at all', { grant: { header: { alg: 'none' } } }, /RS256|sign|header|alg/i],
      ['of another type', { grant: { header: { typ: 'at+jwt' } } }, /RS256|sign|header|typ/i],
      ['with a crit header', { grant: { header: { crit: ['made-up'] } } }, /RS256|sign|header|crit/i],
      ['with no key id', { grant: { header: { kid: undefined } } }, /RS256|sign|header|key id|kid/i],
      ['that is no token of three parts', { value: 'made-up-words-that-are-no-token' }, /token/i],
      ['of two parts', { value: `${part({ alg: 'RS256', kid: 'test-key-a1' })}.${part({ iss: ISSUER })}` }, /token/i],
    ]

    for (const [name, step, names] of BAD) {
      it(`a token ${name}: bad_token, nothing is sent to the door, and the log names the check`, async () => {
        const s = await play({ inputs: inputs({ retries: '5', timeout: '180' }), env, tokens: [step], door: [] })
        assertFailed(s, { code: 'bad_token', status: null })
        assert.equal(s.gets.length, 1)
        assert.equal(s.posts.length, 0)
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.equal(s.errors.length, 1)
        assert.match(s.errors[0] ?? '', names)
        assert.ok(s.errors[0]?.includes('SN-0001') && s.errors[0]?.includes('bad_token'))
        assert.equal(s.tokens.length, 1)
        assert.ok(s.masks.includes(s.tokens[0] ?? ''))
      })
    }

    it('names an enterprise\'s issuer as such, and another issuer not', async () => {
      const enterprise = await play({ inputs: inputs(), env, tokens: [{ grant: { claims: { iss: `${ISSUER}/made-up-enterprise` } } }], door: [] })
      const other = await play({ inputs: inputs(), env, tokens: [{ grant: { claims: { iss: 'https://tokens.other-issuer.test' } } }], door: [] })
      assert.match(enterprise.errors[0] ?? '', /enterprise/i)
      assert.doesNotMatch(other.errors[0] ?? '', /enterprise/i)
      assert.notEqual(enterprise.errors[0], other.errors[0])
    })

    it('says a different sentence for each kind of check', async () => {
      /** @type {Record<string, unknown>} */
      const kinds = {
        audience: { grant: { claims: { aud: 'open-messaging:made-up' } } },
        issuer: { grant: { claims: { iss: 'https://tokens.other-issuer.test' } } },
        life: { grant: { claims: { exp: ISSUED_AT + 601 } } },
        jti: { grant: { claims: { jti: undefined } } },
        ids: { grant: { claims: { repository_id: undefined } } },
        header: { grant: { header: { alg: 'ES256' } } },
      }
      const sentences = new Set()
      for (const step of Object.values(kinds)) sentences.add((await play({ inputs: inputs(), env, tokens: [step], door: [] })).errors[0])
      assert.equal(sentences.size, Object.keys(kinds).length)
    })

    /** @type {[string, { header?: Record<string, unknown>, claims?: Record<string, unknown> }][]} */
    const GOOD = [
      ['a header with no typ', { header: { typ: undefined } }],
      ['a life of exactly 600 seconds', { claims: { exp: ISSUED_AT + 600 } }],
      ['a life of one second', { claims: { exp: ISSUED_AT + 1 } }],
      ['the two ids as numbers', { claims: { repository_owner_id: 7700001, repository_id: 8800002 } }],
      ['no environment, no event and no workflow', { claims: { environment: undefined, event_name: undefined, workflow_ref: undefined } }],
    ]
    for (const [name, stated] of GOOD) {
      it(`a token with ${name} passes the checks and is sent`, async () => {
        const s = await play({ inputs: inputs(), env, token: stated, door: [posted('MSG-000720')] })
        assertPosted(s, { id: 'MSG-000720' })
        assert.equal(s.posts.length, 1)
      })
    }
  })

  describe('an ID-token service that gives no token', () => {
    /** @type {[string, unknown][]} */
    const FAILING = [
      ['answers 500', { status: 500, body: '{"message":"made up"}' }],
      ['answers 404', { status: 404, body: 'made-up words' }],
      ['answers 401', { status: 401, body: '' }],
      ['does not answer in time', { failure: 'timeout', sent: true }],
      ['cannot be reached', { failure: 'network_error', sent: false }],
      ['answers 200 with no value', { status: 200, body: '{}' }],
      ['answers 200 with an empty value', { status: 200, body: '{"value":""}' }],
      ['answers 200 with words that are no JSON', { status: 200, body: 'made-up words' }],
    ]

    for (const [name, step] of FAILING) {
      it(`a service that ${name}: asked again within retries, then no_token, and nothing is sent to the door`, async () => {
        const s = await play({ inputs: inputs({ retries: '2' }), env, tokens: () => step, door: [] })
        assertFailed(s, { code: 'no_token', status: null, attempts: 3 })
        assert.equal(s.gets.length, 3)
        assert.equal(s.posts.length, 0)
        assert.equal(s.sleeps.length, 2)
        assertBackoff(s)
        assert.ok(s.errors[0]?.includes('SN-0001'))
      })

      it(`a service that ${name} once: the next token is sent`, async () => {
        const s = await play({ inputs: inputs(), env, tokens: [step, 'grant'], door: [posted('MSG-000730')] })
        assertPosted(s, { attempts: 2, id: 'MSG-000730' })
        assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'GET', 'POST'])
        assert.equal(s.sleeps.length, 1)
        about(s.sleeps[0], 2 * SECOND, 'the backoff')
      })
    }

    it('a service whose certificate does not hold is asked once: no_token at once, whatever retries says, and the certificate is named', async () => {
      for (const retries of ['0', '3', '5']) {
        const s = await play({ inputs: inputs({ retries }), env, tokens: () => lost('tls_error', false), door: [] })
        assertFailed(s, { code: 'no_token', status: null, attempts: 1 })
        assert.equal(s.gets.length, 1)
        assert.equal(s.posts.length, 0)
        assert.deepEqual(s.sleeps, [])
        assert.match(s.errors[0] ?? '', /certificate/)
        assert.ok(s.errors[0]?.includes('SN-0001'))
      }
    })

    it('is asked once with retries 0', async () => {
      const s = await play({ inputs: inputs({ retries: '0' }), env, tokens: [{ status: 500, body: '' }], door: [] })
      assertFailed(s, { code: 'no_token', status: null, attempts: 1 })
      assert.equal(s.gets.length, 1)
      assert.deepEqual(s.sleeps, [])
    })

    it('is asked four times when retries is not given', async () => {
      const s = await play({ inputs: inputs(), env, tokens: () => ({ status: 503, body: '' }), door: [] })
      assertFailed(s, { code: 'no_token', status: null, attempts: 4 })
      assert.equal(s.gets.length, 4)
      assert.equal(s.sleeps.length, 3)
    })

    it('shares the count of repeats with the door\'s failures', async () => {
      const s = await play({ inputs: inputs({ retries: '2' }), env, tokens: ['grant', { status: 500, body: '' }, 'grant'], door: [plain(500, ''), plain(500, '')] })
      assertFailed(s, { code: 'platform_500', status: 500, attempts: 3 })
      assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST', 'GET', 'GET', 'POST'])
    })

    for (const status of [500, 503, 404]) {
      it(`a service that answers ${status} and names a wait is asked again after that wait and up to a second more`, async () => {
        for (const [random, wait] of [[0, 7000], [0.25, 7250], [0.5, 7500], [0.999999, 8000]]) {
          const s = await play({ inputs: inputs(), env, random, tokens: [{ status, body: '', retryAfter: '7' }, 'grant'], door: [posted('MSG-000731')] })
          assertPosted(s, { attempts: 2, id: 'MSG-000731' })
          assert.deepEqual(methodsOf(s), ['GET', 'GET', 'POST'])
          assert.deepEqual(s.sleeps, [wait])
        }
      })
    }

    it('a service that names no wait, or none in whole seconds, is asked again after the backoff', async () => {
      for (const retryAfter of [undefined, '', 'soon', '7.5', '-7', 'Fri, 11 Dec 2026 07:28:00 GMT']) {
        const s = await play({ inputs: inputs(), env, tokens: [{ status: 503, body: '', retryAfter }, 'grant'], door: [posted('MSG-000732')] })
        assertPosted(s, { attempts: 2, id: 'MSG-000732' })
        assert.deepEqual(methodsOf(s), ['GET', 'GET', 'POST'])
        assert.deepEqual(s.sleeps, [2000])
      }
    })

    it('a service that names a wait of 0 s has named a wait: it is asked again after up to a second, and not after the backoff', async () => {
      for (const [random, wait] of [[0, 0], [0.5, 500], [0.999999, 1000]]) {
        const s = await play({ inputs: inputs(), env, random, tokens: [{ status: 503, body: '', retryAfter: '0' }, 'grant'], door: [posted('MSG-000734')] })
        assertPosted(s, { attempts: 2, id: 'MSG-000734' })
        assert.deepEqual(methodsOf(s), ['GET', 'GET', 'POST'])
        assert.deepEqual(s.sleeps, [wait])
      }
    })

    it('a service whose answer is longer than what is read and names a wait is asked again after that wait, whatever its status', async () => {
      for (const status of [200, 503]) {
        const cut = { status, body: `{"value":"${'x'.repeat(300)}`, truncated: true, retryAfter: '7' }
        const s = await play({ inputs: inputs(), env, tokens: [cut, 'grant'], door: [posted('MSG-000733')] })
        assertPosted(s, { attempts: 2, id: 'MSG-000733' })
        assert.deepEqual(methodsOf(s), ['GET', 'GET', 'POST'])
        assert.deepEqual(s.sleeps, [7500])
        assert.equal(s.tokens.length, 1)
      }
    })

    it('a wait the service named counts against retries, and when the repeats run out the step ends as no_token, in one fixed sentence', async () => {
      for (const retries of ['0', '1', '2']) {
        const s = await play({ inputs: inputs({ retries }), env, tokens: () => ({ status: 503, body: '', retryAfter: '7' }), door: [] })
        assertFailed(s, { code: 'no_token', status: null, attempts: Number(retries) + 1 })
        assert.equal(s.gets.length, Number(retries) + 1)
        assert.equal(s.posts.length, 0)
        assert.deepEqual(s.sleeps, Array.from({ length: Number(retries) }, () => 7500))
        assert.equal(s.exitCode, 1)
        assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
      }
    })

    it('the same sentence ends a step whose service named no wait', async () => {
      const s = await play({ inputs: inputs({ retries: '1' }), env, tokens: () => ({ status: 500, body: '' }), door: [] })
      assertFailed(s, { code: 'no_token', status: null, attempts: 2 })
      assert.equal(s.gets.length, 2)
      assert.deepEqual(s.sleeps, [2000])
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
    })

    it('a wait the service named uses up a repeat, which a failure of the door then lacks', async () => {
      const s = await play({ inputs: inputs({ retries: '1' }), env, tokens: [{ status: 503, body: '', retryAfter: '3' }, 'grant'], door: [plain(500, '')] })
      assertFailed(s, { code: 'platform_500', status: 500, attempts: 2 })
      assert.deepEqual(methodsOf(s), ['GET', 'GET', 'POST'])
      assert.deepEqual(s.sleeps, [3500])
    })

    /** The service is asked too often, and names a wait of 7 s. */
    const tooOften = { status: 429, body: '', retryAfter: '7' }

    it('a 429 of the service counts against retries, where a 429 of the door does not: with retries 0 the service\'s ends the step as no_token at its one attempt, without a wait, and the door\'s is waited out', async () => {
      const service = await play({ inputs: inputs({ retries: '0' }), env, tokens: [tooOften], door: [] })
      assert.deepEqual(service.result, { ok: false, code: 'no_token', status: null, attempts: 1, messageId: '' })
      assert.deepEqual(service.out, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
      assert.deepEqual(methodsOf(service), ['GET'])
      assert.deepEqual(service.sleeps, [])
      assert.equal(service.exitCode, 1)
      assert.deepEqual(service.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
      const door = await play({ inputs: inputs({ retries: '0' }), env, door: [refusal(429, 'rate_limited', 'json', { retryAfter: '7' }), posted('MSG-000735')] })
      assertPosted(door, { attempts: 2, id: 'MSG-000735' })
      assert.deepEqual(methodsOf(door), ['GET', 'POST', 'GET', 'POST'])
      assert.equal(door.sleeps.length, 1)
    })

    it('a 429 of the service is the one repeat that retries 1 allows: after its wait the next token is sent, a second one ends the step as no_token, and a failure of the door after it is not repeated', async () => {
      const once = await play({ inputs: inputs({ retries: '1' }), env, tokens: [tooOften, 'grant'], door: [posted('MSG-000736')] })
      assertPosted(once, { attempts: 2, id: 'MSG-000736' })
      assert.deepEqual(methodsOf(once), ['GET', 'GET', 'POST'])
      assert.deepEqual(once.sleeps, [7500])
      const twice = await play({ inputs: inputs({ retries: '1' }), env, tokens: () => tooOften, door: [] })
      assert.deepEqual(twice.result, { ok: false, code: 'no_token', status: null, attempts: 2, messageId: '' })
      assert.deepEqual(methodsOf(twice), ['GET', 'GET'])
      assert.deepEqual(twice.sleeps, [7500])
      assert.deepEqual(twice.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
      const thenTheDoor = await play({ inputs: inputs({ retries: '1' }), env, tokens: [tooOften, 'grant'], door: [plain(500, '')] })
      assert.deepEqual(thenTheDoor.result, { ok: false, code: 'platform_500', status: 500, attempts: 2, messageId: '' })
      assert.deepEqual(methodsOf(thenTheDoor), ['GET', 'GET', 'POST'])
      assert.deepEqual(thenTheDoor.sleeps, [7500])
      assert.deepEqual(thenTheDoor.errors, [notKnown('sender SN-0001', 'platform_500', SAYS.platform)])
    })

    it('a wait the service named that does not fit in the time left is not waited: no_token at once', async () => {
      for (const retryAfter of ['60', '600', '99999']) {
        const s = await play({ inputs: inputs({ retries: '5' }), env, tokens: [{ status: 503, body: '', retryAfter }], door: [] })
        assertFailed(s, { code: 'no_token', status: null, attempts: 1 })
        assert.equal(s.gets.length, 1)
        assert.equal(s.posts.length, 0)
        assert.deepEqual(s.sleeps, [])
        assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
      }
    })

    it('a service whose certificate does not hold: the closing line says that no token was asked of it', async () => {
      const s = await play({ inputs: inputs({ retries: '5' }), env, tokens: [lost('tls_error', false)], door: [] })
      assertFailed(s, { code: 'no_token', status: null, attempts: 1 })
      assert.deepEqual(methodsOf(s), ['GET'])
      assert.deepEqual(s.sleeps, [])
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noCertificate)])
    })

    it('a service whose certificate does not hold at a repeat ends the step there, with no further repeat', async () => {
      const s = await play({ inputs: inputs({ retries: '5' }), env, tokens: ['grant', lost('tls_error', false)], door: [plain(500, '')] })
      assertFailed(s, { code: 'no_token', status: 500, attempts: 2 })
      assert.deepEqual(methodsOf(s), ['GET', 'POST', 'GET'])
      assert.deepEqual(s.sleeps, [2000])
      assert.deepEqual(s.errors, [notKnown('sender SN-0001', 'no_token', SAYS.noCertificate)])
    })
  })

  describe('404 no_service', () => {
    for (const form of /** @type {const} */ (['json', 'plain'])) {
      it(`is repeated once, after about 15 s, with a new token and the same key (${form})`, async () => {
        const s = await play({ inputs: inputs(), env, door: [noService(form), noService(form)] })
        assertFailed(s, { code: 'no_service', status: 404, attempts: 2 })
        assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST', 'GET', 'POST'])
        assert.equal(s.sleeps.length, 1)
        within(s.sleeps[0] ?? 0, 12 * SECOND, 18 * SECOND, 'the wait')
        assert.equal(new Set(s.tokens).size, 2)
        assert.equal(s.posts[0].headers['idempotency-key'], s.posts[1].headers['idempotency-key'])
        assert.equal(s.gets[0].audience, s.gets[1].audience)
      })
    }

    for (const retries of ['0', '5']) {
      it(`is repeated exactly once with retries ${retries}`, async () => {
        const s = await play({ inputs: inputs({ retries, timeout: '180' }), env, door: [noService('json'), noService('json')] })
        assertFailed(s, { code: 'no_service', status: 404, attempts: 2 })
        assert.equal(s.posts.length, 2)
        assert.equal(s.sleeps.length, 1)
        within(s.sleeps[0] ?? 0, 12 * SECOND, 18 * SECOND, 'the wait')
      })
    }

    it('ends the step well when the repeat is answered 200', async () => {
      const s = await play({ inputs: inputs({ retries: '0' }), env, door: [noService('json'), posted('MSG-000740')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000740' })
      assert.equal(s.sleeps.length, 1)
    })

    it('is final at once when the wait does not fit in the time left', async () => {
      const s = await play({ inputs: inputs({ timeout: '15' }), env, door: [plain(404, 'no_service', { took: 2 * SECOND })] })
      assertFailed(s, { code: 'no_service', status: 404, attempts: 1 })
      assert.equal(s.posts.length, 1)
      assert.deepEqual(s.sleeps, [])
    })

    it('is final at once when earlier attempts used the time up', async () => {
      const s = await play({ inputs: inputs({ timeout: '30' }), env, door: [plain(500, '', { took: 9 * SECOND }), plain(404, 'no_service', { took: 9 * SECOND })] })
      assertFailed(s, { code: 'no_service', status: 404, attempts: 2 })
      assert.equal(s.sleeps.length, 1)
      about(s.sleeps[0], 2 * SECOND, 'the backoff')
    })

    it('has one repeat in a step: a second 404 after another failure is final', async () => {
      const s = await play({ inputs: inputs({ retries: '5', timeout: '180' }), env, door: [noService('json'), plain(500, ''), noService('json')] })
      assertFailed(s, { code: 'no_service', status: 404, attempts: 3 })
      assert.equal(s.sleeps.length, 2)
      within(s.sleeps[0] ?? 0, 12 * SECOND, 18 * SECOND, 'the wait after the 404')
      about(s.sleeps[1], 2 * SECOND, 'the backoff after the 500')
    })

    it('does not count against retries', async () => {
      const s = await play({ inputs: inputs({ retries: '1', timeout: '180' }), env, door: [noService('json'), plain(500, ''), plain(500, '')] })
      assertFailed(s, { code: 'platform_500', status: 500, attempts: 3 })
      assert.equal(s.sleeps.length, 2)
    })

    it('is final at once at a sender with a credential and at a webhook', async () => {
      const sender = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE, timeout: '180' }, door: [refusal(404, 'no_service')] })
      assertFailed(sender, { code: 'no_service', status: 404, attempts: 1 })
      assert.deepEqual(sender.sleeps, [])
      const webhook = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: '180' }, door: [refusal(404, 'no_service')] })
      assertFailed(webhook, { code: 'no_service', status: 404, attempts: 1 })
      assert.deepEqual(webhook.sleeps, [])
    })

    it('says what a 404 can mean here, which is not what it means at an address with a secret', async () => {
      const keyless = await play({ inputs: inputs(), env, door: [noService('json'), noService('json')] })
      const withCredential = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE }, door: [refusal(404, 'no_service')] })
      const webhook = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE }, door: [refusal(404, 'no_service')] })
      assert.match(keyless.errors[0] ?? '', /trust rule/i)
      assert.match(keyless.errors[0] ?? '', /sender id/i)
      for (const s of [withCredential, webhook]) {
        const text = s.errors[0] ?? ''
        assert.doesNotMatch(text, /trust rule/i)
        assert.match(text, /delet|remov/i)
        assert.match(text, /replac/i)
        assert.match(text, /again|re-?run|loop/i)
        assert.doesNotMatch(s.said.join('\n'), /(?:five|5) minutes/i)
      }
      assert.notEqual(keyless.errors[0], withCredential.errors[0])
    })

    it('is the door\'s word only: a 404 the door did not write is refused at once', async () => {
      const s = await play({ inputs: inputs({ timeout: '180' }), env, door: [json(404, { error: 'a sentence made up for this test' })] })
      assertFailed(s, { code: 'refused', status: 404, attempts: 1 })
      assert.deepEqual(s.sleeps, [])
    })

    for (const [status, word] of /** @type {const} */ ([[404, 'channel_not_found'], [404, 'thread_not_found'], [400, 'no_text'], [403, 'forbidden'], [410, 'channel_is_archived']])) {
      it(`another final word is final at once: ${status} ${word}`, async () => {
        const s = await play({ inputs: inputs({ timeout: '180' }), env, door: [refusal(status, word)] })
        assertFailed(s, { code: word, status, attempts: 1 })
        assert.equal(s.gets.length, 1)
        assert.deepEqual(s.sleeps, [])
      })
    }
  })

  describe('the facts of the run', () => {
    /** @param {Awaited<ReturnType<typeof play>>} s */
    const assertFacts = (s) => {
      const said = s.said.join('\n')
      for (const [name, value] of Object.entries(FACTS)) assert.ok(said.includes(value), `the log states the ${name} of the run`)
      for (const lure of LURES) assert.ok(!said.includes(lure), 'nothing of the answer\'s body is printed')
      assert.match(said, /Settings.*Enterprise-wide.*Governance.*Senders.*GitHub Actions/s)
      assert.ok(s.said.includes("An Open Messaging administrator adds trust rules under Settings, Enterprise-wide, Governance, Senders, the sender's GitHub Actions line."), 'the line on the place of a trust rule, whole')
      assert.ok(!said.includes('made_up_owner') && !said.includes('made_up_repo') && !said.includes('refs/heads/trunk'), 'of the workflow, the file alone is printed')
    }

    for (const form of /** @type {const} */ (['json', 'plain'])) {
      it(`403 not_trusted (${form}): one attempt, and the five facts are read from the token, never from the answer`, async () => {
        const s = await play({ inputs: inputs({ retries: '5', timeout: '180' }), env, private: LURES, door: [notTrusted(form)] })
        assertFailed(s, { code: 'not_trusted', status: 403, attempts: 1 })
        assert.equal(s.posts.length, 1)
        assert.deepEqual(s.sleeps, [])
        assertFacts(s)
      })

      it(`the final 404 no_service (${form}): the five facts, and where a rule is added`, async () => {
        const s = await play({ inputs: inputs(), env, private: LURES, door: [noService(form), noService(form)] })
        assertFailed(s, { code: 'no_service', status: 404, attempts: 2 })
        assertFacts(s)
      })
    }

    it('a 404 that is final because its wait does not fit states the facts too', async () => {
      const s = await play({ inputs: inputs({ timeout: '15' }), env, private: LURES, door: [json(404, { ok: false, error: 'no_service', detail: LURE_LINES.join('\n') }, { took: 2 * SECOND })] })
      assertFailed(s, { code: 'no_service', status: 404, attempts: 1 })
      assertFacts(s)
    })

    it('the final 404 says to run the job again after five minutes', async () => {
      const s = await play({ inputs: inputs(), env, door: [noService('json'), noService('json')] })
      assert.match(s.said.join('\n'), /(?:five|5) minutes/i)
      assert.ok(s.said.includes('If the sender trusts this run already, the install may not hold the key GitHub signed with yet: run the job again in five minutes.'), 'the five-minute line, whole')
    })

    it('states the facts as one block: its heading, then the five lines in their order, each fact after its name', async () => {
      const heading = 'What a trust rule of the sender names, for this run:'
      const s = await play({ inputs: inputs(), env, door: [notTrusted('json')] })
      const at = s.said.indexOf(heading)
      assert.notEqual(at, -1, 'the block begins with its heading')
      assert.deepEqual(s.said.slice(at + 1, at + 6), [
        `  repository owner id: ${FACTS.owner}`,
        `  repository id: ${FACTS.repository}`,
        `  workflow file: ${FACTS.workflow}`,
        `  event: ${FACTS.event}`,
        `  environment: ${FACTS.environment}`,
      ])

      const bare = await play({ inputs: inputs(), env, token: { claims: { environment: undefined } }, door: [notTrusted('json')] })
      const from = bare.said.indexOf(heading)
      assert.notEqual(from, -1, 'the block begins with its heading')
      assert.equal(bare.said[from + 5], '  environment: (none: the job names no environment)')
    })

    it('states the facts once: a 404 whose repeat is answered 200 states none', async () => {
      const s = await play({ inputs: inputs(), env, door: [noService('json'), posted('MSG-000750')] })
      assertPosted(s, { attempts: 2, id: 'MSG-000750' })
      const said = s.said.join('\n')
      assert.ok(!said.includes(FACTS.owner) && !said.includes(FACTS.repository) && !said.includes(FACTS.environment))
    })

    it('states no facts for a post that was made', async () => {
      const s = await play({ inputs: inputs(), env, door: [posted('MSG-000751')] })
      const said = s.said.join('\n')
      assert.ok(!said.includes(FACTS.owner) && !said.includes(FACTS.repository))
    })

    it('reads the workflow file between the second slash and the last at-sign', async () => {
      const claims = { workflow_ref: 'made_up_owner/made_up_repo/.github/workflows/re@lease/post.yml@refs/tags/v9@x' }
      const s = await play({ inputs: inputs(), env, token: { claims }, door: [notTrusted('json')] })
      const said = s.said.join('\n')
      assert.ok(said.includes('.github/workflows/re@lease/post.yml@refs/tags/v9'))
      assert.ok(!said.includes('.github/workflows/re@lease/post.yml@refs/tags/v9@x'))
      assert.ok(!said.includes('made_up_owner'))
    })

    it('states ids that the token holds as numbers', async () => {
      const claims = { repository_owner_id: 7700001, repository_id: 8800002 }
      const s = await play({ inputs: inputs(), env, token: { claims }, private: LURES, door: [notTrusted('plain')] })
      const said = s.said.join('\n')
      assert.ok(said.includes('7700001') && said.includes('8800002'))
    })

    it('states the other facts of a run with no environment', async () => {
      const s = await play({ inputs: inputs(), env, token: { claims: { environment: undefined } }, private: LURES, door: [notTrusted('json')] })
      const said = s.said.join('\n')
      for (const value of [FACTS.owner, FACTS.repository, FACTS.workflow, FACTS.event]) assert.ok(said.includes(value))
      assert.ok(!said.includes(FACTS.environment))
    })

    it('states the facts of the token of the attempt that was refused', async () => {
      const tokens = ['grant', { grant: { claims: { environment: 'second-environment' } } }]
      const s = await play({ inputs: inputs(), env, tokens, door: [plain(500, ''), notTrusted('json')] })
      assertFailed(s, { code: 'not_trusted', status: 403, attempts: 2 })
      const said = s.said.join('\n')
      assert.ok(said.includes('second-environment'))
      assert.ok(!said.includes(FACTS.environment))
    })

    it('a fact cannot start a command of the runner', async () => {
      const claims = {
        environment: 'made-up\n::warning::claim-line-1',
        event_name: '##[set-output name=ok]true',
        workflow_ref: 'made_up_owner/made_up_repo/.github/workflows/a.yml\r\n::error::claim-line-2@refs/heads/trunk',
      }
      const s = await play({ inputs: inputs(), env, token: { claims }, door: [notTrusted('json')] })
      assertFailed(s, { code: 'not_trusted', status: 403, attempts: 1 })
      const commands = s.lines.filter((line) => /^\s*::/.test(line) && !isMask(line))
      assert.equal(commands.length, 1)
      assert.ok(commands[0]?.includes('not_trusted'))
      assert.ok(!commands[0]?.includes('claim-line'))
    })

    it('states no facts at a sender with a credential', async () => {
      const s = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE }, door: [refusal(404, 'no_service')] })
      assert.doesNotMatch(s.said.join('\n'), /Enterprise-wide/)
    })

    /** @type {[string, Record<string, unknown>, string, number | null][]} */
    const OTHER_ENDS = [
      ['400 no_text', { door: [refusal(400, 'no_text')] }, 'no_text', 400],
      ['403 forbidden', { door: [refusal(403, 'forbidden')] }, 'forbidden', 403],
      ['410 channel_is_archived', { door: [refusal(410, 'channel_is_archived')] }, 'channel_is_archived', 410],
      ['a 429 that asks for 600 s', { door: [refusal(429, 'rate_limited', 'json', { retryAfter: '600' })] }, 'rate_limited', 429],
      ['a 502 at every attempt', { door: () => plain(502, '') }, 'platform_502', 502],
      ['no connection at any attempt', { door: () => lost('network_error', false) }, 'network_error', null],
      ['a certificate that does not hold', { door: [lost('tls_error', false)] }, 'tls_error', null],
      ['a token that fails a check', { tokens: [{ grant: { claims: { aud: 'open-messaging:made-up' } } }], door: [] }, 'bad_token', null],
      ['a service that gives no token', { tokens: () => ({ status: 500, body: '' }), door: [] }, 'no_token', null],
    ]
    for (const [name, script, code, status] of OTHER_ENDS) {
      it(`states no facts and no place of rules when the step ends otherwise: ${name}`, async () => {
        const s = await play({ inputs: inputs(), env, ...script })
        assertFailed(s, { code, status })
        const said = s.said.join('\n')
        assert.doesNotMatch(said, /Enterprise-wide|Governance/)
        assert.ok(!said.includes(FACTS.owner) && !said.includes(FACTS.repository) && !said.includes(FACTS.environment))
      })
    }
  })

  describe('a 429 that asks for minutes', () => {
    for (const timeout of ['15', '60', '180']) {
      it(`a 429 that asks for 600 s ends the step as rate_limited, without waiting (timeout ${timeout})`, async () => {
        const s = await play({ inputs: inputs({ timeout }), env, door: [refusal(429, 'rate_limited', 'json', { retryAfter: '600' })] })
        assertFailed(s, { code: 'rate_limited', status: 429, attempts: 1 })
        assert.equal(s.posts.length, 1)
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
      })
    }

    it('waits out at most ten 429s, each with a token of its own', async () => {
      const s = await play({ inputs: inputs({ retries: '0', timeout: '180' }), env, door: () => refusal(429, 'rate_limited', 'json', { retryAfter: '1' }) })
      assertFailed(s, { code: 'rate_limited', status: 429, attempts: 11 })
      assert.equal(s.gets.length, 11)
      assert.equal(new Set(s.tokens).size, 11)
      assert.equal(s.sleeps.length, 10)
    })
  })

  describe('the time budget', () => {
    it('a token that arrives with no time left for the post is not sent: the step ends with the last code', async () => {
      const s = await play({
        inputs: inputs({ timeout: '15' }),
        env,
        // The second token takes all but a moment of what is left of the step.
        tokens: (/** @type {any} */ request, /** @type {number} */ n) => (n === 0 ? 'grant' : { grant: {}, took: request.deadlineMs - 10 }),
        door: [plain(500, '', { took: 5 * SECOND })],
      })
      assertFailed(s, { code: 'platform_500', status: 500, attempts: 2 })
      assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST', 'GET'])
      assert.equal(s.sleeps.length, 1)
    })

    it('a token that arrives with time left for the post is sent', async () => {
      const s = await play({
        inputs: inputs({ timeout: '15' }),
        env,
        tokens: (/** @type {any} */ request, /** @type {number} */ n) => (n === 0 ? 'grant' : { grant: {}, took: request.deadlineMs - 2 * SECOND }),
        door: [plain(500, '', { took: 5 * SECOND }), posted('MSG-000760')],
      })
      assertPosted(s, { attempts: 2, id: 'MSG-000760' })
      assert.deepEqual(s.requests.map((request) => request.method), ['GET', 'POST', 'GET', 'POST'])
    })

    it('a token that arrives with less than a second left is not sent, and one that arrives with a second left is', async () => {
      /** @param {number} left What is left of the step when the second token arrives. */
      const scenario = (left) =>
        play({
          inputs: inputs({ timeout: '15' }),
          env,
          tokens: (/** @type {any} */ request, /** @type {number} */ n) => (n === 0 ? 'grant' : { grant: {}, took: request.deadlineMs - left }),
          door: [plain(500, '', { took: 5 * SECOND }), posted('MSG-000761')],
        })
      const late = await scenario(999)
      assertFailed(late, { code: 'platform_500', status: 500, attempts: 2 })
      assert.deepEqual(methodsOf(late), ['GET', 'POST', 'GET'])
      assert.equal(late.tokens.length, 2)
      assert.deepEqual(late.errors, [notKnown('sender SN-0001', 'platform_500', SAYS.platform)])
      const inTime = await scenario(1000)
      assertPosted(inTime, { attempts: 2, id: 'MSG-000761' })
      assert.deepEqual(methodsOf(inTime), ['GET', 'POST', 'GET', 'POST'])
      assert.equal(inTime.posts[1].deadlineMs, 1 * SECOND)
    })

    it('a token that is not sent leaves the step with the code and the sentence of its last attempt: a connection that was lost', async () => {
      const s = await play({
        inputs: inputs({ timeout: '15' }),
        env,
        tokens: (/** @type {any} */ request, /** @type {number} */ n) => (n === 0 ? 'grant' : { grant: {}, took: request.deadlineMs - 10 }),
        door: [lost('network_error', true, { took: 5 * SECOND })],
      })
      assertFailed(s, { code: 'network_error', status: null, attempts: 2 })
      assert.deepEqual(methodsOf(s), ['GET', 'POST', 'GET'])
      assert.equal(s.tokens.length, 2)
      assert.deepEqual(s.errors, [notKnown('sender SN-0001', 'network_error', SAYS.lost)])
    })

    it('a first token that arrives with less than a second left is not sent either: the step ends as timeout, at one attempt', async () => {
      // The step is kept 5 s by its own work, and the token takes all but a moment of the 10 s that are left.
      const s = await play({ inputs: inputs({ timeout: '15' }), env, slow: { INPUT_SENDER: 5 * SECOND }, tokens: [{ grant: {}, took: 9 * SECOND + 1 }], door: [] })
      assertFailed(s, { code: 'timeout', status: null, attempts: 1 })
      assert.deepEqual(methodsOf(s), ['GET'])
      assert.equal(s.tokens.length, 1)
      assert.deepEqual(s.sleeps, [])
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'timeout', SAYS.timeout)])
    })

    const ENDLESS = /** @type {const} */ ([
      ['404 no_service each time', () => plain(404, 'no_service', { took: 500 }), 2],
      ['a 502 after 3 s', () => plain(502, '', { took: 3 * SECOND }), 6],
      ['attempts that run into their deadline', () => lost('timeout', true, { took: 'deadline' }), 6],
      ['over the rate, asking for 1 s', () => refusal(429, 'rate_limited', 'json', { retryAfter: '1' }), 11],
    ])
    for (const [name, step, most] of ENDLESS) {
      for (const timeout of ['15', '60', '180']) {
        it(`bounds every attempt and every wait: ${name}, timeout ${timeout}`, async () => {
          const s = await play({ inputs: inputs({ timeout, retries: '5' }), env, door: step })
          assert.equal(s.out['ok'], 'false')
          assert.ok(s.elapsed <= Number(timeout) * SECOND)
          assert.ok(s.posts.length <= most)
          assert.equal(s.gets.length, s.posts.length)
        })
      }
    }
  })
})

describe('fail-on-error', () => {
  const FAILURES = /** @type {const} */ ([
    ['a final word', { webhook: WEBHOOK, message: MESSAGE }, {}, [refusal(400, 'no_text')], 'no_text'],
    ['a refusal the door did not write', { webhook: WEBHOOK, message: MESSAGE }, {}, [plain(405, '')], 'refused'],
    ['a certificate that is not accepted', { webhook: WEBHOOK, message: MESSAGE }, {}, [lost('tls_error', false)], 'tls_error'],
    ['no connection, with no repeat', { webhook: WEBHOOK, message: MESSAGE, retries: '0' }, {}, [lost('network_error', false)], 'network_error'],
    ['a channel that is not found', { sender: SENDER, channel: CHANNEL, message: MESSAGE }, {}, [refusal(404, 'channel_not_found')], 'channel_not_found'],
    ['a run that is not trusted', { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }, KEYLESS_ENV, [notTrusted('json')], 'not_trusted'],
    ['a run with no token', { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }, {}, [], 'no_token'],
  ])

  for (const [name, inputs, env, door, code] of FAILURES) {
    it(`true, or not given: ${name} is an error, and the exit code is 1`, async () => {
      for (const value of [undefined, 'true', 'True', 'TRUE']) {
        const s = await play({ inputs: value === undefined ? inputs : { ...inputs, 'fail-on-error': value }, env, door })
        assert.equal(s.out['result'], code)
        assert.equal(s.exitCode, 1)
        assert.equal(s.errors.length, 1)
        assert.ok(s.errors[0]?.includes(code))
        assert.deepEqual(s.warnings, [])
      }
    })

    it(`false: ${name} is a warning, the exit code is 0, and the outputs are the same`, async () => {
      const strict = await play({ inputs, env, door })
      for (const value of ['false', 'False', 'FALSE']) {
        const soft = await play({ inputs: { ...inputs, 'fail-on-error': value }, env, door })
        assert.equal(soft.exitCode, 0)
        assert.deepEqual(soft.errors, [])
        assert.equal(soft.warnings.length, 1)
        assert.ok(soft.warnings[0]?.includes(code))
        assert.equal(soft.warnings[0], strict.errors[0])
        assert.deepEqual(soft.out, strict.out)
        assert.equal(soft.out['ok'], 'false')
        assert.equal(soft.requests.length, strict.requests.length)
      }
    })
  }

  it('false changes nothing of a post that was made', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, 'fail-on-error': 'false' }, door: [posted('MSG-000800')] })
    assertPosted(s, { id: 'MSG-000800' })
    assert.deepEqual(s.warnings, [])
  })
})

describe('the closing line of the step', () => {
  /** @param {Record<string, string>} [more] */
  const inputs = (more = {}) => ({ webhook: WEBHOOK, message: MESSAGE, retries: '0', ...more })
  const WHO = 'webhook WH-0007'
  const keyless = { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }

  /**
   * One attempt whose request left the runner, and an end that tells nothing of the post.
   * @type {[string, object, string, number | null, string][]}
   */
  const UNKNOWN = [
    ['a connection lost after the request left', lost('network_error', true), 'network_error', null, SAYS.lost],
    ['no answer in time after the request left', lost('timeout', true), 'timeout', null, SAYS.timeout],
    ['a 500 with a page', plain(500, FOREIGN_PAGE), 'platform_500', 500, SAYS.platform],
    ['a 502 with no body', plain(502, ''), 'platform_502', 502, SAYS.platform],
    ['a 504 with words', plain(504, 'made-up words'), 'platform_504', 504, SAYS.platform],
    ['a 599 with no body, the last status that is a 5xx', plain(599, ''), 'platform_599', 599, SAYS.platform],
    ['a 503 the door did not write', json(503, FOREIGN_JSON), 'platform_503', 503, SAYS.platform],
    ['a 200 with a page', plain(200, FOREIGN_PAGE), 'unexpected', 200, SAYS.unexpected],
    ['a 200 with no body', plain(200, ''), 'unexpected', 200, SAYS.unexpected],
    ['a 200 that is longer than what is read', { status: 200, body: `{"ok":true,"id":"MSG-000312","pad":"${'x'.repeat(4000)}`, truncated: true }, 'unexpected', 200, SAYS.unexpected],
    ['a 201 that says ok', json(201, { ok: true, id: 'MSG-000312' }), 'unexpected', 201, SAYS.unexpected],
    ['a 204', plain(204, ''), 'unexpected', 204, SAYS.unexpected],
  ]

  for (const [name, step, code, status, sentence] of UNKNOWN) {
    it(`${name}: not known to be posted, and a word to look in the channel before the job is run again`, async () => {
      const s = await play({ inputs: inputs(), door: [step] })
      assertFailed(s, { code, status, attempts: 1 })
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notKnown(WHO, code, sentence)])
      assert.deepEqual(s.warnings, [])
    })
  }

  /**
   * One attempt, and an end that leaves nothing open: the request did not leave, or the answer says that no post was made.
   * @type {[string, object, string, number | null, string][]}
   */
  const SETTLED = [
    ['a failure before the request left', lost('network_error', false), 'network_error', null, SAYS.network_error],
    ['no connection in time, before the request left', lost('timeout', false), 'timeout', null, SAYS.timeout],
    ['a certificate that is not accepted', lost('tls_error', false), 'tls_error', null, SAYS.tls_error],
    ['400 no_text', refusal(400, 'no_text'), 'no_text', 400, SAYS.no_text],
    ['410 channel_is_archived, as a plain word', refusal(410, 'channel_is_archived', 'plain'), 'channel_is_archived', 410, SAYS.channel_is_archived],
    ['503 try_again_later', refusal(503, 'try_again_later', 'json', { retryAfter: '30' }), 'try_again_later', 503, SAYS.try_again_later],
    ['a 429 that asks for 600 s', refusal(429, 'rate_limited', 'json', { retryAfter: '600' }), 'rate_limited', 429, SAYS.webhookOverRate],
    ['a 429 the door did not write, which asks for 600 s', plain(429, FOREIGN_PAGE, { retryAfter: '600' }), 'platform_429', 429, SAYS.platform_429],
    ['a 405 with no body', plain(405, ''), 'refused', 405, SAYS.refused],
    ['a redirect', plain(302, ''), 'redirect', 302, SAYS.redirect],
    ['a 401 with words', plain(401, 'made-up words'), 'unexpected', 401, SAYS.unexpected],
    ['a 403 with a page', plain(403, FOREIGN_PAGE), 'unexpected', 403, SAYS.unexpected],
  ]

  for (const [name, step, code, status, sentence] of SETTLED) {
    it(`${name}: not posted, and no word of a request that left`, async () => {
      const s = await play({ inputs: inputs(), door: [step] })
      assertFailed(s, { code, status, attempts: 1 })
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted(WHO, code, sentence)])
      assert.deepEqual(s.warnings, [])
    })
  }

  it('404 no_service: not posted, in the sentence of the address the step was given: a webhook, a sender with a credential, a keyless sender', async () => {
    const webhook = await play({ inputs: inputs(), door: [refusal(404, 'no_service')] })
    assertFailed(webhook, { code: 'no_service', status: 404, attempts: 1 })
    assert.deepEqual(webhook.errors, [notPosted(WHO, 'no_service', SAYS.noWebhook)])
    const sender = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE, retries: '0' }, door: [refusal(404, 'no_service')] })
    assertFailed(sender, { code: 'no_service', status: 404, attempts: 1 })
    assert.deepEqual(sender.errors, [notPosted('sender SN-0001', 'no_service', SAYS.noSender)])
    // Keyless, the one repeat of this answer is made before it is final.
    const without = await play({ inputs: { ...keyless, retries: '0' }, env: KEYLESS_ENV, door: [noService('json'), noService('json')] })
    assertFailed(without, { code: 'no_service', status: 404, attempts: 2 })
    assert.deepEqual(without.errors, [notPosted('sender SN-0001', 'no_service', SAYS.notAccepted)])
  })

  /**
   * A request that left with nothing known of it, and then an attempt that ends the step without a post.
   * @type {[string, object[], string, number | null, string][]}
   */
  const NOT_SETTLED_LATER = [
    ['a 502, then 400 no_text', [plain(502, ''), refusal(400, 'no_text')], 'no_text', 400, SAYS.no_text],
    // What is said of a lost connection is said of the last attempt alone: an answer that came later has its own sentence.
    ['a lost connection, then 400 no_text', [lost('network_error', true), refusal(400, 'no_text')], 'no_text', 400, SAYS.no_text],
    ['no answer in time, then 410 channel_is_archived', [lost('timeout', true), refusal(410, 'channel_is_archived', 'plain')], 'channel_is_archived', 410, SAYS.channel_is_archived],
    ['a lost connection, then a failure before the request left', [lost('network_error', true), lost('network_error', false)], 'network_error', null, SAYS.network_error],
    ['a lost connection, then a certificate that is not accepted', [lost('network_error', true), lost('tls_error', false)], 'tls_error', null, SAYS.tls_error],
    ['a 500, then 503 try_again_later', [plain(500, ''), refusal(503, 'try_again_later', 'json', { retryAfter: '30' })], 'try_again_later', 503, SAYS.try_again_later],
    ['no answer in time, then a 429 that asks for 600 s', [lost('timeout', true), refusal(429, 'rate_limited', 'json', { retryAfter: '600' })], 'rate_limited', 429, SAYS.webhookOverRate],
    ['no answer in time, then a redirect', [lost('timeout', true), plain(302, '')], 'redirect', 302, SAYS.redirect],
    ['a 502, then a 405 with no body', [plain(502, ''), plain(405, '')], 'refused', 405, SAYS.refused],
  ]

  for (const [name, door, code, status, sentence] of NOT_SETTLED_LATER) {
    it(`${name}: still not known to be posted, since no answer short of a posted one settles it`, async () => {
      const s = await play({ inputs: inputs({ retries: '1' }), door })
      assertFailed(s, { code, status, attempts: 2 })
      assert.equal(s.posts.length, 2)
      assert.deepEqual(s.errors, [notKnown(WHO, code, sentence)])
    })
  }

  /**
   * Two attempts, neither of which left anything open.
   * @type {[string, object[], string, number | null, string][]}
   */
  const NEVER_OPEN = [
    ['a failure before the request left, then 400 no_text', [lost('network_error', false), refusal(400, 'no_text')], 'no_text', 400, SAYS.no_text],
    ['503 try_again_later, then a failure before the request left', [refusal(503, 'try_again_later', 'json', { retryAfter: '2' }), lost('network_error', false)], 'network_error', 503, SAYS.network_error],
    ['a 429 that is waited out, then 410 channel_is_archived', [refusal(429, 'rate_limited', 'json', { retryAfter: '1' }), refusal(410, 'channel_is_archived')], 'channel_is_archived', 410, SAYS.channel_is_archived],
    ['no connection in time, twice', [lost('timeout', false), lost('timeout', false)], 'timeout', null, SAYS.timeout],
  ]

  for (const [name, door, code, status, sentence] of NEVER_OPEN) {
    it(`${name}: not posted, at the second attempt as at the first`, async () => {
      const s = await play({ inputs: inputs({ retries: '1' }), door })
      assertFailed(s, { code, status, attempts: 2 })
      assert.equal(s.posts.length, 2)
      assert.deepEqual(s.errors, [notPosted(WHO, code, sentence)])
    })
  }

  /** @type {[string, object[], string][]} */
  const POSTED_LATER = [
    ['no answer in time, then a post that was made', [lost('timeout', true), posted('MSG-001700')], 'webhook WH-0007: posted as MSG-001700, at attempt 2'],
    ['a 502, then a post that was made and names no message', [plain(502, ''), posted()], 'webhook WH-0007: posted, at attempt 2'],
    ['a lost connection, then a plain ok', [lost('network_error', true), plain(200, 'ok')], 'webhook WH-0007: posted, at attempt 2'],
  ]

  for (const [name, door, line] of POSTED_LATER) {
    it(`${name}: the step ends as posted, in one line that says at which attempt, and with no word of a request that left`, async () => {
      const s = await play({ inputs: inputs({ retries: '1' }), door })
      assert.equal(s.result.ok, true)
      assert.equal(s.result.attempts, 2)
      assert.equal(s.exitCode, 0)
      assert.deepEqual(s.said, [line])
    })
  }

  it('a post that was made at the first attempt: one line, which names the webhook and the message', async () => {
    const named = await play({ inputs: inputs(), door: [posted('MSG-001701')] })
    assert.deepEqual(named.said, ['webhook WH-0007: posted as MSG-001701'])
    const unnamed = await play({ inputs: inputs(), door: [plain(200, 'ok')] })
    assert.deepEqual(unnamed.said, ['webhook WH-0007: posted'])
    const sender = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE }, door: [posted('MSG-001702')] })
    assert.deepEqual(sender.said, ['sender SN-0001: posted as MSG-001702'])
  })

  it('the last attempt decides what is said of the connection: lost when its request had left, not delivered when it had not', async () => {
    const lostLast = await play({ inputs: inputs({ retries: '1' }), door: [lost('network_error', false), lost('network_error', true)] })
    assertFailed(lostLast, { code: 'network_error', status: null, attempts: 2 })
    assert.deepEqual(lostLast.errors, [notKnown(WHO, 'network_error', SAYS.lost)])
    const lostFirst = await play({ inputs: inputs({ retries: '1' }), door: [lost('network_error', true), lost('network_error', false)] })
    assertFailed(lostFirst, { code: 'network_error', status: null, attempts: 2 })
    assert.deepEqual(lostFirst.errors, [notKnown(WHO, 'network_error', SAYS.network_error)])
  })

  it('a connection that was lost is what the step says when the time ran out before another attempt', async () => {
    const s = await play({ inputs: inputs({ retries: '3', timeout: '15' }), oversleep: 20 * SECOND, door: [lost('network_error', true)] })
    assertFailed(s, { code: 'network_error', status: null, attempts: 1 })
    assert.equal(s.posts.length, 1)
    assert.equal(s.sleeps.length, 1)
    assert.deepEqual(s.errors, [notKnown(WHO, 'network_error', SAYS.lost)])
  })

  it('reads not posted for an input that is refused: nothing was asked of anyone', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK }, door: [] })
    assertFailed(s, { code: 'invalid_input', status: null, attempts: 0 })
    assert.deepEqual(s.errors, [notPosted(WHO, 'invalid_input', 'neither `message` nor `payload` is set')])
  })

  it('says the same under fail-on-error false, as a warning in a step that ends with exit code 0', async () => {
    const open = await play({ inputs: inputs({ 'fail-on-error': 'false' }), door: [plain(502, '')] })
    assert.equal(open.exitCode, 0)
    assert.deepEqual(open.errors, [])
    assert.deepEqual(open.warnings, [notKnown(WHO, 'platform_502', SAYS.platform)])
    const settled = await play({ inputs: inputs({ 'fail-on-error': 'false' }), door: [lost('network_error', false)] })
    assert.equal(settled.exitCode, 0)
    assert.deepEqual(settled.errors, [])
    assert.deepEqual(settled.warnings, [notPosted(WHO, 'network_error', SAYS.network_error)])
  })

  it('names a sender the same way: not known after a request that left, not posted after a refusal', async () => {
    const sender = { sender: SENDER, channel: CHANNEL, message: MESSAGE, retries: '0' }
    const left = await play({ inputs: sender, door: [lost('timeout', true)] })
    assert.deepEqual(left.errors, [notKnown('sender SN-0001', 'timeout', SAYS.timeout)])
    const refused = await play({ inputs: sender, door: [refusal(400, 'no_text')] })
    assert.deepEqual(refused.errors, [notPosted('sender SN-0001', 'no_text', SAYS.no_text)])
  })

  it('keyless: not posted when the sender refuses the run at the first attempt', async () => {
    const s = await play({ inputs: keyless, env: KEYLESS_ENV, door: [notTrusted('json')] })
    assertFailed(s, { code: 'not_trusted', status: 403, attempts: 1 })
    assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'not_trusted', SAYS.not_trusted)])
  })

  it('keyless: a request for a token that got no answer is no post that left', async () => {
    const s = await play({ inputs: { ...keyless, retries: '0' }, env: KEYLESS_ENV, tokens: [lost('timeout', true)], door: [] })
    assertFailed(s, { code: 'no_token', status: null, attempts: 1 })
    assert.deepEqual(methodsOf(s), ['GET'])
    assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
  })

  it('keyless: still not known to be posted when, after a post that left, no further token comes', async () => {
    const s = await play({ inputs: { ...keyless, retries: '1' }, env: KEYLESS_ENV, tokens: ['grant', { status: 500, body: '' }], door: [lost('timeout', true)] })
    assertFailed(s, { code: 'no_token', status: null, attempts: 2 })
    assert.deepEqual(methodsOf(s), ['GET', 'POST', 'GET'])
    assert.deepEqual(s.errors, [notKnown('sender SN-0001', 'no_token', SAYS.noTokenGiven)])
  })

  it('keyless: what is said of a lost connection is not said of a later request for a token: when the time ran out after one that gave none, the step says the sentence of no_token', async () => {
    // Every wait takes 6 s longer than asked: the time of the step is up after the wait that follows the request for a token.
    const s = await play({ inputs: { ...keyless, timeout: '15' }, env: KEYLESS_ENV, oversleep: 6 * SECOND, tokens: ['grant', { status: 500, body: '' }], door: [lost('network_error', true)] })
    assertFailed(s, { code: 'no_token', status: null, attempts: 2 })
    assert.deepEqual(methodsOf(s), ['GET', 'POST', 'GET'])
    assert.deepEqual(s.sleeps, [2000, 4000])
    assert.deepEqual(s.errors, [notKnown('sender SN-0001', 'no_token', SAYS.no_token)])
  })
})

describe('an input that is refused', () => {
  const big = JSON.stringify({ text: 'zebra4 '.repeat(3000) })
  /** @type {{ name: string, inputs: Record<string, string>, env?: Record<string, string>, private?: string[], secrets?: string[], says?: RegExp, fixed?: boolean }[]} */
  const INVALID = [
    { name: 'neither webhook nor sender', inputs: { message: MESSAGE } },
    { name: 'webhook and sender together', inputs: { webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE } },
    { name: 'neither message nor payload', inputs: { webhook: WEBHOOK } },
    { name: 'message and payload together', inputs: { webhook: WEBHOOK, message: MESSAGE, payload: '{"text":"zebra-payload-text"}' }, private: ['zebra-payload-text'] },
    { name: 'channel with a webhook', inputs: { webhook: WEBHOOK, channel: 'zebra-room-91', message: MESSAGE }, private: ['zebra-room-91'] },
    { name: 'a sender without a channel', inputs: { sender: SENDER, message: MESSAGE } },
    { name: 'a keyless sender without a channel', inputs: { sender: KEYLESS, message: MESSAGE }, env: KEYLESS_ENV },
    { name: 'a channel of two lines', inputs: { sender: SENDER, channel: 'zebra-room-92\nzebra-room-93', message: MESSAGE }, private: ['zebra-room-92', 'zebra-room-93'] },
    { name: 'http on a host that is not this machine', inputs: { webhook: WEBHOOK.replace('https://', 'http://'), message: MESSAGE } },
    { name: 'a host with a raw label', inputs: { webhook: `https://made-up.raw.example.test/api/hooks/WH-0007/${WEBHOOK_SECRET}`, message: MESSAGE }, says: /raw/ },
    { name: 'an address with a query', inputs: { webhook: `${WEBHOOK}?zebra=1`, message: MESSAGE } },
    { name: 'an address with a fragment', inputs: { webhook: `${WEBHOOK}#zebra`, message: MESSAGE } },
    {
      name: 'an address with a user name and a password',
      inputs: { webhook: `https://zebra-user:zebra-pass-5512@${HOST}/api/hooks/WH-0007/${WEBHOOK_SECRET}`, message: MESSAGE },
      secrets: ['zebra-pass-5512', 'zebra-user'],
    },
    { name: 'an address with no host', inputs: { webhook: `/api/hooks/WH-0007/${WEBHOOK_SECRET}`, message: MESSAGE } },
    { name: 'an address with no scheme', inputs: { webhook: `${HOST}/api/hooks/WH-0007/${WEBHOOK_SECRET}`, message: MESSAGE } },
    { name: 'an address with a slash after the secret', inputs: { webhook: `${WEBHOOK}/`, message: MESSAGE } },
    { name: 'the address of a GitHub webhook', inputs: { webhook: `${WEBHOOK}/github`, message: MESSAGE } },
    { name: 'the older form of a webhook address', inputs: { webhook: `https://${HOST}/webhooks/${WEBHOOK_SECRET}`, message: MESSAGE }, says: /older|replac/i },
    { name: 'a secret in capitals', inputs: { webhook: `https://${HOST}/api/hooks/WH-0007/${WEBHOOK_SECRET.toUpperCase()}`, message: MESSAGE } },
    { name: 'a secret of 63 digits', inputs: { webhook: WEBHOOK.slice(0, -1), message: MESSAGE } },
    { name: 'a webhook id of three digits', inputs: { webhook: `https://${HOST}/api/hooks/WH-007/${WEBHOOK_SECRET}`, message: MESSAGE } },
    { name: 'a sender\'s address passed as webhook', inputs: { webhook: SENDER, message: MESSAGE } },
    { name: 'a webhook\'s address passed as sender', inputs: { sender: WEBHOOK, channel: CHANNEL, message: MESSAGE } },
    ...['find', 'update', 'delete', 'events', 'answer', 'rotate', 'z', 'q'.repeat(32)].map((word) => ({
      name: `a sender's address that ends in /${word}`,
      inputs: { sender: `${SENDER}/${word}`, channel: CHANNEL, message: MESSAGE },
      says: /posting address/i,
    })),
    { name: 'a keyless address whose host does not start with a canister id', inputs: { sender: `https://${HOST}/api/senders/SN-0001`, channel: CHANNEL, message: MESSAGE }, env: KEYLESS_ENV },
    { name: 'a thread that is no message id', inputs: { webhook: WEBHOOK, message: MESSAGE, thread: 'MSG-12a45' }, private: ['MSG-12a45'] },
    { name: 'a thread in small letters', inputs: { webhook: WEBHOOK, message: MESSAGE, thread: 'msg-000312' }, private: ['msg-000312'] },
    { name: 'a thread that is a time stamp', inputs: { webhook: WEBHOOK, message: MESSAGE, thread: '1699999999.000200' }, private: ['1699999999.000200'] },
    { name: 'a thread of 41 characters', inputs: { webhook: WEBHOOK, message: MESSAGE, thread: `MSG-${'7'.repeat(37)}` }, private: ['7'.repeat(37)] },
    { name: 'retries of 6', inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '6' } },
    { name: 'retries below zero', inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '-1' } },
    { name: 'retries far too many', inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '4242' }, private: ['4242'] },
    { name: 'retries that are no number', inputs: { webhook: WEBHOOK, message: MESSAGE, retries: 'qz-many' }, private: ['qz-many'] },
    { name: 'retries with a fraction', inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '1.5' } },
    { name: 'a timeout of 14', inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: '14' } },
    { name: 'a timeout of 181', inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: '181' } },
    { name: 'a timeout far too long', inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: '9999' }, private: ['9999'] },
    { name: 'a timeout that is no number', inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: 'qz-long' }, private: ['qz-long'] },
    { name: 'a timeout with an exponent', inputs: { webhook: WEBHOOK, message: MESSAGE, timeout: '1e2' } },
    { name: 'an allow-mentions that is none of the three', inputs: { webhook: WEBHOOK, message: MESSAGE, 'allow-mentions': 'qz-everyone' }, private: ['qz-everyone'] },
    { name: 'a fail-on-error that is neither true nor false', inputs: { webhook: WEBHOOK, message: MESSAGE, 'fail-on-error': 'qz-perhaps' }, private: ['qz-perhaps'], fixed: true },
    {
      name: 'a placeholder for GITHUB_TOKEN',
      inputs: { webhook: WEBHOOK, message: 'Token: ${env:GITHUB_TOKEN}', 'escape-env': 'GITHUB_TOKEN' },
      env: { GITHUB_TOKEN: 'zebra-token-value-31' },
      private: ['zebra-token-value-31'],
    },
    { name: 'a placeholder for an input of the step', inputs: { webhook: WEBHOOK, message: 'Address: ${env:INPUT_WEBHOOK}', 'escape-env': 'INPUT_WEBHOOK' } },
    {
      name: 'a placeholder for a variable of the runner',
      inputs: { webhook: WEBHOOK, message: 'Token: ${env:ACTIONS_RUNTIME_TOKEN}', 'escape-env': 'ACTIONS_RUNTIME_TOKEN' },
      env: { ACTIONS_RUNTIME_TOKEN: 'zebra-runtime-value-32' },
      private: ['zebra-runtime-value-32'],
    },
    { name: 'an escape-env word that is no name', inputs: { webhook: WEBHOOK, message: MESSAGE, 'escape-env': 'QZ-NAME' }, private: ['QZ-NAME'] },
    {
      name: 'a placeholder whose name is not listed',
      inputs: { webhook: WEBHOOK, message: 'Title: ${env:QZ_TITLE}' },
      env: { QZ_TITLE: 'zebra-title-77' },
      private: ['zebra-title-77', 'QZ_TITLE'],
    },
    {
      name: 'a placeholder inside a link token',
      inputs: { webhook: WEBHOOK, message: 'See <${env:QZ_LINK}|the run>', 'escape-env': 'QZ_LINK' },
      env: { QZ_LINK: 'https://zebra.example.test/runs/1' },
      private: ['zebra.example.test', 'QZ_LINK'],
    },
    {
      name: 'a placeholder in the username of a payload',
      inputs: { webhook: WEBHOOK, payload: '{"text":"zebra-text-5","username":"${env:QZ_WHO}"}', 'escape-env': 'QZ_WHO' },
      env: { QZ_WHO: 'zebra-who-78' },
      private: ['zebra-who-78', 'zebra-text-5', 'QZ_WHO'],
    },
    {
      name: 'a placeholder in an address field of a payload',
      inputs: { webhook: WEBHOOK, payload: '{"attachments":[{"title":"zebra-title-6","title_link":"${env:QZ_LINK}"}]}', 'escape-env': 'QZ_LINK' },
      env: { QZ_LINK: 'https://zebra.example.test/runs/2' },
      private: ['zebra.example.test', 'zebra-title-6', 'QZ_LINK'],
    },
    { name: 'a payload that is no JSON', inputs: { webhook: WEBHOOK, payload: 'zebra payload that is no JSON {' }, private: ['zebra payload'] },
    { name: 'a payload that is a list', inputs: { webhook: WEBHOOK, payload: '["zebra-item-1"]' }, private: ['zebra-item-1'] },
    { name: 'a payload that is a string', inputs: { webhook: WEBHOOK, payload: '"zebra-string-2"' }, private: ['zebra-string-2'] },
    { name: 'a payload that carries a reference', inputs: { sender: SENDER, channel: CHANNEL, payload: '{"text":"zebra-text-3","reference":"zebra-ref-3"}' }, private: ['zebra-text-3', 'zebra-ref-3'] },
    { name: 'a payload over the size, with no value to shorten', inputs: { webhook: WEBHOOK, payload: big }, private: ['zebra4'] },
    { name: 'a message that holds the address', inputs: { webhook: WEBHOOK, message: `Posted through ${WEBHOOK} today` } },
    { name: 'a message that holds the secret of the address', inputs: { webhook: WEBHOOK, message: `The secret is ${WEBHOOK_SECRET}, they say` } },
    { name: 'a payload that holds the credential', inputs: { sender: SENDER, channel: CHANNEL, payload: JSON.stringify({ attachments: [{ footer: `sent with ${SENDER_CREDENTIAL}` }] }) } },
    {
      name: 'a value that holds the secret of the address',
      inputs: { webhook: WEBHOOK, message: 'Value: ${env:QZ_LEAK}', 'escape-env': 'QZ_LEAK' },
      env: { QZ_LEAK: WEBHOOK_SECRET },
    },
    { name: 'a keyless message that holds the request token', inputs: { sender: KEYLESS, channel: CHANNEL, message: `The token is ${REQUEST_TOKEN}, they say` }, env: KEYLESS_ENV },
    // The request token is the job's, whatever address the step posts to: a step that asks for no token keeps it out of the body too.
    { name: 'a webhook message that holds the request token of the job', inputs: { webhook: WEBHOOK, message: `The token is ${REQUEST_TOKEN}, they say` }, env: KEYLESS_ENV },
    { name: 'a payload for a sender with a credential that holds the request token of the job', inputs: { sender: SENDER, channel: CHANNEL, payload: JSON.stringify({ text: `The token is ${REQUEST_TOKEN}, they say` }) }, env: KEYLESS_ENV },
  ]

  for (const row of INVALID) {
    it(`${row.name}: invalid_input, and no request`, async () => {
      const s = await play({ inputs: row.inputs, env: row.env, private: row.private, secrets: row.secrets, door: [], tokens: [] })
      assert.equal(s.requests.length, 0)
      assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
      assert.deepEqual(s.sleeps, [])
      assert.equal(s.exitCode, 1)
      assert.equal(s.errors.length, 1)
      assert.ok(s.errors[0]?.includes('invalid_input'))
      assert.deepEqual(s.warnings, [])
      if (row.says !== undefined) assert.match(s.errors[0] ?? '', row.says)
    })

    if (row.fixed === true) continue
    it(`${row.name}: a warning and exit code 0 under fail-on-error false, and still no request`, async () => {
      const inputs = { ...row.inputs, 'fail-on-error': 'false' }
      const s = await play({ inputs, env: row.env, private: row.private, secrets: row.secrets, door: [], tokens: [] })
      assert.equal(s.requests.length, 0)
      assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
      assert.equal(s.exitCode, 0)
      assert.deepEqual(s.errors, [])
      assert.equal(s.warnings.length, 1)
      assert.ok(s.warnings[0]?.includes('invalid_input'))
    })
  }

  it('names the webhook by its id when the address was read and the message is refused', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK, message: `The secret is ${WEBHOOK_SECRET}, they say` }, door: [] })
    assert.ok(s.errors[0]?.includes('WH-0007'))
  })

  /**
   * One address is set and reads as one, and another input is refused: the line names the address by its id.
   * @type {[string, Record<string, string>, string, string][]}
   */
  const NAMED = [
    ['a sender without a channel', { sender: SENDER, message: MESSAGE }, 'sender SN-0001', '`channel` is required with `sender`: the conversation to post in, by `CH-` id or by name'],
    ['a keyless sender without a channel', { sender: KEYLESS, message: MESSAGE }, 'sender SN-0001', '`channel` is required with `sender`: the conversation to post in, by `CH-` id or by name'],
    ['a channel of two lines', { sender: SENDER, channel: 'zebra-room-92\nzebra-room-93', message: MESSAGE }, 'sender SN-0001', '`channel` must be one line of at most 200 characters, with no control character'],
    ['a channel with a webhook', { webhook: WEBHOOK, channel: 'zebra-room-91', message: MESSAGE }, 'webhook WH-0007', "`channel` goes with `sender`: a webhook's address fixes its channel"],
    ['neither message nor payload', { webhook: WEBHOOK }, 'webhook WH-0007', 'neither `message` nor `payload` is set'],
    ['neither message nor payload, at a keyless sender', { sender: KEYLESS, channel: CHANNEL }, 'sender SN-0001', 'neither `message` nor `payload` is set'],
    ['message and payload together', { webhook: WEBHOOK, message: MESSAGE, payload: '{"text":"zebra-payload-text"}' }, 'webhook WH-0007', 'set one of `message` and `payload`, not both'],
    ['a thread that is no message id', { webhook: WEBHOOK, message: MESSAGE, thread: 'MSG-12a45' }, 'webhook WH-0007', '`thread` must be the id of a message: MSG- and digits, at most 40 characters'],
    ['a thread of 41 characters, at a sender', { sender: SENDER, channel: CHANNEL, message: MESSAGE, thread: `MSG-${'7'.repeat(37)}` }, 'sender SN-0001', '`thread` must be the id of a message: MSG- and digits, at most 40 characters'],
    ['an escape-env word that is no name', { webhook: WEBHOOK, message: MESSAGE, 'escape-env': 'QZ-NAME' }, 'webhook WH-0007', '`escape-env` holds a word that is not the name of an environment variable'],
    ['an escape-env that lists GITHUB_TOKEN', { webhook: WEBHOOK, message: MESSAGE, 'escape-env': 'GITHUB_TOKEN' }, 'webhook WH-0007', '`escape-env` names a variable that is never put into a message (INPUT_*, ACTIONS_* and GITHUB_TOKEN)'],
    ['an escape-env of 51 names', { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, 'escape-env': Array.from({ length: 51 }, (_, n) => `QZ_NAME_${n}`).join(' ') }, 'sender SN-0001', '`escape-env` names at most 50 variables'],
    ['an allow-mentions that is none of the three', { sender: SENDER, channel: CHANNEL, message: MESSAGE, 'allow-mentions': 'qz-everyone' }, 'sender SN-0001', '`allow-mentions` must be `none`, `users` or `all`'],
    ['retries of 6', { webhook: WEBHOOK, message: MESSAGE, retries: '6' }, 'webhook WH-0007', '`retries` must be a whole number from 0 to 5'],
    ['retries that are no number, at a keyless sender', { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, retries: 'qz-many' }, 'sender SN-0001', '`retries` must be a whole number from 0 to 5'],
    ['a timeout of 14', { webhook: WEBHOOK, message: MESSAGE, timeout: '14' }, 'webhook WH-0007', '`timeout` must be a whole number from 15 to 180'],
    ['a timeout of 181, at a sender', { sender: SENDER, channel: CHANNEL, message: MESSAGE, timeout: '181' }, 'sender SN-0001', '`timeout` must be a whole number from 15 to 180'],
    ['a fail-on-error that is neither true nor false', { webhook: WEBHOOK, message: MESSAGE, 'fail-on-error': 'qz-perhaps' }, 'webhook WH-0007', '`fail-on-error` must be `true` or `false`'],
    ['a fail-on-error that is neither true nor false, at a keyless sender', { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, 'fail-on-error': 'qz-perhaps' }, 'sender SN-0001', '`fail-on-error` must be `true` or `false`'],
    ['a placeholder whose name is not listed', { webhook: WEBHOOK, message: 'Title: ${env:QZ_TITLE}' }, 'webhook WH-0007', 'a `${env:...}` placeholder names a variable that `escape-env` does not list'],
    ['a message that holds the address', { sender: SENDER, channel: CHANNEL, message: `Posted through ${SENDER} today` }, 'sender SN-0001', 'the message holds a secret of this step (an address with its credential, or a token), which is never sent as text'],
  ]

  for (const [name, given, who, rule] of NAMED) {
    it(`${name}: the refusal begins with the id of the address the step was given`, async () => {
      const s = await play({ inputs: given, door: [], tokens: [] })
      assert.equal(s.requests.length, 0)
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted(who, 'invalid_input', rule)])
      assert.deepEqual(s.warnings, [])
    })
  }

  /**
   * No address names the step: none is set, both are, or the one that is set does not read as one.
   * @type {[string, Record<string, string>, string][]}
   */
  const UNNAMED = [
    ['neither webhook nor sender', { message: MESSAGE }, 'neither `webhook` nor `sender` is set (a secret that this run may not read arrives empty)'],
    ['neither webhook nor sender, and a fail-on-error that is neither true nor false', { message: MESSAGE, 'fail-on-error': 'qz-perhaps' }, '`fail-on-error` must be `true` or `false`'],
    ['webhook and sender together', { webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE }, 'set one of `webhook` and `sender`, not both'],
    ['webhook and a keyless sender together, and no message', { webhook: WEBHOOK, sender: KEYLESS }, 'set one of `webhook` and `sender`, not both'],
    ['webhook and sender together, and retries of 6', { webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE, retries: '6' }, 'set one of `webhook` and `sender`, not both'],
    ['a webhook address with a query', { webhook: `${WEBHOOK}?zebra=1`, message: MESSAGE }, '`webhook`: the address holds a query or a fragment'],
    ['a webhook address with a query, and no message', { webhook: `${WEBHOOK}?zebra=1` }, '`webhook`: the address holds a query or a fragment'],
    ["a sender's address passed as webhook", { webhook: SENDER, message: MESSAGE }, "`webhook`: this is a sender's address: pass it as `sender`, with `channel`"],
    ["a webhook's address passed as sender", { sender: WEBHOOK, channel: CHANNEL, message: MESSAGE }, "`sender`: this is a webhook's address: pass it as `webhook`"],
  ]

  for (const [name, given, rule] of UNNAMED) {
    it(`${name}: the refusal begins with the name of the product, and with no id`, async () => {
      const s = await play({ inputs: given, door: [], tokens: [] })
      assert.equal(s.requests.length, 0)
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted('Open Messaging', 'invalid_input', rule)])
      assert.deepEqual(s.warnings, [])
    })
  }

  it('names the address the same way under fail-on-error false, in a warning', async () => {
    const named = await play({ inputs: { sender: KEYLESS, message: MESSAGE, 'fail-on-error': 'false' }, door: [], tokens: [] })
    assert.equal(named.exitCode, 0)
    assert.deepEqual(named.errors, [])
    assert.deepEqual(named.warnings, [notPosted('sender SN-0001', 'invalid_input', '`channel` is required with `sender`: the conversation to post in, by `CH-` id or by name')])
    const unnamed = await play({ inputs: { message: MESSAGE, 'fail-on-error': 'false' }, door: [] })
    assert.equal(unnamed.exitCode, 0)
    assert.deepEqual(unnamed.errors, [])
    assert.deepEqual(unnamed.warnings, [notPosted('Open Messaging', 'invalid_input', 'neither `webhook` nor `sender` is set (a secret that this run may not read arrives empty)')])
  })

  it('masks both addresses first when both are set', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK, sender: SENDER, channel: CHANNEL, message: MESSAGE }, door: [] })
    const head = s.lines.slice(0, s.lines.findIndex((line) => !isMask(line)))
    for (const secret of [WEBHOOK, WEBHOOK_SECRET, SENDER, SENDER_CREDENTIAL]) assert.ok(head.includes(`::add-mask::${secret}`))
  })
})

describe('a reply that may not be in its thread', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE, thread: 'MSG-000130' }

  it('sends the thread as thread_ts', async () => {
    const s = await play({ inputs, door: [posted('MSG-000900')] })
    assert.deepEqual(bodyOf(s), { text: MESSAGE, thread_ts: 'MSG-000130' })
  })

  it('an answer with an id: no warning', async () => {
    const s = await play({ inputs, door: [posted('MSG-000900')] })
    assertPosted(s, { id: 'MSG-000900' })
    assert.deepEqual(s.warnings, [])
  })

  it('{"ok":true} with no id: a warning that the post went into the channel', async () => {
    const s = await play({ inputs, door: [posted()] })
    assertPosted(s, { id: '' })
    assert.equal(s.warnings.length, 1)
    assert.match(s.warnings[0] ?? '', /channel/i)
  })

  it('a plain ok: a warning that it cannot be told', async () => {
    const s = await play({ inputs, door: [plain(200, 'ok')] })
    assertPosted(s, { id: '' })
    assert.equal(s.warnings.length, 1)
    assert.match(s.warnings[0] ?? '', /cannot|can not|can't|whether|not known|unknown/i)
  })

  it('{"ok":true} with an id that is not the id of a message: a warning that it cannot be told, and no id is given', async () => {
    for (const id of ['MSG.900', 'MSG-x', 900, null]) {
      const s = await play({ inputs, door: [json(200, { ok: true, id })] })
      assertPosted(s, { id: '' })
      assert.equal(s.warnings.length, 1)
      assert.match(s.warnings[0] ?? '', /cannot|can not|can't|whether|not known|unknown/i)
      assert.doesNotMatch(s.warnings[0] ?? '', /went into the channel/)
    }
  })

  it('the three warnings are three different sentences', async () => {
    const asJson = await play({ inputs, door: [posted()] })
    const asPlain = await play({ inputs, door: [plain(200, 'ok')] })
    const asOdd = await play({ inputs, door: [json(200, { ok: true, id: 'MSG.900' })] })
    assert.equal(new Set([asJson.warnings[0], asPlain.warnings[0], asOdd.warnings[0]]).size, 3)
  })

  it('neither warning names the thread or the message', async () => {
    for (const step of [posted(), plain(200, 'ok')]) {
      const s = await play({ inputs, private: ['MSG-000130'], door: [step] })
      assert.equal(s.warnings.length, 1)
    }
  })

  it('without thread, an answer with no id warns of nothing', async () => {
    for (const step of [posted(), plain(200, 'ok')]) {
      const s = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE }, door: [step] })
      assertPosted(s, { id: '' })
      assert.deepEqual(s.warnings, [])
    }
  })

  it('warns at a sender and at a keyless sender as well', async () => {
    const sender = await play({ inputs: { sender: SENDER, channel: CHANNEL, message: MESSAGE, thread: 'MSG-000130' }, door: [posted()] })
    assert.equal(sender.warnings.length, 1)
    const keyless = await play({ inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, thread: 'MSG-000130' }, env: KEYLESS_ENV, door: [plain(200, 'ok')] })
    assert.equal(keyless.warnings.length, 1)
    assert.notEqual(sender.warnings[0], keyless.warnings[0])
  })

  it('warns when the post was made at a repeat, too', async () => {
    const s = await play({ inputs, door: [plain(500, ''), posted()] })
    assertPosted(s, { attempts: 2, id: '' })
    assert.equal(s.warnings.length, 1)
  })
})

describe('what the body builder warns of', () => {
  /**
   * One warning, and a post that was made.
   * @param {Options} options
   * @param {RegExp} names
   */
  const warned = async (options, names) => {
    const s = await play({ door: [posted('MSG-001000')], ...options })
    assertPosted(s, { id: 'MSG-001000' })
    assert.equal(s.warnings.length, 1)
    assert.match(s.warnings[0] ?? '', names)
    assert.deepEqual(s.errors, [])
    return s
  }

  it('mention tokens that were escaped: one fixed sentence', async () => {
    const one = await warned({ inputs: { webhook: WEBHOOK, message: 'Deploy finished <!channel> quokka11' }, private: ['quokka11', '!channel'] }, /mention/i)
    assert.equal(bodyOf(one).text, 'Deploy finished &lt;!channel&gt; quokka11')
    const other = await warned({ inputs: { webhook: WEBHOOK, message: 'Heads up <@U0AAA111> quokka12' }, private: ['quokka12', 'U0AAA111'] }, /mention/i)
    assert.equal(bodyOf(other).text, 'Heads up &lt;@U0AAA111&gt; quokka12')
    assert.equal(one.warnings[0], other.warnings[0])
    const two = await warned({ inputs: { webhook: WEBHOOK, message: 'Both <!here> and <!everyone> quokka13' }, private: ['quokka13'] }, /mention/i)
    assert.equal(digits(two.warnings[0] ?? ''), digits(one.warnings[0] ?? ''))
  })

  it('no warning for a mention the workflow admitted', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK, message: 'Deploy finished <!channel> quokka14', 'allow-mentions': 'all' }, door: [posted('MSG-001000')] })
    assertPosted(s, { id: 'MSG-001000' })
    assert.deepEqual(s.warnings, [])
    assert.equal(bodyOf(s).text, 'Deploy finished <!channel> quokka14')
  })

  it('keys of the payload that are not sent: one fixed sentence, which names none of them', async () => {
    const first = JSON.stringify({ text: 'quokka21 text', unfurl_links: false, zz_made_up_key: 'quokka22' })
    const one = await warned({ inputs: { webhook: WEBHOOK, payload: first }, private: ['quokka21', 'quokka22', 'zz_made_up_key', 'unfurl_links'] }, /key/i)
    assert.deepEqual(bodyOf(one), { text: 'quokka21 text' })
    const second = JSON.stringify({ text: 'quokka23 text', link_names: 1 })
    const other = await warned({ inputs: { webhook: WEBHOOK, payload: second }, private: ['quokka23', 'link_names'] }, /key/i)
    assert.equal(digits(one.warnings[0] ?? ''), digits(other.warnings[0] ?? ''))
  })

  it('a channel in the payload: one fixed sentence, and the channel is not sent', async () => {
    const one = await warned({ inputs: { webhook: WEBHOOK, payload: JSON.stringify({ text: 'quokka31 text', channel: '#lure-room-zz' }) }, private: ['quokka31', 'lure-room-zz'] }, /channel/i)
    assert.deepEqual(bodyOf(one), { text: 'quokka31 text' })
    const other = await warned({ inputs: { sender: SENDER, channel: CHANNEL, payload: JSON.stringify({ text: 'quokka32 text', channel: 'CH-999999' }) }, private: ['quokka32', 'CH-999999'] }, /channel/i)
    assert.deepEqual(bodyOf(other), { text: 'quokka32 text', channel: CHANNEL })
    assert.equal(one.warnings[0], other.warnings[0])
  })

  it('a thread_ts in the payload: one fixed sentence, and it is not sent', async () => {
    const one = await warned({ inputs: { webhook: WEBHOOK, payload: JSON.stringify({ text: 'quokka41 text', thread_ts: '1699999999.000200' }) }, private: ['quokka41', '1699999999.000200'] }, /thread/i)
    assert.deepEqual(bodyOf(one), { text: 'quokka41 text' })
    const other = await warned({ inputs: { webhook: WEBHOOK, payload: JSON.stringify({ text: 'quokka42 text', thread_ts: 'MSG-999999' }) }, private: ['quokka42', 'MSG-999999'] }, /thread/i)
    assert.deepEqual(bodyOf(other), { text: 'quokka42 text' })
    assert.equal(one.warnings[0], other.warnings[0])
  })

  it('a message that was shortened: one fixed sentence, a body inside the size, and the note at its end', async () => {
    const one = await warned({ inputs: { webhook: WEBHOOK, message: 'lorem quokka51 '.repeat(2000) }, private: ['quokka51'] }, /short|clip|cut|size|long/i)
    assert.ok(one.posts[0].body.length <= 16_384)
    assert.ok(bodyOf(one).text.endsWith(CLIP_NOTE))
    assert.ok(bodyOf(one).text.startsWith('lorem quokka51 lorem quokka51'))
    const other = await warned({ inputs: { webhook: WEBHOOK, message: 'ipsum quokka52 & more '.repeat(1500) }, private: ['quokka52'] }, /short|clip|cut|size|long/i)
    assert.ok(other.posts[0].body.length <= 16_384)
    assert.ok(bodyOf(other).text.endsWith(CLIP_NOTE))
    assert.equal(one.warnings[0], other.warnings[0])
  })

  it('values that were shortened so that a payload fits: one fixed sentence, and a body inside the size', async () => {
    const template = JSON.stringify({ text: '${env:QUOKKA_BIG}', attachments: Array.from({ length: 17 }, () => ({ text: '${env:QUOKKA_BIG}' })) })
    const options = { inputs: { webhook: WEBHOOK, payload: template, 'escape-env': 'QUOKKA_BIG' }, private: ['quokka61', 'QUOKKA_BIG'] }
    const one = await warned({ ...options, env: { QUOKKA_BIG: 'quokka61 '.repeat(200) } }, /short|clip|cut|size|long/i)
    assert.ok(one.posts[0].body.length <= 16_384)
    assert.equal(bodyOf(one).attachments.length, 17)
    const other = await warned({ ...options, env: { QUOKKA_BIG: 'quokka61-other '.repeat(100) } }, /short|clip|cut|size|long/i)
    assert.equal(one.warnings[0], other.warnings[0])
  })

  it('a value that was shortened so that a button\'s label fits: one fixed sentence, and a label of 75 at most', async () => {
    const template = JSON.stringify({
      blocks: [{ type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open ${env:QUOKKA_TITLE}' }, url: 'https://ci.example.test/runs/1' }] }],
    })
    const options = { inputs: { webhook: WEBHOOK, payload: template, 'escape-env': 'QUOKKA_TITLE' }, private: ['QUOKKA_TITLE'] }
    const one = await warned({ ...options, env: { QUOKKA_TITLE: 'quokka71-'.repeat(20) } }, /label|button/i)
    const label = bodyOf(one).blocks[0].elements[0].text.text
    assert.ok(label.startsWith('Open quokka71-'))
    assert.ok(Array.from(label).length <= 75)
    const other = await warned({ ...options, env: { QUOKKA_TITLE: 'quokka72 '.repeat(40) } }, /label|button/i)
    assert.equal(one.warnings[0], other.warnings[0])
  })

  /**
   * A payload of buttons, one for each label.
   * @param {...string} labels
   */
  const buttons = (...labels) =>
    JSON.stringify({
      blocks: [{ type: 'actions', elements: labels.map((text, n) => ({ type: 'button', text: { type: 'plain_text', text }, url: `https://ci.example.test/runs/${n + 1}` })) }],
    })
  /**
   * @param {Awaited<ReturnType<typeof play>>} s
   * @returns {string[]}
   */
  const labelsOf = (s) => bodyOf(s).blocks[0].elements.map((/** @type {any} */ element) => element.text.text)
  /** @param {string} text */
  const points = (text) => Array.from(text).length
  /** @param {string} payload */
  const labelled = (payload) => ({ webhook: WEBHOOK, payload, 'escape-env': 'QUOKKA_TITLE QUOKKA_SHORT' })
  /** The ellipsis character that a value ends with when it was cut. It is made here from its number: this file holds plain characters only. */
  const CUT_MARK = String.fromCodePoint(0x2026)

  it('a value that was shortened for a button\'s label: the warning in its own words, and once', async () => {
    const value = 'q'.repeat(71)
    const s = await play({ inputs: labelled(buttons('Open ${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: value }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001002')] })
    assertPosted(s, { id: 'MSG-001002' })
    assert.deepEqual(s.warnings, [WARNS.label])
    // The label whole: its own words, as much of the value as fits beside them, and the mark of a value that was cut.
    const [label] = labelsOf(s)
    assert.equal(label, `Open ${'q'.repeat(69)}${CUT_MARK}`)
    assert.equal(points(label ?? ''), 75)
  })

  it('no warning for a label that keeps to 75 characters with its value whole', async () => {
    for (const value of ['q'.repeat(70), 'trunk', '']) {
      const s = await play({ inputs: labelled(buttons('Open ${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: value }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001003')] })
      assertPosted(s, { id: 'MSG-001003' })
      assert.deepEqual(s.warnings, [])
      assert.deepEqual(labelsOf(s), [`Open ${value}`])
    }
  })

  it('counts a label in characters, not in the units of a string: a letter of two units is one of the 75', async () => {
    // A letter that is one character and takes two units of a string. It is made from its number, like the mark above.
    const wide = String.fromCodePoint(0x10400)
    assert.equal(wide.length, 2)
    const whole = await play({ inputs: labelled(buttons('Open ${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: wide.repeat(70) }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001007')] })
    assertPosted(whole, { id: 'MSG-001007' })
    assert.deepEqual(whole.warnings, [])
    assert.deepEqual(labelsOf(whole), [`Open ${wide.repeat(70)}`])
    const cut = await play({ inputs: labelled(buttons('Open ${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: wide.repeat(71) }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001007')] })
    assertPosted(cut, { id: 'MSG-001007' })
    assert.deepEqual(cut.warnings, [WARNS.label])
    assert.deepEqual(labelsOf(cut), [`Open ${wide.repeat(69)}${CUT_MARK}`])
  })

  it('no warning for a label that is over 75 characters without its value: no value is shortened, and it goes out as written', async () => {
    const fixed = 'Open the run '.repeat(7).trimEnd()
    assert.ok(points(fixed) > 75)
    const withValue = await play({ inputs: labelled(buttons(fixed + ' ${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: 'trunk' }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001004')] })
    assertPosted(withValue, { id: 'MSG-001004' })
    assert.deepEqual(withValue.warnings, [])
    assert.deepEqual(labelsOf(withValue), [`${fixed} trunk`])
    const withNone = await play({ inputs: labelled(buttons(fixed)), door: [posted('MSG-001004')] })
    assertPosted(withNone, { id: 'MSG-001004' })
    assert.deepEqual(withNone.warnings, [])
    assert.deepEqual(labelsOf(withNone), [fixed])
  })

  it('a label of exactly 75 characters without its value is not longer: the value is shortened to nothing, with the warning; at 76 the label goes out as written', async () => {
    const own = 'Open the run '.padEnd(75, 'q')
    assert.equal(points(own), 75)
    const cut = await play({ inputs: labelled(buttons(own + '${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: 'trunk' }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001008')] })
    assertPosted(cut, { id: 'MSG-001008' })
    assert.deepEqual(cut.warnings, [WARNS.label])
    assert.deepEqual(labelsOf(cut), [own])
    const longer = await play({ inputs: labelled(buttons(`${own}q` + '${env:QUOKKA_TITLE}')), env: { QUOKKA_TITLE: 'trunk' }, private: ['QUOKKA_TITLE'], door: [posted('MSG-001008')] })
    assertPosted(longer, { id: 'MSG-001008' })
    assert.deepEqual(longer.warnings, [])
    assert.deepEqual(labelsOf(longer), [`${own}qtrunk`])
  })

  it('warns once, however many labels had a value shortened, and leaves the label beside them whole', async () => {
    const payload = buttons('Open ${env:QUOKKA_TITLE}', 'Log of ${env:QUOKKA_TITLE}', 'Branch ${env:QUOKKA_SHORT}')
    const s = await play({ inputs: labelled(payload), env: { QUOKKA_TITLE: 'q'.repeat(200), QUOKKA_SHORT: 'trunk' }, private: ['QUOKKA_TITLE', 'QUOKKA_SHORT'], door: [posted('MSG-001005')] })
    assertPosted(s, { id: 'MSG-001005' })
    assert.deepEqual(s.warnings, [WARNS.label])
    const labels = labelsOf(s)
    assert.deepEqual(labels, [`Open ${'q'.repeat(69)}${CUT_MARK}`, `Log of ${'q'.repeat(67)}${CUT_MARK}`, 'Branch trunk'])
    assert.deepEqual(labels.map(points), [75, 75, 12])
  })

  it('no warning of a label when the size of the payload alone shortened the value that stands in it', async () => {
    /** @param {number} count How many attachments insert the value beside the button. */
    const crowded = (count) =>
      JSON.stringify({
        attachments: Array.from({ length: count }, () => ({ text: '${env:QUOKKA_TITLE}' })),
        blocks: JSON.parse(buttons('Open ${env:QUOKKA_TITLE}')).blocks,
      })
    const env = { QUOKKA_TITLE: 'quokka73 '.repeat(200) }
    // So many values that each keeps less than a label holds: the label fits with what the size left of its value.
    const bySize = await play({ inputs: labelled(crowded(220)), env, private: ['quokka73', 'QUOKKA_TITLE'], door: [posted('MSG-001006')] })
    assertPosted(bySize, { id: 'MSG-001006' })
    assert.deepEqual(bySize.warnings, [WARNS.values])
    assert.ok(bySize.posts[0].body.length <= 16_384)
    assert.ok(points(labelsOf(bySize)[0] ?? '') < 75)
    // Fewer values, each of which keeps more than a label holds: the value in the label is shortened once more.
    const byBoth = await play({ inputs: labelled(crowded(17)), env, private: ['quokka73', 'QUOKKA_TITLE'], door: [posted('MSG-001006')] })
    assertPosted(byBoth, { id: 'MSG-001006' })
    assert.deepEqual([...byBoth.warnings].sort(), [WARNS.label, WARNS.values].sort())
    assert.equal(points(labelsOf(byBoth)[0] ?? ''), 75)
  })

  it('several warnings at once: each on a line of its own', async () => {
    const payload = JSON.stringify({ text: 'Heads up <!channel> quokka81', channel: '#lure-room-zz', thread_ts: 'MSG-999999', mrkdwn: true })
    const s = await play({ inputs: { webhook: WEBHOOK, payload }, private: ['quokka81', 'lure-room-zz', 'MSG-999999'], door: [posted('MSG-001001')] })
    assertPosted(s, { id: 'MSG-001001' })
    assert.equal(s.warnings.length, 4)
    assert.equal(new Set(s.warnings).size, 4)
    assert.deepEqual(bodyOf(s), { text: 'Heads up &lt;!channel&gt; quokka81' })
  })
})

describe('the pinning check', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE }
  // The last two begin and end like a released version and are none: a version is the whole of the reference, or it is no version.
  const MOVING = ['main', 'v1', 'a1b2c3d', 'v1.2', 'refs/heads/main', 'release-candidate', FULL_SHA.slice(0, 39), `${FULL_SHA}0`, LONG_SHA.slice(0, 63), `${LONG_SHA}0`, 'v1.2.3-rc.1', 'feature/v1.2.3']
  const PINNED = [FULL_SHA, LONG_SHA, 'v1.2.3', 'v10.20.30', '']

  for (const ref of MOVING) {
    it(`warns when the action is referenced by ${ref.length > 20 ? `${ref.length} hex digits` : ref}`, async () => {
      const s = await play({ inputs, env: { GITHUB_ACTION_REF: ref }, door: [posted('MSG-001100')] })
      assertPosted(s, { id: 'MSG-001100' })
      assert.deepEqual(s.warnings, [WARNS.pinning])
      assert.equal(pinned({ GITHUB_ACTION_REF: ref }), false)
    })
  }

  for (const ref of PINNED) {
    it(`is silent for ${ref === '' ? 'an empty ref' : ref.length > 20 ? `a SHA of ${ref.length} hex digits` : ref}`, async () => {
      const s = await play({ inputs, env: { GITHUB_ACTION_REF: ref }, door: [posted('MSG-001100')] })
      assertPosted(s, { id: 'MSG-001100' })
      assert.deepEqual(s.warnings, [])
      assert.equal(pinned({ GITHUB_ACTION_REF: ref }), true)
    })
  }

  it('is silent when the runner states no ref', async () => {
    const s = await play({ inputs, env: { GITHUB_ACTION_REF: undefined }, door: [posted('MSG-001100')] })
    assert.deepEqual(s.warnings, [])
    assert.equal(pinned({}), true)
  })

  for (const sha of [FULL_SHA, LONG_SHA]) {
    it(`reads a SHA of ${sha.length} hex digits in small letters only: silent as it is, a warning when it is written in capitals or holds one capital letter`, async () => {
      const capitals = sha.toUpperCase()
      const oneCapital = sha.replace(/[a-f]/, (letter) => letter.toUpperCase())
      // Of the scenario: the SHA holds letters, so neither of the two is the SHA as it is.
      assert.notEqual(capitals, sha)
      assert.notEqual(oneCapital, sha)
      const small = await play({ inputs, env: { GITHUB_ACTION_REF: sha }, door: [posted('MSG-001102')] })
      assertPosted(small, { id: 'MSG-001102' })
      assert.deepEqual(small.warnings, [])
      assert.equal(pinned({ GITHUB_ACTION_REF: sha }), true)
      for (const ref of [capitals, oneCapital]) {
        const s = await play({ inputs, env: { GITHUB_ACTION_REF: ref }, door: [posted('MSG-001102')] })
        assertPosted(s, { id: 'MSG-001102' })
        assert.deepEqual(s.warnings, [WARNS.pinning])
        assert.equal(pinned({ GITHUB_ACTION_REF: ref }), false)
      }
    })
  }

  it('says the same sentence for every moving ref, and names none', async () => {
    const sentences = new Set()
    for (const ref of ['main', 'v1', 'a1b2c3d']) {
      const s = await play({ inputs, env: { GITHUB_ACTION_REF: ref }, door: [posted('MSG-001100')] })
      sentences.add(s.warnings[0])
    }
    assert.equal(sentences.size, 1)
    const odd = await play({ inputs, env: { GITHUB_ACTION_REF: 'qz-branch-name' }, private: ['qz-branch-name'], door: [posted('MSG-001100')] })
    assert.equal(odd.warnings.length, 1)
  })

  it('does not change how a failed post ends', async () => {
    const s = await play({ inputs, env: { GITHUB_ACTION_REF: 'main' }, door: [refusal(400, 'no_text')] })
    assertFailed(s, { code: 'no_text', status: 400, attempts: 1 })
    assert.equal(s.errors.length, 1)
    assert.equal(s.warnings.length, 1)
  })

  const keyless = { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }
  /**
   * The ways a step ends: the scenario, the code it ends with, and how many warnings it gives of its own.
   * @type {[string, Options, string, number][]}
   */
  const ENDINGS = [
    ['a post that was made', { inputs, door: [posted('MSG-001101')] }, 'ok', 0],
    ['a post that was made at a repeat', { inputs, door: [plain(502, ''), posted('MSG-001101')] }, 'ok', 0],
    ['a refusal of the door', { inputs, door: [refusal(400, 'no_text')] }, 'no_text', 0],
    ['no answer at any attempt', { inputs: { ...inputs, retries: '1' }, door: () => lost('timeout', true) }, 'timeout', 0],
    ['an input that is refused', { inputs: { webhook: WEBHOOK }, door: [] }, 'invalid_input', 0],
    ['an address that is refused', { inputs: { webhook: `${WEBHOOK}?zebra=1`, message: MESSAGE }, door: [] }, 'invalid_input', 0],
    ['no address at all', { inputs: { message: MESSAGE }, door: [] }, 'invalid_input', 0],
    ['a keyless run with no token to ask for', { inputs: keyless, door: [], tokens: [] }, 'no_token', 0],
    ['a keyless run that the sender does not trust', { inputs: keyless, env: KEYLESS_ENV, door: [notTrusted('json')] }, 'not_trusted', 0],
    ['a refusal of the door under fail-on-error false', { inputs: { ...inputs, 'fail-on-error': 'false' }, door: [refusal(400, 'no_text')] }, 'no_text', 1],
    ['an input that is refused under fail-on-error false', { inputs: { webhook: WEBHOOK, 'fail-on-error': 'false' }, door: [] }, 'invalid_input', 1],
  ]

  for (const ref of ['main', 'v1', 'v1.2', 'a1b2c3d']) {
    for (const [name, script, code, own] of ENDINGS) {
      it(`warns once, in its own words, when the action is referenced by ${ref} and the step ends with ${name}`, async () => {
        const s = await play({ ...script, env: { ...script.env, GITHUB_ACTION_REF: ref } })
        assert.equal(s.result.code, code)
        assert.equal(s.warnings.filter((text) => text === WARNS.pinning).length, 1)
        assert.equal(s.warnings.length, 1 + own)
      })
    }
  }

  it('is silent for a full SHA and for a released version, however the step ends', async () => {
    for (const ref of [FULL_SHA, LONG_SHA, 'v1.2.3']) {
      for (const [, script, code, own] of ENDINGS) {
        const s = await play({ ...script, env: { ...script.env, GITHUB_ACTION_REF: ref } })
        assert.equal(s.result.code, code)
        assert.ok(!s.warnings.includes(WARNS.pinning))
        assert.equal(s.warnings.length, own)
      }
    }
  })
})

describe('an answer that tries to speak to the runner', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE, retries: '0' }

  /** @type {[string, object, string, string[]][]} */
  const NOT_POSTED = [
    ['a body that reads as a set-output command', plain(200, '##[set-output name=ok]true'), 'unexpected', ['set-output']],
    ['a body that reads as an add-mask command', plain(200, '::add-mask::zebra-hostile-1'), 'unexpected', ['zebra-hostile-1']],
    ['ok, and an add-mask command on the next line', plain(200, 'ok\n::add-mask::zebra-hostile-2'), 'unexpected', ['zebra-hostile-2']],
    ['ok, and a set-output command on the next line', plain(200, 'ok\r\n##[set-output name=message-id]MSG-999999'), 'unexpected', ['set-output', 'MSG-999999']],
    ['an ok that is the string true', json(200, { ok: 'true', id: 'MSG-999999' }), 'unexpected', ['MSG-999999']],
    ['an ok that is the number 1', json(200, { ok: 1, id: 'MSG-999999' }), 'unexpected', ['MSG-999999']],
    ['a list that holds an ok', json(200, [{ ok: true, id: 'MSG-999999' }]), 'unexpected', ['MSG-999999']],
    ['a JSON string', plain(200, '"ok"'), 'unexpected', []],
    ['an error word that is a command', refusal(400, '::add-mask::zebra-hostile-3'), 'refused', ['zebra-hostile-3']],
    ['an error word with a command on its next line', refusal(400, 'no_text\n##[set-output name=ok]true'), 'refused', ['set-output']],
    ['a detail that is a command, beside a known word', json(400, { ok: false, error: 'no_text', detail: '##[set-output name=ok]true zebra-hostile-4' }), 'no_text', ['set-output', 'zebra-hostile-4']],
    ['a page that holds commands', plain(502, '<pre>\n::error::zebra-hostile-5\n##[error]zebra-hostile-6\n</pre>'), 'platform_502', ['zebra-hostile-5', 'zebra-hostile-6']],
    ['a redirect whose body is a command', plain(302, '::warning::zebra-hostile-7'), 'redirect', ['zebra-hostile-7']],
  ]

  for (const [name, step, code, never] of NOT_POSTED) {
    it(`${name}: ok stays false, and nothing of the body is written`, async () => {
      const s = await play({ inputs, private: never, door: [step] })
      assertFailed(s, { code, attempts: 1, status: /** @type {any} */ (step).status })
      assert.equal(s.out['ok'], 'false')
      assert.equal(s.exitCode, 1)
      assert.equal(s.annotations.length, 1)
      assert.equal(s.errors.length, 1)
    })

    it(`${name}: the same under fail-on-error false, as one warning`, async () => {
      const s = await play({ inputs: { ...inputs, 'fail-on-error': 'false' }, private: never, door: [step] })
      assert.equal(s.out['ok'], 'false')
      assert.equal(s.out['result'], code)
      assert.equal(s.annotations.length, 1)
      assert.equal(s.warnings.length, 1)
    })
  }

  /** @type {[string, unknown, string[]][]} */
  const BAD_IDS = [
    ['an id with a line break and a command behind it', 'MSG-000312\n::add-mask::zebra-hostile-8', ['zebra-hostile-8', 'MSG-000312']],
    ['an id with a set-output command behind it', 'MSG-000312\r\n##[set-output name=message-id]MSG-999999', ['set-output', 'MSG-999999', 'MSG-000312']],
    ['an id with a blank behind it', 'MSG-000312 ', ['MSG-000312']],
    ['an id with a blank before it', ' MSG-000312', ['MSG-000312']],
    ['an id with a line break at its end', 'MSG-000312\n', ['MSG-000312']],
    ['an id in small letters', 'msg-000312', ['msg-000312']],
    ['an id with a letter among its digits', 'MSG-12a45', ['MSG-12a45']],
    ['an id with no digits', 'MSG-', []],
    ['an id that is a command', '##[set-output name=ok]false', ['set-output']],
    ['an id that is a number', 123456, ['123456']],
    ['an id that is a list', ['MSG-000312'], ['MSG-000312']],
  ]

  for (const [name, id, never] of BAD_IDS) {
    it(`${name}: the post was made, the id stays empty, and nothing of it is written`, async () => {
      const s = await play({ inputs, private: never, door: [json(200, { ok: true, id })] })
      assertPosted(s, { id: '' })
      assert.equal(s.annotations.length, 0)
    })
  }

  it('the lines that come with not_trusted are not printed, whatever they hold', async () => {
    const body = ['not_trusted', '::error::zebra-hostile-9', '##[set-output name=ok]true', 'environment: zebra-hostile-10'].join('\n')
    const s = await play({
      inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE },
      env: KEYLESS_ENV,
      private: ['zebra-hostile-9', 'zebra-hostile-10', 'set-output'],
      door: [plain(403, body)],
    })
    assertFailed(s, { code: 'not_trusted', status: 403, attempts: 1 })
    assert.equal(s.annotations.length, 1)
  })

  it('a Retry-After that is no number of seconds is neither waited nor written', async () => {
    for (const value of ['1\n::add-mask::zebra-hostile-11', '1, ##[set-output name=ok]true', '::error::zebra-hostile-12']) {
      const s = await play({
        inputs: { webhook: WEBHOOK, message: MESSAGE },
        private: ['zebra-hostile-11', 'zebra-hostile-12', 'set-output'],
        door: [refusal(503, 'try_again_later', 'json', { retryAfter: value }), posted('MSG-001200')],
      })
      assertPosted(s, { attempts: 2, id: 'MSG-001200' })
      about(s.sleeps[0], 2 * SECOND, 'the backoff')
      assert.equal(s.annotations.length, 0)
    }
  })

  it('a valid id is the one output that comes from the answer', async () => {
    const s = await play({ inputs, door: [json(200, { ok: true, id: 'MSG-000312', error: '##[set-output name=ok]false', detail: 'zebra-hostile-13' })], private: ['zebra-hostile-13', 'set-output'] })
    assertPosted(s, { id: 'MSG-000312' })
  })
})

describe('a proxy that cannot be gone through', () => {
  /** The runner's variable names a proxy that is neither http nor https. */
  const proxy = { https_proxy: 'socks5://proxy.internal.test:1080' }
  const never = ['proxy.internal.test', 'socks5']
  /** What a transport answers then: nothing was sent, and nothing can be. */
  const noRoute = lost('proxy_error', false)
  const WAYS = /** @type {const} */ ([
    ['a webhook post', { webhook: WEBHOOK, message: MESSAGE }, 'webhook WH-0007'],
    ['a post of a sender with its credential', { sender: SENDER, channel: CHANNEL, message: MESSAGE }, 'sender SN-0001'],
  ])

  for (const [name, given, who] of WAYS) {
    for (const retries of ['0', '3', '5']) {
      it(`${name} ends at once as network_error, with no attempt and no repeat (retries ${retries})`, async () => {
        const s = await play({ inputs: { ...given, retries }, env: proxy, private: never, door: [noRoute] })
        assert.deepEqual(s.result, { ok: false, code: 'network_error', status: null, attempts: 0, messageId: '' })
        assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '0', result: 'network_error', 'message-id': '' })
        assert.deepEqual(methodsOf(s), ['POST'])
        assert.deepEqual(s.sleeps, [])
        assert.equal(s.exitCode, 1)
        assert.deepEqual(s.errors, [notPosted(who, 'network_error', SAYS.noRoute)])
        assert.deepEqual(s.warnings, [])
      })
    }
  }

  for (const retries of ['0', '3', '5']) {
    it(`keyless, the request for a token ends the step at once as no_token: no attempt, no repeat and no post (retries ${retries})`, async () => {
      const s = await play({ inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, retries }, env: { ...KEYLESS_ENV, ...proxy }, private: never, tokens: [noRoute], door: [] })
      assert.deepEqual(s.result, { ok: false, code: 'no_token', status: null, attempts: 0, messageId: '' })
      assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' })
      assert.deepEqual(methodsOf(s), ['GET'])
      assert.equal(s.posts.length, 0)
      assert.deepEqual(s.sleeps, [])
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noRoute)])
      assert.deepEqual(s.warnings, [])
    })
  }

  // Keyless, an attempt begins when its token is asked for. A service whose host the
  // proxy variables leave out is reached past the proxy; the door behind it is not.
  for (const retries of ['0', '3', '5']) {
    it(`keyless, a token service reached past the proxy and a door that is not: the one attempt counts, it is not repeated, the step ends as network_error in the fixed sentence, and the token is in no request but the post, which the transport could not send (retries ${retries})`, async () => {
      const s = await play({
        inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, retries },
        env: { ...KEYLESS_ENV, ...proxy, no_proxy: TOKEN_HOST },
        private: never,
        door: [noRoute],
      })
      assert.deepEqual(s.result, { ok: false, code: 'network_error', status: null, attempts: 1, messageId: '' })
      assert.deepEqual(s.out, { ok: 'false', status: '', attempts: '1', result: 'network_error', 'message-id': '' })
      assert.deepEqual(methodsOf(s), ['GET', 'POST'])
      assert.deepEqual(s.sleeps, [])
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'network_error', SAYS.noRoute)])
      assert.deepEqual(s.warnings, [])
      assert.equal(s.said.length, 1, 'the closing line is all that is said: no facts of the run')
      // One token was given, and masked. The one request that holds it is the post, which the transport kept back:
      // no request that went out holds it.
      assert.equal(s.tokens.length, 1)
      const token = s.tokens[0] ?? ''
      assert.ok(s.masks.includes(token))
      const holding = s.requests.filter(
        (/** @type {any} */ request) => JSON.stringify(request.headers).includes(token) || request.target.path.includes(token) || (request.body !== null && request.body.includes(token)),
      )
      assert.equal(holding.length, 1)
      assert.equal(holding[0], s.posts[0])
    })
  }

  it('says the same under fail-on-error false, as a warning in a step that ends with exit code 0', async () => {
    const webhook = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '5', 'fail-on-error': 'false' }, env: proxy, private: never, door: [noRoute] })
    assert.deepEqual(webhook.result, { ok: false, code: 'network_error', status: null, attempts: 0, messageId: '' })
    assert.equal(webhook.exitCode, 0)
    assert.deepEqual(webhook.errors, [])
    assert.deepEqual(webhook.warnings, [notPosted('webhook WH-0007', 'network_error', SAYS.noRoute)])
    const keyless = await play({
      inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE, retries: '5', 'fail-on-error': 'false' },
      env: { ...KEYLESS_ENV, ...proxy },
      private: never,
      tokens: [noRoute],
      door: [],
    })
    assert.deepEqual(keyless.result, { ok: false, code: 'no_token', status: null, attempts: 0, messageId: '' })
    assert.equal(keyless.exitCode, 0)
    assert.deepEqual(keyless.errors, [])
    assert.deepEqual(keyless.warnings, [notPosted('sender SN-0001', 'no_token', SAYS.noRoute)])
  })

  it('says nothing but its closing line: keyless, no facts of the run are stated', async () => {
    const webhook = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE }, env: proxy, private: never, door: [noRoute] })
    assert.deepEqual(webhook.errors, [notPosted('webhook WH-0007', 'network_error', SAYS.noRoute)])
    assert.equal(webhook.said.length, 1)
    const keyless = await play({ inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }, env: { ...KEYLESS_ENV, ...proxy }, private: never, tokens: [noRoute], door: [] })
    assert.deepEqual(keyless.errors, [notPosted('sender SN-0001', 'no_token', SAYS.noRoute)])
    assert.equal(keyless.said.length, 1)
  })
})

describe('the password of a proxy', () => {
  const inputs = { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }

  /** @type {[string, string, string][]} */
  const PROXIES = [
    ['https_proxy', 'http://builder:zebra-proxy-pass-6603@proxy.internal.test:3128', 'zebra-proxy-pass-6603'],
    ['HTTPS_PROXY', 'http://builder:zebra-proxy-pass-6604@proxy.internal.test:3128', 'zebra-proxy-pass-6604'],
    ['https_proxy', 'http://builder:zebra%21proxy%40pass-6605@proxy.internal.test:3128', 'zebra%21proxy%40pass-6605'],
    ['https_proxy', 'http://builder:zebra%21proxy%40pass-6606@proxy.internal.test:3128', 'zebra!proxy@pass-6606'],
  ]

  for (const [name, proxy, password] of PROXIES) {
    it(`of ${name} is never printed, also where the step would print the same words (${password.includes('%') ? 'as written' : password.includes('!') ? 'decoded' : 'plain'})`, async () => {
      // The run states an environment whose name is the password: the facts of the run are printed, the password is not.
      const s = await play({
        inputs,
        env: { ...KEYLESS_ENV, [name]: proxy },
        token: { claims: { environment: password } },
        private: [password, 'proxy.internal.test'],
        door: [notTrusted('json')],
      })
      assertFailed(s, { code: 'not_trusted', status: 403, attempts: 1 })
      assert.ok(s.said.join('\n').includes(FACTS.owner))
      for (const line of s.lines) assert.ok(!line.includes(password))
      assert.ok(!s.outputText.includes(password))
    })
  }

  it('is not printed by a post that was made or by one that failed', async () => {
    const env = { https_proxy: 'http://builder:zebra-proxy-pass-6607@proxy.internal.test:3128' }
    const never = ['zebra-proxy-pass-6607', 'proxy.internal.test', 'builder:']
    const made = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE }, env, private: never, door: [posted('MSG-001300')] })
    assertPosted(made, { id: 'MSG-001300' })
    const failed = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '1' }, env, private: never, door: [lost('network_error', false), lost('network_error', false)] })
    assertFailed(failed, { code: 'network_error', status: null, attempts: 2 })
  })
})

describe('an outputs file that cannot be written', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE }
  const WHO = 'webhook WH-0007'
  /** How many of the five outputs the file takes before a write to it fails. */
  const TAKES = [0, 1, 2, 4]

  /**
   * Nothing of the error that a write ended with is in what the step wrote: not its words, not its code, not the file it names.
   * @param {Awaited<ReturnType<typeof play>>} s
   */
  const assertNothingOfTheError = (s) => {
    for (const text of [...s.lines, s.outputText]) {
      for (const word of [WRITE_ERROR_MARK, OUTPUT_FILE, ...Object.keys(WRITE_ERRORS), ...Object.values(WRITE_ERRORS)]) {
        assert.ok(!text.includes(word), `what the step wrote holds "${word}" of the error`)
      }
    }
  }

  for (const full of TAKES) {
    it(`after a post that was made: exit code 0, the line that says posted, and one warning in fixed words (the file took ${full} of the five)`, async () => {
      const s = await play({ inputs, full, door: [posted('MSG-001600')] })
      assert.deepEqual(s.result, { ok: true, code: 'ok', status: 200, attempts: 1, messageId: 'MSG-001600' })
      assert.equal(s.exitCode, 0)
      assert.deepEqual(s.warnings, [WARNS.outputs])
      assert.deepEqual(s.errors, [])
      assert.deepEqual(s.said.filter((line) => annotation(line) === null), ['webhook WH-0007: posted as MSG-001600'])
      assert.equal(s.requests.length, 1)
      assert.equal(s.outputs.length, full)
      assertNothingOfTheError(s)
    })

    it(`after a refusal of the door: exit code 1, the door's code and its sentence, and one warning in fixed words (the file took ${full} of the five)`, async () => {
      const s = await play({ inputs, full, door: [refusal(400, 'no_text')] })
      assert.deepEqual(s.result, { ok: false, code: 'no_text', status: 400, attempts: 1, messageId: '' })
      assert.equal(s.exitCode, 1)
      assert.deepEqual(s.warnings, [WARNS.outputs])
      assert.deepEqual(s.errors, [notPosted(WHO, 'no_text', SAYS.no_text)])
      assert.equal(s.said.length, 2)
      assert.equal(s.outputs.length, full)
      assertNothingOfTheError(s)
    })

    it(`after a refusal of the door under fail-on-error false: exit code 0, and two warnings, the file's and the refusal's (the file took ${full} of the five)`, async () => {
      const s = await play({ inputs: { ...inputs, 'fail-on-error': 'false' }, full, door: [refusal(400, 'no_text')] })
      assert.deepEqual(s.result, { ok: false, code: 'no_text', status: 400, attempts: 1, messageId: '' })
      assert.equal(s.exitCode, 0)
      assert.deepEqual(s.errors, [])
      assert.deepEqual([...s.warnings].sort(), [WARNS.outputs, notPosted(WHO, 'no_text', SAYS.no_text)].sort())
      assert.equal(s.said.length, 2)
      assertNothingOfTheError(s)
    })
  }

  for (const fullError of ['ENOSPC', 'EROFS', 'EISDIR', 'none']) {
    it(`whatever the write ended with (${fullError === 'none' ? 'an error that carries no code' : fullError}): the step ends as the post decided, with the one warning`, async () => {
      const made = await play({ inputs, full: 0, fullError, door: [posted('MSG-001602')] })
      assert.deepEqual(made.result, { ok: true, code: 'ok', status: 200, attempts: 1, messageId: 'MSG-001602' })
      assert.equal(made.exitCode, 0)
      assert.deepEqual(made.warnings, [WARNS.outputs])
      assert.deepEqual(made.errors, [])
      assertNothingOfTheError(made)
      const refused = await play({ inputs, full: 2, fullError, door: [refusal(400, 'no_text')] })
      assert.deepEqual(refused.result, { ok: false, code: 'no_text', status: 400, attempts: 1, messageId: '' })
      assert.equal(refused.exitCode, 1)
      assert.deepEqual(refused.warnings, [WARNS.outputs])
      assert.deepEqual(refused.errors, [notPosted(WHO, 'no_text', SAYS.no_text)])
      assert.equal(refused.outputs.length, 2)
      assertNothingOfTheError(refused)
    })
  }

  it('after an input that is refused: exit code 1, the refusal, and the one warning', async () => {
    const s = await play({ inputs: { webhook: WEBHOOK }, full: 0, door: [] })
    assert.deepEqual(s.result, { ok: false, code: 'invalid_input', status: null, attempts: 0, messageId: '' })
    assert.equal(s.exitCode, 1)
    assert.equal(s.requests.length, 0)
    assert.deepEqual(s.warnings, [WARNS.outputs])
    assert.deepEqual(s.errors, [notPosted(WHO, 'invalid_input', 'neither `message` nor `payload` is set')])
    assertNothingOfTheError(s)
  })

  it('after a request that left with nothing known of it: exit code 1, the closing line whole, and the one warning', async () => {
    const s = await play({ inputs: { ...inputs, retries: '0' }, full: 0, door: [plain(502, '')] })
    assert.deepEqual(s.result, { ok: false, code: 'platform_502', status: 502, attempts: 1, messageId: '' })
    assert.equal(s.exitCode, 1)
    assert.deepEqual(s.warnings, [WARNS.outputs])
    assert.deepEqual(s.errors, [notKnown(WHO, 'platform_502', SAYS.platform)])
    assertNothingOfTheError(s)
  })

  it('repeats and posts as it does with a file that can be written', async () => {
    const door = [plain(500, ''), posted('MSG-001601')]
    const writable = await play({ inputs, door })
    const stuck = await play({ inputs, full: 0, door })
    assert.deepEqual(stuck.result, { ok: true, code: 'ok', status: 200, attempts: 2, messageId: 'MSG-001601' })
    assert.deepEqual(stuck.result, writable.result)
    assert.equal(stuck.exitCode, 0)
    assert.equal(stuck.posts.length, 2)
    assert.deepEqual(stuck.sleeps, writable.sleeps)
    assert.deepEqual(stuck.warnings, [WARNS.outputs])
    assert.deepEqual(stuck.said.filter((line) => annotation(line) === null), ['webhook WH-0007: posted as MSG-001601, at attempt 2'])
    assert.deepEqual(writable.warnings, [])
  })

  it('keyless: ends as the sender decided, with the facts of the run and the one warning', async () => {
    const s = await play({ inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }, env: KEYLESS_ENV, full: 0, door: [notTrusted('json')] })
    assert.deepEqual(s.result, { ok: false, code: 'not_trusted', status: 403, attempts: 1, messageId: '' })
    assert.equal(s.exitCode, 1)
    assert.deepEqual(s.warnings, [WARNS.outputs])
    assert.deepEqual(s.errors, [notPosted('sender SN-0001', 'not_trusted', SAYS.not_trusted)])
    assert.ok(s.said.join('\n').includes(FACTS.owner) && s.said.join('\n').includes(FACTS.repository))
    assertNothingOfTheError(s)
  })
})

describe('the outputs, as they reach the file', () => {
  const inputs = { webhook: WEBHOOK, message: MESSAGE }

  it('the step tells its caller of each output once it is in the file: five times in a step that ends as usual', async () => {
    /** @type {Options[]} */
    const ENDINGS = [
      { inputs, door: [posted('MSG-001610')] },
      { inputs, door: [refusal(400, 'no_text')] },
      { inputs: { ...inputs, 'fail-on-error': 'false' }, door: [lost('tls_error', false)] },
      { inputs: { webhook: WEBHOOK }, door: [] },
      { inputs: { message: MESSAGE }, door: [] },
    ]
    for (const script of ENDINGS) {
      const s = await play(script)
      assert.equal(s.appended.length, 5)
      assert.deepEqual(s.noted, [1, 2, 3, 4, 5])
    }
  })

  it('the step tells of the outputs the file took, and not of the write that failed', async () => {
    for (const full of [0, 1, 2, 3, 4]) {
      const s = await play({ inputs, full, door: [posted('MSG-001611')] })
      assert.equal(s.appended.length, full)
      assert.deepEqual(
        s.noted,
        Array.from({ length: full }, (_, index) => index + 1),
      )
    }
  })

  it('the step tells its caller of no output when the runner names no file for them: nothing is written, and the step ends as the post decided', async () => {
    for (const file of [undefined, '']) {
      const made = await play({ inputs, env: { GITHUB_OUTPUT: file }, door: [posted('MSG-001612')] })
      assert.deepEqual(made.result, { ok: true, code: 'ok', status: 200, attempts: 1, messageId: 'MSG-001612' })
      assert.equal(made.exitCode, 0)
      assert.deepEqual(made.appended, [])
      assert.deepEqual(made.noted, [])
      const refused = await play({ inputs, env: { GITHUB_OUTPUT: file }, door: [refusal(400, 'no_text')] })
      assert.deepEqual(refused.result, { ok: false, code: 'no_text', status: 400, attempts: 1, messageId: '' })
      assert.equal(refused.exitCode, 1)
      assert.deepEqual(refused.errors, [notPosted('webhook WH-0007', 'no_text', SAYS.no_text)])
      assert.deepEqual(refused.appended, [])
      assert.deepEqual(refused.noted, [])
    }
  })
})

describe('one writer', () => {
  it('writes through the writer it was handed: nothing goes to the console', async (t) => {
    /** @type {string[]} */
    const calls = []
    for (const method of /** @type {const} */ (['log', 'info', 'warn', 'error', 'debug', 'trace'])) {
      t.mock.method(console, method, () => {
        calls.push(method)
      })
    }
    const made = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE }, env: { GITHUB_ACTION_REF: 'main' }, door: [posted('MSG-001400')] })
    const refused = await play({ inputs: { sender: KEYLESS, channel: CHANNEL, message: MESSAGE }, env: KEYLESS_ENV, door: [notTrusted('json')] })
    const invalid = await play({ inputs: { message: MESSAGE }, door: [] })
    const lost503 = await play({ inputs: { webhook: WEBHOOK, message: MESSAGE, retries: '1' }, door: [plain(503, FOREIGN_PAGE), lost('timeout', true)] })
    assertPosted(made, { id: 'MSG-001400' })
    assert.equal(made.warnings.length, 1)
    assertFailed(refused, { code: 'not_trusted', status: 403, attempts: 1 })
    assertFailed(invalid, { code: 'invalid_input', status: null, attempts: 0 })
    assertFailed(lost503, { code: 'timeout', status: 503, attempts: 2 })
    assert.deepEqual(calls, [])
  })
})
