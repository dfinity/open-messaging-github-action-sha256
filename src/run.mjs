// One step: read the inputs, build the body, post it, report.
//
// Everything the step touches is handed in (the environment, the clock, the
// transport), so the whole of it runs in a test as it runs on a runner.

import { randomUUID } from 'node:crypto'
import { maskCandidates } from './address.mjs'
import { UNKNOWN_WORD, classify, explain } from './answers.mjs'
import { createCore, inputVariable } from './core.mjs'
import { InputError, namedAddress, readFailOnError, readInputs } from './inputs.mjs'
import { buildBody } from './message.mjs'
import { RULES_PLACE, audienceFor, explainCheck, requestToken, runFacts } from './oidc.mjs'
import {
  ATTEMPT_MAX_MS,
  ATTEMPT_MIN_MS,
  MAX_429_WAITS,
  TOKEN_REQUEST_MAX_MS,
  backoffMs,
  createBudget,
  keyless404WaitMs,
  parseRetryAfter,
  wait429Ms,
} from './retry.mjs'
import { USER_AGENT, httpRequest, proxySecrets } from './transport.mjs'

/**
 * @typedef {object} RunDeps
 * @property {Record<string, string | undefined>} env
 * @property {(text: string) => void} write Writes to stdout.
 * @property {import('./transport.mjs').Transport} [transport]
 * @property {() => number} [now] A clock in milliseconds that never runs backwards.
 * @property {(ms: number) => Promise<void>} [sleep]
 * @property {() => number} [random] In [0, 1).
 * @property {() => string} [uuid]
 * @property {(path: string, text: string) => void} [appendFile]
 * @property {() => void} [onOutput] Called each time an output is in the runner's file.
 */

/**
 * @typedef {object} Result
 * @property {boolean} ok
 * @property {string} code A closed result code.
 * @property {number | null} status The HTTP status of the last answer.
 * @property {number} attempts
 * @property {string} messageId
 */

/**
 * @param {import('./message.mjs').Warning} warning
 * @returns {string}
 */
function warningText(warning) {
  switch (warning.code) {
    case 'mentions_escaped':
      return `${warning.count} mention token(s) were escaped and show as text: \`allow-mentions\` says which are left as written`
    case 'keys_dropped':
      return `${warning.count} key(s) of the payload are not sent: the action sends \`text\`, \`attachments\`, \`blocks\`, \`username\`, \`icon_url\` and \`icon_emoji\``
    case 'payload_channel_dropped':
      return "the payload's `channel` is not sent: the `channel` input says where a sender posts, and a webhook's address fixes its channel"
    case 'payload_thread_dropped':
      return "the payload's `thread_ts` is not sent: the `thread` input takes the id of a message (MSG-...)"
    case 'message_clipped':
      return 'the message was over the size the door takes and was shortened'
    case 'values_clipped':
      return 'the payload was over the size the door takes: the values it inserts were shortened'
    case 'label_clipped':
      return "a value inserted into a button's label was shortened, so that the label keeps to 75 characters"
  }
}

/** What is said when the runner's proxy variable names a proxy that cannot be gone through. */
const NO_ROUTE =
  "the runner's proxy variable is set and names no http or https proxy: the action does not go through it and does not go past it, so the post was not sent"

/**
 * Was the action referenced by a full commit SHA or by a released version?
 * @param {Record<string, string | undefined>} env
 * @returns {boolean}
 */
export function pinned(env) {
  const ref = env['GITHUB_ACTION_REF'] ?? ''
  return ref === '' || /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(ref) || /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(ref)
}

/**
 * Run the step.
 * @param {RunDeps} deps
 * @returns {Promise<{ exitCode: number, result: Result }>}
 */
export async function run(deps) {
  const { env } = deps
  const core = createCore({ env, write: deps.write, appendFile: deps.appendFile, uuid: deps.uuid, onOutput: deps.onOutput })
  const transport = deps.transport ?? httpRequest
  const now = deps.now ?? (() => performance.now())
  const sleep = deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)))
  const random = deps.random ?? Math.random
  const uuid = deps.uuid ?? randomUUID
  const started = now() // the step's time runs from here: what the inputs and the body take is part of it

  // Masks come first: nothing below can print before they stand.
  /** @type {string[]} */
  const secrets = []
  for (const name of ['webhook', 'sender']) {
    for (const candidate of maskCandidates(env[inputVariable(name)] ?? '')) {
      core.mask(candidate)
      secrets.push(candidate)
    }
  }
  const runnerToken = env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'] ?? ''
  if (runnerToken !== '') {
    core.mask(runnerToken)
    secrets.push(runnerToken)
  }
  for (const secret of proxySecrets(env)) core.hide(secret)

  const failOnError = readFailOnError(core) ?? true
  // Who the step speaks of is known as soon as its address reads, whatever else is refused.
  const named = namedAddress(core)
  let who = named === null ? 'Open Messaging' : `${named.kind} ${named.id}`
  /** @type {{ kind: 'webhook' | 'sender', keyless: boolean }} */
  let route = named === null ? { kind: 'webhook', keyless: false } : { kind: named.kind, keyless: named.keyless }
  // A request left the runner and nothing tells what became of it: the message may be in the channel.
  let unknown = false

  /**
   * Write the outputs and say how the step ended.
   * @param {Result} result
   * @param {string} [detail] What is said in place of the code's own sentence.
   * @returns {{ exitCode: number, result: Result }}
   */
  const done = (result, detail) => {
    try {
      core.output('ok', result.ok ? 'true' : 'false')
      core.output('status', result.status === null ? '' : String(result.status))
      core.output('attempts', String(result.attempts))
      core.output('result', result.code)
      core.output('message-id', result.messageId)
    } catch {
      // The post is what it is, whatever became of the file: the step ends as the post decided.
      core.warning('the outputs of the step could not be written: a later step that reads them finds them empty or in part')
    }
    if (result.ok) return { exitCode: 0, result }
    const sentence = detail ?? explain(result.code, route)
    const text = unknown
      ? `${who}: not known to be posted (${result.code}): ${sentence}. A request of this step left the runner and nothing tells what became of it: look in the channel before the job is run again`
      : `${who}: not posted (${result.code}): ${sentence}`
    if (failOnError) core.error(text)
    else core.warning(text)
    return { exitCode: failOnError ? 1 : 0, result }
  }

  if (!pinned(env)) {
    core.warning('this action is referenced by a branch or a moving tag: pin it by the full SHA of a released commit, or by a released version')
  }

  /** @type {import('./inputs.mjs').Config} */
  let config
  /** @type {{ bytes: Buffer, warnings: import('./message.mjs').Warning[] }} */
  let body
  try {
    config = readInputs(core)
    route = { kind: config.address.kind, keyless: config.address.keyless }
    who = `${config.address.kind} ${config.address.id}`
    // A keyless sender's address is no secret: of a keyless step only the runner's request token must stay out of the body.
    const kept = config.address.keyless ? (runnerToken === '' ? [] : [runnerToken]) : [...secrets, config.address.href]
    body = buildBody(config, env, kept)
  } catch (error) {
    if (!(error instanceof InputError)) throw error
    return done({ ok: false, code: 'invalid_input', status: null, attempts: 0, messageId: '' }, error.message)
  }
  const { address } = config

  for (const warning of body.warnings) core.warning(warningText(warning))

  const key = uuid() // one key for the step: every repeat carries it
  const budget = createBudget(config.timeoutMs, now, started)
  let attempts = 0
  let repeats = 0 // those that count against `retries`
  let waited429 = 0
  let repeated404 = false
  /** @type {number | null} */
  let status = null
  /** @type {Record<string, unknown> | null} */
  let claims = null
  let code = 'timeout'
  let lost = false // the last attempt left the runner and its connection was lost before an answer

  /**
   * Wait before a repeat that counts against `retries`. False when there is
   * no repeat left, or the wait does not fit in what is left of the step.
   * @param {number} waitMs
   */
  const counted = async (waitMs) => {
    if (repeats >= config.retries || waitMs + ATTEMPT_MIN_MS > budget.remaining()) return false
    repeats += 1
    await sleep(waitMs)
    return true
  }
  /**
   * Wait before a repeat that does not count.
   * @param {number} waitMs
   */
  const uncounted = async (waitMs) => {
    if (waitMs + ATTEMPT_MIN_MS > budget.remaining()) return false
    await sleep(waitMs)
    return true
  }

  /** What a trust rule would name for this run, read from the run's own token. */
  const printFacts = () => {
    if (claims === null) return
    const facts = runFacts(claims)
    core.info('What a trust rule of the sender names, for this run:')
    core.info(`  repository owner id: ${facts.ownerId}`)
    core.info(`  repository id: ${facts.repositoryId}`)
    core.info(`  workflow file: ${facts.workflow === '' ? '(none stated)' : facts.workflow}`)
    core.info(`  event: ${facts.event === '' ? '(none stated)' : facts.event}`)
    core.info(`  environment: ${facts.environment === '' ? '(none: the job names no environment)' : facts.environment}`)
    core.info(`An Open Messaging administrator adds trust rules under ${RULES_PLACE}.`)
  }

  /**
   * @param {string} [detail]
   */
  const failed = (detail) => {
    if (address.keyless && (code === 'not_trusted' || code === 'no_service')) {
      printFacts()
      if (code === 'no_service') {
        core.info('If the sender trusts this run already, the install may not hold the key GitHub signed with yet: run the job again in five minutes.')
      }
    }
    const said = detail ?? (code === 'network_error' && lost ? 'the connection was lost before an answer came' : undefined)
    return done({ ok: false, code, status, attempts, messageId: '' }, said)
  }

  for (;;) {
    if (budget.remaining() < ATTEMPT_MIN_MS) {
      return failed(attempts === 0 ? 'the time of the step ran out before anything was sent' : undefined)
    }
    attempts += 1

    /** @type {Record<string, string>} */
    const headers = {
      'content-type': 'application/json',
      accept: 'application/json',
      'user-agent': USER_AGENT,
      'idempotency-key': key,
    }
    if (address.keyless) {
      // A token is spent when it proves the sender: every attempt asks for a new one, for the same bytes.
      const got = await requestToken({
        env,
        transport,
        audience: audienceFor(address.gatewayId ?? '', address.id, body.bytes),
        deadlineMs: Math.min(TOKEN_REQUEST_MAX_MS, budget.remaining()),
        onToken: (token) => core.mask(token),
      })
      if (got.kind === 'none') {
        // Nothing was asked of anyone: this was no attempt.
        attempts -= 1
        code = 'no_token'
        return failed(
          got.reason === 'no_variables'
            ? 'the run has no identity token to ask for: the job lacks `permissions: id-token: write`, or this is a run of a pull request from a fork'
            : "the address of the runner's ID-token service is not one a token is asked at",
        )
      }
      if (got.kind === 'unverified') {
        code = 'no_token'
        return failed("the runner's ID-token service showed no certificate that holds, so no token was asked of it")
      }
      if (got.kind === 'no_route') {
        attempts -= 1 // nothing was asked of anyone
        code = 'no_token'
        return failed(NO_ROUTE)
      }
      if (got.kind === 'bad') {
        code = 'bad_token'
        return failed(`${explainCheck(got.check)}. The token was not sent`)
      }
      if (got.kind === 'retry') {
        code = 'no_token'
        // The wait the service names, when it names one.
        const asked = parseRetryAfter(got.retryAfter)
        if (await counted(asked === null ? backoffMs(repeats, random) : asked * 1000 + Math.round(random() * 1000))) continue
        return failed("the runner's ID-token service gave no token")
      }
      claims = got.claims
      headers['authorization'] = `Bearer ${got.token}`
      // A token that arrived with no time left for the post is not sent: sent, it could be spent on an answer nobody waits for.
      if (budget.remaining() < ATTEMPT_MIN_MS) return failed()
    }

    const answer = await transport({
      method: 'POST',
      target: address,
      headers,
      body: body.bytes,
      deadlineMs: Math.min(ATTEMPT_MAX_MS, budget.remaining()),
      env,
    })

    if (answer.kind === 'failure') {
      if (answer.code === 'proxy_error') {
        // Keyless, the attempt began with its token request: only without one was nothing asked of anyone.
        if (!config.address.keyless) attempts -= 1
        code = 'network_error'
        return failed(NO_ROUTE)
      }
      code = answer.code
      // Before the request left, nothing was posted; after it, something may
      // have been. The repeat carries the same key either way.
      lost = answer.sent && answer.code === 'network_error'
      if (answer.sent) unknown = true
      if (answer.code === 'tls_error') return failed()
      if (await counted(backoffMs(repeats, random))) continue
      return failed()
    }

    lost = false
    status = answer.status
    const outcome = classify(answer.status, answer.body, answer.truncated)
    code = outcome.code
    // An error of what stands in front of the door, or a 2xx that is not the door's, says nothing of the post.
    if (outcome.cls === 'unknown' || (outcome.code === 'unexpected' && answer.status >= 200 && answer.status < 300)) unknown = true

    if (outcome.cls === 'posted') {
      if (config.thread !== null && outcome.messageId === '') {
        core.warning(
          outcome.form !== 'json'
            ? 'the answer comes from a gateway that names no message: whether the post is a reply in its thread cannot be told from here'
            : outcome.oddId === true
              ? 'the answer names its message in a form that is not read here: whether the post is a reply in its thread cannot be told from here'
              : "the answer names no message: this install's backend does not read `thread` yet, so the post went into the channel",
        )
      }
      const where = outcome.messageId === '' ? '' : ` as ${outcome.messageId}`
      core.info(`${who}: posted${where}${attempts > 1 ? `, at attempt ${attempts}` : ''}`)
      return done({ ok: true, code: 'ok', status, attempts, messageId: outcome.messageId })
    }

    if (outcome.cls === 'final') {
      // One repeat, with a fresh token and the same key: a key GitHub has
      // just started to sign with may be fetched by then.
      if (address.keyless && outcome.code === 'no_service' && !repeated404) {
        repeated404 = true
        if (await uncounted(keyless404WaitMs(random))) continue
      }
      return failed(outcome.unknownWord === true ? UNKNOWN_WORD : undefined)
    }

    const retryAfter = parseRetryAfter(answer.retryAfter)
    if (answer.status === 429) {
      if (waited429 >= MAX_429_WAITS) return failed(`${MAX_429_WAITS} answers that asked for a wait were waited out, and the next asked again`)
      if (!(await uncounted(wait429Ms(retryAfter, waited429, random)))) return failed()
      waited429 += 1
      continue
    }
    const wait = outcome.cls === 'wait' && retryAfter !== null ? retryAfter * 1000 + Math.round(random() * 1000) : backoffMs(repeats, random)
    if (await counted(wait)) continue
    return failed()
  }
}
