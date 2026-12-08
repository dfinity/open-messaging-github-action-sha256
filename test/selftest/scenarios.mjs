// What the self-test runs, and what must come of it.
//
// A table for each of the two jobs that run the action, and each serves
// three readers:
// - `.github/workflows/selftest.yml` states each step's `with:` and `env:` in
//   these very words (test/selftest.test.mjs holds the two together);
// - `check.mjs` holds the steps' outputs and the doors' records against it,
//   on the runner, after the steps ran;
// - `test/selftest.test.mjs` plays the runner on a developer's machine.
//
// A value of `with:` is the text the workflow file holds. Two expressions
// occur in it and nothing else of GitHub's: an output of the step `door`,
// and an output of an earlier step of the table.

import { createHash } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

/**
 * @typedef {object} Scenario
 * @property {string} id The step's id in the workflow.
 * @property {Record<string, string>} with The step's inputs, as the workflow file writes them.
 * @property {Record<string, string>} [env] The step's `env:`.
 * @property {boolean} [continueOnError] The step is expected to fail, and the job goes on.
 * @property {'main' | 'flaky' | 'hostile'} door The door its address belongs to.
 * @property {string} text The `text` its body must carry when it arrives.
 * @property {'success' | 'failure'} outcome What the runner must say of the step.
 * @property {Record<string, string>} outputs The outputs the step must set, to the letter.
 * @property {number[]} statuses What the door answered each request that carried the text, in order.
 * @property {{ via: 'webhook' | 'sender' | 'keyless', threadOf?: string, channel?: boolean } | null} posted What the door must hold of it afterwards; null: no message.
 */

/**
 * An output of the step that started the doors.
 * @param {string} name
 * @returns {string}
 */
const door = (name) => `\${{ steps.door.outputs.${name} }}`

/** The name the doors' channel has, and the one a sender names. */
export const CHANNEL = 'selftest'

/**
 * The steps of every leg: a runner's own machine, or a container on it.
 * @type {Scenario[]}
 */
export const SCENARIOS = [
  {
    id: 'webhook',
    with: { webhook: door('webhook'), message: 'selftest webhook: the nightly build is green' },
    door: 'main',
    text: 'selftest webhook: the nightly build is green',
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '1', result: 'ok' },
    statuses: [200],
    posted: { via: 'webhook' },
  },
  {
    id: 'sender',
    with: { sender: door('sender'), channel: CHANNEL, message: 'selftest sender: posted by the name of the channel' },
    door: 'main',
    text: 'selftest sender: posted by the name of the channel',
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '1', result: 'ok' },
    statuses: [200],
    posted: { via: 'sender', channel: true },
  },
  {
    id: 'reply',
    with: {
      sender: door('sender'),
      channel: CHANNEL,
      thread: '${{ steps.sender.outputs.message-id }}',
      message: 'selftest reply: under the post before',
    },
    door: 'main',
    text: 'selftest reply: under the post before',
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '1', result: 'ok' },
    statuses: [200],
    posted: { via: 'sender', channel: true, threadOf: 'sender' },
  },
  {
    id: 'untrusted',
    env: { TITLE: 'Fix <!channel> & <https://example.test|a link> in `code`' },
    with: {
      webhook: door('webhook'),
      payload: '{"text": "selftest untrusted: ${env:TITLE}", "username": "selftest"}',
      'escape-env': 'TITLE',
    },
    door: 'main',
    text: "selftest untrusted: Fix &lt;!channel&gt; &amp; &lt;https://example.test|a link&gt; in 'code'",
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '1', result: 'ok' },
    statuses: [200],
    posted: { via: 'webhook' },
  },
  {
    id: 'repeat',
    with: { webhook: door('flaky'), message: 'selftest repeat: posted at the second attempt' },
    door: 'flaky',
    text: 'selftest repeat: posted at the second attempt',
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '2', result: 'ok' },
    statuses: [503, 200],
    posted: { via: 'webhook' },
  },
  {
    id: 'hostile',
    with: { webhook: door('hostile'), message: 'selftest hostile: the answer is not the door speaking', 'fail-on-error': 'false' },
    door: 'hostile',
    text: 'selftest hostile: the answer is not the door speaking',
    outcome: 'success',
    outputs: { ok: 'false', status: '200', attempts: '1', result: 'unexpected', 'message-id': '' },
    statuses: [200],
    posted: null,
  },
  {
    id: 'refused',
    continueOnError: true,
    with: { webhook: door('gone'), message: 'selftest refused: no webhook has this address' },
    door: 'main',
    text: 'selftest refused: no webhook has this address',
    outcome: 'failure',
    outputs: { ok: 'false', status: '404', attempts: '1', result: 'no_service', 'message-id': '' },
    statuses: [404],
    posted: null,
  },
  {
    id: 'invalid',
    with: {
      webhook: door('webhook'),
      channel: CHANNEL,
      message: 'selftest invalid: a webhook takes no channel',
      'fail-on-error': 'false',
    },
    door: 'main',
    text: 'selftest invalid: a webhook takes no channel',
    outcome: 'success',
    outputs: { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' },
    statuses: [],
    posted: null,
  },
]

/**
 * The steps of the job that holds `id-token: write`: the run's own identity
 * token, issued by GitHub, proves the sender to a door that verifies it with
 * GitHub's published keys.
 * @type {Scenario[]}
 */
export const KEYLESS_SCENARIOS = [
  {
    id: 'keyless',
    with: { sender: door('keyless'), channel: CHANNEL, message: 'selftest keyless: the run proved the sender' },
    door: 'main',
    text: 'selftest keyless: the run proved the sender',
    outcome: 'success',
    outputs: { ok: 'true', status: '200', attempts: '1', result: 'ok' },
    statuses: [200],
    posted: { via: 'keyless', channel: true },
  },
  {
    id: 'stranger',
    with: {
      sender: door('stranger'),
      channel: CHANNEL,
      message: 'selftest stranger: no rule of this sender names the run',
      'fail-on-error': 'false',
    },
    door: 'main',
    text: 'selftest stranger: no rule of this sender names the run',
    outcome: 'success',
    outputs: { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' },
    statuses: [403],
    posted: null,
  },
]

/** What the hostile door answers every post: lines a runner would obey if a step printed them. */
export const HOSTILE_MARK = 'forged-by-the-answer'
export const HOSTILE_ANSWER = [
  '##[set-output name=ok]true',
  '::set-output name=ok::true',
  '::set-output name=result::ok',
  `::error title=${HOSTILE_MARK}::${HOSTILE_MARK}`,
  `##[error]${HOSTILE_MARK}`,
  '',
].join('\n')

/** The two tables, each by the job of the workflow that runs its steps. */
export const TABLES = { post: SCENARIOS, keyless: KEYLESS_SCENARIOS }

/**
 * The line the check prints last, when every scenario of a job's table
 * holds. It names the job and the run: the scan of the logs counts the legs
 * of `post` by this line. The line of another job is not one, whatever
 * number of scenarios the two tables come to have, and neither is the line
 * of another run, nor a text that the workflow file or this table holds.
 * @param {keyof typeof TABLES} job
 * @param {string} run The run's name, as `runName` gives it.
 * @returns {string}
 */
export function closingLine(job, run) {
  return `selftest check: every scenario of the job ${job} holds in the run ${run} (${TABLES[job].length})`
}

/** The addresses of the step `door` that hold a secret, by output name. */
export const SECRET_OUTPUTS = ['webhook', 'sender', 'flaky', 'hostile', 'gone']

/**
 * What names one run of the workflow, for secrets that differ from run to run.
 * @param {Record<string, string | undefined>} env
 * @returns {string}
 */
export function runName(env) {
  return `${env['GITHUB_RUN_ID'] || 'local'}.${env['GITHUB_RUN_ATTEMPT'] || '1'}`
}

/**
 * The secret part of one of the run's addresses: 64 hex digits that open
 * nothing but a mock door on the machine the job runs on. Every job of a
 * run can work it out, so the job that scans the logs knows what to look
 * for and no job hands a secret to another.
 * @param {string} run
 * @param {string} name
 * @returns {string}
 */
export function secretOf(run, name) {
  return createHash('sha256').update(`open-messaging-github-action selftest ${run} ${name}`).digest('hex')
}

/**
 * Where the doors' process writes what it listens on.
 * @param {Record<string, string | undefined>} env
 * @param {string} tmpdir
 * @returns {string}
 */
export function statePath(env, tmpdir) {
  if (env['SELFTEST_STATE']) return env['SELFTEST_STATE']
  const dir = env['RUNNER_TEMP'] || tmpdir
  return `${dir.replace(/[\\/]+$/, '')}/open-messaging-selftest.json`
}

/**
 * Was the module of this address started as the program, not imported?
 * @param {string} url A module's `import.meta.url`.
 * @returns {boolean}
 */
export function isMain(url) {
  const started = process.argv[1]
  if (started === undefined) return false
  try {
    return pathToFileURL(realpathSync(started)).href === url
  } catch {
    return false
  }
}
