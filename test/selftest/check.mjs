// After the steps of the self-test ran: hold what the runner says of each
// step, and what the doors saw, against the table of scenarios.
//
//   STEPS='${{ toJSON(steps) }}' node test/selftest/check.mjs [--keyless]
//
// It prints one line for each scenario and ends the doors' process. When
// every scenario holds, its last line names the job whose table it checked
// and the run (`closingLine` of scenarios.mjs): the scan of the logs counts
// the legs of `post` by that line. It prints no address and no body: a
// value that a step set or a request stated is repeated only when it is
// shorter than the part of a secret that the scan looks for (scan.mjs), and
// is told by its length alone when it is not.

import os from 'node:os'

import { USER_AGENT } from '../../src/transport.mjs'
import { WINDOW } from './scan.mjs'
import { TABLES, closingLine, isMain, runName, statePath } from './scenarios.mjs'
import { control, readState, stop } from './serve.mjs'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const MESSAGE_ID = /^MSG-[0-9]+$/

/**
 * So many characters of a value the check repeats, at most: one fewer than
 * the scan of the logs takes for a part of a secret. A closed code of the
 * table, a number and a message id are no longer. Were a step to set an
 * address where none belongs, the check would write no part of it to the
 * log.
 */
const SHOWN = WINDOW - 1

/**
 * A value as one short printable word, or by its length alone. A character
 * that cannot stand in a line is written `?`, and so is `[`: a runner takes
 * `##[` anywhere in a line for a command, and `::` only at a line's start.
 * @param {unknown} value
 * @returns {string}
 */
function show(value) {
  const text = typeof value === 'string' ? value : value === undefined ? '(not set)' : (JSON.stringify(value) ?? '(unprintable)')
  return text.length > SHOWN ? `a text of ${text.length} characters` : `"${text.replace(/[^ -~]|\[/g, '?')}"`
}

/**
 * The statuses a door answered, however many: numbers, and nothing else.
 * @param {unknown[]} statuses
 * @returns {string}
 */
function codes(statuses) {
  return `"[${statuses.map((status) => (Number.isInteger(status) ? status : '?')).join(',')}]"`
}

/**
 * What does not hold, scenario by scenario.
 * @param {import('./scenarios.mjs').Scenario[]} scenarios
 * @param {Record<string, { outputs?: Record<string, string>, outcome?: string, conclusion?: string } | undefined>} steps The runner's `steps` context.
 * @param {{ doors: Record<string, { requests: Record<string, any>[], messages: Record<string, any>[] }> }} records What the doors saw.
 * @param {{ channel: string }} state
 * @returns {Map<string, string[]>} For each scenario's id, what is wrong with it; an empty list when it holds.
 */
export function judge(scenarios, steps, records, state) {
  /** @type {Map<string, string[]>} */
  const verdicts = new Map()
  /** @type {Map<string, string>} */
  const keys = new Map()

  for (const scenario of scenarios) {
    /** @type {string[]} */
    const wrong = []
    verdicts.set(scenario.id, wrong)
    const step = steps[scenario.id]
    const door = records.doors[scenario.door]
    if (step === undefined) {
      wrong.push('the step did not run')
      continue
    }
    if (door === undefined) {
      wrong.push(`there is no door ${scenario.door}`)
      continue
    }
    const outputs = step.outputs ?? {}

    // What the runner says of the step.
    if (step.outcome !== scenario.outcome) wrong.push(`the step's outcome is ${show(step.outcome)}, not ${show(scenario.outcome)}`)
    for (const [name, value] of Object.entries(scenario.outputs)) {
      if ((outputs[name] ?? '') !== value) wrong.push(`the output ${name} is ${show(outputs[name])}, not ${show(value)}`)
    }
    for (const name of Object.keys(outputs)) {
      if (!['ok', 'status', 'attempts', 'result', 'message-id'].includes(name)) wrong.push(`the step has an output the action does not state: ${show(name)}`)
    }

    // What the door saw of it.
    const requests = door.requests.filter((request) => request['text'] === scenario.text)
    const statuses = requests.map((request) => request['status'])
    if (JSON.stringify(statuses) !== JSON.stringify(scenario.statuses)) {
      wrong.push(`the door answered its requests ${codes(statuses)}, not ${codes(scenario.statuses)}`)
    }
    for (const request of requests) {
      if (request['method'] !== 'POST') wrong.push(`a request was a ${show(request['method'])}`)
      if (request['agent'] !== USER_AGENT) wrong.push('a request did not go out under the name of the action')
      if (request['accept'] !== 'application/json') wrong.push(`a request asked for ${show(request['accept'])}`)
      if (request['type'] !== 'application/json') wrong.push(`a request stated the content type ${show(request['type'])}`)
      if (typeof request['key'] !== 'string' || !UUID.test(request['key'])) wrong.push('a request carried no key of the form of a UUID')
      if (request['bearer'] !== (scenario.posted?.via === 'keyless' || scenario.outputs['result'] === 'not_trusted')) {
        wrong.push(request['bearer'] ? 'a request carried a token it had no use for' : 'a request carried no token')
      }
    }
    const requestKeys = new Set(requests.map((request) => request['key']))
    if (requests.length > 0 && requestKeys.size !== 1) wrong.push('the repeats of one post did not carry one key')
    for (const key of requestKeys) {
      const other = keys.get(key)
      if (other !== undefined && other !== scenario.id) wrong.push(`its key is the key of the step ${other}`)
      keys.set(key, scenario.id)
    }

    // What the door holds of it.
    const messages = door.messages.filter((message) => message['text'] === scenario.text)
    const id = outputs['message-id'] ?? ''
    if (scenario.posted === null) {
      if (messages.length !== 0) wrong.push('the door holds a message of it')
      if (id !== '') wrong.push(`the output message-id is ${show(id)}, not empty`)
      continue
    }
    if (messages.length !== 1) {
      wrong.push(`the door holds ${messages.length} messages of it, not one`)
      continue
    }
    const message = messages[0] ?? {}
    if (!MESSAGE_ID.test(id) || message['id'] !== id) wrong.push(`the output message-id is ${show(id)}, and the door's message is ${show(message['id'])}`)
    if (message['via'] !== scenario.posted.via) wrong.push(`the message came in by ${show(message['via'])}, not ${show(scenario.posted.via)}`)
    if (scenario.posted.channel === true && message['conversation'] !== state.channel) wrong.push('the message is not in the channel the step named')
    const parent = scenario.posted.threadOf === undefined ? null : (steps[scenario.posted.threadOf]?.outputs?.['message-id'] ?? '')
    if (message['thread'] !== parent) wrong.push(`the message's thread is ${show(message['thread'])}, not ${show(parent)}`)
  }

  // Nothing reached a door that the table does not account for.
  /** @type {string[]} */
  const strays = []
  for (const [name, door] of Object.entries(records.doors)) {
    const known = new Set(scenarios.filter((scenario) => scenario.door === name).map((scenario) => scenario.text))
    const requests = door.requests.filter((request) => !known.has(request['text'])).length
    const messages = door.messages.filter((message) => !known.has(message['text'])).length
    if (requests > 0) strays.push(`the door ${name} saw ${requests} request(s) of no scenario`)
    if (messages > 0) strays.push(`the door ${name} holds ${messages} message(s) of no scenario`)
  }
  verdicts.set('(nothing else)', strays)
  return verdicts
}

/**
 * @param {string[]} argv
 * @param {Record<string, string | undefined>} env
 * @returns {Promise<number>} The exit code.
 */
async function main(argv, env) {
  const job = argv.includes('--keyless') ? 'keyless' : 'post'
  const scenarios = TABLES[job]
  const path = statePath(env, os.tmpdir())
  const state = readState(path)
  if (state === null) {
    console.log('selftest check: the doors are not there (no state file)')
    return 1
  }
  try {
    /** @type {any} */
    let steps
    try {
      steps = JSON.parse(env['STEPS'] ?? '')
    } catch {
      console.log('selftest check: STEPS does not hold the steps of the job as JSON')
      return 1
    }
    const answer = await control(state, 'GET', '/records')
    if (answer.status !== 200) {
      console.log(`selftest check: the doors answered ${answer.status}`)
      return 1
    }
    const verdicts = judge(scenarios, steps, JSON.parse(answer.text), state)
    let failed = 0
    for (const [id, wrong] of verdicts) {
      if (wrong.length === 0) {
        console.log(`ok    ${id}`)
        continue
      }
      failed += 1
      for (const line of wrong) console.log(`FAIL  ${id}: ${line}`)
    }
    if (failed > 0) {
      console.log(`selftest check: ${failed} of ${verdicts.size} do not hold`)
      return 1
    }
    console.log(closingLine(job, runName(env)))
    return 0
  } finally {
    await stop(path)
  }
}

if (isMain(import.meta.url)) {
  main(process.argv.slice(2), process.env).then(
    (code) => process.exit(code),
    (error) => {
      console.log(`selftest check: ${error instanceof Error ? error.name : 'an error'}`)
      process.exit(1)
    },
  )
}
