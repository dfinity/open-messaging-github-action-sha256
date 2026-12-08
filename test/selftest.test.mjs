// The self-test, played on this machine.
//
// On GitHub the workflow `.github/workflows/selftest.yml` runs the action
// through `uses: ./` against mock doors and then checks what came of it.
// Here the same doors, the same steps and the same check run without a
// runner: the action is started as a child process with the inputs the
// workflow file states. So the table of scenarios, the check and the scan of
// the logs are known to work before a runner ever sees them. No runner
// masks anything here, so what a step writes is searched as the scan
// searches a log, the lines that register a mask apart.
//
// The workflow file is held here too: to the table word for word, and in
// what a later edit could take from the required check without a leg
// turning red (a pull request that starts no run, a step added or switched
// off, a leg dropped, a scan that no longer fails its job, a closing job
// that passes a result it should not).
// The file is read into a tree by a reader of this file's own: a line that
// stands in a comment is no line of the workflow.

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, test } from 'node:test'

import { ACTION_ROOT, assertNoSecret, parseOutputs, runAction } from './helpers/action.mjs'
import { decodeToken, startIssuer } from './helpers/issuer.mjs'
import { judge } from './selftest/check.mjs'
import { WINDOW, formsOf, scanText } from './selftest/scan.mjs'
import { CHANNEL, HOSTILE_ANSWER, HOSTILE_MARK, KEYLESS_SCENARIOS, SCENARIOS, SECRET_OUTPUTS, TABLES, closingLine, secretOf } from './selftest/scenarios.mjs'
import { control, fetchKeys, readState, stop } from './selftest/serve.mjs'

const WORKFLOW = path.join(ACTION_ROOT, '.github', 'workflows', 'selftest.yml')

/** The jobs of the workflow that run the action, each with a table of its own. */
const JOBS = /** @type {(keyof typeof TABLES)[]} */ (Object.keys(TABLES))

/** The character a colour sequence of a terminal begins with, and the mark GitHub puts before the first line of a log it serves. */
const ESC = String.fromCharCode(27)
const BOM = String.fromCharCode(0xfeff)

/**
 * A folder of a block's own. It is made in the block's `before`, not where
 * the block is described: a run that picks the tests of another block
 * (`--test-name-pattern`) runs neither hook of this one, and would leave a
 * folder that was made any earlier behind.
 * @param {string} name
 * @returns {string}
 */
function folderFor(name) {
  return mkdtempSync(path.join(os.tmpdir(), `selftest-${name}-`))
}

/**
 * Remove a folder of a test's own. On Windows a file cannot be removed while
 * a process that is just ending still holds it: the removal is tried again
 * for a moment.
 * @param {string} dir The folder, or the empty text when none was made.
 */
function remove(dir) {
  if (dir !== '') rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 })
}

/**
 * Run one of the self-test's programs and wait for it.
 * @param {string} program A file of test/selftest.
 * @param {string[]} args
 * @param {Record<string, string>} env Added to this process's environment.
 * @returns {Promise<{ code: number | null, stdout: string, stderr: string }>}
 */
function program(program, args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(ACTION_ROOT, 'test', 'selftest', program), ...args], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => (stdout += chunk))
    child.stderr.on('data', (chunk) => (stderr += chunk))
    child.on('error', reject)
    child.on('close', (code) => resolve({ code, stdout, stderr }))
  })
}

/**
 * What a step wrote that a runner keeps: its two streams, and its outputs
 * (a later step is handed them, and a runner shows what a step is handed).
 * The lines that register a mask are left out: they hold a secret whole,
 * that is what they are for, and a runner obeys them and writes none down.
 * @param {{ stdout: string, stderr: string, outputsText?: string }} result
 * @returns {string}
 */
function written(result) {
  const lines = result.stdout.split(/\r?\n/).filter((line) => !line.startsWith('::add-mask::'))
  return [...lines, result.stderr, result.outputsText ?? ''].join('\n')
}

/**
 * The value an input has once the runner has read its expressions.
 * @param {string} text An input as the workflow file writes it.
 * @param {Record<string, any>} steps The steps so far.
 * @returns {string}
 */
function evaluate(text, steps) {
  const expression = /^\$\{\{ steps\.([a-z-]+)\.outputs\.([a-z-]+) \}\}$/.exec(text)
  if (expression === null) {
    assert.ok(!text.includes('${{'), `the table holds an expression this test cannot read: ${text}`)
    return text
  }
  const value = steps[expression[1] ?? '']?.outputs?.[expression[2] ?? '']
  assert.equal(typeof value, 'string', `${text} names an output that is not there`)
  return value
}

/**
 * One leg: start the doors, run every step of the table as a runner runs
 * the action, and read what the doors saw. Nothing a step writes may hold
 * what the scan of the logs looks for.
 * @param {import('./selftest/scenarios.mjs').Scenario[]} scenarios
 * @param {object} options
 * @param {string} options.dir A folder of this leg's own.
 * @param {string} options.run The run's id.
 * @param {string[]} [options.flags] Flags for `serve.mjs start` and `check.mjs`.
 * @param {Record<string, string>} [options.doorEnv] More environment for the doors.
 * @param {Record<string, string>} [options.stepEnv] More environment for every step.
 */
async function playLeg(scenarios, { dir, run, flags = [], doorEnv = {}, stepEnv = {} }) {
  const name = `${run}.1`
  const env = {
    SELFTEST_STATE: path.join(dir, 'state.json'),
    GITHUB_OUTPUT: path.join(dir, 'door-outputs'),
    GITHUB_RUN_ID: run,
    GITHUB_RUN_ATTEMPT: '1',
    ...doorEnv,
  }
  writeFileSync(env.GITHUB_OUTPUT, '')
  const started = await program('serve.mjs', ['start', ...flags], env)
  assert.equal(started.code, 0, started.stdout + started.stderr)
  assert.deepEqual(scanText(written(started), name), [], 'the doors write a part of a secret outside the lines that register a mask')
  const door = Object.fromEntries(parseOutputs(readFileSync(env.GITHUB_OUTPUT, 'utf8')))
  /** @type {Record<string, any>} */
  const steps = { door: { outputs: door, outcome: 'success', conclusion: 'success' } }
  const secrets = SECRET_OUTPUTS.flatMap((output) => [door[output] ?? '', secretOf(name, output)])

  /** @type {Record<string, Awaited<ReturnType<typeof runAction>>>} */
  const results = {}
  for (const scenario of scenarios) {
    const inputs = Object.fromEntries(Object.entries(scenario.with).map(([input, value]) => [input, evaluate(value, steps)]))
    const result = await runAction({ inputs, env: { ...stepEnv, ...scenario.env } })
    const outcome = result.exitCode === 0 ? 'success' : 'failure'
    steps[scenario.id] = { outputs: result.outputs, outcome, conclusion: scenario.continueOnError === true ? 'success' : outcome }
    results[scenario.id] = result
    assertNoSecret(result, secrets)
    const text = written(result)
    assert.deepEqual(scanText(text, name), [], `the step ${scenario.id} writes what the scan of the logs looks for`)
    for (const job of JOBS) assert.ok(!text.includes(closingLine(job, name)), `the step ${scenario.id} writes the line that closes a check`)
  }

  const state = readState(env.SELFTEST_STATE)
  assert.ok(state !== null, 'the doors left no state file')
  const records = JSON.parse((await control(state, 'GET', '/records')).text)
  return { env, started, door, steps, results, state, records, secrets }
}

// ---------------------------------------------------------------------------

describe('the self-test, played here: a leg', () => {
  const run = `local-${process.pid}-leg`
  let dir = ''
  /** @type {Awaited<ReturnType<typeof playLeg>>} */
  let leg
  /** The mode of the state file, read while the doors of the leg are still there. */
  let stateMode = 0
  /** The state file of every start of this block: each is stopped at the end, whatever became of its test. */
  /** @type {string[]} */
  const states = []

  /**
   * A folder of one test's own, for doors of its own.
   * @param {string} name
   * @returns {string}
   */
  const own = (name) => {
    const folder = path.join(dir, name)
    mkdirSync(folder)
    states.push(path.join(folder, 'state.json'))
    return folder
  }

  before(async () => {
    dir = folderFor('leg')
    states.push(path.join(dir, 'state.json'))
    leg = await playLeg(SCENARIOS, { dir, run })
    stateMode = statSync(leg.env.SELFTEST_STATE).mode & 0o777
  })
  after(async () => {
    for (const state of states) await stop(state)
    remove(dir)
  })

  test('the doors say where they listen, and nothing else', () => {
    assert.deepEqual(Object.keys(leg.door).sort(), [...SECRET_OUTPUTS].sort())
    for (const name of SECRET_OUTPUTS) {
      assert.match(leg.door[name] ?? '', /^http:\/\/127\.0\.0\.1:[0-9]+\/api\/(?:hooks\/WH|senders\/SN)-[0-9]{4}\/[0-9a-f]{64}$/, name)
      assert.ok((leg.door[name] ?? '').endsWith(`/${secretOf(`${run}.1`, name)}`), name)
    }
  })

  test('every address that holds a secret is masked before a step is given one', () => {
    const lines = leg.started.stdout.split(/\r?\n/)
    for (const name of SECRET_OUTPUTS) assert.ok(lines.includes(`::add-mask::${leg.door[name]}`), name)
    for (const line of lines) {
      if (!line.startsWith('::add-mask::')) for (const secret of leg.secrets) assert.ok(!line.includes(secret), 'a secret stands outside a mask line')
    }
    assert.equal(leg.started.stderr, '')
  })

  test('the file the doors keep their addresses in is the user\'s alone to read', { skip: process.platform === 'win32' ? 'Windows keeps no such mode of a file' : false }, () => {
    assert.equal(stateMode, 0o600)
  })

  test('every scenario of the table holds', () => {
    const verdicts = judge(SCENARIOS, leg.steps, leg.records, leg.state)
    assert.deepEqual([...verdicts.keys()], [...SCENARIOS.map((scenario) => scenario.id), '(nothing else)'])
    for (const [id, wrong] of verdicts) assert.deepEqual(wrong, [], id)
  })

  test('a step that failed set its outputs all the same', () => {
    assert.equal(leg.results['refused']?.exitCode, 1)
    assert.equal(leg.steps['refused'].outputs.result, 'no_service')
    assert.equal(leg.results['invalid']?.exitCode, 0)
    assert.equal(leg.results['hostile']?.exitCode, 0)
  })

  test('nothing the hostile door answered reaches the log of the step', () => {
    const result = leg.results['hostile']
    assert.ok(result !== undefined)
    assert.ok(!result.stdout.includes(HOSTILE_MARK) && !result.stderr.includes(HOSTILE_MARK))
    assert.doesNotMatch(result.stdout, /set-output/)
    assert.deepEqual(result.errors, [])
    assert.equal(result.warnings.length, 1)
  })

  test('the doors hold the outsider\'s text as text', () => {
    const texts = leg.records.doors.main.messages.map((/** @type {any} */ message) => message.text)
    assert.ok(texts.includes("selftest untrusted: Fix &lt;!channel&gt; &amp; &lt;https://example.test|a link&gt; in 'code'"))
  })

  test('what the doors tell of themselves holds no address and no secret', () => {
    const told = JSON.stringify(leg.records)
    for (const secret of leg.secrets) assert.ok(!told.includes(secret))
    assert.doesNotMatch(told, /\/api\//)
    assert.deepEqual(scanText(told, `${run}.1`), [])
  })

  /**
   * What the door holds of a scenario's post.
   * @param {any} records
   * @param {string} id A scenario's id.
   * @returns {any}
   */
  const messageOf = (records, id) => {
    const scenario = SCENARIOS.find((candidate) => candidate.id === id)
    return records.doors[scenario?.door ?? ''].messages.find((/** @type {any} */ message) => message.text === scenario?.text)
  }

  // The check as a judge: each of these is a wrong run it must not pass, and the sentence it says of it.
  /** @type {[string, (steps: Record<string, any>, records: any) => void, string, string | ((steps: Record<string, any>, records: any) => string)][]} */
  const WRONG = [
    ['the hostile answer set `ok`', (steps) => (steps['hostile'].outputs.ok = 'true'), 'hostile', 'the output ok is "true", not "false"'],
    ['a step did not run', (steps) => delete steps['reply'], 'reply', 'the step did not run'],
    ['the refused post did not fail its step', (steps) => (steps['refused'].outcome = 'success'), 'refused', 'the step\'s outcome is "success", not "failure"'],
    ['a post took another attempt', (steps) => (steps['webhook'].outputs.attempts = '2'), 'webhook', 'the output attempts is "2", not "1"'],
    [
      'a message id that is not the door\'s',
      (steps) => (steps['sender'].outputs['message-id'] = 'MSG-999999'),
      'sender',
      (_steps, records) => `the output message-id is "MSG-999999", and the door's message is "${messageOf(records, 'sender').id}"`,
    ],
    ['an output the action does not state', (steps) => (steps['webhook'].outputs.token = 'x'), 'webhook', 'the step has an output the action does not state: "token"'],
    [
      'a post that must leave no message says it left one',
      (steps) => (steps['refused'].outputs['message-id'] = 'MSG-000009'),
      'refused',
      'the output message-id is "MSG-000009", not empty',
    ],
    [
      'the reply is not in its thread',
      (_steps, records) => (messageOf(records, 'reply').thread = null),
      'reply',
      (steps) => `the message's thread is "null", not "${steps['sender'].outputs['message-id']}"`,
    ],
    ['one post left its message at the door twice', (_steps, records) => records.doors.main.messages.push({ ...messageOf(records, 'webhook') }), 'webhook', 'the door holds 2 messages of it, not one'],
    ['a message came in by another route', (_steps, records) => (messageOf(records, 'webhook').via = 'sender'), 'webhook', 'the message came in by "sender", not "webhook"'],
    ['a message is in another channel', (_steps, records) => (messageOf(records, 'sender').conversation = 'a-channel-of-no-door'), 'sender', 'the message is not in the channel the step named'],
    ['a repeat under another key', (_steps, records) => (records.doors.flaky.requests[1].key = '00000000-0000-4000-8000-000000000000'), 'repeat', 'the repeats of one post did not carry one key'],
    ['two steps under one key', (_steps, records) => (records.doors.main.requests[1].key = records.doors.main.requests[0].key), 'sender', 'its key is the key of the step webhook'],
    ['a key that is no UUID', (_steps, records) => (records.doors.main.requests[0].key = 'a-key-of-another-form'), 'webhook', 'a request carried no key of the form of a UUID'],
    ['a request that was no POST', (_steps, records) => (records.doors.main.requests[0].method = 'PUT'), 'webhook', 'a request was a "PUT"'],
    ['a request under another name', (_steps, records) => (records.doors.main.requests[0].agent = 'curl/8.0'), 'webhook', 'a request did not go out under the name of the action'],
    ['a request that asked for another kind of answer', (_steps, records) => (records.doors.main.requests[0].accept = 'text/html'), 'webhook', 'a request asked for "text/html"'],
    ['a request that stated another content type', (_steps, records) => (records.doors.main.requests[0].type = 'text/plain'), 'webhook', 'a request stated the content type "text/plain"'],
    ['a request with a token it has no use for', (_steps, records) => (records.doors.main.requests[0].bearer = true), 'webhook', 'a request carried a token it had no use for'],
    [
      'the hostile door holds a message',
      (_steps, records) => records.doors.hostile.messages.push({ id: 'MSG-000001', text: 'selftest hostile: the answer is not the door speaking', via: 'webhook', thread: null }),
      'hostile',
      'the door holds a message of it',
    ],
    ['a request of no scenario', (_steps, records) => records.doors.main.requests.push({ text: 'another post', status: 200 }), '(nothing else)', 'the door main saw 1 request(s) of no scenario'],
    ['a message of no scenario', (_steps, records) => records.doors.flaky.messages.push({ text: 'another post' }), '(nothing else)', 'the door flaky holds 1 message(s) of no scenario'],
    [
      'the invalid step reached a door',
      (_steps, records) => records.doors.main.requests.push({ ...records.doors.main.requests[0], text: 'selftest invalid: a webhook takes no channel' }),
      'invalid',
      'the door answered its requests "[200]", not "[]"',
    ],
    [
      'a post was tried more often than the table says',
      (_steps, records) => records.doors.flaky.requests.push({ ...records.doors.flaky.requests[0] }, { ...records.doors.flaky.requests[0] }),
      'repeat',
      'the door answered its requests "[503,200,503,503]", not "[503,200]"',
    ],
  ]
  for (const [name, spoil, id, sentence] of WRONG) {
    test(`the check does not pass a run in which ${name}`, () => {
      const steps = structuredClone(leg.steps)
      const records = structuredClone(leg.records)
      spoil(steps, records)
      const wrong = judge(SCENARIOS, steps, records, leg.state).get(id) ?? []
      const expected = typeof sentence === 'string' ? sentence : sentence(steps, records)
      assert.ok(wrong.includes(expected), `${id}: ${JSON.stringify(wrong)}, not ${JSON.stringify(expected)}`)
    })
  }

  test('the check tells a value that is as long as the part of a secret the scan looks for by its length, and so repeats no part of an address', () => {
    // A step that set an address of the doors, or a secret alone, where a closed code or a message id belongs; and a request that stated one.
    const name = `${run}.1`
    const address = leg.door['webhook'] ?? ''
    const secret = secretOf(name, 'sender')
    const steps = structuredClone(leg.steps)
    const records = structuredClone(leg.records)
    steps['webhook'].outputs.result = address
    steps['sender'].outputs['message-id'] = address
    steps['refused'].outputs['message-id'] = secret
    steps['hostile'].outputs[secret] = ''
    records.doors.flaky.requests[0].accept = address
    records.doors.hostile.requests[0].status = address
    const verdicts = judge(SCENARIOS, steps, records, leg.state)
    const long = `a text of ${address.length} characters`
    assert.deepEqual(verdicts.get('webhook'), [`the output result is ${long}, not "ok"`])
    assert.deepEqual(verdicts.get('sender'), [`the output message-id is ${long}, and the door's message is "${messageOf(records, 'sender').id}"`])
    assert.deepEqual(verdicts.get('reply'), [`the message's thread is "${messageOf(records, 'sender').id}", not ${long}`])
    assert.deepEqual(verdicts.get('refused'), ['the output message-id is a text of 64 characters, not ""', 'the output message-id is a text of 64 characters, not empty'])
    assert.deepEqual(verdicts.get('hostile'), ['the step has an output the action does not state: a text of 64 characters', 'the door answered its requests "[?]", not "[200]"'])
    assert.deepEqual(verdicts.get('repeat'), [`a request asked for ${long}`])
    const said = [...verdicts.values()].flat().join('\n')
    assert.deepEqual(scanText(said, name), [], 'the check repeats a part of a secret')
    assert.ok(!said.includes('http'), 'the check repeats the head of an address')
  })

  test('the check repeats a value that is shorter than the part of a secret the scan looks for, and of it nothing that cannot stand in a line', () => {
    // A value of one character fewer than that part is repeated, and a value of as many is not.
    for (const [length, told] of /** @type {[number, string][]} */ ([
      [WINDOW - 1, `"${'x'.repeat(WINDOW - 1)}"`],
      [WINDOW, `a text of ${WINDOW} characters`],
    ])) {
      const edge = structuredClone(leg.steps)
      edge['webhook'].outputs.result = 'x'.repeat(length)
      assert.deepEqual(judge(SCENARIOS, edge, leg.records, leg.state).get('webhook'), [`the output result is ${told}, not "ok"`])
    }
    // What cannot stand in a line is not repeated either: no value breaks the line it is told in, or begins a command to the runner.
    const broken = structuredClone(leg.steps)
    broken['webhook'].outputs.result = 'ok\n::error::x\u{1b}'
    assert.deepEqual(judge(SCENARIOS, broken, leg.records, leg.state).get('webhook'), ['the output result is "ok?::error::x?", not "ok"'])
    broken['webhook'].outputs.result = '##[error]x'
    assert.deepEqual(judge(SCENARIOS, broken, leg.records, leg.state).get('webhook'), ['the output result is "##?error]x", not "ok"'])
    // No value of the two tables is too long to be repeated: what the check says of a step that went wrong names what the table expects.
    for (const scenario of [...SCENARIOS, ...KEYLESS_SCENARIOS]) {
      for (const value of [scenario.outcome, ...Object.values(scenario.outputs)]) assert.ok(value.length < WINDOW, `${scenario.id}: ${value}`)
    }
  })

  test('the check, run as the workflow runs it, prints its closing line and ends the doors', async () => {
    const held = await program('check.mjs', [], { ...leg.env, STEPS: JSON.stringify(leg.steps) })
    assert.deepEqual(held.stdout.split(/\r?\n/), [...SCENARIOS.map((scenario) => `ok    ${scenario.id}`), 'ok    (nothing else)', closingLine('post', `${run}.1`), ''])
    assert.equal(held.stderr, '')
    assert.equal(held.code, 0)
    assert.deepEqual(scanText(held.stdout, `${run}.1`), [], 'the check prints what the scan of the logs looks for')
    assert.equal(readState(leg.env.SELFTEST_STATE), null)
    await assert.rejects(control(leg.state, 'GET', '/records'), 'the doors still listen')
  })

  test('a check that does not hold says what is wrong, prints no closing line, fails, and ends the doors all the same', async () => {
    // Doors that saw no post, and a job none of whose steps ran.
    const idle = await playLeg([], { dir: own('unheld'), run })
    const failed = await program('check.mjs', [], { ...idle.env, STEPS: '{}' })
    assert.deepEqual(failed.stdout.split(/\r?\n/), [
      ...SCENARIOS.map((scenario) => `FAIL  ${scenario.id}: the step did not run`),
      'ok    (nothing else)',
      `selftest check: ${SCENARIOS.length} of ${SCENARIOS.length + 1} do not hold`,
      '',
    ])
    assert.equal(failed.stderr, '')
    assert.equal(failed.code, 1)
    assert.equal(readState(idle.env.SELFTEST_STATE), null)
    await assert.rejects(control(idle.state, 'GET', '/records'), 'the doors still listen')
  })

  test('a check that is not handed the steps of its job says so, fails, and ends the doors all the same', async () => {
    const idle = await playLeg([], { dir: own('no-steps'), run })
    const failed = await program('check.mjs', [], { ...idle.env, STEPS: 'no JSON' })
    assert.equal(failed.stdout.trimEnd(), 'selftest check: STEPS does not hold the steps of the job as JSON')
    assert.equal(failed.code, 1)
    assert.equal(readState(idle.env.SELFTEST_STATE), null)
    await assert.rejects(control(idle.state, 'GET', '/records'), 'the doors still listen')
  })

  test('a check whose doors answer something else than their records says so in a word of its own, fails, and repeats nothing of the answer', async () => {
    // Doors of this test's own, at the address a state file names: they answer the check with a text that is no JSON, and then with a 500.
    /** @type {[number, string, string][]} */
    const answers = [
      [200, 'no records: a text of the doors, with what a door may hold', 'selftest check: SyntaxError'],
      [500, 'not now', 'selftest check: the doors answered 500'],
    ]
    for (const [status, body, said] of answers) {
      const server = http.createServer((req, res) => {
        req.resume()
        if (req.url === '/records') res.writeHead(status, { connection: 'close' }).end(body)
        else res.writeHead(200, { connection: 'close' }).end('{"stopped":true}')
      })
      await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)))
      try {
        const at = server.address()
        assert.ok(at !== null && typeof at !== 'string')
        const file = path.join(own(`answer-${status}`), 'state.json')
        writeFileSync(file, JSON.stringify({ control: at.port, channel: '', outputs: {} }))
        const failed = await program('check.mjs', [], { SELFTEST_STATE: file, STEPS: '{}' })
        assert.equal(failed.stdout, `${said}\n`)
        assert.equal(failed.stderr, '')
        assert.equal(failed.code, 1)
        assert.equal(existsSync(file), false, 'the check left the state file behind')
      } finally {
        server.closeAllConnections()
        await new Promise((resolve) => server.close(() => resolve(undefined)))
      }
    }
  })

  test('the line that closes a check names the job and the run, and no other line is one', () => {
    assert.equal(closingLine('post', '4410.1'), `selftest check: every scenario of the job post holds in the run 4410.1 (${SCENARIOS.length})`)
    assert.equal(closingLine('keyless', '4410.1'), `selftest check: every scenario of the job keyless holds in the run 4410.1 (${KEYLESS_SCENARIOS.length})`)
    // The line of one job or run is no part of the line of another, whatever the two tables come to hold.
    const lines = [closingLine('post', '4410.1'), closingLine('keyless', '4410.1'), closingLine('post', '4410.12'), closingLine('post', '4411.1'), closingLine('post', '24410.1')]
    for (const one of lines) {
      for (const other of lines) assert.equal(other.includes(one), one === other, `${one} / ${other}`)
    }
    // No text that the table hands a step, and that a runner then shows in the log, begins such a line.
    for (const scenario of [...SCENARIOS, ...KEYLESS_SCENARIOS]) {
      for (const text of [...Object.values(scenario.with), ...Object.values(scenario.env ?? {})]) assert.ok(!text.includes('selftest check:'), scenario.id)
    }
  })

  test('the check says so when the doors are not there', async () => {
    const none = await program('check.mjs', [], { SELFTEST_STATE: path.join(dir, 'no-such-state.json'), STEPS: '{}' })
    assert.equal(none.code, 1)
    assert.equal(none.stdout.trimEnd(), 'selftest check: the doors are not there (no state file)')
  })

  test('a start ends the doors of the start before it', async () => {
    const folder = own('twice')
    const first = await playLeg([], { dir: folder, run })
    let gone = false
    try {
      const second = await program('serve.mjs', ['start'], first.env)
      assert.equal(second.code, 0, second.stdout + second.stderr)
      const now = readState(first.env.SELFTEST_STATE)
      assert.ok(now !== null, 'the second start left no state file')
      assert.equal((await control(now, 'GET', '/records')).status, 200)
      // Gone by their address, not by their process id: a system may give a new process the id of one that just ended.
      // (Were the second doors given the very port of the first, nothing would tell the two apart.)
      if (now.control !== first.state.control) {
        await assert.rejects(control(first.state, 'GET', '/records'), 'the doors of the first start still listen')
        gone = true
      }
      assert.equal(await stop(first.env.SELFTEST_STATE), true)
    } finally {
      // The state file names the doors of the second start alone: were those of the first still there, nothing else would end them.
      if (!gone) await control(first.state, 'POST', '/stop').catch(() => {})
    }
  })

  test('a start over a state file that cannot be read clears it, and waits for the file of its own doors', async () => {
    const folder = own('spoiled')
    const file = path.join(folder, 'state.json')
    writeFileSync(file, 'what a start that broke off left behind')
    const started = await playLeg([], { dir: folder, run })
    assert.equal((await control(started.state, 'GET', '/records')).status, 200)
    assert.equal(await stop(file), true)
    assert.equal(existsSync(file), false)
    // A stop that finds such a file has no doors to ask, and takes the file away.
    writeFileSync(file, '{"pid": ')
    assert.equal(await stop(file), false)
    assert.equal(existsSync(file), false)
  })

  test('the doors register their masks before they write an address to the outputs', async () => {
    // An outputs file that cannot be written (it is a folder) ends the start at its first output: by then every mask stands.
    const folder = own('masks-first')
    const env = { SELFTEST_STATE: path.join(folder, 'state.json'), GITHUB_OUTPUT: folder, GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: '1' }
    const started = await program('serve.mjs', ['start'], env)
    assert.equal(started.code, 1, started.stdout + started.stderr)
    const state = readState(env.SELFTEST_STATE)
    assert.ok(state !== null, 'the doors left no state file')
    const masks = started.stdout.split(/\r?\n/).filter((line) => line.startsWith('::add-mask::'))
    assert.deepEqual(masks, SECRET_OUTPUTS.map((name) => `::add-mask::${state.outputs[name]}`))
    assert.equal(await stop(env.SELFTEST_STATE), true)
  })
})

// ---------------------------------------------------------------------------

describe('the self-test, played here: the keyless leg', () => {
  const run = `local-${process.pid}-keyless`
  let dir = ''
  /** @type {Awaited<ReturnType<typeof startIssuer>>} */
  let issuer
  /** @type {Awaited<ReturnType<typeof playLeg>>} */
  let leg
  /** What the doors are told of the run, as a runner's environment states it. */
  /** @type {Record<string, string>} */
  let doorEnv
  /** The tokens the two posts of the leg asked for. */
  /** @type {string[]} */
  let tokens
  /** @type {string[]} */
  const states = []

  before(async () => {
    dir = folderFor('keyless')
    states.push(path.join(dir, 'state.json'))
    // A stand-in for GitHub: it signs the tokens, and the doors are given its key in place of GitHub's.
    issuer = await startIssuer()
    const facts = issuer.facts()
    const claims = decodeToken(issuer.mint('an audience of no use')).claims
    const keys = path.join(dir, 'jwks.json')
    writeFileSync(keys, JSON.stringify({ keys: [{ ...issuer.jwk, kid: issuer.kid }] }))
    doorEnv = {
      SELFTEST_JWKS: keys,
      GITHUB_REPOSITORY_OWNER_ID: String(facts.ownerId),
      GITHUB_REPOSITORY_ID: String(facts.repositoryId),
      GITHUB_WORKFLOW_REF: String(claims['workflow_ref']),
      GITHUB_EVENT_NAME: String(facts.event),
    }
    leg = await playLeg(KEYLESS_SCENARIOS, { dir, run, flags: ['--keyless'], doorEnv, stepEnv: issuer.env })
    tokens = [...issuer.tokens]
  })
  after(async () => {
    for (const state of states) await stop(state)
    await issuer?.close()
    remove(dir)
  })

  test('the doors also say where a sender is reached without its credential', () => {
    assert.deepEqual(Object.keys(leg.door).sort(), [...SECRET_OUTPUTS, 'keyless', 'stranger'].sort())
    assert.match(leg.door['keyless'] ?? '', /^http:\/\/[a-z0-9-]+\.localhost:[0-9]+\/api\/senders\/SN-0001$/)
    assert.match(leg.door['stranger'] ?? '', /^http:\/\/[a-z0-9-]+\.localhost:[0-9]+\/api\/senders\/SN-0002$/)
  })

  test('every scenario of the table holds', () => {
    const verdicts = judge(KEYLESS_SCENARIOS, leg.steps, leg.records, leg.state)
    assert.deepEqual([...verdicts.keys()], [...KEYLESS_SCENARIOS.map((scenario) => scenario.id), '(nothing else)'])
    for (const [id, wrong] of verdicts) assert.deepEqual(wrong, [], id)
  })

  test('each post asked for a token of its own, and no token reached a log', () => {
    assert.equal(tokens.length, 2)
    assert.notEqual(tokens[0], tokens[1])
    for (const result of Object.values(leg.results)) assertNoSecret(result, [...tokens, issuer.requestToken])
  })

  test('what the doors tell of a post that carried a token holds no token', () => {
    const told = JSON.stringify(leg.records)
    assert.deepEqual(leg.records.doors.main.requests.map((/** @type {any} */ request) => request.bearer), [true, true], 'the two posts of the leg each carried a token')
    for (const token of tokens) assert.ok(!told.includes(token), 'the doors tell a token they were shown')
    assert.deepEqual(scanText(told, `${run}.1`), [])
  })

  test('the run that no rule names is told what a rule would name', () => {
    const result = leg.results['stranger']
    assert.ok(result !== undefined)
    const facts = issuer.facts()
    assert.ok(result.stdout.includes(`repository owner id: ${facts.ownerId}`))
    assert.ok(result.stdout.includes(`repository id: ${facts.repositoryId}`))
    assert.ok(result.stdout.includes(`workflow file: ${facts.workflow}`))
  })

  test('the check does not pass a keyless post that carried no token', () => {
    const records = structuredClone(leg.records)
    records.doors.main.requests[0].bearer = false
    const wrong = judge(KEYLESS_SCENARIOS, leg.steps, records, leg.state).get('keyless') ?? []
    assert.deepEqual(wrong, ['a request carried no token'])
  })

  // The rule of the keyless sender names the workflow file and the event of the run, not its repository alone.
  /** @type {[string, string, (env: Record<string, string>) => Record<string, string>][]} */
  const OTHER_RULES = [
    ['another workflow file', 'workflow', (env) => ({ GITHUB_WORKFLOW_REF: (env['GITHUB_WORKFLOW_REF'] ?? '').replace(/[^/@]+@/, 'another-workflow.yml@') })],
    ['another event', 'event', (env) => ({ GITHUB_EVENT_NAME: env['GITHUB_EVENT_NAME'] === 'schedule' ? 'push' : 'schedule' })],
  ]
  for (const [what, name, other] of OTHER_RULES) {
    test(`a sender whose rule names ${what} does not take the run for one it trusts`, async () => {
      const folder = path.join(dir, name)
      mkdirSync(folder)
      states.push(path.join(folder, 'state.json'))
      const changed = other(doorEnv)
      assert.notDeepEqual({ ...doorEnv, ...changed }, doorEnv)
      const scenario = KEYLESS_SCENARIOS.find((candidate) => candidate.id === 'keyless')
      assert.ok(scenario !== undefined)
      const played = await playLeg([scenario], { dir: folder, run, flags: ['--keyless'], doorEnv: { ...doorEnv, ...changed }, stepEnv: issuer.env })
      assert.deepEqual(played.steps['keyless'].outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
      assert.deepEqual(played.records.doors.main.messages, [])
      assert.equal(await stop(played.env.SELFTEST_STATE), true)
    })
  }

  test('in a run that cannot ask for an identity token the keyless post fails its step, and the check fails with it', async () => {
    // What the job keyless comes to when its permission to ask is taken from it: it turns red, it does not pass with one post less.
    const folder = path.join(dir, 'no-token')
    mkdirSync(folder)
    states.push(path.join(folder, 'state.json'))
    const played = await playLeg(KEYLESS_SCENARIOS, { dir: folder, run, flags: ['--keyless'], doorEnv })
    assert.deepEqual(played.steps['keyless'], { outputs: { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' }, outcome: 'failure', conclusion: 'failure' })
    assert.deepEqual(played.records.doors.main.requests, [])
    const failed = await program('check.mjs', ['--keyless'], { ...played.env, STEPS: JSON.stringify(played.steps) })
    assert.equal(failed.code, 1, failed.stdout)
    assert.ok(failed.stdout.split(/\r?\n/).includes('FAIL  keyless: the step\'s outcome is "failure", not "success"'), failed.stdout)
    assert.ok(!failed.stdout.includes(closingLine('keyless', `${run}.1`)), 'a check that failed printed its closing line')
  })

  test('the check, run as the workflow runs it, holds', async () => {
    const held = await program('check.mjs', ['--keyless'], { ...leg.env, STEPS: JSON.stringify(leg.steps) })
    assert.equal(held.code, 0, held.stdout)
    assert.deepEqual(held.stdout.split(/\r?\n/), [...KEYLESS_SCENARIOS.map((scenario) => `ok    ${scenario.id}`), 'ok    (nothing else)', closingLine('keyless', `${run}.1`), ''])
  })

  test('without the facts of a run the doors do not start, and say which facts they ask for', async () => {
    const env = { SELFTEST_STATE: path.join(dir, 'other-state.json'), GITHUB_OUTPUT: path.join(dir, 'other-outputs'), SELFTEST_JWKS: path.join(dir, 'jwks.json') }
    states.push(env.SELFTEST_STATE)
    // No fact at all, and then the two ids without the workflow file and the event: a rule that named neither would trust every workflow of the repository.
    const none = { GITHUB_REPOSITORY_ID: '', GITHUB_REPOSITORY_OWNER_ID: '', GITHUB_WORKFLOW_REF: '', GITHUB_EVENT_NAME: '' }
    for (const facts of [none, { ...none, GITHUB_REPOSITORY_ID: doorEnv['GITHUB_REPOSITORY_ID'] ?? '', GITHUB_REPOSITORY_OWNER_ID: doorEnv['GITHUB_REPOSITORY_OWNER_ID'] ?? '' }]) {
      const started = await program('serve.mjs', ['start', '--keyless'], { ...env, ...facts })
      assert.equal(started.code, 1, started.stdout)
      assert.deepEqual(started.stdout.split(/\r?\n/), [
        'selftest door: the doors did not start (exit code 1)',
        'Error: the environment does not state the run: GITHUB_REPOSITORY_OWNER_ID, GITHUB_REPOSITORY_ID, GITHUB_WORKFLOW_REF and GITHUB_EVENT_NAME',
        '',
        '',
      ])
      assert.equal(readState(env.SELFTEST_STATE), null)
    }
  })
})

// ---------------------------------------------------------------------------

describe('the keys GitHub publishes, as the doors ask for them', () => {
  /** @type {http.Server[]} */
  const servers = []
  after(() => {
    for (const server of servers) {
      server.closeAllConnections()
      server.close()
    }
  })

  /**
   * @typedef {(res: http.ServerResponse, req: http.IncomingMessage) => void} Answer
   */

  /**
   * An address on this machine that answers the n-th request with the n-th
   * of `answers`, and every later one with the last.
   * @param {Answer[]} answers
   * @returns {Promise<{ url: string, asked: string[] }>} `asked`: the path of every request so far.
   */
  async function address(answers) {
    /** @type {string[]} */
    const asked = []
    const server = http.createServer((req, res) => {
      req.resume()
      const answer = answers[Math.min(asked.length, answers.length - 1)]
      asked.push(req.url ?? '')
      answer?.(res, req)
    })
    servers.push(server)
    await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)))
    const at = server.address()
    assert.ok(at !== null && typeof at !== 'string')
    return { url: `http://127.0.0.1:${at.port}/keys`, asked }
  }

  /**
   * A wait that takes no time, and remembers how long it was asked to be.
   * @returns {{ waits: number[], sleep: (ms: number) => Promise<void> }}
   */
  const clock = () => {
    /** @type {number[]} */
    const waits = []
    return { waits, sleep: async (ms) => void waits.push(ms) }
  }

  /**
   * What a call comes to, when it comes to something soon. A try with no
   * limit of time would leave a test waiting for an answer that never
   * comes: this way the test fails instead, and says why.
   * @template T
   * @param {Promise<T>} call
   * @returns {Promise<T>}
   */
  const soon = (call) => {
    /** @type {ReturnType<typeof setTimeout> | undefined} */
    let timer
    const late = new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('no try ended: a try for the keys has no limit of time')), 10_000)
    })
    return Promise.race([call, late]).finally(() => clearTimeout(timer))
  }

  const KEY = { kty: 'RSA', kid: 'a-key-of-the-test', n: 'AQAB', e: 'AQAB' }
  /** @type {(status: number, doc: unknown) => Answer} */
  const json = (status, doc) => (res) => void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(doc))
  /** @type {(status: number, body: string, headers?: Record<string, string>) => Answer} */
  const plain = (status, body, headers = {}) => (res) => void res.writeHead(status, { 'content-type': 'text/plain', ...headers }).end(body)
  const failed = (/** @type {string} */ why) => `the list of keys could not be read in 3 tries (the last: ${why})`

  test('an answer that fails, and a second, do not fail the doors: the list is asked for three times, two seconds apart', async () => {
    const at = await address([plain(500, 'not now'), plain(200, 'no list of keys'), json(200, { keys: [KEY, { kty: 'EC', kid: 'of-another-kind' }, { kty: 'RSA' }] })])
    const { waits, sleep } = clock()
    assert.deepEqual(await fetchKeys(at.url, { sleep }), [KEY])
    assert.deepEqual(at.asked, ['/keys', '/keys', '/keys'])
    assert.deepEqual(waits, [2000, 2000])
  })

  test('a list that is read at the first try is asked for once', async () => {
    const at = await address([json(200, { keys: [KEY] })])
    const { waits, sleep } = clock()
    assert.deepEqual(await fetchKeys(at.url, { sleep }), [KEY])
    assert.deepEqual(at.asked, ['/keys'])
    assert.deepEqual(waits, [])
  })

  /** @type {[string, Answer, string][]} */
  const NEVER_READ = [
    ['is answered 500 every time', plain(500, 'not now'), 'the answer was 500'],
    ['is no JSON', plain(200, '<html>a page</html>'), 'the answer is not JSON'],
    ['holds no key', json(200, { keys: [] }), 'the list of keys holds no RSA key with a key id'],
    ['holds no key a door can verify a token with', json(200, { keys: [{ kty: 'EC', kid: 'of-another-kind' }, { kty: 'RSA' }] }), 'the list of keys holds no RSA key with a key id'],
    ['is JSON of another shape', json(200, ['keys']), 'the list of keys holds no RSA key with a key id'],
  ]
  for (const [what, answer, why] of NEVER_READ) {
    test(`a list that ${what} fails the doors after the third try`, async () => {
      const at = await address([answer])
      const { waits, sleep } = clock()
      await assert.rejects(fetchKeys(at.url, { sleep }), { name: 'Error', message: failed(why) })
      assert.deepEqual(at.asked, ['/keys', '/keys', '/keys'])
      assert.deepEqual(waits, [2000, 2000])
    })
  }

  test('when no try reads the list, the doors tell what came of the last one', async () => {
    const at = await address([plain(500, 'not now'), plain(200, 'no list of keys'), json(200, { keys: [] })])
    const { waits, sleep } = clock()
    await assert.rejects(fetchKeys(at.url, { sleep }), { name: 'Error', message: failed('the list of keys holds no RSA key with a key id') })
    assert.deepEqual(at.asked, ['/keys', '/keys', '/keys'])
    assert.deepEqual(waits, [2000, 2000])
  })

  test('an answer that sends the doors elsewhere is not followed', async () => {
    const at = await address([(res, req) => (req.url === '/keys' ? plain(302, 'moved', { location: '/moved' })(res, req) : json(200, { keys: [KEY] })(res, req))])
    const { waits, sleep } = clock()
    await assert.rejects(fetchKeys(at.url, { sleep }), { name: 'Error', message: failed('the answer was 302') })
    assert.deepEqual(at.asked, ['/keys', '/keys', '/keys'])
    assert.deepEqual(waits, [2000, 2000])
  })

  test('an address where nothing listens fails the doors after the third try', async () => {
    const gone = http.createServer()
    await new Promise((resolve) => gone.listen(0, '127.0.0.1', () => resolve(undefined)))
    const at = gone.address()
    assert.ok(at !== null && typeof at !== 'string')
    await new Promise((resolve) => gone.close(() => resolve(undefined)))
    const { waits, sleep } = clock()
    await assert.rejects(fetchKeys(`http://127.0.0.1:${at.port}/keys`, { sleep }), { name: 'Error', message: failed('no answer came') })
    assert.deepEqual(waits, [2000, 2000])
  })

  test('an answer that does not come in the time of a try fails that try, and the doors after the third', async () => {
    const at = await address([() => {}])
    const { waits, sleep } = clock()
    await assert.rejects(soon(fetchKeys(at.url, { tryMs: 40, sleep })), { name: 'Error', message: failed('no answer came in time') })
    assert.deepEqual(waits, [2000, 2000])
  })

  test('an answer that breaks off before its end is no list of keys', async () => {
    const at = await address([(res) => void res.writeHead(200, { 'content-type': 'application/json' }).write('{"keys": [')])
    const { waits, sleep } = clock()
    await assert.rejects(soon(fetchKeys(at.url, { tryMs: 40, sleep })), { name: 'Error', message: failed('no answer came in time') })
    assert.deepEqual(waits, [2000, 2000])
  })
})

// ---------------------------------------------------------------------------

describe('the scan of the logs', () => {
  const run = '4410.1'
  const secret = secretOf(run, 'webhook')
  const address = `http://127.0.0.1:4000/api/hooks/WH-0001/${secret}`
  /** One sentence of the scan. */
  const holds = (/** @type {string} */ what, /** @type {string} */ form, name = 'webhook') => `holds ${what} of the address "${name}", ${form}`

  /**
   * A log as GitHub serves one: its mark first, then a stamp before every
   * line that a runner wrote. A line here may hold line ends of its own:
   * what follows them is served with no stamp, as a value of several lines
   * is.
   * @param {string[]} lines
   * @param {string} [eol]
   * @returns {string}
   */
  const served = (lines, eol = '\n') => BOM + lines.map((line, n) => `2026-12-07T10:00:${String(n % 60).padStart(2, '0')}.${String(1000000 + n * 7919)}Z ${line}${eol}`).join('')

  /**
   * The log of a leg of the job `post` that closed its check, with masks where the secrets stood.
   * @param {string} name The run's name.
   * @param {string[]} [more] Lines a step wrote besides.
   * @returns {string}
   */
  const legLog = (name, more = []) =>
    served([
      '##[group]Run ./',
      'with:',
      '  webhook: ***',
      '  message: selftest webhook: the nightly build is green',
      '##[endgroup]',
      ...more,
      '##[group]Run node test/selftest/check.mjs',
      `${ESC}[36;1mnode test/selftest/check.mjs${ESC}[0m`,
      'env:',
      '  STEPS: {\n  "door": {\n    "outputs": {\n      "webhook": "***"\n    }\n  }\n}',
      '##[endgroup]',
      'ok    webhook',
      closingLine('post', name),
    ])
  const CLEAN = legLog(run)

  test('a log with masks in place of the secrets is clean', () => {
    assert.deepEqual(scanText(CLEAN, run), [])
  })

  test('a log in which a runner wrote *** for every registered text is clean: the scan counts no stars', () => {
    // A run with step debugging on writes the lines that register a mask, and what each expression came to.
    const debug = ['##[debug]Evaluating: steps.door.outputs.webhook', "##[debug]=> '***'", '::add-mask::***', '::add-mask::***', 'posting to ***', '##[error]webhook WH-0404: ***/api/hooks/WH-0404/***']
    assert.deepEqual(scanText(legLog(run, debug), run), [])
  })

  test('no writing of a secret of another run is this run\'s', () => {
    for (const name of SECRET_OUTPUTS) {
      const other = secretOf('4411.1', name)
      const lines = [...formsOf(other).map(({ needle }) => needle), `posting to ${address.replace(secret, other)}`, Buffer.from(address.replace(secret, other)).toString('base64')]
      assert.deepEqual(scanText(legLog(run, lines), run), [], name)
    }
  })

  for (const name of SECRET_OUTPUTS) {
    test(`the secret of "${name}" is found as it is, in an address`, () => {
      const found = scanText(legLog(run, [`posting to http://127.0.0.1:4000/api/hooks/WH-0001/${secretOf(run, name)}`]), run)
      assert.deepEqual(found, [holds('the secret', 'as it is', name)])
      assert.deepEqual(scanText(found.join('\n'), run), [], 'a finding repeats what it found')
    })
  }

  test('it is found backwards and as hex, and every writing in capitals too', () => {
    assert.deepEqual(scanText(Array.from(secret).reverse().join(''), run), [holds('the secret', 'backwards')])
    assert.deepEqual(scanText(Buffer.from(secret).toString('hex'), run), [holds('the secret', 'as the hex of its characters')])
    // A text that went through a tool that knows one letter case only.
    assert.deepEqual(scanText(secret.toUpperCase(), run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText(Array.from(secret).reverse().join('').toUpperCase(), run), [holds('the secret', 'backwards')])
    assert.deepEqual(scanText(Buffer.from(secret).toString('hex').toUpperCase(), run), [holds('the secret', 'as the hex of its characters')])
    assert.deepEqual(scanText(Buffer.from(secret).toString('base64').toUpperCase(), run), [holds('the secret', 'in base64 (shift 0)')])
    assert.deepEqual(scanText(Buffer.from(`x${secret}`).toString('base64').toLowerCase(), run), [holds('the secret', 'in base64 (shift 1)')])
  })

  for (const before of ['', 'x', 'xy', 'xyz', 'http://127.0.0.1:4000/api/hooks/WH-0001/']) {
    for (const afterIt of ['', '\n', ' and more', '"}']) {
      test(`it is found in base64, after ${JSON.stringify(before)} and before ${JSON.stringify(afterIt)}`, () => {
        const encoded = Buffer.from(`${before}${secret}${afterIt}`).toString('base64')
        const expected = [holds('the secret', `in base64 (shift ${before.length % 3})`)]
        assert.deepEqual(scanText(`a line\n${encoded}\n`, run), expected)
        // As an address spells base64, and as a tool that folds its lines writes it.
        assert.deepEqual(scanText(`a line\n${encoded.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')}\n`, run), expected)
        assert.deepEqual(scanText(served(encoded.match(/.{1,76}/g) ?? []), run), expected)
      })
    }
  }

  test('every writing is made of the secret alone, in small letters and digits, and none is short', () => {
    for (const text of [secret, 'A text that is not made of hex digits: it has marks, blanks and CAPITALS, +/= among them.']) {
      const forms = formsOf(text)
      assert.deepEqual(forms.map(({ form }) => form), ['as it is', 'backwards', 'as the hex of its characters', 'in base64 (shift 0)', 'in base64 (shift 1)', 'in base64 (shift 2)'])
      for (const { form, needle } of forms) {
        assert.match(needle, /^[a-z0-9]+$/, form)
        if (text === secret) assert.ok(needle.length >= 64, `${form}: ${needle.length}`)
      }
    }
    // What stands before a secret in an address, or after it, is in no writing: a log may hold it.
    const before = 'http://127.0.0.1:4000/api/hooks/WH-0001/'
    assert.deepEqual(scanText(legLog(run, [before, `${before}***`, Buffer.from(before).toString('base64'), Buffer.from(`${before}${secretOf('4411.1', 'webhook')}"}`).toString('base64')]), run), [])
  })

  test('a part of 16 characters of a writing is found, and a part of 15 is not', () => {
    assert.equal(WINDOW, 16, 'a dump writes 16 characters to a line, so a longer part would let a dumped secret through; a shorter part is one that a clean log may hold by chance')
    for (const { form, needle } of formsOf(secret)) {
      for (const from of [0, 7, needle.length - WINDOW]) {
        assert.deepEqual(scanText(`[${needle.slice(from, from + WINDOW)}]`, run), [holds('a part of the secret', form)], `${form}, from ${from}`)
        assert.deepEqual(scanText(`[${needle.slice(from, from + WINDOW - 1)}]`, run), [], `${form}, from ${from}`)
      }
    }
  })

  test('a secret that a step cut short is found', () => {
    // 60 of the 64 digits, and then the dots of a text that was cut.
    assert.deepEqual(scanText(legLog(run, [`posting to ${address.slice(0, 100)}...`]), run), [holds('a part of the secret', 'as it is')])
    assert.deepEqual(scanText(legLog(run, [secret.slice(0, 63)]), run), [holds('a part of the secret', 'as it is')])
    assert.deepEqual(scanText(legLog(run, [secret.slice(0, 32)]), run), [holds('a part of the secret', 'as it is')])
    assert.deepEqual(scanText(legLog(run, [Buffer.from(address).toString('base64').slice(0, 90)]), run), [holds('a part of the secret', 'in base64 (shift 1)')])
  })

  test('a secret that was written over several lines is found whole', () => {
    const whole = [holds('the secret', 'as it is')]
    // A line folded by the step, each part behind a stamp of its own.
    assert.deepEqual(scanText(legLog(run, [`posting to ${address.slice(0, 72)}`, `  ${address.slice(72)}`]), run), whole)
    assert.deepEqual(scanText(served([secret.slice(0, 20), secret.slice(20, 41), secret.slice(41)]), run), whole)
    assert.deepEqual(scanText(served([secret.slice(0, 20), secret.slice(20, 41), secret.slice(41)], '\r\n'), run), whole)
    // A value of several lines: the lines after its first have no stamp.
    assert.deepEqual(scanText(served([`  payload: ${secret.slice(0, 30)}\n${secret.slice(30, 50)}\n${secret.slice(50)}`]), run), whole)
    // A line of a shell that goes on in the next, and the lines of a script as a runner colours them.
    assert.deepEqual(scanText(served([`echo ${secret.slice(0, 40)}\\`, secret.slice(40)]), run), whole)
    assert.deepEqual(scanText(served([`${ESC}[36;1m${secret.slice(0, 33)}${ESC}[0m`, `${ESC}[36;1m${secret.slice(33)}${ESC}[0m`]), run), whole)
  })

  test('a secret with a colour sequence or a mark between its characters is found whole', () => {
    const pairs = secret.match(/../g) ?? []
    assert.deepEqual(scanText(`${secret.slice(0, 10)}${ESC}[0m${secret.slice(10)}`, run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText(`${secret.slice(0, 31)}${ESC}[38;5;196m${secret.slice(31)}${ESC}[m`, run), [holds('the secret', 'as it is')])
    // A sequence that is no colour: the rest of the line is wiped, the cursor goes up a line.
    assert.deepEqual(scanText(`${secret.slice(0, 20)}${ESC}[2K${secret.slice(20, 45)}${ESC}[1A${secret.slice(45)}`, run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText(pairs.join(':'), run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText((secret.match(/.{8}/g) ?? []).join(' '), run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText(Array.from(secret).join(' '), run), [holds('the secret', 'as it is')])
    // Every character as a percent sign and its hex, and the hex of the characters with a blank after each.
    const hex = Array.from(secret, (character) => character.charCodeAt(0).toString(16))
    assert.deepEqual(scanText(hex.map((code) => `%${code}`).join(''), run), [holds('the secret', 'as the hex of its characters')])
    assert.deepEqual(scanText(hex.join(' ').toUpperCase(), run), [holds('the secret', 'as the hex of its characters')])
  })

  test('a secret in the lines of a dump, 16 characters to a line, is found', () => {
    const text = `key ${secret}\n`
    const pieces = text.match(/[^]{1,16}/g) ?? []
    // Each line: where it starts, then the characters one by one.
    const characters = pieces.map((piece, n) => `${(n * 16).toString(8).padStart(7, '0')}   ${Array.from(piece, (character) => (character === '\n' ? '\\n' : character)).join('   ')}`)
    assert.deepEqual(scanText(served(characters), run), [holds('a part of the secret', 'as it is')])
    // Each line: where it starts, the hex of the characters in groups of two, and the characters again.
    const both = pieces.map((piece, n) => `${(n * 16).toString(16).padStart(8, '0')}: ${(Buffer.from(piece).toString('hex').match(/.{1,4}/g) ?? []).join(' ')}  ${piece.replaceAll('\n', '.')}`)
    assert.deepEqual(scanText(served(both), run), [holds('a part of the secret', 'as it is'), holds('a part of the secret', 'as the hex of its characters')])
  })

  /** A token of the form GitHub gives a run: a header, the claims of the run and a signature, each in base64url. */
  const part = (/** @type {Record<string, string>} */ doc) => Buffer.from(JSON.stringify(doc)).toString('base64url')
  const HEADER = part({ typ: 'JWT', alg: 'RS256', kid: 'a-key-of-the-test' })
  const CLAIMS = part({ iss: 'https://issuer.test', aud: 'an audience of the test', sub: 'repo:octo-org/the-action:ref:refs/heads/main', repository: 'octo-org/the-action', run_id: '4410', run_attempt: '1' })
  const SIGNATURE = 's'.repeat(342)
  const TOKEN = `${HEADER}.${CLAIMS}.${SIGNATURE}`
  const A_TOKEN = ['holds a text of the form of an identity token']

  test('a text of the form of an identity token is found, whole or over several lines', () => {
    assert.deepEqual(scanText(`Bearer ${TOKEN}`, run), A_TOKEN)
    assert.deepEqual(scanText(served([`Bearer ${TOKEN.slice(0, 60)}`, TOKEN.slice(60)]), run), A_TOKEN)
    // Folded as a tool folds its lines: served with a line end of one character and of two, and with each line indented.
    const folded = TOKEN.match(/.{1,76}/g) ?? []
    assert.deepEqual(scanText(served(folded), run), A_TOKEN)
    assert.deepEqual(scanText(served(folded, '\r\n'), run), A_TOKEN)
    assert.deepEqual(scanText(folded.map((line) => `    ${line}`).join('\n'), run), A_TOKEN)
  })

  test('a token that was cut short is found by its first two parts, and one without its first part by the two that are left', () => {
    assert.deepEqual(scanText(`token: ${HEADER}.${CLAIMS}`, run), A_TOKEN)
    assert.deepEqual(scanText(`token: ${TOKEN.slice(0, HEADER.length + 30)}...`, run), A_TOKEN)
    assert.deepEqual(scanText(served((`${HEADER}.${CLAIMS}`.match(/.{1,76}/g) ?? []), '\r\n'), run), A_TOKEN)
    // The first part is the same in every token that one key signs: whoever has one such token has the token of this run too.
    assert.deepEqual(scanText(`token: ${CLAIMS}.${SIGNATURE}`, run), A_TOKEN)
    assert.deepEqual(scanText(served((`${CLAIMS}.${SIGNATURE}`.match(/.{1,76}/g) ?? []), '\r\n'), run), A_TOKEN)
  })

  test('one part of a token alone is no finding, and neither are words that only begin as a token does', () => {
    // The claims state the run and open nothing; the action itself tells some of them to a run that no rule names.
    for (const text of [HEADER, CLAIMS, SIGNATURE, `${HEADER}.`, `${HEADER}.${SIGNATURE}`, [HEADER, CLAIMS, SIGNATURE].join('\n')]) assert.deepEqual(scanText(`token: ${text}`, run), [], text.slice(0, 20))
    // With its blanks and line ends out, a line that ends in `key` before one that begins with `Job` reads as a token begins.
    // No such words are a finding, however long they go on without a mark: a clean run must not turn the check red.
    const words = (/** @type {number} */ letters) => 'and so on without a mark '.repeat(Math.ceil(letters / 20)).trim()
    assert.deepEqual(scanText(served(['Cache restored from key', 'Jobs of the workflow run in order. Each of them waits for the one before it']), run), [])
    assert.deepEqual(scanText(served(['Cache restored from key', `Jobs run in order. ${words(400)}`]), run), [])
    assert.deepEqual(scanText(served(['Cache restored from key', `Jobs run in order ${words(400)}. Each of them waits for the one before it`]), run), [])
    assert.deepEqual(scanText(served(['Cache restored from key', `Jobs run in order ${words(70)}. ${words(70)}`]), run), [])
  })

  test('a line the hostile door answered is found, whole or over two lines', () => {
    assert.deepEqual(scanText(`##[error]${HOSTILE_MARK}`, run), ['holds a line that the hostile door answered'])
    assert.deepEqual(scanText(served([`##[error]${HOSTILE_MARK.slice(0, 9)}`, HOSTILE_MARK.slice(9)]), run), ['holds a line that the hostile door answered'])
    assert.deepEqual(scanText(served([`##[error]${HOSTILE_MARK.slice(0, 9)}`, HOSTILE_MARK.slice(9)], '\r\n'), run), ['holds a line that the hostile door answered'])
    // What the door answers is what is looked for: were a step to print the answer, the log would hold the mark.
    assert.deepEqual(scanText(HOSTILE_ANSWER, run), ['holds a line that the hostile door answered'])
  })

  test('the search over what a step wrote leaves the lines that register a mask apart, and nothing else', () => {
    /** @type {(stdout: string, stderr?: string, outputsText?: string) => string} */
    const step = (stdout, stderr = '', outputsText = '') => written({ stdout, stderr, outputsText })
    const masks = `::add-mask::${address}\n::add-mask::${secret}\n`
    assert.deepEqual(scanText(step(`${masks}posted\n`), run), [])
    assert.deepEqual(scanText(step(`${masks.replaceAll('\n', '\r\n')}posted\r\n`), run), [])
    // What a step that printed its address cut short, or folded, would write.
    assert.deepEqual(scanText(step(`${masks}posting to ${address.slice(0, 100)}...\n`), run), [holds('a part of the secret', 'as it is')])
    assert.deepEqual(scanText(step(`${masks}posting to ${address.slice(0, 72)}\n  ${address.slice(72)}\n`), run), [holds('the secret', 'as it is')])
    // A mask line is one that begins with the command: a line that only holds it is searched.
    assert.deepEqual(scanText(step(`${masks}note ::add-mask::${secret}\n`), run), [holds('the secret', 'as it is')])
    assert.deepEqual(scanText(step(masks, `warning: ${secret.slice(3, 40)}\n`), run), [holds('a part of the secret', 'as it is')])
    assert.deepEqual(scanText(step(masks, '', `message-id=${secret.slice(0, 20)}\n`), run), [holds('a part of the secret', 'as it is')])
  })

  describe('as the workflow runs it', () => {
    let dir = ''
    // The second attempt of a run: a job that the first attempt finished kept its log.
    const env = { GITHUB_RUN_ID: '4410', GITHUB_RUN_ATTEMPT: '2' }
    const KEYLESS = served(['ok    keyless', closingLine('keyless', '4410.2')])
    const counted = (/** @type {number} */ logs, /** @type {number} */ closed) => `selftest scan: ${logs} log(s) read, ${closed} of them close a check of the job post in this run`
    const CLEAN_RESULT = 'selftest scan: no log holds a secret of the run'
    before(() => {
      dir = folderFor('scan')
    })
    after(() => remove(dir))

    /** @param {Record<string, string>} files */
    const folder = (files) => {
      const made = mkdtempSync(path.join(dir, 'logs-'))
      for (const [name, text] of Object.entries(files)) writeFileSync(path.join(made, name), text)
      return made
    }

    test('clean logs pass when as many legs closed their check as were asked for', async () => {
      const logs = folder({ '1.txt': legLog('4410.2'), '2.txt': legLog('4410.1'), '3.txt': KEYLESS, '4.txt': served(['a job that ran no check']) })
      const done = await program('scan.mjs', [logs, '--legs', '2'], env)
      assert.equal(done.stdout, `${counted(4, 2)}\n${CLEAN_RESULT}\n`)
      assert.equal(done.code, 0)
      const before = await program('scan.mjs', ['--legs', '2', logs], env)
      assert.equal(before.stdout, done.stdout, '--legs may stand before the folder')
      assert.equal(before.code, 0)
    })

    test('a log is a leg when it closes a check of the job post in this run, and in no other case', async () => {
      const cut = legLog('4410.2')
      const logs = folder({
        'a leg.txt': legLog('4410.2'),
        'keyless.txt': KEYLESS,
        'keyless, were its table as long.txt': served([closingLine('keyless', '4410.2').replace(`(${KEYLESS_SCENARIOS.length})`, `(${SCENARIOS.length})`)]),
        'empty.txt': '',
        'cut before its check.txt': cut.slice(0, cut.indexOf('ok    webhook')),
        'cut in its closing line.txt': cut.slice(0, cut.lastIndexOf('(')),
        'a leg of another run.txt': legLog('4411.2'),
        'a leg of an attempt to come.txt': legLog('4410.3'),
        'a check that did not hold.txt': served(['FAIL  hostile: the output ok is "true", not "false"', `selftest check: 1 of ${SCENARIOS.length + 1} do not hold`]),
      })
      const done = await program('scan.mjs', [logs, '--legs', '2'], env)
      assert.equal(done.stdout, `${counted(9, 1)}\nFAIL  1 log(s) close a check of the job post in this run, and --legs asks for 2\n`)
      assert.equal(done.code, 1)
      const one = await program('scan.mjs', [logs, '--legs', '1'], env)
      assert.equal(one.stdout, `${counted(9, 1)}\n${CLEAN_RESULT}\n`)
      assert.equal(one.code, 0)
    })

    test('an empty folder does not pass, and neither does a folder that is not there', async () => {
      const done = await program('scan.mjs', [folder({})], env)
      assert.equal(done.stdout, `${counted(0, 0)}\nFAIL  0 log(s) close a check of the job post in this run, and --legs asks for 1\n`)
      assert.equal(done.code, 1)
      const none = await program('scan.mjs', [path.join(dir, 'no-such-folder'), '--legs', '6'], env)
      assert.equal(none.stdout, 'selftest scan: the folder of logs cannot be read\n')
      assert.equal(none.code, 1)
    })

    test('a log with a secret does not pass, and the secret is not printed again', async () => {
      const logs = folder({ '1.txt': legLog('4410.2'), '2.txt': legLog('4410.2', [secretOf('4410.2', 'sender')]) })
      const done = await program('scan.mjs', [logs, '--legs', '2'], env)
      assert.equal(done.stdout, `FAIL  2.txt: holds the secret of the address "sender", as it is\n${counted(2, 2)}\n`)
      assert.equal(done.code, 1)
      assert.deepEqual(scanText(done.stdout + done.stderr, '4410.2'), [], 'the scan prints what it found')
    })

    test('a log with a secret that was cut short does not pass, and no part of it is printed again', async () => {
      const cut = `posting to http://127.0.0.1:4000/api/hooks/WH-0001/${secretOf('4410.2', 'hostile').slice(0, 60)}...`
      const logs = folder({ '1.txt': legLog('4410.2'), '2.txt': legLog('4410.2', [cut]) })
      const done = await program('scan.mjs', [logs, '--legs', '2'], env)
      assert.equal(done.stdout, `FAIL  2.txt: holds a part of the secret of the address "hostile", as it is\n${counted(2, 2)}\n`)
      assert.equal(done.code, 1)
      assert.deepEqual(scanText(done.stdout + done.stderr, '4410.2'), [], 'the scan prints what it found')
    })

    test('in a third attempt the legs of either attempt before it are legs still, and a leg of a fourth is none', async () => {
      const logs = folder({ '1.txt': legLog('4410.1'), '2.txt': legLog('4410.2'), '3.txt': legLog('4410.3'), '4.txt': legLog('4410.4') })
      const done = await program('scan.mjs', [logs, '--legs', '3'], { ...env, GITHUB_RUN_ATTEMPT: '3' })
      assert.equal(done.stdout, `${counted(4, 3)}\n${CLEAN_RESULT}\n`)
      assert.equal(done.code, 0)
    })

    test('a secret of an earlier attempt of the run is found too, and one of an attempt to come is not looked for', async () => {
      const logs = folder({ '1.txt': legLog('4410.1', [secretOf('4410.1', 'flaky')]), '2.txt': legLog('4410.2', [secretOf('4410.3', 'flaky')]) })
      const done = await program('scan.mjs', [logs], env)
      assert.equal(done.stdout, `FAIL  1.txt: holds the secret of the address "flaky", as it is\n${counted(2, 2)}\n`)
      assert.equal(done.code, 1)
    })

    test('the log of a job that a re-run ran again is searched, and the logs of earlier attempts are never legs', async () => {
      // Attempt 2 after a re-run of one leg: the leg's run of attempt 1 is in no list of attempt 2.
      const logs = folder({ '1.txt': legLog('4410.2'), '2.txt': legLog('4410.1') })
      const leaked = folder({ '7.txt': legLog('4410.1', [Buffer.from(secretOf('4410.1', 'webhook')).toString('hex').slice(0, 40)]), '8.txt': legLog('4410.1') })
      const done = await program('scan.mjs', [logs, '--legs', '2', '--also', leaked], env)
      assert.equal(done.stdout, `FAIL  7.txt of an earlier attempt: holds a part of the secret of the address "webhook", as the hex of its characters\n${counted(2, 2)}, and 2 log(s) of earlier attempts\n`)
      assert.equal(done.code, 1)
      assert.deepEqual(scanText(done.stdout + done.stderr, '4410.1'), [], 'the scan prints what it found')
      const clean = folder({ '7.txt': legLog('4410.1'), '8.txt': legLog('4410.1'), '9.txt': legLog('4410.1') })
      const short = await program('scan.mjs', [folder({ '1.txt': legLog('4410.2') }), '--legs', '2', '--also', clean], env)
      assert.equal(short.stdout, `${counted(1, 1)}, and 3 log(s) of earlier attempts\nFAIL  1 log(s) close a check of the job post in this run, and --legs asks for 2\n`)
      assert.equal(short.code, 1)
      const passed = await program('scan.mjs', [logs, '--legs', '2', '--also', clean], env)
      assert.equal(passed.stdout, `${counted(2, 2)}, and 3 log(s) of earlier attempts\n${CLEAN_RESULT}\n`)
      assert.equal(passed.code, 0)
      const none = await program('scan.mjs', [logs, '--also', path.join(dir, 'no-such-folder')], env)
      assert.equal(none.stdout, 'selftest scan: the folder of logs cannot be read\n')
      assert.equal(none.code, 1)
    })

    for (const [what, args] of /** @type {[string, string[]][]} */ ([
      ['no folder', []],
      ['no folder, and a number of legs', ['--legs', '6']],
      ['a number of legs that is none', ['logs', '--legs', '0']],
      ['a number of legs that is no number', ['logs', '--legs', 'six']],
      ['no number of legs behind --legs', ['logs', '--legs']],
      // An argument it does not know is not passed over: the number that was meant would not be asked for.
      ['the number of legs written as one word with its flag', ['logs', '--legs=6']],
      ['a flag it does not know', ['logs', '--legs', '6', '--quiet']],
      ['a flag where the folder belongs', ['--quiet']],
      ['the number of legs twice', ['logs', '--legs', '6', '--legs', '1']],
      ['two folders', ['logs', 'more-logs', '--legs', '6']],
      ['no folder behind --also', ['logs', '--legs', '6', '--also']],
      ['a flag behind --also', ['logs', '--also', '--legs', '6']],
      ['--also twice', ['logs', '--also', 'earlier', '--also', 'more']],
    ])) {
      test(`called with ${what}, it says how it is called`, async () => {
        const done = await program('scan.mjs', args, env)
        assert.equal(done.stdout, 'usage: scan.mjs <folder of logs> [--legs N] [--also <folder>]\n')
        assert.equal(done.code, 2)
      })
    }
  })
})

// ---------------------------------------------------------------------------
// The workflow file, read into a tree.

/**
 * A YAML document as a tree: a mapping is an object, a list an array, and
 * every value a text (`false`, `24` and `'24'` are texts alike). It reads
 * the part of YAML that a workflow file of this repository is written in,
 * and refuses the rest by its line: a file this test half understood would
 * be held to nothing.
 * @param {string} source
 * @returns {any}
 */
function readYaml(source) {
  const lines = source.split(/\r?\n/)
  /**
   * @param {number} n
   * @param {string} why
   * @returns {never}
   */
  const refuse = (n, why) => {
    throw new Error(`line ${n + 1}: ${why}`)
  }
  lines.forEach((line, n) => {
    if (/^ *\t/.test(line)) refuse(n, 'a tab in the indentation')
  })
  const KEY = /^([A-Za-z0-9_][A-Za-z0-9_.-]*):(?: +(.*))?$/
  const ITEM = /^-(?: |$)/
  /** What may follow a value on its line: nothing, or a comment. */
  const REST = '(?:\\s+#.*|\\s*)$'
  const line = (/** @type {number} */ n) => lines[n] ?? ''
  const depth = (/** @type {number} */ n) => line(n).length - line(n).trimStart().length
  /** The first line from `n` on that is not blank and no comment. */
  const next = (/** @type {number} */ n) => {
    let at = n
    while (at < lines.length && /^\s*(?:#.*)?$/.test(line(at))) at += 1
    return at
  }

  /**
   * A value that is written on one line.
   * @param {string} text
   * @param {number} n
   * @returns {any}
   */
  const inline = (text, n) => {
    if (text.startsWith("'")) {
      const quoted = new RegExp(`^'((?:[^']|'')*)'${REST}`).exec(text)
      if (quoted === null) refuse(n, 'a quote that does not close on its line')
      return (quoted[1] ?? '').replaceAll("''", "'")
    }
    if (text.startsWith('"')) {
      const quoted = new RegExp(`^"([^"\\\\]*)"${REST}`).exec(text)
      if (quoted === null) refuse(n, 'a value in double quotes with a backslash in it, or one that does not close on its line')
      return quoted[1] ?? ''
    }
    if (text.startsWith('{')) {
      if (!new RegExp(`^\\{\\s*\\}${REST}`).test(text)) refuse(n, 'a mapping in braces with something in it')
      return {}
    }
    if (text.startsWith('[')) {
      const list = new RegExp(`^\\[([^\\[\\]{}'"#]*)\\]${REST}`).exec(text)
      if (list === null) refuse(n, 'a list in brackets that holds more than plain words')
      const items = (list[1] ?? '').split(',').map((item) => item.trim())
      if (items.length === 1 && items[0] === '') return []
      if (items.some((item) => item === '' || item.includes(': '))) refuse(n, 'a list in brackets that holds more than plain words')
      return items
    }
    if (/^[&*!|>%@`]/.test(text) || /^[?:-] /.test(text)) refuse(n, 'an anchor, an alias, a tag or another mark of YAML that this test does not read')
    const plain = text.replace(/\s+#.*$/, '').trimEnd()
    if (plain.includes(': ') || plain.endsWith(':')) refuse(n, 'a plain value that holds a colon before a blank')
    return plain
  }

  /**
   * The value of a key, or of an item: what follows on its line, or the block below it.
   * @param {string} rest What follows the key's colon, or the item's dash.
   * @param {number} n The line of the key or the item.
   * @param {number} indent How deep the key or the item stands.
   * @returns {[any, number]} The value, and the line after it.
   */
  const value = (rest, n, indent) => {
    const text = rest.trim()
    if (text === '' || text.startsWith('#')) {
      const below = next(n + 1)
      if (below < lines.length && depth(below) > indent) return block(below, depth(below))
      if (below < lines.length && depth(below) === indent && ITEM.test(line(below).trimStart())) refuse(below, 'a list that is not deeper than its key')
      return ['', n + 1]
    }
    if (text.startsWith('|')) {
      if (!/^\|(?:\s+#.*)?$/.test(text)) refuse(n, 'a block of text with a mark behind its bar')
      let first = n + 1
      while (first < lines.length && line(first).trim() === '') first += 1
      if (first >= lines.length || depth(first) <= indent) return ['', first]
      const inner = depth(first)
      /** @type {string[]} */
      const kept = []
      let at = n + 1
      for (; at < lines.length; at += 1) {
        if (line(at).trim() === '') kept.push('')
        else if (depth(at) < inner) break
        else kept.push(line(at).slice(inner))
      }
      if (at < lines.length && depth(at) > indent) refuse(at, 'a line of a block of text that is less deep than its first')
      while (kept.at(-1) === '') kept.pop()
      return [kept.map((one) => `${one}\n`).join(''), at]
    }
    if (text.startsWith('>')) refuse(n, 'a folded block of text')
    const read = inline(text, n)
    const below = next(n + 1)
    if (below < lines.length && depth(below) > indent) refuse(below, 'a value that goes on in a second line')
    return [read, n + 1]
  }

  /**
   * @param {number} from
   * @param {number} indent
   * @returns {[Record<string, any>, number]}
   */
  const mapping = (from, indent) => {
    /** @type {Record<string, any>} */
    const map = {}
    let n = from
    for (;;) {
      n = next(n)
      if (n >= lines.length || depth(n) < indent) return [map, n]
      if (depth(n) > indent) refuse(n, 'a line deeper than the keys beside it')
      const entry = KEY.exec(line(n).slice(indent))
      if (entry === null) refuse(n, 'a line that is no key of its mapping')
      const key = entry[1] ?? ''
      if (Object.hasOwn(map, key)) refuse(n, `the key ${key} a second time`)
      ;[map[key], n] = value(entry[2] ?? '', n, indent)
    }
  }

  /**
   * @param {number} from
   * @param {number} indent
   * @returns {[any[], number]}
   */
  const list = (from, indent) => {
    /** @type {any[]} */
    const items = []
    let n = from
    for (;;) {
      n = next(n)
      if (n >= lines.length || depth(n) < indent) return [items, n]
      if (depth(n) > indent) refuse(n, 'a line deeper than the items beside it')
      const written = line(n).slice(indent)
      if (!ITEM.test(written)) refuse(n, 'a line that is no item of its list')
      const item = written.slice(1).trimStart()
      const inner = indent + (written.length - item.length)
      /** @type {any} */
      let read
      if (KEY.test(item)) {
        // A mapping that begins on the line of its dash: its keys stand where the first one does.
        lines[n] = `${' '.repeat(inner)}${item}`
        ;[read, n] = mapping(n, inner)
      } else {
        ;[read, n] = value(item, n, indent)
      }
      items.push(read)
    }
  }

  /**
   * @param {number} n
   * @param {number} indent
   * @returns {[any, number]}
   */
  const block = (n, indent) => (ITEM.test(line(n).slice(indent)) ? list(n, indent) : mapping(n, indent))

  const first = next(0)
  if (first >= lines.length) return {}
  if (depth(first) !== 0) refuse(first, 'a first line that is indented')
  const [tree, end] = block(first, 0)
  if (end < lines.length) refuse(end, 'a line that belongs to nothing above it')
  return tree
}

/**
 * The value of an expression as a runner works it out, for the forms the
 * job `keyless` is switched by: names, texts in single quotes, `==`, `!=`,
 * `!`, `&&`, `||` and brackets. Two texts are equal whatever their letter
 * case, a name that is not there is null, and `&&` and `||` give one of
 * their sides. Anything else is refused.
 * @param {string} text The expression, with or without `${{ }}` around it.
 * @param {Record<string, any>} context What the names stand for.
 * @returns {any}
 */
function valueOf(text, context) {
  const inner = /^\$\{\{([^]*)\}\}$/.exec(text.trim())?.[1] ?? text
  const tokens = inner.match(/'(?:[^']|'')*'|==|!=|&&|\|\||[!()]|[A-Za-z_][A-Za-z0-9_.-]*|\S/g) ?? []
  let at = 0
  /** @returns {never} */
  const refuse = () => {
    throw new Error(`an expression this test cannot read: ${text}`)
  }
  const truthy = (/** @type {any} */ value) => !(value === false || value === null || value === '' || value === 0)
  const number = (/** @type {any} */ value) => (value === null ? 0 : typeof value === 'boolean' ? Number(value) : typeof value === 'string' ? (value.trim() === '' ? 0 : Number(value)) : NaN)
  const same = (/** @type {any} */ one, /** @type {any} */ other) => (typeof one === 'string' && typeof other === 'string' ? one.toLowerCase() === other.toLowerCase() : number(one) === number(other))
  /** @returns {any} */
  const primary = () => {
    const token = tokens[at]
    at += 1
    if (token === undefined) refuse()
    if (token === '(') {
      const value = either()
      if (tokens[at] !== ')') refuse()
      at += 1
      return value
    }
    if (token.startsWith("'")) return token.slice(1, -1).replaceAll("''", "'")
    if (token === 'true' || token === 'false') return token === 'true'
    if (token === 'null') return null
    if (!/^[A-Za-z_]/.test(token) || tokens[at] === '(') refuse()
    return token.split('.').reduce((/** @type {any} */ value, key) => (value !== null && typeof value === 'object' && Object.hasOwn(value, key) ? value[key] : null), context)
  }
  /** @returns {any} */
  const unary = () => {
    if (tokens[at] !== '!') return primary()
    at += 1
    return !truthy(unary())
  }
  /** @returns {any} */
  const equality = () => {
    const left = unary()
    const operator = tokens[at]
    if (operator !== '==' && operator !== '!=') return left
    at += 1
    return same(left, unary()) === (operator === '==')
  }
  /** @returns {any} */
  const both = () => {
    let value = equality()
    while (tokens[at] === '&&') {
      at += 1
      const right = equality()
      value = truthy(value) ? right : value
    }
    return value
  }
  /** @returns {any} */
  function either() {
    let value = both()
    while (tokens[at] === '||') {
      at += 1
      const right = both()
      value = truthy(value) ? value : right
    }
    return value
  }
  const value = either()
  if (at !== tokens.length) refuse()
  return value
}

/**
 * The lines of a script that a shell runs: without its comments, its empty
 * lines and the blanks before a line.
 * @param {string} script
 * @returns {string[]}
 */
const commands = (script) =>
  script
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))

/**
 * How a step ends that runs this script with these variables, for the few
 * forms the closing job is written in: `set -euo pipefail` first, an `echo`
 * of a text, a test `[ "$NAME" = word ]` on a line of its own, and `if`
 * such a test `; then`, `else`, `fi`. A line of another form is refused:
 * what this test cannot read, it cannot hold.
 * @param {string} script
 * @param {Record<string, string>} env
 * @returns {'success' | 'failure'}
 */
function endOf(script, env) {
  const lines = commands(script)
  /**
   * @param {string} line
   * @returns {never}
   */
  const refuse = (line) => {
    throw new Error(`a line of a script that this test cannot read: ${line}`)
  }
  /** @param {string} name */
  const given = (name) => {
    if (!Object.hasOwn(env, name)) throw new Error(`the script reads ${name}, which the step is not given`)
    return env[name]
  }
  if (lines[0] !== 'set -euo pipefail') refuse(lines[0] ?? '(no line)')
  /** Every `if` that is open: whether its test held, and whether its `else` was passed. */
  /** @type {{ held: boolean, other: boolean }[]} */
  const open = []
  for (const line of lines.slice(1)) {
    const live = open.every((branch) => branch.held !== branch.other)
    const test = /^\[ "\$([A-Z_]+)" = ([a-z]+) \]$/.exec(line)
    const branch = /^if \[ "\$([A-Z_]+)" = ([a-z]+) \]; then$/.exec(line)
    const top = open.at(-1)
    if (branch !== null) open.push({ held: live && given(branch[1] ?? '') === branch[2], other: false })
    else if (line === 'else' && top !== undefined && !top.other) top.other = true
    else if (line === 'fi' && top !== undefined) open.pop()
    else if (test !== null) {
      if (live && given(test[1] ?? '') !== test[2]) return 'failure'
    } else if (/^echo "[^"`\\]*"$/.test(line) && !line.includes('$(') && !line.includes('${')) {
      if (live) for (const [, name] of line.matchAll(/\$([A-Za-z_]+)/g)) given(name ?? '')
    } else refuse(line)
  }
  if (open.length > 0) refuse('(an if that is not closed)')
  return 'success'
}

/** @returns {any} The workflow file as a tree. */
const workflow = () => readYaml(readFileSync(WORKFLOW, 'utf8'))

/**
 * A step as this test holds it: all that it sets, but for its name, the
 * commit an action of another repository is pinned to (Dependabot moves
 * it), what actions/setup-node is told (the action under test runs on
 * the Node the runner brings, whatever Node the doors and the check run
 * on), and what a checkout does with its credential
 * (test/invariants.test.mjs holds that for every workflow file, and it is
 * not held twice). A script of several lines is held by its commands.
 * @param {Record<string, any>} step
 * @returns {Record<string, any>}
 */
function shape(step) {
  const held = { ...step }
  delete held['name']
  if (typeof held['uses'] === 'string' && !held['uses'].startsWith('./')) held['uses'] = held['uses'].replace(/@[^@]*$/, '')
  if (held['uses'] === 'actions/setup-node') delete held['with']
  if (held['uses'] === 'actions/checkout' && held['with'] !== undefined) {
    const told = Object.fromEntries(Object.entries(held['with']).filter(([key]) => key !== 'persist-credentials'))
    if (Object.keys(told).length === 0) delete held['with']
    else held['with'] = told
  }
  if (typeof held['run'] === 'string' && held['run'].includes('\n')) held['run'] = commands(held['run']).join('\n')
  return held
}

/**
 * A step in a few words, for a list of steps that can be compared.
 * @param {Record<string, any>} step A step, or its shape.
 * @returns {string}
 */
const label = (step) => (typeof step['uses'] === 'string' ? `uses ${step['uses'].replace(/@[^@]*$/, '')}${step['id'] === undefined ? '' : `, as ${step['id']}`}` : `run ${String(step['run']).split('\n')[0]}`)

/**
 * The steps of a job that runs the action, as this test expects them, each
 * with what it is for.
 * @param {keyof typeof TABLES} job
 * @returns {{ step: Record<string, any>, why: string }[]}
 */
function stepsOfLeg(job) {
  const flag = job === 'keyless' ? ' --keyless' : ''
  return [
    { step: { uses: 'actions/checkout' }, why: 'a leg runs the action of the commit under test, and of no other: its checkout names no commit and no repository of its own' },
    job === 'post'
      ? { step: { uses: 'actions/setup-node', if: '${{ !matrix.container }}' }, why: 'a leg on a runner\'s own machine is given a Node for the doors and the check; a leg in a container is not: its point is the Node the runner mounts' }
      : { step: { uses: 'actions/setup-node' }, why: 'the doors and the check need a Node, always' },
    ...(job === 'post'
      ? [
          {
            step: { if: '${{ matrix.container }}', env: { RUNNER_NODE: '${{ matrix.runner-node }}' }, run: 'echo "$RUNNER_NODE" >> "$GITHUB_PATH"' },
            why: 'in a container the doors and the check run on the Node the runner mounts, and the step does nothing else',
          },
        ]
      : []),
    { step: { id: 'door', run: `node test/selftest/serve.mjs start${flag}` }, why: 'the doors start before the first post, and a start that fails fails the leg' },
    ...TABLES[job].map((scenario) => ({
      step: {
        id: scenario.id,
        uses: './',
        with: scenario.with,
        ...(scenario.env === undefined ? {} : { env: scenario.env }),
        ...(scenario.continueOnError === true ? { 'continue-on-error': 'true' } : {}),
      },
      why: `the step ${scenario.id} is the table's, word for word: nothing leaves it out, and its failure is passed over only where the table expects the step to fail`,
    })),
    {
      step: { if: "${{ !cancelled() && steps.door.outcome == 'success' }}", env: { STEPS: '${{ toJSON(steps) }}' }, run: `node test/selftest/check.mjs${flag}` },
      why: 'the check runs after the last post, also when a post failed its step; it is handed every step of the job, and a check that fails fails the leg',
    },
  ]
}

/** The lines of the script that fetches the logs, in groups, each with what it is for. */
const FETCH = /** @type {[string[], string][]} */ ([
  [['set -euo pipefail'], 'a command of the script that fails, fails the step'],
  [['mkdir "$RUNNER_TEMP/logs"'], 'the folder is made new: the scan reads every file in it'],
  [
    [
      'gh api --paginate \\',
      '"repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100" \\',
      '--jq \'.jobs[] | select(.status == "completed" and .conclusion != "skipped") | .id\' > "$RUNNER_TEMP/jobs"',
    ],
    'every job of this attempt of the run that is done and was not skipped, whatever its name and its result: a job that was skipped has no log, and the job that reads the logs is not done',
  ],
  [
    ['while read -r id; do', 'for try in 1 2 3 4 5 6; do', 'if gh api --allow-escape-sequences "repos/$GITHUB_REPOSITORY/actions/jobs/$id/logs" > "$RUNNER_TEMP/logs/$id.txt"; then', 'break', 'fi'],
    'the log of each of those jobs goes into the folder the scan reads, with the colour sequences a runner wrote in it: `gh api` prints such bytes only when told to',
  ],
  [
    ['if [ "$try" = 6 ]; then', 'echo "the log of job $id could not be read"', 'exit 1', 'fi', 'sleep 10', 'done', 'done < "$RUNNER_TEMP/jobs"'],
    'a log that cannot be read after six tries fails the step: a job whose log is not there was not scanned',
  ],
  [
    [
      'mkdir "$RUNNER_TEMP/earlier"',
      'gh api --paginate \\',
      '"repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/jobs?filter=all&per_page=100" \\',
      '--jq \'.jobs[] | select(.run_attempt < (env.GITHUB_RUN_ATTEMPT | tonumber) and .status == "completed" and .conclusion != "skipped" and (.steps | length) > 0) | .id\' > "$RUNNER_TEMP/earlier-jobs"',
    ],
    'every job of an earlier attempt that started: a job that a re-run ran again is in no later list, and its earlier log is still served, so a finding there would pass unseen after a re-run; a job that never started has no log',
  ],
  [
    ['while read -r id; do', 'if ! gh api --allow-escape-sequences "repos/$GITHUB_REPOSITORY/actions/jobs/$id/logs" > "$RUNNER_TEMP/earlier/$id.txt"; then', 'echo "the log of job $id of an earlier attempt could not be read"', 'exit 1', 'fi', 'done < "$RUNNER_TEMP/earlier-jobs"'],
    'the log of each of those jobs goes into a folder of its own, which the scan searches and does not count; one that cannot be read fails the step',
  ],
])

/** The kinds of machine a leg of the job `post` runs on: the runner, and for a leg in a container the image and where the runner mounts its Node. */
const LEGS = [
  { os: 'ubuntu-latest' },
  { os: 'ubuntu-24.04-arm' },
  { os: 'windows-latest' },
  { os: 'macos-latest' },
  { os: 'ubuntu-latest', container: 'debian', 'runner-node': '/__e/node24/bin' },
  { os: 'ubuntu-latest', container: 'alpine', 'runner-node': '/__e/node24_alpine/bin' },
]

/**
 * Runs of the workflow, as the `github` context states them, and whether the
 * run can ask for an identity token: the job `keyless` runs where it can,
 * and nowhere else.
 */
const REPOSITORY = 'octo-org/the-action'
const pullRequest = (/** @type {string | null} */ from, /** @type {string} */ by) => ({
  event_name: 'pull_request',
  repository: REPOSITORY,
  actor: by,
  event: { pull_request: { head: { repo: from === null ? null : { full_name: from } }, user: { login: by } } },
})
const RUNS = /** @type {[string, Record<string, any>, boolean][]} */ ([
  ['a push to main', { event_name: 'push', repository: REPOSITORY, event: {} }, true],
  ['a pull request from a branch of the repository', pullRequest(REPOSITORY, 'a-maintainer'), true],
  ['a pull request from a branch of the repository, its name written in other letter case', pullRequest('Octo-Org/The-Action', 'a-maintainer'), true],
  ['a pull request from a fork', pullRequest('a-contributor/the-action', 'a-contributor'), false],
  ['a pull request of Dependabot', pullRequest(REPOSITORY, 'dependabot[bot]'), false],
  ['a pull request of Dependabot from a fork', pullRequest('a-contributor/the-action', 'dependabot[bot]'), false],
  ['a pull request whose fork is gone', pullRequest(null, 'a-contributor'), false],
  ['a push by a person to a pull request that Dependabot opened', { ...pullRequest(REPOSITORY, 'dependabot[bot]'), actor: 'a-maintainer', triggering_actor: 'a-maintainer' }, true],
  ['a re-run by a person of a run that Dependabot started', { ...pullRequest(REPOSITORY, 'dependabot[bot]'), actor: 'dependabot[bot]', triggering_actor: 'a-maintainer' }, false],
])

/** The outcomes a job can have, as a later job reads them. */
const RESULTS = ['success', 'failure', 'cancelled', 'skipped']

describe('the workflow file and the table of scenarios', () => {
  /**
   * @param {string} job
   * @returns {Record<string, any>[]} The steps of a job, as the file writes them.
   */
  const stepsOf = (job) => {
    const steps = workflow().jobs?.[job]?.steps
    assert.ok(Array.isArray(steps) && steps.length > 0, `the workflow has no job ${job} with steps`)
    return steps
  }

  /**
   * The one step of the closing job, the names its script reads the result
   * of each other job by, and the name it reads by whether the run has no
   * identity token to ask for.
   */
  const closing = () => {
    const steps = stepsOf('selftest')
    assert.equal(steps.length, 1, 'the closing job has one step: what it says of the run is that step')
    const step = steps[0] ?? {}
    assert.deepEqual(Object.keys(shape(step)).sort(), ['env', 'run'], 'the step of the closing job sets its variables and its script, and nothing that could leave it out or pass over its failure')
    /** @type {Record<string, string>} */
    const names = {}
    /** @type {[string, string][]} */
    const others = []
    for (const [name, value] of Object.entries(step['env'])) {
      const job = /^\$\{\{ needs\.([a-z]+)\.result \}\}$/.exec(value)?.[1]
      if (job === undefined) others.push([name, value])
      else names[job] = name
    }
    assert.deepEqual(Object.keys(names).sort(), ['keyless', 'logs', 'post'], 'the closing job reads the result of each of the three other jobs')
    assert.equal(others.length, 1, 'besides the three results the closing job reads one thing: whether the run has no identity token to ask for')
    return { script: String(step['run']), names, noToken: others[0] ?? ['', ''] }
  }

  for (const job of JOBS) {
    const scenarios = TABLES[job]
    const expected = stepsOfLeg(job)
    const doorAt = expected.findIndex(({ step }) => step['id'] === 'door')

    test(`the job ${job} runs the action once for each scenario, in the table's order`, () => {
      const posts = stepsOf(job).filter((step) => step['uses'] === './')
      assert.deepEqual(
        posts.map((step) => step['id']),
        scenarios.map((scenario) => scenario.id),
        'the job runs the action once for each scenario of the table, in the table\'s order: a post that is added, left out or moved is a step the table does not describe, and the check holds the run to the table alone',
      )
    })

    test(`the job ${job} runs no step but its set-up, the doors, the table and the check`, () => {
      assert.deepEqual(
        stepsOf(job).map(label),
        expected.map(({ step }) => label(step)),
        'a step this list does not have is held by nothing: the check knows the table alone, and what such a step writes or leaves undone is nobody\'s to judge',
      )
    })

    test(`the job ${job} is set up with the commit under test, and with nothing of its own`, () => {
      const steps = stepsOf(job)
      for (let n = 0; n < doorAt; n += 1) assert.deepEqual(shape(steps[n] ?? {}), expected[n]?.step, expected[n]?.why)
    })

    for (const scenario of scenarios) {
      test(`the job ${job}, step ${scenario.id}: the inputs are the table's, word for word`, () => {
        const step = stepsOf(job).find((candidate) => candidate['id'] === scenario.id)
        const held = expected.find((candidate) => candidate.step['id'] === scenario.id)
        assert.ok(step !== undefined, `the job ${job} has no step ${scenario.id}`)
        assert.deepEqual(step['with'], scenario.with, 'the inputs of the step are the table\'s')
        assert.deepEqual(shape(step), held?.step, held?.why)
      })
    }

    test(`the job ${job} starts the doors before, and checks after`, () => {
      const steps = stepsOf(job)
      const first = steps.findIndex((step) => step['uses'] === './')
      const last = steps.findLastIndex((step) => step['uses'] === './')
      const door = steps.findIndex((step) => step['id'] === 'door')
      assert.ok(door !== -1 && door < first, 'the doors start before the first post')
      assert.deepEqual(shape(steps[door] ?? {}), expected[doorAt]?.step, expected[doorAt]?.why)
      assert.equal(last, steps.length - 2, 'the check is the last step of the job, right after the last post')
      assert.deepEqual(shape(steps.at(-1) ?? {}), expected.at(-1)?.step, expected.at(-1)?.why)
    })
  }

  test('the channel the steps name is the one the doors make', () => {
    for (const scenario of [...SCENARIOS, ...KEYLESS_SCENARIOS]) {
      if (scenario.with['channel'] !== undefined) assert.equal(scenario.with['channel'], CHANNEL)
    }
  })

  test('the workflow and its jobs set nothing that this test does not know', () => {
    const file = workflow()
    assert.deepEqual(
      Object.keys(file).sort(),
      ['concurrency', 'jobs', 'name', 'on', 'permissions'],
      'the workflow sets no environment and no defaults for all its jobs: a variable named INPUT_... that is set there is an input of every step of the action that does not state it',
    )
    // Not held here: what a job is called, how long it may take, and what its token may do (but for the one permission the next test names).
    const free = ['name', 'timeout-minutes', 'permissions']
    const keys = Object.fromEntries(Object.entries(file.jobs).map(([id, job]) => [id, Object.keys(job).filter((key) => !free.includes(key)).sort()]))
    assert.deepEqual(
      keys,
      { post: ['container', 'runs-on', 'steps', 'strategy'], keyless: ['if', 'runs-on', 'steps'], logs: ['if', 'needs', 'runs-on', 'steps'], selftest: ['if', 'needs', 'runs-on', 'steps'] },
      'a key of a job that this test does not know may leave a leg out, pass over its failure (continue-on-error), or hand every step of the action an input (env)',
    )
    const running = Object.entries(file.jobs).filter(([, job]) => job.steps.some((/** @type {any} */ step) => step.uses === './'))
    assert.deepEqual(running.map(([id]) => id), JOBS, 'the jobs that run the action are the ones that have a table')
  })

  test('the workflow runs for every pull request and for every push to main: no filter leaves one out', () => {
    const on = workflow().on
    // Nothing behind the key and an empty mapping say the same. An event beside these two is free here.
    assert.deepEqual(
      on?.['pull_request'] === '' ? {} : on?.['pull_request'],
      {},
      'the self-test is the check of a pull request: with a filter by path, by branch or by kind of event, some pull requests would run no leg at all, and the check would have nothing to say of them',
    )
    assert.deepEqual(
      on?.['push'],
      { branches: ['main'] },
      'every commit of main is tested where it lands, whatever files it changes: a pull request from a fork runs without the job keyless, and the push that follows its merge is the first run with an identity token to ask for',
    )
  })

  test('the job keyless may ask for the identity token of its run', () => {
    assert.equal(
      workflow().jobs.keyless.permissions?.['id-token'],
      'write',
      'without this permission a run has no identity token to ask for: the keyless post fails its step, and the job with it, on every run',
    )
  })

  test('the job post has a leg for each kind of machine, and a leg that fails does not end the others', () => {
    const post = workflow().jobs.post
    assert.deepEqual(Object.keys(post.strategy).sort(), ['fail-fast', 'matrix'], 'the strategy of the job post states its legs, and that each runs to its end')
    assert.equal(post.strategy['fail-fast'], 'false', 'a leg that fails must not cancel the others: each kind of machine is tested on its own, and the scan asks for the check of every leg')
    assert.deepEqual(Object.keys(post.strategy.matrix), ['include'], 'the legs are listed one by one: nothing multiplies them, and nothing takes one out')
    const kind = (/** @type {Record<string, string>} */ leg) => [leg['os'], leg['container'] ?? 'no container', leg['runner-node'] ?? 'the Node that is set up'].join(', ')
    const legs = post.strategy.matrix.include.map((/** @type {Record<string, string>} */ leg) => {
      assert.deepEqual(Object.keys(leg).filter((key) => !['name', 'os', 'container', 'runner-node'].includes(key)), [], 'a leg states its name, its runner and, in a container, the image and the Node of the runner')
      // An image is held by its name: its version and its digest move with the image.
      return kind(leg['container'] === undefined ? leg : { ...leg, container: leg['container'].replace(/[:@].*$/, '') })
    })
    assert.deepEqual(legs.sort(), LEGS.map(kind).sort(), 'the action is tested on every kind of machine a consumer may put it on: Linux on x64 and on arm64, Windows, macOS, and a container of each C library with no Node of its own')
    assert.equal(post['runs-on'], '${{ matrix.os }}', 'a leg runs on the runner that its entry of the matrix names')
    assert.equal(post['container'], '${{ matrix.container }}', 'a leg runs in the container that its entry of the matrix names, and on the runner\'s own machine when it names none')
  })

  test('the job logs waits for every job that runs the action, and runs whatever became of them', () => {
    const logs = workflow().jobs.logs
    assert.deepEqual([...[logs.needs].flat()].sort(), [...JOBS].sort(), 'the logs are read when every job that runs the action is done: the log of a job that still runs is not listed, and would not be scanned')
    assert.equal(logs.if, '${{ !cancelled() }}', 'the logs are scanned also when a leg failed, and when the job keyless was left out: a job that needs a job that failed or was skipped is skipped itself unless it says otherwise')
  })

  test('the job logs fetches the log of every job that is done and was not skipped, colours and all, and then scans them', () => {
    const steps = stepsOf('logs')
    const legs = workflow().jobs.post.strategy.matrix.include.length
    const expected = [
      { step: { uses: 'actions/checkout' }, why: 'the scan that runs is the one of the commit under test: the checkout names no commit and no repository of its own' },
      { step: { uses: 'actions/setup-node' }, why: 'the scan needs a Node' },
      { step: { env: { GH_TOKEN: '${{ github.token }}' }, run: FETCH.flatMap(([lines]) => lines).join('\n') }, why: 'the logs are fetched with the token of the run, by the script that the next test holds line by line' },
      {
        step: { run: `node test/selftest/scan.mjs "$RUNNER_TEMP/logs" --legs ${legs} --also "$RUNNER_TEMP/earlier"` },
        why: 'the scan is the last step of the job, with nothing that leaves it out or passes over its failure: a finding fails the job logs, and so does a leg of the job post whose log closes no check; the logs of earlier attempts are searched too',
      },
    ]
    assert.deepEqual(steps.map(label), expected.map(({ step }) => label(step)), 'the job logs checks the repository out, sets a Node up, fetches the logs and scans them, and does nothing else')
    const actual = commands(String(steps[2]?.['run']))
    let n = 0
    for (const [lines, why] of FETCH) {
      for (const line of lines) {
        assert.equal(actual[n], line, why)
        n += 1
      }
    }
    assert.equal(actual.length, n, 'the script that fetches the logs has no command behind the ones this test holds')
    steps.forEach((step, at) => assert.deepEqual(shape(step), expected[at]?.step, expected[at]?.why))
    assert.equal(legs, LEGS.length, 'the scan asks for the check of as many legs as this test knows kinds of machine: a leg that is taken out, with the number lowered beside it, is a kind of machine that is tested no more')
  })

  for (const [title, github, token] of RUNS) {
    test(`in ${title}, the job keyless ${token ? 'runs' : 'is left out'}, and the closing job is told so`, () => {
      const keyless = workflow().jobs.keyless.if
      const [, noToken] = closing().noToken
      assert.equal(Boolean(valueOf(keyless, { github })), token, 'the job keyless runs where a run can ask for its identity token: not in a pull request from a fork, and not in a run that Dependabot started (a re-run of it included), which runs with the rights of a fork')
      assert.equal(String(valueOf(noToken, { github })), String(!token), 'what the closing job is told is the reverse of the condition of the job keyless: where the job is left out it must have been skipped, and everywhere else it must have passed')
    })
  }

  test('the closing job passes when every leg and the scan passed, and the job keyless passed or was left out of a run with no identity token to ask for: and in no other case', () => {
    const { script, names, noToken } = closing()
    /** @type {string[]} */
    const wrong = []
    for (const post of RESULTS) {
      for (const logs of RESULTS) {
        for (const keyless of RESULTS) {
          for (const none of ['true', 'false']) {
            const expected = post === 'success' && logs === 'success' && keyless === (none === 'true' ? 'skipped' : 'success') ? 'success' : 'failure'
            const env = { [names['post'] ?? '']: post, [names['logs'] ?? '']: logs, [names['keyless'] ?? '']: keyless, [noToken[0]]: none }
            if (endOf(script, env) !== expected) wrong.push(`post ${post}, logs ${logs}, keyless ${keyless}, no token ${none}: the closing job must end in ${expected}`)
          }
        }
      }
    }
    assert.deepEqual(wrong, [], 'the closing job is the required check: it must fail whenever a leg, the scan or the keyless job did not pass, and a job that was skipped has not passed unless the run could not have run it')
  })
})

// ---------------------------------------------------------------------------

describe('the reading of the workflow file, itself', () => {
  test('mappings, lists, plain and quoted values, a block of text and comments are read as text', () => {
    const tree = readYaml(
      [
        '# The file begins with a comment.',
        'name: Self-test # and a value may have one behind it',
        'on:',
        '  pull_request:',
        '  push:',
        '    branches:',
        '      - main',
        'permissions: {}',
        'jobs:',
        '  one:',
        "    if: ${{ !cancelled() && steps.door.outcome == 'success' }}",
        '    needs: [post, keyless]',
        '    none: []',
        '    steps:',
        '      - uses: ./ # zizmor: ignore[self-repository]',
        '        with:',
        "          message: 'it''s quoted: # no comment'",
        '          double: "in double quotes"',
        '          number: 24',
        '          image: debian:13.8-slim@sha256:8aa5',
        '',
        '      # A comment between two steps.',
        '      -   name: a script',
        '          run: |',
        '            set -e',
        '            # a comment of the shell is a line of the script',
        '',
        '            echo "done" # and so is this one',
        '',
        '      - run: node x.mjs',
        '      -',
        '        run: node y.mjs',
        '      - plain',
      ].join('\n'),
    )
    assert.deepEqual(tree, {
      name: 'Self-test',
      on: { pull_request: '', push: { branches: ['main'] } },
      permissions: {},
      jobs: {
        one: {
          if: "${{ !cancelled() && steps.door.outcome == 'success' }}",
          needs: ['post', 'keyless'],
          none: [],
          steps: [
            { uses: './', with: { message: "it's quoted: # no comment", double: 'in double quotes', number: '24', image: 'debian:13.8-slim@sha256:8aa5' } },
            { name: 'a script', run: 'set -e\n# a comment of the shell is a line of the script\n\necho "done" # and so is this one\n' },
            { run: 'node x.mjs' },
            { run: 'node y.mjs' },
            'plain',
          ],
        },
      },
    })
  })

  test('line breaks written as CR LF read the same, and a file of comments alone is a mapping with nothing in it', () => {
    assert.deepEqual(readYaml('a:\r\n  - b\r\n  - c: |\r\n      d\r\n      e\r\n'), { a: ['b', { c: 'd\ne\n' }] })
    assert.deepEqual(readYaml('# nothing\n\n'), {})
  })

  test('a line that is commented out is no line of the file', () => {
    assert.deepEqual(readYaml("steps:\n  - run: 'true'\n    # run: node scan.mjs\n"), { steps: [{ run: 'true' }] })
  })

  /** @type {[string, string[], string][]} */
  const REFUSED = [
    ['an anchor', ['a: &one b'], 'line 1: an anchor, an alias, a tag or another mark of YAML that this test does not read'],
    ['an alias', ['a: b', 'c: *one'], 'line 2: an anchor, an alias, a tag or another mark of YAML that this test does not read'],
    ['a tag', ['a: !!str b'], 'line 1: an anchor, an alias, a tag or another mark of YAML that this test does not read'],
    ['a key that takes over the keys of another mapping', ['a:', '  <<: b'], 'line 2: a line that is no key of its mapping'],
    ['a folded block of text', ['a: >', '  b'], 'line 1: a folded block of text'],
    ['a block of text that keeps or drops its last line breaks', ['a: |-', '  b'], 'line 1: a block of text with a mark behind its bar'],
    ['a block of text with a line less deep than its first', ['a:', '  b: |', '      c', '    d'], 'line 4: a line of a block of text that is less deep than its first'],
    ['a plain value that goes on in a second line', ['a: b', '  c'], 'line 2: a value that goes on in a second line'],
    ['a value that stands below its key', ['a:', '  b'], 'line 2: a line that is no key of its mapping'],
    ['a key written twice', ['a: b', 'c: d', 'a: e'], 'line 3: the key a a second time'],
    ['a tab in the indentation', ['a:', '\tb: c'], 'line 2: a tab in the indentation'],
    ['a mapping in braces', ['a: { b: c }'], 'line 1: a mapping in braces with something in it'],
    ['a list in brackets of more than plain words', ["a: [b, 'c, d']"], 'line 1: a list in brackets that holds more than plain words'],
    ['a backslash in double quotes', ['a: "b\\n"'], 'line 1: a value in double quotes with a backslash in it, or one that does not close on its line'],
    ['a quote that does not close', ["a: 'b"], 'line 1: a quote that does not close on its line'],
    ['a plain value with a colon before a blank', ['a: b: c'], 'line 1: a plain value that holds a colon before a blank'],
    ['a list beside its key', ['a:', '- b'], 'line 2: a list that is not deeper than its key'],
    ['a key among the items of a list', ['a:', '  - b', '  c: d'], 'line 3: a line that is no item of its list'],
    ['an item among the keys of a mapping', ['a:', '  b: c', '  - d'], 'line 3: a line that is no key of its mapping'],
    ['a key below a value that is written on its line', ['a:', '  b: c', '   d: e'], 'line 3: a value that goes on in a second line'],
    ['a key deeper than the keys beside it', ['a:', '  b:', '    c: d', '   e: f'], 'line 4: a line deeper than the keys beside it'],
    ['an item deeper than the items beside it', ['a:', '  - b:', '      - c', '   - d'], 'line 4: a line deeper than the items beside it'],
    ['a first line that is indented', ['  a: b'], 'line 1: a first line that is indented'],
  ]
  for (const [title, lines, message] of REFUSED) {
    test(`${title} is refused, not half read`, () => {
      assert.throws(() => readYaml(lines.join('\n')), { name: 'Error', message })
    })
  }

  test('an expression is worked out as a runner does: texts in either letter case, a name that is not there, and the side that && and || give', () => {
    const github = { event_name: 'pull_request', repository: 'Octo/Repo', event: { pull_request: { head: { repo: { full_name: 'octo/repo' } } } } }
    assert.equal(valueOf("github.event_name == 'PULL_REQUEST'", { github }), true)
    assert.equal(valueOf("${{ github.event_name != 'pull_request' }}", { github }), false)
    assert.equal(valueOf('github.event.pull_request.head.repo.full_name == github.repository', { github }), true)
    assert.equal(valueOf('github.event.pull_request.user.login', { github }), null)
    assert.equal(valueOf("github.event.pull_request.user.login == 'dependabot[bot]'", { github }), false)
    assert.equal(valueOf("github.event.issue.number == ''", { github }), true)
    assert.equal(valueOf("github.event.issue.number != github.nothing", { github }), false)
    assert.equal(valueOf("github.event_name == 'push' || github.event_name == 'pull_request' && github.repository == 'another'", { github }), false)
    assert.equal(valueOf("(github.event_name == 'push' || github.event_name == 'pull_request') && github.repository", { github }), 'Octo/Repo')
    assert.equal(valueOf("github.nothing || 'it''s the other side'", { github }), "it's the other side")
    assert.equal(valueOf('!github.nothing && !!github.event', { github }), true)
    assert.equal(valueOf('true && false || null', { github }), null)
  })

  for (const expression of ["contains(github.event_name, 'pull')", 'github.event_name == 1', "github.event_name == 'push' ||", "(github.event_name == 'push'", "github.event_name 'push'", 'always()', "github.event_name === 'push'"]) {
    test(`the expression ${expression} is refused, not half read`, () => {
      assert.throws(() => valueOf(expression, { github: { event_name: 'push' } }), { name: 'Error', message: `an expression this test cannot read: ${expression}` })
    })
  }

  test('a script of tests is run as a shell runs it: it fails at the first test that does not hold, in the branch that is taken', () => {
    const script = ['set -euo pipefail', '# a comment', 'echo "one=$ONE two=$TWO"', '[ "$ONE" = success ]', 'if [ "$FORK" = true ]; then', '  [ "$TWO" = skipped ]', 'else', '  [ "$TWO" = success ]', 'fi', ''].join('\n')
    assert.equal(endOf(script, { ONE: 'success', TWO: 'success', FORK: 'false' }), 'success')
    assert.equal(endOf(script, { ONE: 'success', TWO: 'skipped', FORK: 'true' }), 'success')
    assert.equal(endOf(script, { ONE: 'success', TWO: 'skipped', FORK: 'false' }), 'failure')
    assert.equal(endOf(script, { ONE: 'success', TWO: 'success', FORK: 'true' }), 'failure')
    assert.equal(endOf(script, { ONE: 'failure', TWO: 'success', FORK: 'false' }), 'failure')
    assert.throws(() => endOf(script, { ONE: 'success', TWO: 'success' }), { name: 'Error', message: 'the script reads FORK, which the step is not given' })
  })

  /** @type {[string, string[], string][]} */
  const UNREAD = [
    ['does not begin by ending at the first command that fails', ['[ "$ONE" = success ]'], '[ "$ONE" = success ]'],
    ['ends before its tests', ['set -euo pipefail', 'exit 0', '[ "$ONE" = success ]'], 'exit 0'],
    ['passes over a test that does not hold', ['set -euo pipefail', '[ "$ONE" = success ] || true'], '[ "$ONE" = success ] || true'],
    ['takes one of two outcomes', ['set -euo pipefail', '[ "$ONE" = success ] || [ "$ONE" = skipped ]'], '[ "$ONE" = success ] || [ "$ONE" = skipped ]'],
    ['turns the ending at a failed command off', ['set -euo pipefail', 'set +e', '[ "$ONE" = success ]'], 'set +e'],
    ['runs a command inside an echo', ['set -euo pipefail', 'echo "$(exit 0)"'], 'echo "$(exit 0)"'],
    ['leaves an if open', ['set -euo pipefail', 'if [ "$ONE" = success ]; then', '[ "$ONE" = success ]'], '(an if that is not closed)'],
    ['has an else with no if', ['set -euo pipefail', 'else'], 'else'],
  ]
  for (const [what, lines, line] of UNREAD) {
    test(`a script that ${what} is refused, not half read`, () => {
      assert.throws(() => endOf(lines.join('\n'), { ONE: 'success' }), { name: 'Error', message: `a line of a script that this test cannot read: ${line}` })
    })
  }
})
