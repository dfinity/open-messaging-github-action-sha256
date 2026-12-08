// The contract between the action and the door.
//
// The action runs as a child process, the way a runner starts it, against
// the mock door of helpers/door.mjs: at a channel webhook's address, and at a
// sender's address with its credential. Each scenario has a door of its own,
// so the scenarios run side by side.
//
// Every run goes through check(): how the step ended, its five outputs, and
// that the address and its secret stand on stdout only in an `::add-mask::`
// line and nowhere on stderr or in the outputs file. (The runs that have no
// outputs file they can write are held to the rest, and to every line they
// print.) Each scenario then counts the requests the door saw and reads what
// was posted.
//
// The waits are short because the door asks for short ones and the step is
// given `timeout: 15`, the least it takes. Two scenarios wait longer than a
// few seconds: an answer that never comes takes the fifteen, and a door that
// holds a post while its backend is away holds it for four.

import assert from 'node:assert/strict'
import { appendFile, chmod, mkdir, mkdtemp, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { describe, test } from 'node:test'

import { USER_AGENT } from '../src/transport.mjs'
import { assertMasked, assertNoSecret, runAction } from './helpers/action.mjs'
import { send, startDoor, unusedPort } from './helpers/door.mjs'
import { startIssuer } from './helpers/issuer.mjs'
import { startProxy } from './helpers/proxy.mjs'
import { makeCertificate } from './helpers/tls.mjs'

/**
 * @typedef {import('./helpers/action.mjs').ActionResult} ActionResult
 * @typedef {import('./helpers/door.mjs').Door} Door
 * @typedef {import('node:test').TestContext} TestContext
 * @typedef {Record<string, string | number | null | undefined>} Inputs
 */

// ---------------------------------------------------------------------------
// Made-up values
// ---------------------------------------------------------------------------

// Not made up, this one: it is the id of a well-known system canister, standing in for a gateway's. Any canister id will do.
const GATEWAY = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
const BACKSLASH = String.fromCharCode(92)
/** How the body writes an ampersand. */
const AMPERSAND_ESCAPE = `${BACKSLASH}u0026`
/** A full commit SHA. Referenced by it, the action has nothing to warn of. */
const FULL_SHA = '0f1e2d3c'.repeat(5)
/** A secret of the right shape that no webhook and no sender of a door has. */
const OTHER_SECRET = '5a17c3e9'.repeat(8)
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
/** The keys of a payload that carry content. */
const SIX_KEYS = ['attachments', 'blocks', 'icon_emoji', 'icon_url', 'text', 'username']
/** The outputs of a step. */
const FIVE_OUTPUTS = ['attempts', 'message-id', 'ok', 'result', 'status']
const JSON_ANSWER = { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*' }
const PLAIN_ANSWER = { 'content-type': 'text/plain; charset=utf-8', 'access-control-allow-origin': '*' }
/** A fixed instant for the scenarios that stop the door's clock. */
const NOON = Date.UTC(2026, 5, 15, 12, 0, 0)

const E_ACUTE = String.fromCharCode(0xe9)
const ROCKET = String.fromCodePoint(0x1f680)
/** RIGHT-TO-LEFT OVERRIDE: a format character that turns the text after it around. */
const RIGHT_TO_LEFT = String.fromCharCode(0x202e)
/** ZERO WIDTH SPACE: a format character no reader shows. */
const ZERO_WIDTH = String.fromCharCode(0x200b)
/** LINE SEPARATOR: a character that ends a line. */
const LINE_SEPARATOR = String.fromCharCode(0x2028)
/** HORIZONTAL ELLIPSIS: what a value that was cut ends with. */
const ELLIPSIS = String.fromCharCode(0x2026)

// ---------------------------------------------------------------------------
// Running the action, and what every run is held to
// ---------------------------------------------------------------------------

/** How many children run at once. A scenario that asks for one more waits its turn. */
const CHILDREN = Math.max(4, Math.min(10, os.availableParallelism()))
let idle = CHILDREN
/** @type {(() => void)[]} */
const queue = []

/**
 * Run the action once, as a child process. Unless the scenario says
 * otherwise the step may not repeat a failed attempt, has the shortest
 * `timeout` there is, and is referenced by a full commit SHA.
 * @param {{ inputs: Inputs, env?: Record<string, string | null | undefined>, extraCaCerts?: string, timeoutMs?: number }} options
 * @returns {Promise<ActionResult>}
 */
async function act(options) {
  if (idle > 0) idle -= 1
  else await new Promise((resolve) => queue.push(() => resolve(undefined)))
  try {
    return await runAction({
      ...options,
      inputs: { retries: 0, timeout: 15, ...options.inputs },
      env: { GITHUB_ACTION_REF: FULL_SHA, ...options.env },
    })
  } finally {
    const next = queue.shift()
    if (next !== undefined) next()
    else idle += 1
  }
}

/**
 * The five outputs of a step that posted.
 * @param {string} id The id of the message, or '' when the answer named none.
 * @param {number} [attempts]
 */
const posted = (id, attempts = 1) => ({ ok: 'true', status: '200', attempts: String(attempts), result: 'ok', 'message-id': id })

/**
 * The five outputs of a step that did not post.
 * @param {string} code The result code.
 * @param {number | null} status The status of the last answer; null when none came.
 * @param {number} [attempts]
 */
const notPosted = (code, status, attempts = 1) => ({
  ok: 'false',
  status: status === null ? '' : String(status),
  attempts: String(attempts),
  result: code,
  'message-id': '',
})

/**
 * The warning of a step that escaped mention tokens.
 * @param {number} count How many tokens it escaped.
 */
const escapedMentions = (count) => `${count} mention token(s) were escaped and show as text: \`allow-mentions\` says which are left as written`

/** What the sender SN-0001 says of a channel the door does not let it post to. */
const NO_SUCH_CHANNEL = "sender SN-0001: not posted (channel_not_found): the channel's name or id is wrong, or the channel's managers have not accepted the sender"

/** What the closing line says of a post that the door refused with a word this version of the action does not know. */
const UNKNOWN_WORD = 'the request was refused with an answer that this version of the action does not know: a newer version may name the reason'

/** What the closing line says when the runner's proxy variable names a proxy that is neither http nor https. */
const NO_ROUTE = "the runner's proxy variable is set and names no http or https proxy: the action does not go through it and does not go past it, so the post was not sent"

/**
 * A warning as the log holds it: one line, under the action's title.
 * @param {string} text
 */
const warningLine = (text) => `::warning title=Open Messaging::${text}`

/**
 * An error as the log holds it: one line, under the action's title.
 * @param {string} text
 */
const errorLine = (text) => `::error title=Open Messaging::${text}`

/**
 * The lines of the log: those of stdout that are no mask.
 * @param {ActionResult} result
 * @returns {string[]}
 */
const logged = (result) => result.lines.filter((line) => !line.startsWith('::add-mask::'))

/**
 * What the log says: its lines as one text.
 * @param {ActionResult} result
 * @returns {string}
 */
const said = (result) => logged(result).join('\n')

/**
 * Every mask of a run is a piece of its address: nothing else was registered
 * with the runner.
 * @param {ActionResult} result
 * @param {string} address
 */
function masksOnly(result, address) {
  for (const mask of result.masks) assert.ok(address.includes(mask), 'a mask is a piece of the address, and of nothing else')
}

/**
 * What no run leaves behind, however it ended: a secret outside a mask line,
 * a word on stderr, one of the texts given, a command that is not the
 * action's own.
 * @param {ActionResult} result
 * @param {object} want
 * @param {string[]} want.secrets The address and its secret: on stdout only in a mask line, and nowhere else.
 * @param {string[]} [want.unsaid] Texts that stand nowhere outside a mask line: the message, the host, an answer's words.
 * @param {boolean} [want.stderr] False: stderr is not held to be empty (node itself writes there in one scenario).
 */
function quiet(result, want) {
  if (want.stderr !== false) assert.equal(result.stderr, '', 'nothing is written to stderr')
  assertNoSecret(result, want.secrets)
  // Every step says how it ended, and the masks stand before anything it says.
  const firstWord = result.lines.findIndex((line) => !line.startsWith('::add-mask::'))
  const lastMask = result.lines.findLastIndex((line) => line.startsWith('::add-mask::'))
  assert.ok(firstWord !== -1, 'the step says how it ended')
  assert.ok(lastMask < firstWord, 'no line is printed before the last mask')

  const log = said(result)
  for (const text of want.unsaid ?? []) {
    assert.ok(!log.includes(text), `the log holds what it should not: ${text}`)
    assert.ok(!result.stderr.includes(text), `stderr holds what it should not: ${text}`)
    assert.ok(!result.outputsText.includes(text), `the outputs file holds what it should not: ${text}`)
  }
  // The only commands in the log are the action's own.
  for (const line of result.lines) {
    assert.ok(!line.includes('##['), 'no line holds a command in the `##[name]` form')
    if (/^\s*::/.test(line)) assert.match(line, /^::(?:add-mask|debug|notice|warning|error)[ :]/)
  }
}

/**
 * What every scenario checks of a run.
 * @param {ActionResult} result
 * @param {object} want
 * @param {number} want.exit The exit code.
 * @param {Record<string, string>} want.outputs The five outputs.
 * @param {string[]} want.secrets The address and its secret: on stdout only in a mask line, and nowhere else.
 * @param {string} [want.who] The id a failure names: `WH-0007`, `SN-0001`.
 * @param {string[]} [want.unsaid] Texts that stand nowhere outside a mask line: the message, the host, an answer's words.
 * @param {boolean} [want.stderr] False: stderr is not held to be empty (node itself writes there in one scenario).
 */
function check(result, want) {
  assert.equal(result.timedOut, false, 'the step ends by itself')
  assert.deepEqual(result.outputs, want.outputs)
  assert.equal(result.outputEntries.length, 5, 'each of the five outputs is written once')
  assert.equal(result.exitCode, want.exit)
  quiet(result, want)

  const code = want.outputs['result'] ?? ''
  if (want.outputs['ok'] === 'true') {
    assert.deepEqual(result.errors, [])
    return
  }
  // A step that did not post says so once: as an error, or as a warning when the step may not fail.
  const told = want.exit === 0 ? result.warnings.filter((text) => text.includes(code)) : result.errors
  if (want.exit === 0) assert.deepEqual(result.errors, [])
  assert.equal(told.length, 1, 'one annotation tells of the failure')
  assert.ok((told[0] ?? '').includes(code), 'the annotation names the result code')
  if (want.who !== undefined) assert.ok((told[0] ?? '').includes(want.who), 'the annotation names the webhook or the sender by its id')
}

/**
 * A door that is closed when the test ends.
 * @param {TestContext} t
 * @param {Parameters<typeof startDoor>[0]} [options]
 * @returns {Promise<Door>}
 */
async function openDoor(t, options) {
  const door = await startDoor(options)
  t.after(() => door.close())
  return door
}

/**
 * A door with one webhook, WH-0007.
 * @param {TestContext} t
 * @param {Parameters<typeof startDoor>[0]} [options]
 */
async function withWebhook(t, options) {
  const door = await openDoor(t, options)
  const hook = door.addWebhook({ id: 'WH-0007' })
  return { door, hook, secrets: [/** @type {string} */ (hook['url']), /** @type {string} */ (hook['secret'])] }
}

/**
 * A door with one sender, SN-0001, that the channel `builds` (CH-000012) accepted.
 * @param {TestContext} t
 * @param {Parameters<typeof startDoor>[0]} [options]
 */
async function withSender(t, options) {
  const door = await openDoor(t, options)
  const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
  const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
  return { door, channel, sender, secrets: [/** @type {string} */ (sender['url']), /** @type {string} */ (sender['credential'])] }
}

/**
 * A post of the test's own, straight to the door.
 * @param {string} url
 * @param {Record<string, unknown>} payload
 */
function post(url, payload) {
  return send(url, { headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(payload) })
}

/**
 * The time between two requests, as the door saw them arrive, in milliseconds.
 * @param {Record<string, any> | undefined} first
 * @param {Record<string, any> | undefined} second
 * @returns {number}
 */
const between = (first, second) => (second?.['real'] ?? NaN) - (first?.['real'] ?? NaN)

// ---------------------------------------------------------------------------

describe('the contract: the action as a child process, against the mock door', { concurrency: true, timeout: 300_000 }, () => {
  describe('a channel webhook', { concurrency: 6 }, () => {
    test('a message is posted once, and message-id is the id the door gave', async (t) => {
      const { door, hook, secrets } = await withWebhook(t, { firstMessage: 312 })
      const result = await act({ inputs: { webhook: hook.url, message: 'the nightly build is green' } })

      check(result, { exit: 0, outputs: posted('MSG-000312'), secrets, unsaid: ['127.0.0.1', 'nightly'] })
      assert.deepEqual(result.warnings, [])

      // The address and its secret are masked, each in a line of its own, and nothing that is no piece of the address is.
      assertMasked(result, secrets)
      masksOnly(result, hook.url)

      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      const [message] = door.messages
      assert.equal(message?.id, 'MSG-000312')
      assert.deepEqual(message?.payload, { text: 'the nightly build is green' })
      assert.deepEqual([message?.conversation, message?.thread, message?.via, message?.webhook], [hook.channel, null, 'webhook', 'WH-0007'])
    })

    test("the request: a POST with the JSON content type, `Accept: application/json` alone, the action's user-agent and a UUID as its key", async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const runs = await Promise.all([
        act({ inputs: { webhook: hook.url, message: 'the first of two steps' } }),
        act({ inputs: { webhook: hook.url, message: 'the second of two steps' } }),
      ])
      for (const result of runs) check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['two steps'] })
      assert.deepEqual(runs.map((result) => result.outputs['message-id']).sort(), ['MSG-000001', 'MSG-000002'])

      assert.equal(door.requests.length, 2)
      for (const request of door.requests) {
        assert.equal(request.method, 'POST')
        assert.equal(request.path, hook.path)
        assert.equal(request.route, 'webhook')
        assert.equal(request.headers['content-type'], 'application/json')
        assert.equal(request.headers['accept'], 'application/json')
        assert.equal(request.headers['user-agent'], USER_AGENT)
        assert.match(request.headers['idempotency-key'], UUID)
        assert.equal(request.headers['content-length'], String(request.body.length))
        assert.equal(request.headers['authorization'], undefined, 'a webhook is proved by its address alone')
        // Each of the four is sent once.
        const names = request.rawHeaders.filter((/** @type {string} */ _value, /** @type {number} */ index) => index % 2 === 0).map((/** @type {string} */ name) => name.toLowerCase())
        for (const name of ['content-type', 'accept', 'user-agent', 'idempotency-key']) {
          assert.equal(names.filter((/** @type {string} */ sent) => sent === name).length, 1, `${name} is sent once`)
        }
      }
      // Two steps never share a key, and the door remembers each post under the key it came with.
      const keys = door.requests.map((request) => request.headers['idempotency-key'])
      assert.notEqual(keys[0], keys[1])
      assert.deepEqual(door.messages.map((message) => message.key), keys)
    })

    test('the body is JSON that starts with `{` and holds no raw `&`', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const text = [`tests & lint passed: a=1&b=2 && done`, `second line: 2 < 3, "quoted", a ${BACKSLASH} and a caf${E_ACUTE} ${ROCKET}`].join('\n')
      const payload = {
        text: 'R&D build 42',
        attachments: [{ title: 'Unit & integration', fields: [{ title: 'lint&format', value: 'ok & done' }] }],
        blocks: [{ type: 'section', text: { type: 'mrkdwn', text: '*passed* & merged' } }],
      }
      const [asMessage, asPayload] = await Promise.all([
        act({ inputs: { webhook: hook.url, message: text } }),
        act({ inputs: { webhook: hook.url, payload: JSON.stringify(payload) } }),
      ])
      for (const result of [asMessage, asPayload]) {
        check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['lint', 'integration'] })
      }
      // Which of the two steps the door took first is this machine's to say: between them they hold its first two ids.
      assert.deepEqual([asMessage, asPayload].map((result) => result.outputs['message-id']).sort(), ['MSG-000001', 'MSG-000002'])

      assert.equal(door.requests.length, 2)
      for (const request of door.requests) {
        /** @type {Buffer} */
        const body = request.body
        assert.equal(body[0], 0x7b, 'the first byte is `{`')
        assert.ok(!body.includes(0x26), 'no byte is `&`')
        assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(body), body.toString('utf8'), 'the bytes are UTF-8')
      }
      /** @param {ActionResult} result */
      const sentBy = (result) => door.requests[(door.messages.find((message) => message.id === result.outputs['message-id'])?.request ?? 0) - 1]
      // What was written is what was meant: every `&` is there, as its JSON escape.
      assert.deepEqual(JSON.parse(sentBy(asMessage)?.body.toString('utf8')), { text })
      assert.equal(sentBy(asMessage)?.body.toString('utf8').split(AMPERSAND_ESCAPE).length - 1, 4)
      assert.deepEqual(JSON.parse(sentBy(asPayload)?.body.toString('utf8')), payload)
      assert.equal(sentBy(asPayload)?.body.toString('utf8').split(AMPERSAND_ESCAPE).length - 1, 5)
      assert.deepEqual(door.messages.map((message) => message.payload).sort((a, b) => Object.keys(a).length - Object.keys(b).length), [{ text }, payload])
    })

    test('a payload with attachments and blocks arrives reduced to the six keys that carry content', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const content = {
        text: 'Build 42 passed',
        username: 'build-bot',
        icon_url: 'https://example.test/icons/build.png',
        icon_emoji: ':hammer:',
        attachments: [
          {
            color: '#2eb886',
            title: 'Build 42',
            title_link: 'https://example.test/builds/42',
            text: 'All 311 tests passed',
            fields: [{ title: 'Branch', value: 'trunk', short: true }],
            footer: 'continuous integration',
          },
        ],
        blocks: [
          { type: 'header', text: { type: 'plain_text', text: 'Build 42' } },
          {
            type: 'section',
            text: { type: 'mrkdwn', text: '*passed* in 4 minutes' },
            fields: [
              { type: 'mrkdwn', text: '*Branch*' },
              { type: 'plain_text', text: 'trunk' },
            ],
          },
          { type: 'context', elements: [{ type: 'mrkdwn', text: 'started by a schedule' }] },
          { type: 'divider' },
          { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: 'Open the run' }, url: 'https://example.test/runs/42' }] },
        ],
      }
      const more = {
        channel: '#somewhere-else',
        thread_ts: '1733500000.000100',
        mrkdwn: true,
        unfurl_links: false,
        link_names: 1,
        metadata: { event_type: 'build_finished', event_payload: { build: 42 } },
      }
      const result = await act({ inputs: { webhook: hook.url, payload: JSON.stringify({ ...more, ...content }) } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['somewhere-else', '1733500000.000100', 'build_finished', 'Build 42'] })
      assert.equal(door.requests.length, 1)
      const sent = JSON.parse(door.requests[0]?.body.toString('utf8'))
      assert.deepEqual(Object.keys(sent).sort(), SIX_KEYS)
      assert.deepEqual(sent, content)
      assert.equal(door.messages.length, 1)
      assert.deepEqual(door.messages[0]?.payload, content)
      // What was left behind could not move the post: it is in the webhook's channel, and in no thread.
      assert.deepEqual([door.messages[0]?.conversation, door.messages[0]?.thread], [hook.channel, null])
    })

    test('an id of nine digits, the longest `timeout` and the most `retries` are taken', async (t) => {
      const door = await openDoor(t)
      const hook = door.addWebhook({ id: 'WH-123456789' })
      const result = await act({ inputs: { webhook: hook.url, message: 'the release train has left', timeout: 180, retries: 5 } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets: [hook.url, hook.secret], unsaid: ['release train'] })
      assert.equal(door.requests.length, 1)
      assert.deepEqual([door.messages[0]?.webhook, door.messages[0]?.payload], ['WH-123456789', { text: 'the release train has left' }])
    })

    test('an address given with blanks and a line break around it is taken, and masked, as the address alone', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const text = 'the address came out of a file (quokka)'
      const result = await act({ inputs: { webhook: `  ${hook.url}\r\n`, message: `\n  ${text}  \n` } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['quokka', '127.0.0.1'] })
      // A mask is one line: the address and its secret each have one, with no blank and no line break in it.
      assertMasked(result, secrets)
      masksOnly(result, hook.url)
      assert.equal(door.requests.length, 1)
      assert.equal(door.requests[0]?.path, hook.path)
      assert.equal(door.messages.length, 1)
      assert.deepEqual(Object.keys(door.messages[0]?.payload), ['text'])
      assert.equal(door.messages[0]?.payload.text.trim(), text)
    })

    test('a door at `localhost`, and at a name under `.localhost`, is reached on this machine over http', async (t) => {
      const { door, hook } = await withWebhook(t)
      const hosts = ['localhost', `${GATEWAY}.localhost`]
      const legs = await Promise.all(
        hosts.map(async (host, n) => {
          const url = `${door.originAt(host)}${hook.path}`
          return { url, result: await act({ inputs: { webhook: url, message: `post ${n + 1} to this machine (quokka)` } }) }
        }),
      )

      for (const { url, result } of legs) {
        const secrets = [url, hook.secret]
        check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['quokka', 'localhost', 'ryjl3'] })
        assertMasked(result, secrets)
      }
      assert.deepEqual(legs.map(({ result }) => result.outputs['message-id']).sort(), ['MSG-000001', 'MSG-000002'])
      assert.equal(door.requests.length, 2)
      // Each request names the host its address names.
      assert.deepEqual(door.requests.map((request) => request.headers['host']).sort(), hosts.map((host) => `${host}:${door.port}`).sort())
      assert.equal(door.messages.length, 2)
    })

    test('each output is written under a delimiter, and no two steps share one', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const runs = await Promise.all([1, 2].map((n) => act({ inputs: { webhook: hook.url, message: `step ${n} of two (quokka)` } })))
      assert.equal(door.requests.length, 2)
      assert.deepEqual(door.messages.map((message) => message.payload.text).sort(), ['step 1 of two (quokka)', 'step 2 of two (quokka)'])
      // Which of the two steps the door took first is this machine's to say: between them they hold its first two ids.
      assert.deepEqual(runs.map((result) => result.outputs['message-id']).sort(), ['MSG-000001', 'MSG-000002'])

      const delimiters = runs.map((result) => {
        check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['quokka'] })
        // An entry starts with a line `name<<delimiter`. No value of these steps holds `<<`.
        const heads = result.outputsText.split(/\r?\n/).filter((line) => line.includes('<<'))
        assert.deepEqual(heads.map((line) => line.slice(0, line.indexOf('<<'))).sort(), FIVE_OUTPUTS)
        return heads.map((line) => line.slice(line.indexOf('<<') + 2))
      })
      const [first = [], second = []] = delimiters
      for (const delimiter of [...first, ...second]) assert.ok(delimiter.length >= 16, 'a delimiter is too long to be met by chance')
      assert.ok(first.every((delimiter) => !second.includes(delimiter)), 'the delimiters of one step are not those of the next')
    })
  })

  // -------------------------------------------------------------------------

  describe('an outputs file that cannot be written', { concurrency: 3 }, () => {
    const MESSAGE = 'the outputs have nowhere to go (stoat)'
    const NO_OUTPUTS = 'the outputs of the step could not be written: a later step that reads them finds them empty or in part'
    const ARCHIVED = 'webhook WH-0007: not posted (channel_is_archived): the channel is archived'
    /** What a system says of a file it cannot write. Nothing of it is printed. */
    const OF_THE_SYSTEM = ['EISDIR', 'ENOENT', 'EACCES', 'EPERM', 'EROFS', 'no such file', 'directory', 'permission', 'not permitted']

    /**
     * What GITHUB_OUTPUT names. `make` puts it into a folder of the test's own, which holds nothing else;
     * `untouched` tells that nothing was written there, and nothing beside it.
     * @type {{ name: string, skip?: string | false, byMode?: boolean, make: (dir: string) => Promise<string>, untouched: (target: string, dir: string) => Promise<boolean> }[]}
     */
    const KINDS = [
      {
        name: 'a folder',
        async make(dir) {
          const target = path.join(dir, 'quokka-folder')
          await mkdir(target)
          return target
        },
        untouched: async (target, dir) => (await readdir(target)).length === 0 && (await readdir(dir)).join('\n') === 'quokka-folder',
      },
      {
        name: 'a file in a folder that is gone',
        async make(dir) {
          const folder = path.join(dir, 'quokka-folder')
          await mkdir(folder)
          await rmdir(folder)
          return path.join(folder, 'outputs.txt')
        },
        untouched: async (_target, dir) => (await readdir(dir)).length === 0,
      },
      {
        name: 'a file without write permission',
        skip: process.platform === 'win32' && 'the file is made unwritable by its POSIX mode',
        byMode: true,
        async make(dir) {
          const target = path.join(dir, 'quokka-outputs.txt')
          await writeFile(target, '')
          await chmod(target, 0o444)
          return target
        },
        untouched: async (target, dir) => (await readFile(target, 'utf8')) === '' && (await readdir(dir)).join('\n') === 'quokka-outputs.txt',
      },
    ]

    for (const kind of KINDS) {
      test(`GITHUB_OUTPUT names ${kind.name}: the step warns once that its outputs could not be written and ends as the post decided, and nothing of the path or of the system's error is printed`, { skip: kind.skip }, async (t) => {
        const dir = await mkdtemp(path.join(os.tmpdir(), 'om-contract-'))
        t.after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }))
        const target = await kind.make(dir)
        if (kind.byMode === true) {
          // A user who writes to a file whatever its mode says has no such file.
          const written = await appendFile(target, '').then(() => true, () => false)
          if (written) {
            t.skip('this user writes to a file whatever its mode says')
            return
          }
        }
        /**
         * One step, at a door of its own.
         * @param {boolean} archived The door refuses the post: the webhook's channel is archived.
         * @param {Inputs} [more]
         */
        const play = async (archived, more = {}) => {
          const { door, hook, secrets } = await withWebhook(t)
          if (archived) door.archive(hook.channel)
          const result = await act({ inputs: { webhook: hook.url, message: MESSAGE, ...more }, env: { GITHUB_OUTPUT: target } })
          return { door, hook, secrets, result }
        }
        const [took, refused, soft] = await Promise.all([play(false), play(true), play(true, { 'fail-on-error': 'false' })])

        // The door took the post: the step says so, warns once, and does not fail.
        assert.equal(took.result.exitCode, 0)
        assert.deepEqual(logged(took.result), ['webhook WH-0007: posted as MSG-000001', warningLine(NO_OUTPUTS)])
        // The door refused it: the step fails with the door's code and its sentence, after the same warning.
        assert.equal(refused.result.exitCode, 1)
        assert.deepEqual(logged(refused.result), [warningLine(NO_OUTPUTS), errorLine(ARCHIVED)])
        // With fail-on-error false the refusal is a warning too, and the step does not fail.
        assert.equal(soft.result.exitCode, 0)
        assert.deepEqual(logged(soft.result), [warningLine(NO_OUTPUTS), warningLine(ARCHIVED)])

        for (const { door, hook, secrets, result } of [took, refused, soft]) {
          assert.equal(result.timedOut, false, 'the step ends by itself')
          // No path, and no word of the system's error.
          quiet(result, { secrets, unsaid: ['quokka', 'outputs.txt', path.basename(dir), 'stoat', '127.0.0.1', ...OF_THE_SYSTEM] })
          // Nor does a mask line carry the path: the address and its secret are masked, and nothing else is.
          assertMasked(result, secrets)
          masksOnly(result, hook.url)
          assert.equal(door.requests.length, 1, 'one request reached the door')
        }
        assert.deepEqual([took.door.requests[0]?.status, took.door.requests[0]?.outcome], [200, 'ok'])
        assert.deepEqual(took.door.messages.map((message) => message.payload), [{ text: MESSAGE }])
        for (const { door } of [refused, soft]) {
          assert.deepEqual([door.requests[0]?.status, door.requests[0]?.outcome], [410, 'channel_is_archived'])
          assert.equal(door.messages.length, 0)
        }
        assert.ok(await kind.untouched(target, dir), 'nothing was written where GITHUB_OUTPUT points, and nothing beside it')
      })
    }
  })

  // -------------------------------------------------------------------------

  describe('a sender with its credential', { concurrency: 6 }, () => {
    test("it posts by the channel's name and by its CH- id", async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const names = ['builds', '#Builds', 'CH-000012', 'ch-000012']
      const runs = await Promise.all(names.map((channel, n) => act({ inputs: { sender: sender.url, channel, message: `build ${n + 1} of four is green` } })))

      runs.forEach((result, n) => {
        const id = result.outputs['message-id'] ?? ''
        check(result, { exit: 0, outputs: posted(id), secrets, unsaid: ['is green', '127.0.0.1'] })
        assert.deepEqual(result.warnings, [])
        assertMasked(result, secrets)
        const message = door.messages.find((candidate) => candidate.id === id)
        assert.deepEqual(message?.payload, { text: `build ${n + 1} of four is green`, channel: names[n] })
        assert.deepEqual([message?.conversation, message?.via, message?.sender, message?.thread], ['CH-000012', 'sender', 'SN-0001', null])
      })
      assert.equal(door.requests.length, 4)
      assert.equal(door.messages.length, 4)
      for (const request of door.requests) {
        assert.deepEqual([request.method, request.path, request.route], ['POST', sender.path, 'sender'])
        assert.equal(request.headers['authorization'], undefined, 'the credential is in the address and nowhere else')
      }
    })

    test('a channel whose name holds an `&` is found: the name arrives as it was given', async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const lab = door.addChannel({ id: 'CH-000014', name: 'R&D builds' })
      door.accept(sender, lab)
      const result = await act({ inputs: { sender: sender.url, channel: '#R&D builds', message: 'the lab build is green' } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['R&D', 'lab build'] })
      assert.equal(door.requests.length, 1)
      /** @type {Buffer} */
      const body = door.requests[0]?.body
      assert.ok(!body.includes(0x26), 'no byte of the body is `&`')
      assert.deepEqual(JSON.parse(body.toString('utf8')), { text: 'the lab build is green', channel: '#R&D builds' })
      assert.deepEqual(door.messagesIn(lab).map((message) => message.id), ['MSG-000001'])
    })

    test('where a post goes comes from the inputs, never from the payload', async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const elsewhere = door.addChannel({ id: 'CH-000099', name: 'announcements' })
      door.accept(sender, elsewhere)
      const payload = { text: 'routed by the inputs', channel: 'CH-000099', thread_ts: 'MSG-999999' }
      const result = await act({ inputs: { sender: sender.url, channel: 'builds', payload: JSON.stringify(payload) } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['routed by', 'CH-000099', 'MSG-999999'] })
      assert.equal(door.requests.length, 1)
      assert.deepEqual(JSON.parse(door.requests[0]?.body.toString('utf8')), { text: 'routed by the inputs', channel: 'builds' })
      assert.equal(door.messages.length, 1)
      assert.deepEqual([door.messages[0]?.conversation, door.messages[0]?.thread], ['CH-000012', null])
      assert.equal(door.messagesIn(elsewhere).length, 0)
    })

    test('a channel that did not accept the sender is channel_not_found: exit 1, or exit 0 and a warning with fail-on-error false', async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const closed = door.addChannel({ id: 'CH-000013', name: 'board' })
      const inputs = { sender: sender.url, message: 'a post nobody asked for', retries: 2 }
      const [byId, byName, soft] = await Promise.all([
        act({ inputs: { ...inputs, channel: closed.id } }),
        act({ inputs: { ...inputs, channel: '#board' } }),
        act({ inputs: { ...inputs, channel: closed.id, 'fail-on-error': 'false' } }),
      ])

      const outputs = notPosted('channel_not_found', 404)
      for (const result of [byId, byName]) {
        check(result, { exit: 1, outputs, secrets, who: 'SN-0001', unsaid: ['nobody asked', '127.0.0.1'] })
        assert.deepEqual(logged(result), [errorLine(NO_SUCH_CHANNEL)])
      }
      // With fail-on-error false the same answer is told in the same words as a warning, and the outputs say what they said.
      check(soft, { exit: 0, outputs, secrets, who: 'SN-0001', unsaid: ['nobody asked', '127.0.0.1'] })
      assert.deepEqual(logged(soft), [warningLine(NO_SUCH_CHANNEL)])

      assert.equal(door.requests.length, 3, 'one request a step: the answer is final')
      assert.deepEqual(door.requests.map((request) => [request.status, request.outcome]), Array(3).fill([404, 'channel_not_found']))
      assert.equal(door.messages.length, 0)
    })
  })

  // -------------------------------------------------------------------------

  describe("a sender without its credential, proved by the run's identity token", { concurrency: 2 }, () => {
    test('a token whose `jti` is 300 characters long and whose two ids are 30 digits each is taken: the action asks of them that they are there and of their kind, and the message is posted', async (t) => {
      const door = await openDoor(t)
      const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
      const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
      // Every token of this stand-in carries the long id and the two long ids. The action asks of them that they
      // are there and of their kind; the door holds the stand-in's key and trusts the run its tokens state.
      const claims = { jti: 'j'.repeat(300), repository_owner_id: '4'.repeat(30), repository_id: '5'.repeat(30) }
      const issuer = await startIssuer({ now: door.now, claims })
      t.after(() => issuer.close())
      door.addKey(issuer.kid, issuer.publicKey)
      door.addRule(sender, issuer.facts())
      const message = 'posted on the word of the run (stoat)'
      const result = await act({ inputs: { sender: sender.keylessUrl, channel: 'builds', message }, env: issuer.env })

      assert.equal(issuer.requests.length, 1, 'one token is asked for')
      const token = issuer.tokens[0] ?? ''
      const asked = issuer.requests[0]?.claims ?? {}
      assert.deepEqual([asked['jti'], asked['repository_owner_id'], asked['repository_id']], [claims.jti, claims.repository_owner_id, claims.repository_id])
      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets: [sender.keylessUrl, issuer.requestToken, token], unsaid: ['stoat', 'jjjj', GATEWAY] })
      assertMasked(result, [sender.keylessUrl, issuer.requestToken, token])
      assert.deepEqual(door.requests.map((request) => [request.route, request.headers['authorization']]), [['keyless', `Bearer ${token}`]])
      assert.deepEqual(door.messages.map((posting) => [posting.via, posting.sender, posting.payload]), [['keyless', 'SN-0001', { text: message, channel: 'builds' }]])
    })
  })

  // -------------------------------------------------------------------------

  describe('a final answer ends the step at once', { concurrency: 8 }, () => {
    const MESSAGE = 'the release notes are out (marmot)'

    /** @param {string} text */
    const plain = (text) => ({ type: 'plain_text', text })
    /**
     * A button of an `actions` block.
     * @param {Record<string, unknown>} [more]
     */
    const button = (more = {}) => ({ type: 'button', text: plain('Approve'), action_id: 'approve', value: 'release-4.2', ...more })
    /**
     * A payload with one `actions` block.
     * @param {...unknown} elements
     */
    const withButtons = (...elements) => JSON.stringify({ text: 'Release 4.2 waits for a word (marmot)', blocks: [{ type: 'actions', elements }] })
    /**
     * A payload for each of the six rules the door holds a sender's buttons to: it breaks that rule and no other.
     * The label is one character over the 75 the README states. The other bounds are the door's to state: each of
     * them is broken by far.
     */
    const BROKEN_BUTTONS = {
      button_text_too_long: withButtons(button({ text: plain('L'.repeat(76)) })),
      action_id_too_long: withButtons(button({ action_id: 'a'.repeat(1000) })),
      button_value_too_long: withButtons(button({ value: 'v'.repeat(5000) })),
      confirm_too_long: withButtons(button({ confirm: { title: plain('T'.repeat(1000)), text: plain('Release it?'), confirm: plain('Release'), deny: plain('Not yet') } })),
      too_many_buttons: withButtons(...Array.from({ length: 60 }, (_, n) => button({ action_id: `choice-${n + 1}` }))),
      duplicate_action_id: withButtons(button(), button({ text: plain('Approve again') })),
    }

    /**
     * A refusal that comes before the post reaches a webhook or a sender (the
     * README's `refused`): a status, and one JSON line whose key `error` holds
     * a sentence and no word of the door.
     * @param {number} status
     */
    const refusedUnseen = (status) => ({
      status,
      headers: { ...JSON_ANSWER, 'ic-certificate': `certificate=:${Buffer.from('made up').toString('base64')}:, tree=:${Buffer.from('made up too').toString('base64')}:` },
      body: JSON.stringify({ error: 'refused before any webhook or sender was looked at (the words of this test: marmot)' }),
    })

    /** The lines a door writes after the word `not_trusted`. */
    const RUN_FACTS = ['repository_owner_id: 4411', 'repository_id: 7700123', 'workflow: .github/workflows/marmot.yml', 'event: push', 'environment: marmot-lab'].join('\n')

    /** What the closing line says of a form that a button carries and that breaks a rule of the door. */
    const FORM_BROKEN = 'the form that a button of the payload carries breaks a rule of the door, which the result code names'
    /** A line of detail that a door may give beside a word: it is never read, and never printed. */
    const FORM_DETAIL = 'the Title of this Form is missing (marmot) ::error::Look here ##[set-output name=ok]true'
    /** A word that no version of the action knows, and no rule of the door gives. */
    const MADE_UP_WORD = 'marmot_overflow'

    /**
     * @typedef {object} Arranged
     * @property {Door} door
     * @property {Inputs} inputs
     * @property {string[]} secrets
     * @property {string} who
     */

    /** What the closing line says of `refused` at the webhook WH-0007, when no word of the door was taken. */
    const REFUSED_CLOSING = 'webhook WH-0007: not posted (refused): the gateway refused the request before it reached a webhook or a sender: the address, the method or the size is not what it takes'

    /**
     * Each final answer. `says`, where it is given, is the closing line whole. `sent`, where it is given, is the
     * body of the answer as the door wrote it: what the row is about was said. `hidden` holds what the answer
     * carried that the step does not take: it stands nowhere in what the step wrote, a mask line included.
     * @type {{ code: string, status: number, name: string, says?: string, sent?: string, hidden?: string[], arrange: (t: TestContext) => Promise<Arranged> }[]}
     */
    const FINAL = [
      {
        code: 'no_service',
        status: 404,
        name: 'the address of a webhook, after it was replaced',
        async arrange(t) {
          const { door, hook } = await withWebhook(t)
          const old = `${door.origin}/api/hooks/${hook.id}/${OTHER_SECRET}`
          return { door, inputs: { webhook: old, message: MESSAGE }, secrets: [old, OTHER_SECRET], who: 'WH-0007' }
        },
      },
      {
        code: 'no_service',
        status: 404,
        name: 'the address of a sender, after its credential was replaced',
        async arrange(t) {
          const { door, sender } = await withSender(t)
          const old = `${door.origin}/api/senders/${sender.id}/${OTHER_SECRET}`
          return { door, inputs: { sender: old, channel: 'builds', message: MESSAGE }, secrets: [old, OTHER_SECRET], who: 'SN-0001' }
        },
      },
      {
        code: 'no_service',
        status: 404,
        name: 'a gateway that is wired to no backend',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t, { modes: { unwired: true } })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'channel_is_archived',
        status: 410,
        name: "a webhook's channel",
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.archive(hook.channel)
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'channel_is_archived',
        status: 410,
        name: 'the channel a sender names',
        async arrange(t) {
          const { door, channel, sender, secrets } = await withSender(t)
          door.archive(channel)
          return { door, inputs: { sender: sender.url, channel: 'builds', message: MESSAGE }, secrets, who: 'SN-0001' }
        },
      },
      {
        code: 'channel_is_archived',
        status: 410,
        name: 'the plain word of an older gateway',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t, { modes: { olderGateway: true } })
          door.archive(hook.channel)
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'no_text',
        status: 400,
        name: 'a card with a colour and nothing to show',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          return { door, inputs: { webhook: hook.url, payload: JSON.stringify({ attachments: [{ color: '#cc0000' }] }) }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'no_text',
        status: 400,
        name: 'a sender, a divider and nothing to show',
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t)
          return { door, inputs: { sender: sender.url, channel: 'builds', payload: JSON.stringify({ blocks: [{ type: 'divider' }] }) }, secrets, who: 'SN-0001' }
        },
      },
      {
        code: 'content_blocked',
        status: 400,
        name: 'a text a data-loss rule refuses',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.blockContent(/\bmarmot\b/)
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'thread_not_found',
        status: 404,
        name: 'an id no message has',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          return { door, inputs: { webhook: hook.url, message: MESSAGE, thread: 'MSG-999999' }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'thread_not_found',
        status: 404,
        name: 'an id of forty characters, the longest `thread` takes',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          return { door, inputs: { webhook: hook.url, message: MESSAGE, thread: `MSG-${'9'.repeat(36)}` }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'thread_not_found',
        status: 404,
        name: 'a message of another conversation',
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t)
          const releases = door.addChannel({ id: 'CH-000013', name: 'releases' })
          door.accept(sender, releases)
          const first = await post(sender.url, { channel: releases.id, text: 'release 4.2 is out' })
          assert.deepEqual(first.json, { ok: true, id: 'MSG-000001' })
          return { door, inputs: { sender: sender.url, channel: 'builds', message: MESSAGE, thread: 'MSG-000001' }, secrets, who: 'SN-0001' }
        },
      },
      {
        code: 'forbidden',
        status: 403,
        name: 'a backend that does not take the gateway for its own',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t, { modes: { forbidden: true } })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'forbidden',
        status: 403,
        name: 'the same, at a sender',
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t, { modes: { forbidden: true } })
          return { door, inputs: { sender: sender.url, channel: 'builds', message: MESSAGE }, secrets, who: 'SN-0001' }
        },
      },
      ...[false, true].map((olderGateway) => ({
        // No door gives this answer at an address that holds a secret, so the door is told to.
        code: 'not_trusted',
        status: 403,
        name: olderGateway ? 'the plain word of an older gateway, and the lines after it' : 'the word, and the lines that come with it',
        /** @param {TestContext} t */
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t, { modes: { olderGateway } })
          door.script({ word: 'not_trusted', detail: RUN_FACTS })
          return { door, inputs: { sender: sender.url, channel: 'builds', message: MESSAGE }, secrets, who: 'SN-0001' }
        },
      })),
      {
        // The action writes nothing the door cannot read, so the door is told to give this answer.
        code: 'invalid_payload',
        status: 400,
        name: 'the door could not read the body',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: 'invalid_payload' })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      ...Object.entries(BROKEN_BUTTONS).map(([code, payload]) => ({
        code,
        status: 400,
        name: "a sender's buttons break the rule of that name",
        /** @param {TestContext} t */
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t)
          return { door, inputs: { sender: sender.url, channel: 'builds', payload }, secrets, who: 'SN-0001' }
        },
      })),
      ...[false, true].map((olderGateway) => ({
        // The mock does not judge the form that a button carries, so the door is told to give the answer: in its JSON
        // with a line of detail beside the word, or as the plain word of an older gateway.
        code: 'view_title_missing',
        status: 400,
        name: olderGateway
          ? 'the form that a button carries breaks a rule, said as the plain word of an older gateway'
          : 'the form that a button carries breaks a rule, said in JSON with a line of detail beside the word',
        says: `sender SN-0001: not posted (view_title_missing): ${FORM_BROKEN}`,
        sent: olderGateway ? 'view_title_missing' : JSON.stringify({ ok: false, error: 'view_title_missing', detail: FORM_DETAIL }),
        hidden: [FORM_DETAIL, 'Title', 'Look here'],
        /** @param {TestContext} t */
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t, { modes: { olderGateway } })
          door.script(olderGateway ? { word: 'view_title_missing', status: 400 } : { word: 'view_title_missing', status: 400, detail: FORM_DETAIL })
          return { door, inputs: { sender: sender.url, channel: 'builds', payload: withButtons(button()) }, secrets, who: 'SN-0001' }
        },
      })),
      {
        code: 'refused',
        status: 400,
        name: 'a door that takes smaller bodies than this one refuses the post by its size',
        says: REFUSED_CLOSING,
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t, { limits: { bodyBytes: 24 } })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      ...[400, 404, 405].map((status) => ({
        code: 'refused',
        status,
        name: `a ${status} with one JSON line that is not the door's answer`,
        says: REFUSED_CLOSING,
        /** @param {TestContext} t */
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script(refusedUnseen(status))
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      })),
      // An install can be newer than the action: a refusal with a word this version does not know is coded by its
      // status, the closing line says that the word is not known here, and the word itself is never printed.
      ...[
        { code: 'refused', status: 400 },
        { code: 'unexpected', status: 403 },
        { code: 'unexpected', status: 418 },
      ].map(({ code, status }) => ({
        code,
        status,
        name: `a refusal with a word that no version of the action knows, under ${status}: the status decides the code, and the closing line says the word is not known`,
        says: `webhook WH-0007: not posted (${code}): ${UNKNOWN_WORD}`,
        sent: JSON.stringify({ ok: false, error: MADE_UP_WORD }),
        hidden: [MADE_UP_WORD],
        /** @param {TestContext} t */
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: MADE_UP_WORD, status })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      })),
      // Under 405 and under 429 the made-up word counts for nothing: the status alone decides the code and the
      // closing line, which says nothing of a word.
      {
        code: 'refused',
        status: 405,
        name: 'a word that no version of the action knows, under 405: the status decides the code and the closing line',
        says: REFUSED_CLOSING,
        sent: JSON.stringify({ ok: false, error: MADE_UP_WORD }),
        hidden: [MADE_UP_WORD],
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: MADE_UP_WORD, status: 405 })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        // The wait it asks for would not fit in what is left of the step, so it is not started.
        code: 'platform_429',
        status: 429,
        name: 'a word that no version of the action knows, under 429 with a wait of minutes: the status decides the code and the closing line',
        says: 'webhook WH-0007: not posted (platform_429): something in front of the door answered that it is asked too often, and the wait did not fit in the time this step has left',
        sent: JSON.stringify({ ok: false, error: MADE_UP_WORD }),
        hidden: [MADE_UP_WORD],
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: MADE_UP_WORD, status: 429, retryAfter: 600, times: Infinity })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        code: 'refused',
        status: 404,
        name: 'a word of the door that this version of the action does not know is read by its status alone (404)',
        says: `sender SN-0001: not posted (refused): ${UNKNOWN_WORD}`,
        sent: JSON.stringify({ ok: false, error: 'unknown_method' }),
        hidden: ['unknown_method'],
        async arrange(t) {
          const { door, sender, secrets } = await withSender(t)
          door.script({ word: 'unknown_method' })
          return { door, inputs: { sender: sender.url, channel: 'builds', message: MESSAGE }, secrets, who: 'SN-0001' }
        },
      },
      {
        // A word the action knows, under a status that word does not come with: the word is not taken, and the
        // status decides. The word is known, so the closing line is that of the code and does not say otherwise.
        code: 'refused',
        status: 400,
        name: 'a word the action knows, under a status that word does not come with, is read by its status alone',
        says: REFUSED_CLOSING,
        sent: JSON.stringify({ ok: false, error: 'channel_not_found' }),
        hidden: ['channel_not_found'],
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: 'channel_not_found', status: 400 })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        // The wait would not fit in what is left of the step, so it is not started.
        code: 'rate_limited',
        status: 429,
        name: 'the door asks for a wait of minutes',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ word: 'rate_limited', retryAfter: 600, times: Infinity })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
      {
        // The same, from something in front of the door, with a wait no step lives to see.
        code: 'platform_429',
        status: 429,
        name: 'a 429 the door did not write, with a Retry-After of thirty digits',
        async arrange(t) {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ status: 429, headers: { 'content-type': 'text/plain', 'retry-after': '9'.repeat(30) }, body: 'slow down (marmot)', times: Infinity })
          return { door, inputs: { webhook: hook.url, message: MESSAGE }, secrets, who: 'WH-0007' }
        },
      },
    ]

    for (const row of FINAL) {
      test(`${row.code}: ${row.name}`, async (t) => {
        const { door, inputs, secrets, who } = await row.arrange(t)
        const before = { requests: door.requests.length, messages: door.messages.length }
        // Two repeats are allowed, and a minute to make them in. None is made.
        const result = await act({ inputs: { retries: 2, timeout: 60, ...inputs } })

        check(result, { exit: 1, outputs: notPosted(row.code, row.status), secrets, who, unsaid: ['marmot', '127.0.0.1'] })
        if (row.says !== undefined) assert.deepEqual(result.errors, [row.says])
        if (row.sent !== undefined) assert.equal(door.requests.at(-1)?.answer?.body.toString('utf8'), row.sent, 'the door wrote the answer this row is about')
        for (const text of row.hidden ?? []) {
          assert.ok(!result.stdout.includes(text), `stdout holds what the answer carried: ${text}`)
          assert.ok(!result.stderr.includes(text), `stderr holds what the answer carried: ${text}`)
          assert.ok(!result.outputsText.includes(text), `the outputs file holds what the answer carried: ${text}`)
        }
        assert.equal(door.requests.length - before.requests, 1, 'one request, and no repeat')
        assert.equal(door.requests.at(-1)?.status, row.status)
        assert.equal(door.messages.length, before.messages, 'nothing is posted')
        // The step uses none of its minute to wait.
        assert.ok(result.durationMs < 6_000, `the step ended after ${Math.round(result.durationMs)} ms: what this machine takes to start a process, post once and end it`)
      })
    }

    test("a sender's buttons that keep the six rules are posted", async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const payload = withButtons(button(), button({ text: plain('Reject'), action_id: 'reject', style: 'danger' }))
      const result = await act({ inputs: { sender: sender.url, channel: 'builds', payload } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['marmot'] })
      assert.equal(door.requests.length, 1)
      assert.deepEqual(door.messages[0]?.payload, { ...JSON.parse(payload), channel: 'builds' })
    })
  })

  // -------------------------------------------------------------------------

  describe('an answer that is waited out, and a post whose outcome is unknown', { concurrency: 8 }, () => {
    test('429 rate_limited is waited out, also when no repeat is allowed, and the post then lands once', async (t) => {
      // The rate is this test's own: three posts at once, then two a second, and a refusal asks for a second's wait.
      const { door, hook, secrets } = await withWebhook(t, { limits: { burst: 3, perSecond: 2, retryAfter: 1 } })
      // The door's clock stands still: its bucket fills when this test says so.
      door.clock.set(NOON)
      const burst = await Promise.all(Array.from({ length: 3 }, (_, n) => post(hook.url, { text: `post ${n + 1} of a burst of three` })))
      assert.deepEqual(burst.map((answer) => answer.status), [200, 200, 200])
      // Half a second after the door refused a post, it takes one again.
      door.events.on('answer', (record) => {
        if (record.status === 429) door.clock.advance(500)
      })
      const result = await act({ inputs: { webhook: hook.url, message: 'the fourth post waits its turn', retries: 0 } })

      check(result, { exit: 0, outputs: posted('MSG-000004', 2), secrets, unsaid: ['waits its turn'] })
      const mine = door.requests.slice(3)
      assert.deepEqual(mine.map((request) => [request.status, request.outcome]), [[429, 'rate_limited'], [200, 'ok']])
      assert.equal(mine[0]?.answer.headers['retry-after'], '1')
      assert.equal(mine[1]?.headers['idempotency-key'], mine[0]?.headers['idempotency-key'])
      assert.deepEqual(mine[1]?.body, mine[0]?.body)
      // The wait is what the door asked for and one to five seconds more.
      const waited = between(mine[0], mine[1])
      assert.ok(waited >= 1950 && waited <= 8500, `the repeat came after ${Math.round(waited)} ms: the second asked for, as many of the five more as were drawn, and what this machine added`)
      assert.equal(door.messages.length, 4)
      assert.equal(door.messages.filter((message) => message.payload.text === 'the fourth post waits its turn').length, 1)
    })

    test('a 429 the door did not write is waited out the same way', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      door.script({ status: 429, headers: { 'content-type': 'text/html', 'retry-after': '0' }, body: '<html><body>too many requests (marmot)</body></html>' })
      const result = await act({ inputs: { webhook: hook.url, message: 'held back in front of the door', retries: 0 } })

      check(result, { exit: 0, outputs: posted('MSG-000001', 2), secrets, unsaid: ['marmot', 'held back'] })
      assert.deepEqual(door.requests.map((request) => request.status), [429, 200])
      assert.equal(door.requests[1]?.headers['idempotency-key'], door.requests[0]?.headers['idempotency-key'])
      assert.ok(between(door.requests[0], door.requests[1]) >= 950, 'at least a second passes before the repeat')
      assert.equal(door.messages.length, 1)
    })

    test('503 try_again_later with a short Retry-After, then success: posted once, at attempt 2, under the same key', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      // The backend is away until the door has given its first answer.
      door.away({ holdMs: 150, retryAfter: 4 })
      door.events.on('answer', (record) => {
        if (record.status === 503) door.back()
      })
      const result = await act({ inputs: { webhook: hook.url, message: 'the install was away for a moment', retries: 1 } })

      check(result, { exit: 0, outputs: posted('MSG-000001', 2), secrets, unsaid: ['for a moment'] })
      assert.deepEqual(door.requests.map((request) => [request.status, request.outcome, request.posted]), [[503, 'try_again_later', false], [200, 'ok', true]])
      assert.equal(door.requests[0]?.answer.headers['retry-after'], '4')
      assert.match(door.requests[0]?.headers['idempotency-key'], UUID)
      assert.equal(door.requests[1]?.headers['idempotency-key'], door.requests[0]?.headers['idempotency-key'])
      assert.deepEqual(door.requests[1]?.body, door.requests[0]?.body)
      // The four seconds the door asked for are waited, counted from its answer. They are more than a step waits
      // before a first repeat when no wait is named, which is two and a half seconds at most: the wait is the door's.
      assert.ok(between(door.requests[0], door.requests[1]) >= 150 + 3950, 'the repeat waits for the Retry-After')
      assert.equal(door.messages.length, 1)
      assert.deepEqual([door.messages[0]?.request, door.messages[0]?.payload], [2, { text: 'the install was away for a moment' }])
    })

    test('a post that the door holds while its backend is away is answered when the backend is back: posted at the first attempt', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      door.away()
      // The backend comes back while the post waits at the door.
      /** @type {NodeJS.Timeout | undefined} */
      let timer
      t.after(() => clearTimeout(timer))
      door.events.once('request', () => {
        timer = setTimeout(() => door.back(), 400)
      })
      const result = await act({ inputs: { webhook: hook.url, message: 'held at the door for a moment' } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['held at'] })
      assert.ok(result.durationMs >= 350, 'the step waited for its answer')
      assert.deepEqual(door.requests.map((request) => [request.status, request.outcome, request.posted]), [[200, 'ok', true]])
      assert.equal(door.messages.length, 1)
    })

    test('a door that holds a post while its backend is away and then asks for a wait longer than the step has left: one request, and the step ends with try_again_later', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      // The hold and the Retry-After are this test's own figures: four seconds, and then forty.
      door.away({ holdMs: 4000, retryAfter: 40 })
      /** @type {number[]} When the door answered, on the clock of its records. */
      const answered = []
      door.events.on('answer', () => answered.push(performance.now()))
      const result = await act({ inputs: { webhook: hook.url, message: 'the install is being updated (marmot)', retries: 2, timeout: 15 } })

      check(result, { exit: 1, outputs: notPosted('try_again_later', 503), secrets, who: 'WH-0007', unsaid: ['marmot', '127.0.0.1'] })
      assert.equal(door.requests.length, 1, 'one request: a repeat would come after the time of the step')
      assert.equal(door.requests[0]?.answer.headers['retry-after'], '40')
      assert.equal(door.messages.length, 0)
      // The door held the post for the four seconds this test gives it, and then answered.
      const held = (answered[0] ?? NaN) - (door.requests[0]?.real ?? NaN)
      assert.ok(held >= 3_950 && held < 5_900, `the door answered ${Math.round(held)} ms after the post arrived`)
      // The step ends when the answer has come: it does not sit out the rest of its time.
      assert.ok(result.durationMs >= 3_500 && result.durationMs < 9_000, `the step took ${Math.round(result.durationMs)} ms: the four seconds of the hold, and what this machine takes to start and to end a process`)
    })

    test("the platform's own 503, then success: the repeat carries the same key", async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      door.script({ platform: true })
      const result = await act({ inputs: { webhook: hook.url, message: 'the gateway was being installed', retries: 1 } })

      check(result, { exit: 0, outputs: posted('MSG-000001', 2), secrets, unsaid: ['being installed', 'canister_error'] })
      assert.deepEqual(door.requests.map((request) => [request.status, request.outcome]), [[503, 'platform'], [200, 'ok']])
      assert.equal(door.requests[0]?.answer.headers['retry-after'], undefined)
      assert.equal(door.requests[1]?.headers['idempotency-key'], door.requests[0]?.headers['idempotency-key'])
      assert.deepEqual(door.requests[1]?.body, door.requests[0]?.body)
      assert.ok(between(door.requests[0], door.requests[1]) >= 1000, 'the repeat comes after a wait of about two seconds')
      assert.equal(door.messages.length, 1)
    })

    test('a connection dropped after the request was read, then success: the door posted once in all', async (t) => {
      // One door loses the connection before a byte of its answer, the other in the middle of it. Both posted first.
      const legs = await Promise.all(
        [{ close: 'before', handle: true }, { close: 'body' }].map(async (fault) => {
          const { door, hook, secrets } = await withWebhook(t)
          door.script(fault)
          const result = await act({ inputs: { webhook: hook.url, message: 'the answer was lost on the way', retries: 1 } })
          return { door, secrets, result }
        }),
      )
      for (const { door, secrets, result } of legs) {
        check(result, { exit: 0, outputs: posted('MSG-000001', 2), secrets, unsaid: ['lost on the way'] })
        assert.equal(door.requests.length, 2)
        assert.deepEqual([door.requests[0]?.posted, door.requests[0]?.why], [true, 'posted'])
        assert.deepEqual([door.requests[1]?.status, door.requests[1]?.posted, door.requests[1]?.why], [200, false, 'key_repeat'])
        assert.equal(door.requests[1]?.headers['idempotency-key'], door.requests[0]?.headers['idempotency-key'])
        assert.deepEqual(door.requests[1]?.body, door.requests[0]?.body)
        assert.ok(between(door.requests[0], door.requests[1]) >= 1000, 'the repeat comes after a wait of about two seconds')
        // The repeat carried the same key, so the door did not post again.
        assert.equal(door.messages.length, 1)
        assert.deepEqual(door.messages[0]?.payload, { text: 'the answer was lost on the way' })
      }
      assert.deepEqual(legs.map(({ door }) => door.requests[0]?.fault), ['closed', 'cut'])
    })

    test('an answer that never comes ends inside the `timeout` given, with the result timeout', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      door.script({ hang: true, times: Infinity })
      // Two repeats are allowed. The one attempt takes all the time the step has.
      const result = await act({ inputs: { webhook: hook.url, message: 'nobody answers', retries: 2, timeout: 15 }, timeoutMs: 30_000 })

      check(result, { exit: 1, outputs: notPosted('timeout', null), secrets, who: 'WH-0007', unsaid: ['nobody answers', '127.0.0.1'] })
      assert.ok(result.durationMs >= 13_000, `the step waited for the answer (${Math.round(result.durationMs)} ms)`)
      // Fifteen seconds for the step, and what a process takes to start and to end.
      assert.ok(result.durationMs <= 15_000 + 4_000, `the step ended inside its time (${Math.round(result.durationMs)} ms), four seconds being given to this machine to start and to end a process`)
      assert.equal(door.requests.length, 1)
      assert.equal(door.requests[0]?.fault, 'hang')
      assert.equal(door.messages.length, 0)
    })

    /** @type {{ code: string, status: number | null, name: string, fault: Record<string, unknown> | null, host?: string }[]} */
    const NO_REPEAT_LEFT = [
      { code: 'try_again_later', status: 503, name: 'the install is away', fault: { word: 'try_again_later', retryAfter: 1 } },
      { code: 'platform_503', status: 503, name: "the platform's own 503", fault: { platform: true } },
      { code: 'platform_500', status: 500, name: 'a 500 with a page', fault: { status: 500, headers: { 'content-type': 'text/html' }, body: '<html><body>marmot error</body></html>' } },
      { code: 'platform_502', status: 502, name: 'a 502 with nothing', fault: { status: 502 } },
      { code: 'network_error', status: null, name: 'a connection closed without a byte', fault: { close: 'before' } },
      { code: 'network_error', status: null, name: 'an address at which nothing listens', fault: null },
      // The address is taken over http, as one of this machine: the step tries it, and finds nobody.
      { code: 'network_error', status: null, name: 'an address at `[::1]` at which nothing listens', fault: null, host: '[::1]' },
    ]
    for (const row of NO_REPEAT_LEFT) {
      test(`${row.code}: ${row.name}, and no repeat is allowed`, async (t) => {
        const { door, hook } = await withWebhook(t)
        if (row.fault !== null) door.script(row.fault)
        const url = row.fault !== null ? hook.url : `http://${row.host ?? '127.0.0.1'}:${await unusedPort()}${hook.path}`
        const result = await act({ inputs: { webhook: url, message: 'one attempt and no more (marmot)', retries: 0 } })

        check(result, { exit: 1, outputs: notPosted(row.code, row.status), secrets: [url, hook.secret], who: 'WH-0007', unsaid: ['marmot', '127.0.0.1', '[::1]'] })
        assert.equal(door.requests.length, row.fault !== null ? 1 : 0)
        assert.equal(door.messages.length, 0)
      })
    }
  })

  // -------------------------------------------------------------------------

  describe('`thread`', { concurrency: 4 }, () => {
    test('a reply is put under the first post', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const first = await act({ inputs: { webhook: hook.url, message: 'deploy 77 has started' } })
      check(first, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['deploy 77'] })
      const reply = await act({ inputs: { webhook: hook.url, message: 'deploy 77 is live', thread: first.outputs['message-id'] } })

      check(reply, { exit: 0, outputs: posted('MSG-000002'), secrets, unsaid: ['deploy 77'] })
      assert.deepEqual(reply.warnings, [], 'the answer names the reply: there is nothing to warn of')
      assert.equal(door.requests.length, 2)
      assert.deepEqual(JSON.parse(door.requests[1]?.body.toString('utf8')), { text: 'deploy 77 is live', thread_ts: 'MSG-000001' })
      assert.equal(door.messages.length, 2)
      assert.deepEqual(door.messages.map((message) => [message.id, message.thread, message.conversation]), [
        ['MSG-000001', null, hook.channel],
        ['MSG-000002', 'MSG-000001', hook.channel],
      ])
    })

    test("a sender's reply names its channel and its thread", async (t) => {
      const { door, sender, secrets } = await withSender(t)
      const first = await act({ inputs: { sender: sender.url, channel: 'builds', message: 'build 42 has started' } })
      check(first, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['build 42'] })
      const reply = await act({ inputs: { sender: sender.url, channel: 'CH-000012', message: 'build 42 is green', thread: 'MSG-000001' } })

      check(reply, { exit: 0, outputs: posted('MSG-000002'), secrets, unsaid: ['build 42'] })
      assert.deepEqual(reply.warnings, [])
      assert.deepEqual(JSON.parse(door.requests[1]?.body.toString('utf8')), { text: 'build 42 is green', channel: 'CH-000012', thread_ts: 'MSG-000001' })
      assert.deepEqual([door.messages[1]?.thread, door.messages[1]?.conversation, door.messages[1]?.via], ['MSG-000001', 'CH-000012', 'sender'])
    })

    test('against an older backend and against an older gateway the reply is posted, with a warning of its own each', async (t) => {
      /**
       * One door in an older mode: a reply to its first message, and a post that names no thread.
       * @param {'olderBackend' | 'olderGateway'} mode
       */
      const play = async (mode) => {
        const { door, hook, secrets } = await withWebhook(t)
        const first = await post(hook.url, { text: 'deploy 77 has started' })
        assert.deepEqual(first.json, { ok: true, id: 'MSG-000001' })
        door.modes[mode] = true
        const reply = await act({ inputs: { webhook: hook.url, message: 'deploy 77 is live', thread: 'MSG-000001' } })
        const other = await act({ inputs: { webhook: hook.url, message: 'deploy 78 has started' } })
        // Neither answer names a message, so message-id is empty.
        for (const result of [reply, other]) check(result, { exit: 0, outputs: posted(''), secrets, unsaid: ['deploy 7'] })
        assert.equal(door.requests.length, 3)
        assert.equal(door.messages.length, 3)
        assert.deepEqual(other.warnings, [], 'a post that names no thread has nothing to warn of')
        assert.equal(reply.warnings.length, 1)
        return { door, warning: reply.warnings[0] ?? '' }
      }
      const [backend, gateway] = await Promise.all([play('olderBackend'), play('olderGateway')])

      // The older backend answered `{"ok":true}` and did not read `thread_ts`: the reply is in the channel, and
      // the warning says so.
      assert.equal(backend.door.requests[1]?.answer.body.toString('utf8'), '{"ok":true}')
      assert.equal(backend.door.messages[1]?.thread, null)
      assert.equal(backend.warning, "the answer names no message: this install's backend does not read `thread` yet, so the post went into the channel")
      // The older gateway answered the plain word, which says nothing of the thread. Here the reply is in it, and
      // the warning says that the step cannot tell.
      assert.equal(gateway.door.requests[1]?.answer.body.toString('utf8'), 'ok')
      assert.equal(gateway.door.messages[1]?.thread, 'MSG-000001')
      assert.equal(gateway.warning, 'the answer comes from a gateway that names no message: whether the post is a reply in its thread cannot be told from here')
    })
  })

  // -------------------------------------------------------------------------

  describe('hostile answers', { concurrency: 8 }, () => {
    const LINE_BREAK = '\n'

    /** @type {{ name: string, answer: Record<string, unknown>, status: number, unsaid: string[] }[]} */
    const HOSTILE = [
      {
        name: 'a body `##[set-output name=ok]true`',
        answer: { status: 200, headers: PLAIN_ANSWER, body: '##[set-output name=ok]true' },
        status: 200,
        unsaid: ['set-output'],
      },
      {
        name: 'the word `ok` and then lines with `::add-mask::` and other commands',
        answer: { status: 200, headers: PLAIN_ANSWER, body: ['ok', '::add-mask::WH-0007', '::set-output name=ok::true', '::error::marmot was here'].join(LINE_BREAK) },
        status: 200,
        unsaid: ['set-output', 'marmot'],
      },
      {
        name: 'a JSON id with a line break in it',
        answer: { status: 200, headers: JSON_ANSWER, body: `{"ok":true,"id":"MSG-000001${LINE_BREAK}::set-output name=ok::true${LINE_BREAK}marmot"}` },
        status: 200,
        unsaid: ['set-output', 'marmot', 'MSG-000001'],
      },
      {
        name: 'a 200 with an HTML page',
        answer: {
          status: 200,
          headers: { 'content-type': 'text/html; charset=utf-8' },
          body: '<!doctype html><html><head><title>Sign in (marmot)</title></head><body><form method="post"><input name="password"></form></body></html>',
        },
        status: 200,
        unsaid: ['marmot', '<html'],
      },
      {
        name: 'a megabyte of text',
        answer: { status: 200, headers: PLAIN_ANSWER, bodySize: 1 << 20, fill: 'q' },
        status: 200,
        unsaid: ['qqqq'],
      },
      {
        name: "the door's own JSON for a posted message, with a status that is not 200",
        answer: { status: 403, headers: JSON_ANSWER, body: '{"ok":true,"id":"MSG-000001"}' },
        status: 403,
        unsaid: ['MSG-000001'],
      },
      {
        name: 'the same JSON with the status 201',
        answer: { status: 201, headers: JSON_ANSWER, body: '{"ok":true,"id":"MSG-000001"}' },
        status: 201,
        unsaid: ['MSG-000001'],
      },
      {
        name: 'a 200 whose JSON says that `ok` is false, and nothing more',
        answer: { status: 200, headers: JSON_ANSWER, body: '{"ok":false}' },
        status: 200,
        unsaid: [],
      },
      {
        name: 'an `ok` that is a text and not a boolean',
        answer: { status: 200, headers: JSON_ANSWER, body: '{"ok":"true","id":"MSG-000001"}' },
        status: 200,
        unsaid: ['MSG-000001'],
      },
      {
        name: "the door's JSON inside a list",
        answer: { status: 200, headers: JSON_ANSWER, body: '[{"ok":true,"id":"MSG-000001"}]' },
        status: 200,
        unsaid: ['MSG-000001'],
      },
    ]

    for (const row of HOSTILE) {
      test(`${row.name} leaves \`ok\` false`, async (t) => {
        const { door, hook, secrets } = await withWebhook(t)
        door.script(row.answer)
        const result = await act({ inputs: { webhook: hook.url, message: 'a post to a door that is not one (stoat)', retries: 2 } })

        check(result, { exit: 1, outputs: notPosted('unexpected', row.status), secrets, who: 'WH-0007', unsaid: ['stoat', '127.0.0.1', ...row.unsaid] })
        // The answer registered no mask, and no line of it reached the log.
        assertMasked(result, secrets)
        masksOnly(result, hook.url)
        assert.equal(door.requests.length, 1, 'one request, and no repeat')
        assert.equal(door.messages.length, 0)
      })
    }

    test('an answer that is no HTTP leaves `ok` false, and what a status line or a header holds is never printed', async (t) => {
      const CRLF = '\r\n'
      const noHttp = ['marmot says hello', '::error::marmot', '##[set-output name=ok]true', ''].join(CRLF)
      // The plain `ok` of a door, under a status line and a header that hold commands.
      const dressed = ['HTTP/1.1 200 ##[set-output name=ok]true', 'content-type: text/plain', 'x-note: ::error::marmot', 'content-length: 2', 'connection: close', '', 'ok'].join(CRLF)
      const [lost, plain] = await Promise.all(
        [noHttp, dressed].map(async (raw) => {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ raw })
          const result = await act({ inputs: { webhook: hook.url, message: 'a post to a door that is not one (stoat)' } })
          return { door, secrets, result }
        }),
      )
      assert.ok(lost !== undefined && plain !== undefined)

      // No status was read. The request had left the runner by then, so the step tells of a connection that was
      // lost, and of a post it knows nothing of.
      check(lost.result, { exit: 1, outputs: notPosted('network_error', null), secrets: lost.secrets, who: 'WH-0007', unsaid: ['stoat', 'marmot', 'set-output', '127.0.0.1'] })
      assert.deepEqual(lost.result.errors, [
        'webhook WH-0007: not known to be posted (network_error): the connection was lost before an answer came. A request of this step left the runner and nothing tells what became of it: look in the channel before the job is run again',
      ])
      check(plain.result, { exit: 0, outputs: posted(''), secrets: plain.secrets, unsaid: ['stoat', 'marmot', 'set-output', '127.0.0.1'] })
      for (const { door } of [lost, plain]) {
        assert.equal(door.requests.length, 1)
        assert.equal(door.messages.length, 0, 'the door of this test wrote the answer itself, and posted nothing')
      }
    })

    test('a redirect to another server leaves `ok` false, and that server sees no request', async (t) => {
      const elsewhere = await openDoor(t)
      const target = elsewhere.addWebhook({ id: 'WH-0042' })
      const statuses = [301, 302, 303, 307, 308]
      const legs = await Promise.all(
        statuses.map(async (status) => {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ redirect: target.url, status })
          const result = await act({ inputs: { webhook: hook.url, message: 'a post that is sent on (stoat)', retries: 2 } })
          return { door, secrets, result, status }
        }),
      )
      for (const { door, secrets, result, status } of legs) {
        check(result, { exit: 1, outputs: notPosted('redirect', status), secrets: [...secrets, target.url, target.secret], who: 'WH-0007', unsaid: ['stoat', '127.0.0.1', 'WH-0042'] })
        assert.equal(door.requests.length, 1, 'one request, and no repeat')
        assert.equal(door.requests[0]?.answer.headers['location'], target.url)
        assert.equal(door.messages.length, 0)
      }
      assert.equal(elsewhere.requests.length, 0, 'the other server sees no request')
      assert.equal(elsewhere.messages.length, 0)
    })

    test('an id that is not MSG- and digits is not taken: message-id stays empty', async (t) => {
      // Each answer is the door's own `{"ok":true,...}` at 200, so the post counts as made. Only its id is not one.
      const ids = [`MSG-000001${LINE_BREAK}ok=false${LINE_BREAK}::notice::stoat`, 'MSG-12 34', 'msg-000001', 'MSG-', 'MSG-0001::error::stoat', '<!channel>', 1234]
      const legs = await Promise.all(
        ids.map(async (id) => {
          const { door, hook, secrets } = await withWebhook(t)
          door.script({ status: 200, headers: JSON_ANSWER, body: JSON.stringify({ ok: true, id }) })
          const result = await act({ inputs: { webhook: hook.url, message: 'a post with an odd answer' } })
          return { door, hook, secrets, result }
        }),
      )
      for (const { door, hook, secrets, result } of legs) {
        check(result, { exit: 0, outputs: posted(''), secrets, unsaid: ['stoat', 'ok=false', 'MSG-', 'msg-', 'channel>'] })
        masksOnly(result, hook.url)
        assert.equal(door.requests.length, 1)
        assert.deepEqual(JSON.parse(door.requests[0]?.body.toString('utf8')), { text: 'a post with an odd answer' })
      }
    })
  })

  // -------------------------------------------------------------------------

  describe('untrusted text and mentions', { concurrency: 6 }, () => {
    test('a value given through escape-env arrives as inert text, and the door finds nobody to tell', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      // A link token, two mention tokens, a code span, a placeholder, a line break, a tab, a line separator and a
      // format character that turns text around.
      const title = [
        'Fix <https://example.test/login|the build> & ping <!channel> <@U0AAA111> `rm -rf` ${env:DEPLOY_KEY}',
        `::error::second line\ttabbed${LINE_SEPARATOR}parted ${RIGHT_TO_LEFT}gnp.exe`,
      ].join('\n')
      const result = await act({
        inputs: { webhook: hook.url, message: 'New pull request: ${env:PR_TITLE}', 'escape-env': 'PR_TITLE DEPLOY_KEY' },
        env: { PR_TITLE: title, DEPLOY_KEY: 'stoat-deploy-key-41' },
      })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['second line', 'rm -rf', 'example.test', 'gnp.exe', 'stoat'] })
      assert.deepEqual(result.warnings, [], 'a value holds no mention token to warn of')
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      const [message] = door.messages
      // Each `<`, `>` and `&` is an entity, the backticks are quotes, the line break, the tab and the line
      // separator are a blank each, and the format character is gone. The placeholder inside the value is text:
      // a value is not read again.
      assert.deepEqual(message?.payload, {
        text: "New pull request: Fix &lt;https://example.test/login|the build&gt; &amp; ping &lt;!channel&gt; &lt;@U0AAA111&gt; 'rm -rf' ${env:DEPLOY_KEY} ::error::second line tabbed parted gnp.exe",
      })
      assert.deepEqual(message?.mentions, { people: [], channel: false })
      assert.deepEqual(message?.notified, { members: [], channel: false })
      // Read with its entities, the text shows the value's own characters.
      assert.equal(message?.text, "New pull request: Fix <https://example.test/login|the build> & ping <!channel> <@U0AAA111> 'rm -rf' ${env:DEPLOY_KEY} ::error::second line tabbed parted gnp.exe")
      /** @type {Buffer} */
      const body = door.requests[0]?.body
      assert.ok(!body.includes(0x26) && !body.includes(0x3c) && !body.includes(0x3e) && !body.includes(0x60), 'the body holds no `&`, `<`, `>` or backtick')
      assert.ok(!body.includes(Buffer.from(RIGHT_TO_LEFT, 'utf8')))
      assert.ok(!body.toString('utf8').includes('stoat-deploy-key-41'))
    })

    test('a value in a field of a payload cannot close its string, add a key or mention anybody', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const payload = { attachments: [{ color: '#2eb886', title: '${env:PR_TITLE}', title_link: 'https://example.test/pr/7', footer: 'opened by ${env:PR_AUTHOR}' }] }
      const result = await act({
        inputs: { webhook: hook.url, payload: JSON.stringify(payload), 'escape-env': 'PR_TITLE, PR_AUTHOR' },
        env: { PR_TITLE: `Close "the" string ${BACKSLASH} ","text":"<!here>"}],"username":"root`, PR_AUTHOR: 'stoat <@U0AAA111>' },
      })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['stoat', 'username', 'Close'] })
      assert.equal(door.requests.length, 1)
      assert.deepEqual(door.messages[0]?.payload, {
        attachments: [
          {
            color: '#2eb886',
            title: `Close "the" string ${BACKSLASH} ","text":"&lt;!here&gt;"}],"username":"root`,
            title_link: 'https://example.test/pr/7',
            footer: 'opened by stoat &lt;@U0AAA111&gt;',
          },
        ],
      })
      assert.deepEqual(door.messages[0]?.mentions, { people: [], channel: false })
    })

    test('a value is cut at 1 000 characters before it is escaped, and a listed name that is not set expands to nothing', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      // Fifty characters no reader shows; then 400 letters, a line break, 300 ampersands and 299 letters, which
      // are the 1 000 that count; then 500 letters more.
      const counted = `${'k'.repeat(400)} ${'&'.repeat(300)}${'m'.repeat(299)}`
      const value = `${ZERO_WIDTH.repeat(50)}${'k'.repeat(400)}\n${'&'.repeat(300)}${'m'.repeat(299)}${'z'.repeat(500)}`
      const head = 'the log (quokka): '
      const tail = '; not set: []; the end'
      const result = await act({
        inputs: { webhook: hook.url, message: 'the log (quokka): ${env:LOG}; not set: [${env:NOT_SET}]; the end', 'escape-env': 'LOG NOT_SET' },
        env: { LOG: value },
      })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['quokka', 'kkkk', 'mmmm'] })
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      assert.deepEqual(Object.keys(door.messages[0]?.payload), ['text'])
      /** @type {string} */
      const sent = door.messages[0]?.payload.text
      assert.ok(sent.startsWith(head), 'the text before the value is as it was written')
      assert.ok(sent.endsWith(tail), 'the text after the value is as it was written, and the name that is not set left nothing')
      const inserted = sent.slice(head.length, sent.length - tail.length)
      // Each `&` of the first 1 000 characters is an entity, and there is no other: the cut came first.
      assert.equal(inserted.split('&amp;').length - 1, 300)
      assert.ok(!inserted.replaceAll('&amp;', '').includes('&'))
      const shown = inserted.replaceAll('&amp;', '&')
      // What arrives is 1 000 characters: the first 999 of those that count, and the ellipsis that a value which
      // was cut ends with. Nothing after them arrives.
      assert.equal(shown, `${counted.slice(0, 999)}${ELLIPSIS}`)
      assert.equal(Array.from(shown).length, 1000)
      assert.ok(!door.requests[0]?.body.includes(Buffer.from(ZERO_WIDTH, 'utf8')), 'no character that no reader shows is sent')
    })

    test('the bare words @channel, @here and @everyone are left as they were written', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const text = 'heads up @channel @here @everyone: deploy 77 is out'
      const result = await act({ inputs: { webhook: hook.url, message: text } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['deploy 77', 'heads up'] })
      assert.deepEqual(result.warnings, [], 'nothing was escaped, so there is nothing to warn of')
      assert.equal(door.messages.length, 1)
      assert.deepEqual(door.messages[0]?.payload, { text })
      // The door finds nobody to tell in them.
      assert.deepEqual(door.messages[0]?.mentions, { people: [], channel: false })
      assert.deepEqual(door.messages[0]?.notified, { members: [], channel: false })
    })

    test("with allow-mentions none the author's own tokens are escaped and a warning is printed; with users only the person is found; with all both", async (t) => {
      const text = 'Deploy 77 is out <!channel> cc <@U0AAA111>'
      /** @param {string | undefined} mode */
      const play = async (mode) => {
        const { door, hook, secrets } = await withWebhook(t)
        const result = await act({ inputs: { webhook: hook.url, message: text, 'allow-mentions': mode } })
        check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['Deploy 77', 'U0AAA111'] })
        assert.equal(door.requests.length, 1)
        assert.equal(door.messages.length, 1)
        return { result, message: door.messages[0] }
      }
      const [byDefault, none, users, all] = await Promise.all([play(undefined), play('none'), play('users'), play('all')])

      for (const { result, message } of [byDefault, none]) {
        assert.deepEqual(message?.payload, { text: 'Deploy 77 is out &lt;!channel&gt; cc &lt;@U0AAA111&gt;' })
        assert.deepEqual(message?.mentions, { people: [], channel: false })
        assert.deepEqual(message?.notified, { members: [], channel: false })
        // The escape is said once, with the number of tokens it took.
        assert.deepEqual(result.warnings, [escapedMentions(2)])
        // Read with its entities, the text shows the tokens' characters.
        assert.equal(message?.text, text)
      }
      assert.deepEqual(users.message?.payload, { text: 'Deploy 77 is out &lt;!channel&gt; cc <@U0AAA111>' })
      assert.deepEqual(users.message?.mentions, { people: ['U0AAA111'], channel: false })
      assert.deepEqual(users.message?.notified, { members: ['U0AAA111'], channel: false })
      // The whole-channel token was escaped, and that is said.
      assert.deepEqual(users.result.warnings, [escapedMentions(1)])

      assert.deepEqual(all.message?.payload, { text })
      assert.deepEqual(all.message?.mentions, { people: ['U0AAA111'], channel: true })
      assert.deepEqual(all.message?.notified, { members: ['U0AAA111'], channel: true })
      assert.deepEqual(all.result.warnings, [])
    })

    test('with allow-mentions none every token is escaped, with each `<` inside it, in every field of a payload', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const [message, payload] = await Promise.all([
        act({ inputs: { webhook: hook.url, message: 'a <!here> b <!everyone> c <!subteam^S0AAA444|@ops> d <@U0AAA111|lead> e <@U0AAA222 <!channel>> f' } }),
        act({
          inputs: {
            webhook: hook.url,
            payload: JSON.stringify({
              text: 'fallback <!channel>',
              attachments: [{ pretext: 'cc <@U0AAA111>', title: 'for <!here>', text: 'and <!everyone>', fields: [{ title: 'Who', value: '<@U0AAA222>' }] }],
              blocks: [
                { type: 'section', text: { type: 'mrkdwn', text: 'section <!channel>' }, fields: [{ type: 'mrkdwn', text: 'field <@U0AAA333>' }] },
                { type: 'context', elements: [{ type: 'mrkdwn', text: 'context <!here>' }] },
              ],
            }),
          },
        }),
      ])
      for (const result of [message, payload]) check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['U0AAA', 'subteam'] })
      // Each step says once how many tokens it escaped: the five of the message, the eight of the payload.
      assert.deepEqual(message.warnings, [escapedMentions(5)])
      assert.deepEqual(payload.warnings, [escapedMentions(8)])
      assert.equal(door.requests.length, 2)
      assert.equal(door.messages.length, 2)
      for (const posting of door.messages) {
        assert.deepEqual(posting.mentions, { people: [], channel: false })
        assert.deepEqual(posting.notified, { members: [], channel: false })
        assert.ok(!door.requests[posting.request - 1]?.body.includes(0x3c), 'no `<` is left in the body')
      }
      assert.deepEqual(door.messages.find((posting) => posting.id === message.outputs['message-id'])?.payload, {
        text: 'a &lt;!here&gt; b &lt;!everyone&gt; c &lt;!subteam^S0AAA444|@ops&gt; d &lt;@U0AAA111|lead&gt; e &lt;@U0AAA222 &lt;!channel&gt;> f',
      })
      assert.deepEqual(door.messages.find((posting) => posting.id === payload.outputs['message-id'])?.payload, {
        text: 'fallback &lt;!channel&gt;',
        attachments: [{ pretext: 'cc &lt;@U0AAA111&gt;', title: 'for &lt;!here&gt;', text: 'and &lt;!everyone&gt;', fields: [{ title: 'Who', value: '&lt;@U0AAA222&gt;' }] }],
        blocks: [
          { type: 'section', text: { type: 'mrkdwn', text: 'section &lt;!channel&gt;' }, fields: [{ type: 'mrkdwn', text: 'field &lt;@U0AAA333&gt;' }] },
          { type: 'context', elements: [{ type: 'mrkdwn', text: 'context &lt;!here&gt;' }] },
        ],
      })
    })

    test('with allow-mentions users a token whose `@` is followed by `!` is escaped as a whole-channel token, and the token of a person arrives as written; with all each arrives as written; with none every one is escaped', async (t) => {
      const person = '<@U0AAA111>'
      // The `!` follows the `@` at once, after a second `@` and after a blank; with a label and without one;
      // and before what is no word of the whole channel: the rule reads the `@` and the `!`, whatever follows.
      const marked = ['<@!channel>', '<@@!channel>', '<@ !channel>', '<@!channel|team>', '<@!here>', '<@!U0AAA333>']
      /** @param {string} token */
      const written = (token) => token
      /** @param {string} token A token as text: its `<` and its `>` are entities. */
      const escaped = (token) => `&lt;${token.slice(1, -1)}&gt;`
      /**
       * @param {(token: string) => string} ofPerson What becomes of the token of a person.
       * @param {(token: string) => string} ofMarked What becomes of each of the six.
       */
      const textWith = (ofPerson, ofMarked) => `Deploy 77 is out, cc ${ofPerson(person)} and not ${marked.map(ofMarked).join(' nor ')}`
      const text = textWith(written, written)
      const payload = {
        text: 'Deploy 77 is out <@!channel>',
        attachments: [{ pretext: 'cc <@U0AAA111>', title: 'for <@!U0AAA333>', text: 'and <@!here>', fields: [{ title: 'Who', value: '<@@!channel>' }] }],
        blocks: [
          { type: 'section', text: { type: 'mrkdwn', text: 'section <@ !channel>' }, fields: [{ type: 'mrkdwn', text: 'field <@U0AAA222>' }] },
          { type: 'context', elements: [{ type: 'mrkdwn', text: 'context <@!channel|team>' }] },
        ],
      }
      /** @param {Inputs} inputs */
      const play = async (inputs) => {
        const { door, hook, secrets } = await withWebhook(t)
        const result = await act({ inputs: { webhook: hook.url, ...inputs } })
        check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['Deploy 77', 'U0AAA', '!channel', '!here', 'team'] })
        assert.equal(door.requests.length, 1)
        assert.equal(door.messages.length, 1)
        return { result, message: door.messages[0] }
      }
      const [users, all, none, fields] = await Promise.all([
        play({ message: text, 'allow-mentions': 'users' }),
        play({ message: text, 'allow-mentions': 'all' }),
        play({ message: text, 'allow-mentions': 'none' }),
        play({ payload: JSON.stringify(payload), 'allow-mentions': 'users' }),
      ])

      // `users`: the six are escaped and counted, and the door finds the one person and nobody else.
      assert.deepEqual(users.message?.payload, { text: textWith(written, escaped) })
      assert.deepEqual(users.result.warnings, [escapedMentions(6)])
      assert.deepEqual(users.message?.mentions, { people: ['U0AAA111'], channel: false })
      assert.deepEqual(users.message?.notified, { members: ['U0AAA111'], channel: false })

      // `all`: nothing is escaped, and there is nothing to warn of.
      assert.deepEqual(all.message?.payload, { text })
      assert.deepEqual(all.result.warnings, [])

      // `none`: the token of the person is escaped with the six, and the door finds nobody.
      assert.deepEqual(none.message?.payload, { text: textWith(escaped, escaped) })
      assert.deepEqual(none.result.warnings, [escapedMentions(7)])
      assert.deepEqual(none.message?.mentions, { people: [], channel: false })
      assert.deepEqual(none.message?.notified, { members: [], channel: false })

      // `users`, in the fields of a payload: the same six are escaped wherever they stand, and the two people are found.
      assert.deepEqual(fields.message?.payload, {
        text: 'Deploy 77 is out &lt;@!channel&gt;',
        attachments: [{ pretext: 'cc <@U0AAA111>', title: 'for &lt;@!U0AAA333&gt;', text: 'and &lt;@!here&gt;', fields: [{ title: 'Who', value: '&lt;@@!channel&gt;' }] }],
        blocks: [
          { type: 'section', text: { type: 'mrkdwn', text: 'section &lt;@ !channel&gt;' }, fields: [{ type: 'mrkdwn', text: 'field <@U0AAA222>' }] },
          { type: 'context', elements: [{ type: 'mrkdwn', text: 'context &lt;@!channel|team&gt;' }] },
        ],
      })
      assert.deepEqual(fields.result.warnings, [escapedMentions(6)])
      assert.deepEqual(fields.message?.mentions, { people: ['U0AAA111', 'U0AAA222'], channel: false })
      assert.deepEqual(fields.message?.notified, { members: ['U0AAA111', 'U0AAA222'], channel: false })
    })

    /** The one error of a step whose `channel` holds a mention token. */
    const TOKEN_IN_CHANNEL = 'sender SN-0001: not posted (invalid_input): `channel` holds a mention token, which names no conversation and no message'

    /**
     * Run one step for each `channel` under each of the three modes, all at one door, and hold every step to the
     * same refusal: a token in `channel` names no conversation, so it is refused whatever `allow-mentions` says.
     * Two repeats are allowed, and not one request is made.
     * @param {TestContext} t
     * @param {string[]} channels
     * @param {string[]} unsaid What no step repeats, beside the words of its message.
     */
    const refuseEachChannel = async (t, channels, unsaid) => {
      const { door, sender, secrets } = await withSender(t)
      const message = 'the lab build is green (quokka)'
      const modes = ['none', 'users', 'all']
      const results = await Promise.all(modes.flatMap((mode) => channels.map((channel) => act({ inputs: { sender: sender.url, channel, message, 'allow-mentions': mode, retries: 2 } }))))

      for (const result of results) {
        check(result, { exit: 1, outputs: notPosted('invalid_input', null, 0), secrets, who: 'SN-0001', unsaid: ['quokka', '127.0.0.1', ...unsaid] })
        assert.deepEqual(result.errors, [TOKEN_IN_CHANNEL])
        assert.deepEqual(result.warnings, [])
      }
      assert.equal(door.requests.length, 0, 'no request is made')
      assert.equal(door.messages.length, 0)
    }

    test('a `channel` that holds a token whose `@` is followed by `!` is refused with allow-mentions none, users and all alike, and no request is made', async (t) => {
      // The `!` follows the `@` at once, after a second `@` and after a blank; with a label and without one; and,
      // in the last, before what is no word of the whole channel. Each is a token, and each is refused.
      const tokens = ['<@!channel>', '<@@!channel>', '<@ !channel>', '<@!channel|team>', '<@!here>', '<@!U0AAA333>']
      await refuseEachChannel(t, tokens, ['!channel', '!here', 'team', 'U0AAA333'])
    })

    test('a `channel` that holds the token of a person, of the whole channel or of a group, anywhere in it, is refused with allow-mentions none, users and all alike, and no request is made', async (t) => {
      // With a label and without one, alone and behind a word of the name.
      const tokens = ['<@U0AAA111>', '<@U0AAA222|lead>', 'ops <@U0AAA333>', '<!channel>', 'builds <!here>', '<!everyone>', '<!group>', '<!subteam^S0AAA444|@ops>']
      await refuseEachChannel(t, tokens, ['U0AAA', 'lead', '!channel', '!here', '!everyone', '!group', 'subteam'])
    })

    // The door reads every string of what it is sent, at any depth, its keys included, and finds a token wherever
    // the action could have left one. A token that the mode does not leave arrives escaped in each field the README
    // lists as one that carries text, and in a string that stands in no such field: the door has nobody to tell.
    test('with allow-mentions none and users, a token the mode does not leave arrives escaped in every field that carries text, in a field that carries none and in a key, and the door notifies nobody', async (t) => {
      /** The tokens of people, which `users` leaves as written. */
      const people = ['<@U0AAA111>', '<@U0AAA222|lead>', '<@U0AAA333>']
      /** The tokens that `all` alone leaves: the whole channel, a group, and an `@` that is followed by `!`. */
      const others = ['<!channel>', '<!here>', '<!everyone>', '<!group>', '<!subteam^S0AAA444|@ops>', '<@!channel>', '<@ !here>']
      /**
       * A payload with a token in each of twenty places, numbered in the order they are written: every field the
       * README lists (the top-level text; an attachment's six and its fields' two; a section's text and fields, a
       * header, a context block's mrkdwn and plain_text elements, an image block's two, and a button's label), and
       * besides them an attachment's field of this test's own, a key, and the `alt_text` of an image in a section.
       * @param {(place: number) => string} token What stands in each place.
       */
      const everywhere = (token) => ({
        text: `the top text ${token(0)} (quokka)`,
        attachments: [
          {
            pretext: `pretext ${token(1)}`,
            title: `title ${token(2)}`,
            text: `text ${token(3)}`,
            author_name: `author ${token(4)}`,
            footer: `footer ${token(5)}`,
            fallback: `fallback ${token(6)}`,
            fields: [{ title: `field title ${token(7)}`, value: `field value ${token(8)}` }],
            note: `a field of this test ${token(9)}`,
            [`a key ${token(10)}`]: 'the value of a key that holds a token',
          },
        ],
        blocks: [
          {
            type: 'section',
            text: { type: 'mrkdwn', text: `section ${token(11)}` },
            fields: [{ type: 'mrkdwn', text: `section field ${token(12)}` }],
            accessory: { type: 'image', image_url: 'https://example.test/build.png', alt_text: `accessory ${token(13)}` },
          },
          { type: 'header', text: { type: 'plain_text', text: `header ${token(14)}` } },
          { type: 'context', elements: [{ type: 'mrkdwn', text: `context ${token(15)}` }, { type: 'plain_text', text: `plain context ${token(16)}` }] },
          { type: 'image', image_url: 'https://example.test/build.png', alt_text: `image ${token(17)}`, title: { type: 'plain_text', text: `image title ${token(18)}` } },
          { type: 'actions', elements: [{ type: 'button', text: { type: 'plain_text', text: `open ${token(19)}` }, url: 'https://example.test/runs/7' }] },
        ],
      })
      const PLACES = 20
      /** @param {string} token A token as text: its `<` and its `>` are entities. */
      const escaped = (token) => `&lt;${token.slice(1, -1)}&gt;`

      // `none` leaves no token, so the places take them all in turn; `users` leaves the people's, so it gets the others alone.
      const legs = await Promise.all(
        /** @type {[string, string[]][]} */ ([
          ['none', [...people, ...others]],
          ['users', others],
        ]).map(async ([mode, tokens]) => {
          const { door, hook, secrets } = await withWebhook(t)
          /** @param {number} place */
          const token = (place) => tokens[place % tokens.length] ?? ''
          const result = await act({ inputs: { webhook: hook.url, payload: JSON.stringify(everywhere(token)), 'allow-mentions': mode } })
          return { door, secrets, result, arrived: everywhere((place) => escaped(token(place))) }
        }),
      )

      for (const { door, secrets, result, arrived } of legs) {
        check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['quokka', 'U0AAA', '!channel', '!here', '!everyone', '!group', 'subteam', 'example.test'] })
        // Every token was escaped, and the step says so once, with their number.
        assert.deepEqual(result.warnings, [escapedMentions(PLACES)])
        assert.equal(door.requests.length, 1)
        assert.ok(!door.requests[0]?.body.includes(0x3c), 'no `<` is left in the body')
        assert.deepEqual(door.messages.map((message) => message.payload), [arrived])
        assert.deepEqual(door.messages[0]?.mentions, { people: [], channel: false })
        assert.deepEqual(door.messages[0]?.notified, { members: [], channel: false })
      }

      // The door that found nobody sees every place: a token sent to it straight from this test, as it is written
      // and in one place alone, is found there and told, the token of a person and a whole-channel token alike.
      const witness = await withWebhook(t, { limits: { burst: 2 * PLACES } })
      for (let place = 0; place < PLACES; place += 1) {
        /** @type {[string, { people: string[], channel: boolean }][]} */
        const seen = [
          [people[place % 3] ?? '', { people: [['U0AAA111', 'U0AAA222', 'U0AAA333'][place % 3] ?? ''], channel: false }],
          [others[place % 3] ?? '', { people: [], channel: true }],
        ]
        for (const [token, found] of seen) {
          const answer = await post(witness.hook.url, everywhere((at) => (at === place ? token : '')))
          assert.equal(answer.status, 200, `the door takes the post with ${token} in place ${place}`)
          const message = witness.door.messages.at(-1)
          assert.deepEqual([message?.mentions, message?.notified], [found, { members: found.people, channel: found.channel }], `the door finds ${token} in place ${place}`)
        }
      }
      assert.equal(witness.door.messages.length, 2 * PLACES)
    })
  })

  // -------------------------------------------------------------------------

  describe('a mention token in the runs of a `rich_text` block', { concurrency: 6 }, () => {
    const PARTED =
      'webhook WH-0007: not posted (invalid_input): a mention token is parted over the runs of a `rich_text` block: it is written in one run, where it is escaped, or not at all'
    /** What no line of these steps repeats: the words of the payloads, and the pieces of their tokens. */
    const UNSAID = ['marmot', 'the build is red', '!chan', 'nel>', 'U0AA', 'A111', 'a < b', 'c > d', '1 < 2', 'example.test']

    /** @param {string} text */
    const run = (text) => ({ type: 'text', text })
    /**
     * A run that is a link: its text is what the link is shown as.
     * @param {string} text
     */
    const link = (text) => ({ type: 'link', url: 'https://example.test/builds/7', text })
    /**
     * One section of a `rich_text` block: a line of the block.
     * @param {...(string | ReturnType<typeof link>)} runs Its runs, in order. A string is the text of a run of text.
     */
    const section = (...runs) => ({ type: 'rich_text_section', elements: runs.map((given) => (typeof given === 'string' ? run(given) : given)) })
    /**
     * A list of a `rich_text` block: each of its items is a section, one level further down.
     * @param {...ReturnType<typeof section>} items
     */
    const list = (...items) => ({ type: 'rich_text_list', style: 'bullet', elements: items })
    /**
     * A payload with one `rich_text` block.
     * @param {...(ReturnType<typeof section> | ReturnType<typeof list>)} elements The sections and the lists of the block, in order.
     */
    const rich = (...elements) => ({ text: 'the build of today (marmot)', blocks: [{ type: 'rich_text', elements }] })

    /**
     * One step, at a door of its own. Two repeats are allowed.
     * @param {TestContext} t
     * @param {ReturnType<typeof rich>} payload
     * @param {string | undefined} mode What `allow-mentions` is set to; undefined leaves it at its default.
     */
    const play = async (t, payload, mode) => {
      const { door, hook, secrets } = await withWebhook(t)
      const result = await act({ inputs: { webhook: hook.url, payload: JSON.stringify(payload), 'allow-mentions': mode, retries: 2 } })
      return { door, secrets, result }
    }

    /**
     * One step for each of `none`, `users` and `all`, in that order.
     * @param {TestContext} t
     * @param {ReturnType<typeof rich>} payload
     */
    const inEachMode = (t, payload) => Promise.all([play(t, payload, 'none'), play(t, payload, 'users'), play(t, payload, 'all')])

    /**
     * The step posted, and what arrived is this payload.
     * @param {Awaited<ReturnType<typeof play>>} leg
     * @param {ReturnType<typeof rich>} arrived
     * @param {string[]} warnings What the step warned of.
     */
    const checkPosted = ({ door, secrets, result }, arrived, warnings) => {
      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: UNSAID })
      assert.deepEqual(result.warnings, warnings)
      assert.equal(door.requests.length, 1)
      assert.deepEqual(JSON.parse(door.requests[0]?.body.toString('utf8')), arrived)
      assert.deepEqual(door.messages.map((message) => message.payload), [arrived])
    }

    /**
     * The step refused the payload for a token parted over its runs, and made no request.
     * @param {Awaited<ReturnType<typeof play>>} leg
     */
    const checkRefused = ({ door, secrets, result }) => {
      check(result, { exit: 1, outputs: notPosted('invalid_input', null, 0), secrets, who: 'WH-0007', unsaid: UNSAID })
      assert.deepEqual(result.errors, [PARTED])
      assert.deepEqual(result.warnings, [])
      assert.equal(door.requests.length, 0, 'no request is made')
      assert.equal(door.messages.length, 0)
    }

    // A token of each kind, parted over two runs of one section.
    const CHANNEL_IN_TWO_RUNS = rich(section('<!chan', 'nel> the build is red'))
    const PERSON_IN_TWO_RUNS = rich(section('<@U0AA', 'A111>'))

    test('a token parted over the runs of one section is refused with allow-mentions none, which is the default: invalid_input, and no request', async (t) => {
      const payloads = [
        CHANNEL_IN_TWO_RUNS,
        PERSON_IN_TWO_RUNS,
        rich(section('<', '!channel', '> the build is red')),
        // A run is read by its text, whatever its type: here the first half of the token is what a link is shown as.
        rich(section(link('<!chan'), 'nel> the build is red')),
      ]
      const legs = await Promise.all(payloads.flatMap((payload) => ['none', undefined].map((mode) => play(t, payload, mode))))
      for (const leg of legs) checkRefused(leg)
    })

    test('with allow-mentions users the parted token of a person is posted as written and the parted whole-channel token is refused; with all both are posted as written', async (t) => {
      const [person, channel, personWithAll, channelWithAll] = await Promise.all([
        play(t, PERSON_IN_TWO_RUNS, 'users'),
        play(t, CHANNEL_IN_TWO_RUNS, 'users'),
        play(t, PERSON_IN_TWO_RUNS, 'all'),
        play(t, CHANNEL_IN_TWO_RUNS, 'all'),
      ])

      checkPosted(person, PERSON_IN_TWO_RUNS, [])
      checkRefused(channel)
      checkPosted(personWithAll, PERSON_IN_TWO_RUNS, [])
      checkPosted(channelWithAll, CHANNEL_IN_TWO_RUNS, [])
    })

    test('the same tokens, each written in one run, are posted escaped with allow-mentions none, with the warning that counts them; users leaves that of the person as written, and all leaves both', async (t) => {
      const payload = rich(section('<!channel> the build is red'), section('cc ', '<@U0AAA111>'))
      const [none, users, all] = await inEachMode(t, payload)

      checkPosted(none, rich(section('&lt;!channel&gt; the build is red'), section('cc ', '&lt;@U0AAA111&gt;')), [escapedMentions(2)])
      assert.ok(!none.door.requests[0]?.body.includes(0x3c), 'no `<` is left in the body')
      checkPosted(users, rich(section('&lt;!channel&gt; the build is red'), section('cc ', '<@U0AAA111>')), [escapedMentions(1)])
      checkPosted(all, payload, [])
    })

    test('runs whose joined text holds a `<` and a later `>` that name no mention are posted as written', async (t) => {
      const payload = rich(section('a < b', 'c > d'), section('2 <', '3 and 3> 2'))
      const legs = await inEachMode(t, payload)

      for (const leg of legs) checkPosted(leg, payload, [])
    })

    // The runs of a section are read as a line of their own: what the lines before it hold changes nothing.
    test('a token parted over the runs of one section is refused when a section before it leaves a `<` open', async (t) => {
      const channel = rich(section('1 < 2'), section('<!chan', 'nel> the build is red'))
      const person = rich(section('1 < 2'), section('<@U0AA', 'A111>'))
      const [[channelWithNone, channelWithUsers, channelWithAll], [personWithNone, personWithUsers, personWithAll]] = await Promise.all([inEachMode(t, channel), inEachMode(t, person)])

      checkRefused(channelWithNone)
      checkRefused(channelWithUsers)
      checkPosted(channelWithAll, channel, [])
      checkRefused(personWithNone)
      checkPosted(personWithUsers, person, [])
      checkPosted(personWithAll, person, [])
    })

    // The runs that stand together are a line at any depth: an item of a list is a section one level further down.
    test('a token parted over the runs of an item of a list is refused as one of a section is: with allow-mentions none both tokens, with users the whole-channel token; with all both are posted as written', async (t) => {
      const channel = rich(list(section('<!chan', 'nel> the build is red')))
      const person = rich(list(section('<@U0AA', 'A111>')))
      const [[channelWithNone, channelWithUsers, channelWithAll], [personWithNone, personWithUsers, personWithAll]] = await Promise.all([inEachMode(t, channel), inEachMode(t, person)])

      checkRefused(channelWithNone)
      checkRefused(channelWithUsers)
      checkPosted(channelWithAll, channel, [])
      checkRefused(personWithNone)
      checkPosted(personWithUsers, person, [])
      checkPosted(personWithAll, person, [])
    })

    // A token parted over two sections. The lines of a block are read as one text too: one to a line, and with
    // nothing between them, where the two halves of a whole-channel word meet.
    test('the token of a person parted over two sections is refused with allow-mentions none, and posted as written with users and all', async (t) => {
      const payload = rich(section('<@U0AA'), section('A111>'))
      const [none, users, all] = await inEachMode(t, payload)

      checkRefused(none)
      checkPosted(users, payload, [])
      checkPosted(all, payload, [])
    })

    test('the token of a person that the lines show only when they are read one to a line is refused with allow-mentions none, and posted as written with users and all', async (t) => {
      // Read one to a line, the second line holds a code span and, behind it, the first half of the token. Read
      // with nothing between them, the backtick of the first line closes a span before that `<`, and the `<`
      // then opens a token that names nobody.
      const payload = rich(section('a ` b'), section('`<` <@U0AA'), section('A111>'))
      const [none, users, all] = await inEachMode(t, payload)

      checkRefused(none)
      checkPosted(users, payload, [])
      checkPosted(all, payload, [])
    })

    test('a whole-channel token parted over two sections is refused with allow-mentions none and users, and posted as written with all', async (t) => {
      const payload = rich(section('<!chan'), section('nel> the build is red'))
      const [none, users, all] = await inEachMode(t, payload)

      checkRefused(none)
      checkRefused(users)
      checkPosted(all, payload, [])
    })

    test('a token whose `@` is followed by `!`, parted over two sections, is refused with allow-mentions none and users, and posted as written with all', async (t) => {
      const payload = rich(section('<@!chan'), section('nel> the build is red'))
      const [none, users, all] = await inEachMode(t, payload)

      checkRefused(none)
      checkRefused(users)
      checkPosted(all, payload, [])
    })
  })

  // -------------------------------------------------------------------------

  describe('the size of a message, and a secret in it', { concurrency: 6 }, () => {
    test('a message of 40 000 characters is clipped, fits the size the door takes, and is posted', async (t) => {
      // An input travels in one environment variable, and one of Windows holds 32 767 characters at most.
      const length = process.platform === 'win32' ? 30_000 : 40_000
      /**
       * A text of that many characters, made of one piece again and again.
       * @param {string} piece
       */
      const fill = (piece) => `${Array.from(piece.repeat(Math.ceil(length / Array.from(piece).length))).slice(0, length - 1).join('')}.`
      const texts = [
        // Lines of prose, each with a link token, an entity, a character of two code units and an `&`.
        {
          piece: `run 7 of the nightly build went well: every test of the suite passed, the report was written and what was built is kept for a week, see <https://example.test/runs/7|number 7> &amp; tests 8 passed ${ROCKET} & `,
          marker: 'tests 8 passed',
          bytes: null,
        },
        // Token after token: a cut that minds no token falls inside one.
        { piece: `<https://example.test/runs/7|run 7 went well &amp; so did the tests of run 8 ${ROCKET}>`, marker: 'so did the tests', bytes: null },
        // Entity after entity: a cut that minds no entity falls inside one. Each costs so much that fewer characters fit.
        { piece: '&amp;&lt;&gt;', marker: '&amp;', bytes: null },
        // Letters and nothing else: each is one byte, and nothing holds the cut back. The body is then as large
        // as the door takes, to the byte: one letter more would not fit, and one letter fewer is cut for nothing.
        { piece: 'quokkastoat', marker: 'quokkastoat', bytes: 16_384 },
      ]
      const legs = await Promise.all(
        texts.map(async (leg) => {
          const { door, hook, secrets } = await withWebhook(t)
          const text = fill(leg.piece)
          return { ...leg, text, door, secrets, result: await act({ inputs: { webhook: hook.url, message: text } }) }
        }),
      )

      for (const { piece, text, marker, bytes, door, secrets, result } of legs) {
        assert.equal(Array.from(text).length, length)
        check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: [marker, 'example.test'] })
        // The cut is said once, and nothing else is warned of.
        assert.deepEqual(result.warnings, ['the message was over the size the door takes and was shortened'])
        assert.equal(door.requests.length, 1)
        /** @type {Buffer} */
        const body = door.requests[0]?.body
        assert.ok(body.length <= 16_384, `the body has ${body.length} bytes`)
        if (bytes !== null) assert.equal(body.length, bytes, 'a text of one-byte characters is cut at the last of them that fits')
        assert.equal(body[0], 0x7b)
        assert.ok(!body.includes(0x26))

        assert.equal(door.messages.length, 1)
        /** @type {string} */
        const sent = door.messages[0]?.payload.text
        assert.deepEqual(Object.keys(door.messages[0]?.payload), ['text'])
        assert.ok(sent.isWellFormed(), 'the cut falls between two characters')
        // What arrived is the start of the message, and a note where it was cut.
        let kept = 0
        while (kept < sent.length && sent[kept] === text[kept]) kept += 1
        const note = sent.slice(kept)
        assert.ok(kept > 0 && sent.slice(0, kept).isWellFormed())
        assert.equal(note, '\n[message shortened to fit the size limit]', 'the note stands where the text was cut, in a line of its own')
        /** @param {RegExp} pattern */
        const parted = (pattern) => [...text.matchAll(pattern)].some((match) => match.index < kept && kept < match.index + match[0].length)
        assert.ok(!parted(/<[^>]*>/g), 'the cut falls outside a token')
        assert.ok(!parted(/&(?:amp|lt|gt);/g), 'the cut falls outside an entity')
        // The cut is made for the size of the body, and for nothing else: what is left of the size is no more than
        // one piece of the text takes in the body, so the next place where the cut may fall would not have fitted.
        const pieceBytes = Buffer.byteLength(JSON.stringify(piece).slice(1, -1).replaceAll('&', AMPERSAND_ESCAPE), 'utf8')
        assert.ok(16_384 - body.length <= pieceBytes, `the body has ${body.length} bytes: ${16_384 - body.length} were left, and one piece of the text takes ${pieceBytes} there`)
      }
    })

    test('a payload over the size has the values it inserts cut, the longest first, until the body fits', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      // Fourteen values of 1 000 characters, four of 600 and two short ones: more than a body holds.
      /** @type {Record<string, string>} */
      const env = { WHO: 'a schedule', BRANCH: 'trunk' }
      for (let n = 1; n <= 18; n += 1) env[`LOG_${n}`] = `${`wombat ${n} `.repeat(120).slice(0, n <= 14 ? 999 : 599)}.`
      const payload = {
        text: 'the log of build 42 (quokka)',
        attachments: Array.from({ length: 18 }, (_, n) => ({ title: `part ${n + 1}`, text: `\${env:LOG_${n + 1}}` })),
        blocks: [{ type: 'context', elements: [{ type: 'mrkdwn', text: 'started by ${env:WHO} on ${env:BRANCH}' }] }],
      }
      const result = await act({ inputs: { webhook: hook.url, payload: JSON.stringify(payload), 'escape-env': Object.keys(env).join(' ') }, env })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['quokka', 'wombat'] })
      // The cut is said once, and nothing else is warned of.
      assert.deepEqual(result.warnings, ['the payload was over the size the door takes: the values it inserts were shortened'])
      assert.equal(door.requests.length, 1)
      /** @type {Buffer} */
      const body = door.requests[0]?.body
      assert.ok(body.length <= 16_384, `the body has ${body.length} bytes`)
      // No more is cut than the size asks for: one character more in each of the fourteen long values would not fit.
      assert.ok(body.length + 14 > 16_384, `the body has ${body.length} bytes`)
      assert.equal(door.messages.length, 1)
      const sent = door.messages[0]?.payload
      // What the payload itself says is whole, and so are the short values.
      assert.deepEqual(Object.keys(sent).sort(), ['attachments', 'blocks', 'text'])
      assert.equal(sent.text, payload.text)
      assert.deepEqual(sent.blocks, [{ type: 'context', elements: [{ type: 'mrkdwn', text: 'started by a schedule on trunk' }] }])
      assert.equal(sent.attachments.length, 18)
      /** @type {Set<number>} How long the values are that were cut. */
      const lengths = new Set()
      sent.attachments.forEach((/** @type {Record<string, string>} */ attachment, /** @type {number} */ n) => {
        assert.deepEqual(Object.keys(attachment).sort(), ['text', 'title'])
        assert.equal(attachment['title'], `part ${n + 1}`)
        const whole = env[`LOG_${n + 1}`] ?? ''
        const arrived = attachment['text'] ?? ''
        if (n >= 14) {
          // The values of 600 characters are not the longest: none of them is cut.
          assert.equal(arrived, whole, `value ${n + 1}, one of the shorter ones, arrives whole`)
          return
        }
        // A value that was cut is its own start, and the ellipsis in the place of what is gone.
        assert.ok(arrived.length < whole.length, `value ${n + 1} arrives shorter than it was`)
        assert.equal(arrived, `${whole.slice(0, arrived.length - 1)}${ELLIPSIS}`, `value ${n + 1} is its own start and the ellipsis`)
        lengths.add(arrived.length)
      })
      assert.equal(lengths.size, 1, 'each of the fourteen long values is cut to the same length')
    })

    test('a body that would hold the secret address is refused before any request', async (t) => {
      const { door, hook } = await withWebhook(t)
      const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
      const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
      const webhook = { who: 'webhook WH-0007', secrets: [hook.url, hook.secret], inputs: { webhook: hook.url } }
      /** @type {{ who: string, secrets: string[], inputs: Inputs, env?: Record<string, string> }[]} */
      const legs = [
        { ...webhook, inputs: { ...webhook.inputs, message: `posted through ${hook.url} (stoat)` } },
        { ...webhook, inputs: { ...webhook.inputs, message: `the secret is ${hook.secret} (stoat)` } },
        { ...webhook, inputs: { ...webhook.inputs, message: 'posted through ${env:WHERE} (stoat)', 'escape-env': 'WHERE' }, env: { WHERE: hook.url } },
        { ...webhook, inputs: { ...webhook.inputs, payload: JSON.stringify({ attachments: [{ title: 'Build 42 (stoat)', footer: hook.secret }] }) } },
        {
          who: 'sender SN-0001',
          secrets: [sender.url, sender.credential],
          inputs: { sender: sender.url, channel: 'builds', message: `the credential is ${sender.credential} (stoat)` },
        },
      ]
      const runs = await Promise.all(legs.map((leg) => act({ inputs: { retries: 2, ...leg.inputs }, env: leg.env })))

      runs.forEach((result, n) => {
        check(result, { exit: 1, outputs: notPosted('invalid_input', null, 0), secrets: legs[n]?.secrets ?? [], unsaid: ['stoat', '127.0.0.1'] })
        assertMasked(result, legs[n]?.secrets ?? [])
        // The one error says what was refused, in words of its own: nothing of the secret.
        assert.deepEqual(result.errors, [
          `${legs[n]?.who}: not posted (invalid_input): the message holds a secret of this step (an address with its credential, or a token), which is never sent as text`,
        ])
      })
      assert.equal(door.requests.length, 0, 'no request is made')
      assert.equal(door.messages.length, 0)
    })
  })

  // -------------------------------------------------------------------------

  describe('an input that is refused makes no request, and the log repeats none of it', { concurrency: 8 }, () => {
    const TEXT = 'a message with the word quokka in it'
    const OLDER_TOKEN = `old_${'7c3e'.repeat(16)}`

    /**
     * @typedef {object} Place A door with a webhook and a sender.
     * @property {Door} door
     * @property {Record<string, any>} hook
     * @property {Record<string, any>} sender
     */

    /**
     * @typedef {object} Leg One refused step.
     * @property {Inputs} inputs
     * @property {Record<string, string>} [env]
     * @property {string[]} [secrets] What stands nowhere outside a mask line.
     * @property {string[]} [masked] What has a mask line of its own.
     * @property {string[]} [unsaid] What stands nowhere outside a mask line, beside the word `quokka`.
     */

    /**
     * The one error of a step whose address was refused: the input it stands in, and what to change.
     * @param {'webhook' | 'sender'} input
     * @param {string} reason
     */
    const refusedAddress = (input, reason) => `Open Messaging: not posted (invalid_input): \`${input}\`: ${reason}`

    /** @type {{ name: string, says?: string, leg: (place: Place) => Leg }[]} */
    const REFUSED = [
      {
        name: 'both `webhook` and `sender`',
        leg: ({ hook, sender }) => ({
          inputs: { webhook: hook.url, sender: sender.url, channel: 'builds', message: TEXT },
          secrets: [hook.url, hook.secret, sender.url, sender.credential],
          masked: [hook.url, hook.secret, sender.url, sender.credential],
        }),
      },
      { name: 'neither `webhook` nor `sender`', leg: () => ({ inputs: { message: TEXT } }) },
      {
        name: '`channel` with `webhook`',
        leg: ({ hook }) => ({ inputs: { webhook: hook.url, channel: 'quokka-lounge', message: TEXT }, secrets: [hook.url, hook.secret], masked: [hook.url, hook.secret] }),
      },
      {
        name: '`sender` without `channel`',
        leg: ({ sender }) => ({ inputs: { sender: sender.url, message: TEXT }, secrets: [sender.url, sender.credential], masked: [sender.url, sender.credential] }),
      },
      { name: 'both `message` and `payload`', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, payload: '{"text":"quokka two"}' }, secrets: [hook.url, hook.secret] }) },
      { name: 'neither `message` nor `payload`', leg: ({ hook }) => ({ inputs: { webhook: hook.url }, secrets: [hook.url, hook.secret] }) },
      { name: 'a `payload` that is no JSON', leg: ({ hook }) => ({ inputs: { webhook: hook.url, payload: '{"text": "quokka, and no end' }, secrets: [hook.url, hook.secret] }) },
      { name: 'a `payload` that is a list', leg: ({ hook }) => ({ inputs: { webhook: hook.url, payload: '[{"text":"quokka"}]' }, secrets: [hook.url, hook.secret] }) },
      {
        name: 'a `payload` that is over the size a body may have, and inserts no value',
        leg: ({ hook }) => ({ inputs: { webhook: hook.url, payload: JSON.stringify({ text: 'quokka '.repeat(2500) }) }, secrets: [hook.url, hook.secret] }),
      },
      {
        name: 'a `payload` that carries `reference`',
        leg: ({ sender }) => ({
          inputs: { sender: sender.url, channel: 'builds', payload: '{"text":"quokka","reference":"quokka-build-42"}' },
          secrets: [sender.url, sender.credential],
        }),
      },
      { name: 'a `thread` that is no message id', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, thread: 'quokka-17' }, secrets: [hook.url, hook.secret] }) },
      {
        name: 'a `thread` of 41 characters',
        leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, thread: `MSG-${'7'.repeat(37)}` }, secrets: [hook.url, hook.secret], unsaid: ['MSG-7777'] }),
      },
      { name: 'a `timeout` of 14', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, timeout: '14' }, secrets: [hook.url, hook.secret] }) },
      { name: 'a `timeout` of 181', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, timeout: '181' }, secrets: [hook.url, hook.secret] }) },
      { name: 'a `timeout` that is no number', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, timeout: '15quokka' }, secrets: [hook.url, hook.secret] }) },
      { name: '`retries` of 6', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, retries: '6' }, secrets: [hook.url, hook.secret] }) },
      { name: '`retries` that is no number', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, retries: 'quokka' }, secrets: [hook.url, hook.secret] }) },
      { name: 'an `allow-mentions` that is none of the three', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, 'allow-mentions': 'quokka' }, secrets: [hook.url, hook.secret] }) },
      { name: 'a `fail-on-error` that is no boolean', leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: TEXT, 'fail-on-error': 'quokka' }, secrets: [hook.url, hook.secret] }) },
      {
        name: 'a placeholder whose name `escape-env` does not list',
        leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: 'title: ${env:PR_TITLE}' }, env: { PR_TITLE: 'a quokka title' }, secrets: [hook.url, hook.secret], unsaid: ['PR_TITLE'] }),
      },
      ...['GITHUB_TOKEN', 'ACTIONS_RUNTIME_TOKEN', 'INPUT_WEBHOOK'].map((name) => ({
        name: `a placeholder for ${name}, also when \`escape-env\` lists it`,
        /** @param {Place} place */
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, message: `value: \${env:${name}}`, 'escape-env': name },
          env: name === 'INPUT_WEBHOOK' ? {} : { [name]: 'quokka-token-41c3' },
          secrets: [hook.url, hook.secret],
        }),
      })),
      {
        name: 'a placeholder between a `<` and the next `>`',
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, message: 'see <https://example.test/pr/${env:PR}|the pull request>', 'escape-env': 'PR' },
          env: { PR: 'quokka' },
          secrets: [hook.url, hook.secret],
        }),
      },
      {
        name: 'a placeholder that touches an address',
        leg: ({ hook }) => ({ inputs: { webhook: hook.url, message: 'see https://example.test/pr/${env:PR}', 'escape-env': 'PR' }, env: { PR: 'quokka' }, secrets: [hook.url, hook.secret] }),
      },
      {
        name: 'a placeholder in `username`',
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, payload: '{"text":"build 42","username":"${env:WHO}"}', 'escape-env': 'WHO' },
          env: { WHO: 'quokka' },
          secrets: [hook.url, hook.secret],
        }),
      },
      {
        name: 'a placeholder in the address of a link',
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, payload: '{"attachments":[{"title":"build 42","title_link":"${env:WHERE}"}]}', 'escape-env': 'WHERE' },
          env: { WHERE: 'https://example.test/quokka' },
          secrets: [hook.url, hook.secret],
        }),
      },
      {
        name: 'a placeholder in `icon_emoji`',
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, payload: '{"text":"build 42","icon_emoji":"${env:ICON}"}', 'escape-env': 'ICON' },
          env: { ICON: ':quokka:' },
          secrets: [hook.url, hook.secret],
        }),
      },
      {
        name: 'a placeholder in a key of an attachment',
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, payload: '{"attachments":[{"title":"build 42","${env:KEY}":"passed"}]}', 'escape-env': 'KEY' },
          env: { KEY: 'quokka' },
          secrets: [hook.url, hook.secret],
        }),
      },
      // A key is sent with its mention tokens escaped and with half of a surrogate pair replaced. Two keys that would
      // be sent as one are refused: neither value is dropped without a word. The keys of the second pair are JSON
      // escapes: half of a surrogate pair, and the character that takes its place.
      ...[
        { what: 'a mention token in one of them is escaped', first: '<!here>', second: '&lt;!here&gt;' },
        { what: 'half of a surrogate pair in one of them is replaced', first: `${BACKSLASH}ud83d`, second: `${BACKSLASH}ufffd` },
      ].map(({ what, first, second }) => ({
        name: `two keys of an attachment that are one once ${what}`,
        says: 'webhook WH-0007: not posted (invalid_input): two keys of `payload` would be sent as one key: a key is sent with its mention tokens escaped and with half of a surrogate pair replaced',
        /** @param {Place} place */
        leg: ({ hook }) => ({
          inputs: { webhook: hook.url, payload: `{"text":"build 42 (quokka)","attachments":[{"title":"build 42","${first}":"passed","${second}":"failed"}]}` },
          secrets: [hook.url, hook.secret],
        }),
      })),
      // --- addresses
      {
        name: 'a webhook address with a slash after it',
        leg: ({ hook }) => ({ inputs: { webhook: `${hook.url}/`, message: TEXT }, secrets: [`${hook.url}/`, hook.secret], masked: [`${hook.url}/`, hook.secret] }),
      },
      {
        name: 'the address of a GitHub webhook (`/github` at its end)',
        says: refusedAddress('webhook', 'this is the address of a GitHub webhook, which GitHub itself posts to: it is not a posting address'),
        leg: ({ hook }) => ({ inputs: { webhook: `${hook.url}/github`, message: TEXT }, secrets: [`${hook.url}/github`, hook.secret], masked: [`${hook.url}/github`, hook.secret] }),
      },
      {
        name: 'an address with a query',
        leg: ({ hook }) => ({ inputs: { webhook: `${hook.url}?quokka=1`, message: TEXT }, secrets: [`${hook.url}?quokka=1`, hook.secret], masked: [`${hook.url}?quokka=1`, hook.secret] }),
      },
      {
        name: 'an address with a fragment',
        leg: ({ hook }) => ({ inputs: { webhook: `${hook.url}#quokka`, message: TEXT }, secrets: [`${hook.url}#quokka`, hook.secret], masked: [`${hook.url}#quokka`] }),
      },
      {
        name: 'an address with a user name and a password',
        leg: ({ door, hook }) => {
          const address = `http://quokka:quokka-pass-4411@127.0.0.1:${door.port}${hook.path}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, hook.secret, 'quokka-pass-4411'], masked: [address, hook.secret] }
        },
      },
      {
        name: 'an address with a line after it',
        leg: ({ hook }) => ({ inputs: { webhook: `${hook.url}\nquokka-second-line-41`, message: TEXT }, secrets: [hook.url, hook.secret], masked: [hook.secret] }),
      },
      {
        name: 'two addresses, one in each line',
        leg: ({ door, hook }) => {
          const second = `${door.origin}/api/hooks/WH-0042/${OTHER_SECRET}`
          return { inputs: { webhook: `${hook.url}\n${second}`, message: TEXT }, secrets: [hook.url, hook.secret, second, OTHER_SECRET], masked: [hook.secret, OTHER_SECRET] }
        },
      },
      {
        name: 'an address with a blank in it',
        leg: ({ hook }) => {
          const address = hook.url.replace('/api/', '/api /')
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, hook.secret], masked: [hook.secret] }
        },
      },
      {
        name: 'an address with no host',
        says: refusedAddress('webhook', "the address has no host: the install's gateway is not wired, and its operator is the one to ask"),
        leg: ({ hook }) => ({ inputs: { webhook: hook.path, message: TEXT }, secrets: [hook.path, hook.secret], masked: [hook.path, hook.secret] }),
      },
      {
        name: 'the older form of a webhook address (`/webhooks/...`)',
        says: refusedAddress(
          'webhook',
          "this is the older form of a webhook address (/webhooks/...): replace the address on the channel's Integrations tab, which moves the webhook to the Slack format",
        ),
        leg: ({ door }) => {
          const address = `${door.origin}/webhooks/${OLDER_TOKEN}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, OLDER_TOKEN], masked: [address, OLDER_TOKEN] }
        },
      },
      {
        name: 'a webhook id of two digits',
        leg: ({ door, hook }) => {
          const address = `${door.origin}/api/hooks/WH-07/${hook.secret}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, hook.secret], masked: [address, hook.secret] }
        },
      },
      {
        name: 'a webhook id of ten digits',
        leg: ({ door, hook }) => {
          const address = `${door.origin}/api/hooks/WH-0000000007/${hook.secret}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, hook.secret], masked: [address, hook.secret] }
        },
      },
      {
        name: 'a secret of 63 digits',
        leg: ({ door, hook }) => {
          const secret = hook.secret.slice(0, 63)
          const address = `${door.origin}/api/hooks/WH-0007/${secret}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, secret], masked: [address, secret] }
        },
      },
      {
        name: 'a secret in capital letters',
        leg: ({ door, hook }) => {
          const secret = hook.secret.toUpperCase().replace(/^[0-9]/, 'A')
          const address = `${door.origin}/api/hooks/WH-0007/${secret}`
          return { inputs: { webhook: address, message: TEXT }, secrets: [address, secret], masked: [address, secret] }
        },
      },
      {
        name: "a sender's address given as `webhook`",
        leg: ({ sender }) => ({ inputs: { webhook: sender.url, message: TEXT }, secrets: [sender.url, sender.credential], masked: [sender.url, sender.credential] }),
      },
      {
        name: "a webhook's address given as `sender`",
        leg: ({ hook }) => ({ inputs: { sender: hook.url, channel: 'builds', message: TEXT }, secrets: [hook.url, hook.secret], masked: [hook.url, hook.secret] }),
      },
      ...['find', 'update', 'delete', 'events', 'answer', 'quokkas', 'a', 'abcdefghijklmnopqrstuvwxyzabcdef'].map((word) => ({
        name: `a sender's address with the word \`${word}\` after its credential`,
        says: refusedAddress(
          'sender',
          "this address has a word after the credential: it asks the sender something or changes a message. The posting address ends at the sender's credential, or at its id",
        ),
        /** @param {Place} place */
        leg: ({ sender }) => ({
          inputs: { sender: `${sender.url}/${word}`, channel: 'builds', message: TEXT },
          secrets: [`${sender.url}/${word}`, sender.credential],
          masked: [`${sender.url}/${word}`, sender.credential],
        }),
      })),
      {
        name: "a sender's address without its credential, at a host whose first label is no canister id",
        leg: ({ door, sender }) => {
          const address = `${door.originAt('localhost')}${sender.keylessPath}`
          return { inputs: { sender: address, channel: 'builds', message: TEXT }, secrets: [address], masked: [address] }
        },
      },
    ]

    /**
     * @param {TestContext} t
     * @returns {Promise<Place>}
     */
    async function place(t) {
      const { door, hook } = await withWebhook(t)
      const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
      const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
      return { door, hook, sender }
    }

    for (const row of REFUSED) {
      test(row.name, async (t) => {
        const where = await place(t)
        const leg = row.leg(where)
        // Two repeats are allowed, and not one request is made.
        const result = await act({ inputs: { retries: 2, ...leg.inputs }, env: leg.env })

        check(result, { exit: 1, outputs: notPosted('invalid_input', null, 0), secrets: leg.secrets ?? [], unsaid: ['quokka', ...(leg.unsaid ?? [])] })
        assertMasked(result, leg.masked ?? [])
        // Where the address is one a reader may well paste, the error is held whole: it says what to change.
        if (row.says !== undefined) assert.deepEqual(result.errors, [row.says])
        assert.equal(where.door.requests.length, 0, 'no request is made')
        assert.equal(where.door.messages.length, 0)
      })
    }

    test('over http to another machine, or to a host that only looks like this one, and to a host with a `raw` label: nothing is asked of the proxy either', async (t) => {
      const proxy = await startProxy()
      t.after(() => proxy.close())
      const secret = OTHER_SECRET
      const where = `/api/hooks/WH-0007/${secret}`
      const HTTPS = refusedAddress('webhook', 'the address must start with https:// (http:// is taken for localhost only)')
      /** @type {{ address: string, says: string }[]} */
      const legs = [
        { address: `http://chat.example.test${where}`, says: HTTPS },
        { address: `http://localhost.example.test${where}`, says: HTTPS },
        { address: `http://notlocalhost${where}`, says: HTTPS },
        { address: `http://127.0.0.2${where}`, says: refusedAddress('webhook', 'the only IPv4 host taken is 127.0.0.1') },
        {
          address: `https://${GATEWAY}.raw.example.test${where}`,
          says: refusedAddress('webhook', 'the host holds a `raw` label, which is served unverified: remove `raw.` from the address'),
        },
      ]
      // Whatever would leave this machine would go to the proxy, and the proxy records it.
      const env = { http_proxy: proxy.url, https_proxy: proxy.url }
      const runs = await Promise.all(legs.map((leg) => act({ inputs: { webhook: leg.address, message: TEXT, retries: 2 }, env })))

      runs.forEach((result, n) => {
        const leg = legs[n] ?? { address: '', says: '' }
        check(result, { exit: 1, outputs: notPosted('invalid_input', null, 0), secrets: [leg.address, secret], unsaid: ['quokka', 'example.test', 'notlocalhost', '127.0.0.2'] })
        assertMasked(result, [leg.address, secret])
        // The error says what to change: the scheme, the host, or the `raw.` to remove.
        assert.deepEqual(result.errors, [leg.says])
      })
      assert.equal(proxy.connects.length, 0)
      assert.equal(proxy.requests.length, 0)
    })

    test('with fail-on-error false a refused input is a warning, and the step does not fail', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const result = await act({ inputs: { webhook: hook.url, message: TEXT, thread: 'quokka-17', 'fail-on-error': 'false' } })

      check(result, { exit: 0, outputs: notPosted('invalid_input', null, 0), secrets, unsaid: ['quokka'] })
      // The one line of the step is the warning: what an error would have said, and no error.
      assert.deepEqual(logged(result), [warningLine('webhook WH-0007: not posted (invalid_input): `thread` must be the id of a message: MSG- and digits, at most 40 characters')])
      assert.equal(door.requests.length, 0)
    })
  })

  // -------------------------------------------------------------------------

  describe('how the action was referenced', { concurrency: 4 }, () => {
    test('a warning for GITHUB_ACTION_REF=main and for a short SHA, none for a full SHA or a released version', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const refs = ['main', FULL_SHA.slice(0, 7), FULL_SHA, 'v1.4.2']
      const runs = await Promise.all(refs.map((ref, n) => act({ inputs: { webhook: hook.url, message: `the weekly digest, part ${n + 1}` }, env: { GITHUB_ACTION_REF: ref } })))

      // Pinned or not, the message is posted.
      for (const result of runs) check(result, { exit: 0, outputs: posted(result.outputs['message-id'] ?? ''), secrets, unsaid: ['weekly digest'] })
      // In which order the door took the four steps is this machine's to say: between them they hold its first four ids.
      assert.deepEqual(runs.map((result) => result.outputs['message-id']).sort(), ['MSG-000001', 'MSG-000002', 'MSG-000003', 'MSG-000004'])
      // A branch and a short SHA can move: the step says so once, in these words. A full SHA and a released version cannot.
      const moving = 'this action is referenced by a branch or a moving tag: pin it by the full SHA of a released commit, or by a released version'
      assert.deepEqual(runs.map((result) => result.warnings), [[moving], [moving], [], []])
      assert.equal(door.requests.length, 4)
      assert.equal(door.messages.length, 4)
    })
  })

  // -------------------------------------------------------------------------

  describe('TLS and the proxy', { concurrency: 4 }, () => {
    test('through a CONNECT proxy to a door over TLS; a certificate nobody signed is refused, also under NODE_TLS_REJECT_UNAUTHORIZED=0', async (t) => {
      const certificate = makeCertificate({ names: ['chat.test', 'localhost'] })
      const door = await openDoor(t, { tls: certificate })
      const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
      const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
      const password = 'stoat-s3cret/41'
      const proxy = await startProxy({ credentials: { username: 'runner', password }, routes: { 'chat.test:443': door } })
      t.after(() => proxy.close())
      const named = `https://chat.test${sender.path}`
      const local = `${door.originAt('localhost')}${sender.path}`
      const inputs = { channel: 'builds', retries: 2 }
      const lenient = { NODE_TLS_REJECT_UNAUTHORIZED: '0' }

      const [proxied, refused, refusedBehindProxy] = await Promise.all([
        // The certificate is trusted through NODE_EXTRA_CA_CERTS; the proxy is named the way a runner names it.
        act({ inputs: { ...inputs, sender: named, message: 'over TLS, through the proxy' }, env: { HTTPS_PROXY: proxy.authUrl }, extraCaCerts: certificate.cert }),
        act({ inputs: { ...inputs, sender: local, message: 'never arrives (stoat)' }, env: lenient }),
        act({ inputs: { ...inputs, sender: named, message: 'never arrives either (stoat)' }, env: { ...lenient, HTTPS_PROXY: proxy.authUrl } }),
      ])

      const proxySecrets = [password, encodeURIComponent(password), proxy.authUrl]
      check(proxied, { exit: 0, outputs: posted('MSG-000001'), secrets: [named, sender.credential, ...proxySecrets], unsaid: ['chat.test', 'through the proxy'] })
      assertMasked(proxied, [named, sender.credential])
      // Node itself writes a warning to stderr when that variable is set, so stderr is not empty in these two.
      check(refused, { exit: 1, outputs: notPosted('tls_error', null), secrets: [local, sender.credential], who: 'SN-0001', unsaid: ['stoat', 'localhost'], stderr: false })
      check(refusedBehindProxy, {
        exit: 1,
        outputs: notPosted('tls_error', null),
        secrets: [named, sender.credential, ...proxySecrets],
        who: 'SN-0001',
        unsaid: ['stoat', 'chat.test'],
        stderr: false,
      })

      // The door saw the one request whose certificate check passed, and posted it.
      assert.equal(door.requests.length, 1)
      assert.deepEqual([door.requests[0]?.method, door.requests[0]?.path], ['POST', sender.path])
      // The port is the one https has when none is named: the host goes without it.
      assert.equal(door.requests[0]?.headers['host'], 'chat.test')
      assert.equal(door.messages.length, 1)
      assert.deepEqual(door.messages[0]?.payload, { text: 'over TLS, through the proxy', channel: 'builds' })
      // The proxy was asked for a tunnel by each of the two steps that name it, with its credentials, and for nothing else.
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), Array(2).fill(['chat.test:443', 'tunnelled']))
      for (const connect of proxy.connects) assert.equal(connect.proxyAuthorization, `Basic ${Buffer.from(`runner:${password}`).toString('base64')}`)
      assert.equal(proxy.requests.length, 0)
    })

    test('a certificate for another name, and one whose time has ended, are refused though the step trusts their signer', async (t) => {
      const day = 24 * 60 * 60 * 1000
      const certificates = [
        makeCertificate({ names: ['other.test'] }),
        makeCertificate({ names: ['localhost'], validFrom: new Date(Date.now() - 3 * day), validTo: new Date(Date.now() - day) }),
      ]
      // Each of the two, as the step is and with NODE_TLS_REJECT_UNAUTHORIZED=0.
      const legs = await Promise.all(
        certificates.flatMap((certificate) =>
          [false, true].map(async (lenient) => {
            const door = await openDoor(t, { tls: certificate })
            const hook = door.addWebhook({ id: 'WH-0007' })
            const url = `${door.originAt('localhost')}${hook.path}`
            const result = await act({
              inputs: { webhook: url, message: 'never arrives (stoat)', retries: 2 },
              env: lenient ? { NODE_TLS_REJECT_UNAUTHORIZED: '0' } : {},
              extraCaCerts: certificate.cert,
            })
            return { door, hook, url, result, lenient }
          }),
        ),
      )

      for (const { door, hook, url, result, lenient } of legs) {
        assert.match(url, /^https:\/\/localhost:/)
        // Node itself writes a warning to stderr when that variable is set.
        check(result, { exit: 1, outputs: notPosted('tls_error', null), secrets: [url, hook.secret], who: 'WH-0007', unsaid: ['stoat', 'localhost', 'other.test'], stderr: !lenient })
        assert.equal(door.requests.length, 0, 'no request reaches the door')
        assert.equal(door.messages.length, 0)
      }
    })

    test('a door on this machine is never asked for through the proxy', async (t) => {
      const { door, hook, secrets } = await withWebhook(t)
      const proxy = await startProxy()
      t.after(() => proxy.close())
      const result = await act({ inputs: { webhook: hook.url, message: 'straight to the door' }, env: { http_proxy: proxy.url, https_proxy: proxy.url } })

      check(result, { exit: 0, outputs: posted('MSG-000001'), secrets, unsaid: ['straight to'] })
      assert.equal(door.requests.length, 1)
      assert.equal(door.messages.length, 1)
      assert.equal(proxy.connects.length, 0)
      assert.equal(proxy.requests.length, 0)
    })

    test('a proxy variable that names no http or https proxy is neither gone through nor gone past: a webhook ends network_error with no attempt, and a keyless sender after its one attempt, with its token never sent', async (t) => {
      // The variable names a scheme that is neither http nor https, at the port of a proxy that records whatever
      // reaches it.
      const proxy = await startProxy()
      t.after(() => proxy.close())
      const issuer = await startIssuer()
      t.after(() => issuer.close())
      const env = { https_proxy: `socks5://127.0.0.1:${proxy.port}` }
      const webhook = `https://chat.example.test/api/hooks/WH-0007/${OTHER_SECRET}`
      const keyless = `https://${GATEWAY}.gateway.example.test/api/senders/SN-0001`
      const message = 'this runner has a proxy that nothing goes through (stoat)'
      // Two repeats are allowed, and none is made.
      const [byAddress, byToken] = await Promise.all([
        act({ inputs: { webhook, message, retries: 2 }, env }),
        act({ inputs: { sender: keyless, channel: 'builds', message, retries: 2 }, env: { ...env, ...issuer.env } }),
      ])
      const unsaid = ['stoat', 'example.test', 'socks5', '127.0.0.1', GATEWAY]

      // A webhook's step asked nothing of anyone: it made no attempt.
      check(byAddress, { exit: 1, outputs: notPosted('network_error', null, 0), secrets: [webhook, OTHER_SECRET], who: 'WH-0007', unsaid })
      assert.deepEqual(byAddress.errors, [`webhook WH-0007: not posted (network_error): ${NO_ROUTE}`])

      // Keyless, the attempt began with the request for a token, which went to the service past the proxy: a host of
      // this machine is never asked for through one. The token it gave was masked as it arrived, and was not sent.
      assert.equal(issuer.requests.length, 1, 'one request for a token, and no repeat')
      assert.equal(issuer.tokens.length, 1)
      const token = issuer.tokens[0] ?? ''
      check(byToken, { exit: 1, outputs: notPosted('network_error', null, 1), secrets: [keyless, issuer.requestToken, token], who: 'SN-0001', unsaid })
      assertMasked(byToken, [keyless, issuer.requestToken, token])
      assert.deepEqual(byToken.errors, [`sender SN-0001: not posted (network_error): ${NO_ROUTE}`])

      // Nothing reached the proxy at the port the variable names.
      assert.equal(proxy.connects.length, 0)
      assert.equal(proxy.requests.length, 0)
    })
  })
})
