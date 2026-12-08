// The helpers' own tests: the mock door, the stand-in for the runner's
// ID-token service, the runner for the action as a child process, the mock
// proxy and the certificate maker. The other test files lean on them, so
// each is held here to what it says it does. At the end the real action runs
// against them, once on each route.

import assert from 'node:assert/strict'
import { X509Certificate, createHash, generateKeyPairSync, randomUUID, sign, verify } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import https from 'node:https'
import os from 'node:os'
import path from 'node:path'
import { after, before, describe, test } from 'node:test'

import { ACTION_MAIN, actionDefaults, assertMasked, assertNoSecret, inputEnv, parseOutputs, runAction } from './helpers/action.mjs'
import {
  LIMITS,
  MODES,
  WORDS,
  asksForJson,
  audienceFor,
  readBearer,
  readJson,
  readKey,
  scanMentions,
  send,
  startDoor,
  storedText,
  unusedPort,
} from './helpers/door.mjs'
import { ISSUER, decodeToken, signText, signToken, startIssuer } from './helpers/issuer.mjs'
import { openTunnel, startProxy } from './helpers/proxy.mjs'
import { makeCertificate } from './helpers/tls.mjs'

const JSON_TYPE = 'application/json; charset=utf-8'
const PLAIN_TYPE = 'text/plain; charset=utf-8'
const NO_SERVICE = '{"ok":false,"error":"no_service"}'
/** The one body of the mock's three refusals that need no lookup, whole. */
const FREE_REFUSAL = JSON.stringify({
  error:
    'the mock door answers this request without a lookup. 404: the path is not /api/hooks/<id>/<secret>, /api/senders/<id>/<credential>, or /api/senders/<id> sent with a bearer token; 405: a method other than POST; 400: a body of more than 16384 bytes',
})
const BACKSLASH = String.fromCharCode(92)
/** A fixed instant for the tests that move the door's clock. */
const NOON = Date.UTC(2026, 5, 15, 12, 0, 0)
const SECOND_CANISTER = 'rrkah-fqaaa-aaaaa-aaaaq-cai'

/**
 * @param {string} word
 * @returns {string} A refusal as JSON.
 */
const refused = (word) => `{"ok":false,"error":"${word}"}`

/**
 * A door that is closed when the test ends.
 * @param {import('node:test').TestContext} t
 * @param {Parameters<typeof startDoor>[0]} [options]
 */
async function openDoor(t, options) {
  const door = await startDoor(options)
  t.after(() => door.close())
  return door
}

/**
 * A door whose rate buckets never run dry, for a test that is not about them.
 * @param {import('node:test').TestContext} t
 */
function openWide(t) {
  return openDoor(t, { limits: { burst: 100_000 } })
}

/**
 * Post a body and ask for the answer in JSON.
 * @param {string} url
 * @param {string | Uint8Array} body
 * @param {Record<string, string | string[] | undefined>} [headers]
 */
function post(url, body, headers = {}) {
  return send(url, { headers: { 'content-type': 'application/json', accept: 'application/json', ...headers }, body })
}

/**
 * @param {string | Uint8Array} bytes
 * @returns {string}
 */
function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * A door with a sender that trusts the runs of a stand-in, both on one
 * stopped clock.
 * @param {import('node:test').TestContext} t
 */
async function keyless(t) {
  const door = await openWide(t)
  door.clock.set(NOON)
  const issuer = await startIssuer({ now: door.now })
  t.after(() => issuer.close())
  door.addKey(issuer.kid, issuer.publicKey)
  const channel = door.addChannel({ id: 'CH-0031', name: 'rollouts' })
  const sender = door.addSender({ id: 'SN-0001', channels: [channel], rules: [issuer.facts()] })
  const body = JSON.stringify({ channel: channel.id, text: 'a post with no credential' })
  const audience = audienceFor(door.gatewayId, sender.id, body)
  const url = `${door.origin}${sender.keylessPath}`
  /**
   * @param {string} token
   * @param {{ body?: string | Uint8Array, headers?: Record<string, string | undefined>, url?: string }} [more]
   */
  const postWith = (token, more = {}) => post(more.url ?? url, more.body ?? body, { authorization: `Bearer ${token}`, ...more.headers })
  return { door, issuer, channel, sender, body, audience, url, postWith, now: NOON / 1000 }
}

// ---------------------------------------------------------------------------

describe('door.mjs: addresses, and the refusals that need no lookup', () => {
  test('an address of another shape is 404 with one JSON line, with or without an Accept header', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook({ id: 'WH-0007', secret: 'ab'.repeat(32) })
    const sender = door.addSender({ id: 'SN-0001', credential: 'cd'.repeat(32) })
    const wrong = [
      `${hook.path}/`,
      `/api/hooks/WH-007/${hook.secret}`,
      `/api/hooks/WH-0000000007/${hook.secret}`,
      `/api/hooks/wh-0007/${hook.secret}`,
      `/api/hooks/WH-0007/${hook.secret.toUpperCase()}`,
      `/api/hooks/WH-0007/${hook.secret.slice(1)}`,
      `/api/hooks/WH-0007/${hook.secret}0`,
      `/api/hooks/WH-0007/${hook.secret}/find`,
      `/api/hooks/WH-0007/${hook.secret}/github`,
      `/API/hooks/WH-0007/${hook.secret}`,
      '/api/hooks/WH-0007',
      `/api/senders/SN-01/${sender.credential}`,
      `${sender.path}/`,
      `${sender.path}/Find`,
      `${sender.path}/find2`,
      `${sender.path}/${'a'.repeat(33)}`,
      `${sender.path}/find/more`,
      `/webhooks/${'0'.repeat(64)}`,
      '/api',
      '/',
    ]
    // Such an answer carries a certificate header. What the mock puts into it certifies nothing.
    const certificate = `certificate=:${Buffer.from('a mock certificate').toString('base64')}:, tree=:${Buffer.from('a mock tree').toString('base64')}:`
    for (const address of wrong) {
      for (const accept of [undefined, 'application/json']) {
        const answer = await send(`${door.origin}${address}`, { headers: { 'content-type': 'application/json', accept }, body: '{"text":"never posted"}' })
        assert.equal(answer.status, 404, address)
        assert.equal(answer.headers['content-type'], JSON_TYPE, address)
        assert.equal(answer.headers['access-control-allow-origin'], '*')
        assert.equal(answer.headers['ic-certificate'], certificate)
        assert.equal(answer.text, FREE_REFUSAL, address)
        assert.deepEqual(Object.keys(answer.json), ['error'], address)
      }
    }
    assert.equal(door.messages.length, 0)
    assert.ok(door.requests.every((request) => request.outcome === 'free' && request.route === 'none' && request.posted === false))
  })

  test('the path ends at the first question mark', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const answer = await post(`${hook.url}?from=ci&x=1`, '{"text":"with a query"}')
    assert.equal(answer.status, 200)
    assert.equal(door.requests[0]?.path, `${hook.path}?from=ci&x=1`)
    assert.equal(door.messages.length, 1)
  })

  test('the free refusals come in one order: address, method, size', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const sender = door.addSender()
    const tooLarge = `{"text":"${'y'.repeat(16_385 - 11)}"}`
    const largest = `{"text":"${'y'.repeat(16_384 - 11)}"}`
    assert.equal(Buffer.byteLength(tooLarge), 16_385)
    assert.equal(Buffer.byteLength(largest), 16_384)

    for (const url of [hook.url, sender.url]) {
      for (const method of ['GET', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
        const answer = await send(url, { method })
        assert.equal(answer.status, 405, method)
        assert.equal(answer.text, FREE_REFUSAL, method)
      }
      const over = await post(url, tooLarge)
      assert.equal(over.status, 400)
      assert.equal(over.text, FREE_REFUSAL)
      assert.equal(over.headers['content-type'], JSON_TYPE)
      // The method comes before the size.
      assert.equal((await send(url, { method: 'PUT', body: tooLarge })).status, 405)
    }
    // The shape comes before both.
    assert.equal((await post(`${hook.url}/`, tooLarge)).status, 404)
    assert.equal((await send(`${hook.url}/`, { method: 'GET' })).status, 404)
    assert.equal(door.messages.length, 0)

    // At the limit itself, to the byte, the door still takes the body.
    const read = await post(hook.url, largest)
    assert.equal(read.status, 200)
    assert.equal(door.messages.length, 1)

    const bodies = door.requests.filter((request) => request.outcome === 'free').map((request) => request.answer.body.toString())
    assert.equal(bodies.length, 16)
    assert.deepEqual([...new Set(bodies)], [FREE_REFUSAL], 'one body for 404, 405 and 400')
  })

  test("without its credential a sender's address is one only with a Bearer token that can be read", async (t) => {
    const door = await openWide(t)
    const sender = door.addSender()
    const url = `${door.origin}${sender.keylessPath}`
    const body = '{"channel":"CH-0001","text":"x"}'
    const unreadable = [undefined, '', 'Basic abc', 'Bearer', 'Bearer one two', 'Token abc', 'abc', 'Bearer\tabc', `Bearer ${'a'.repeat(8193)}`]
    for (const authorization of unreadable) {
      const answer = await post(url, body, { authorization })
      assert.equal(answer.status, 404, String(authorization).slice(0, 20))
      assert.equal(answer.text, FREE_REFUSAL)
      assert.equal(door.requests.at(-1)?.why, 'no_bearer_token')
      // Not a POST either: the address itself is none.
      assert.equal((await send(url, { method: 'GET', headers: { authorization } })).status, 404)
    }
    // With a token that can be read the address stands: the method and the size are judged next.
    assert.equal((await send(url, { method: 'GET', headers: { authorization: 'Bearer x' } })).status, 405)
    assert.equal((await send(url, { method: 'PUT', headers: { authorization: 'Bearer x' }, body })).status, 405)
    const large = await post(url, 'z'.repeat(16_385), { authorization: 'Bearer x' })
    assert.equal(large.status, 400)
    assert.equal(large.text, FREE_REFUSAL)
    // And then the door itself answers, in its own words.
    for (const authorization of ['Bearer x', 'bearer x', 'BEARER    x']) {
      const answer = await post(url, body, { authorization })
      assert.equal(answer.status, 404)
      assert.equal(answer.text, NO_SERVICE)
      assert.equal(door.requests.at(-1)?.route, 'keyless')
    }
  })

  test('readBearer gives the token of `Bearer <token>` however `Bearer` is capitalised and spaced, up to 8 192 characters, and null for anything else', () => {
    assert.equal(readBearer('Bearer abc.def'), 'abc.def')
    assert.equal(readBearer('bearer     abc'), 'abc')
    assert.equal(readBearer('BeArEr ~!'), '~!')
    assert.equal(readBearer(`Bearer ${'t'.repeat(8192)}`), 't'.repeat(8192))
    // The length that counts is the token's own, not the header's.
    assert.equal(readBearer(`Bearer${' '.repeat(9000)}x`), 'x')
    const none = [undefined, 7, '', 'Bearer', 'Bearer ', 'Bearerabc', 'Basic abc', 'abc', 'Bearer a b', 'Bearer\ta', ' Bearer a', 'Bearer a ', `Bearer ${'t'.repeat(8193)}`, `Bearer caf${String.fromCharCode(0xe9)}`]
    for (const header of none) assert.equal(readBearer(header), null, String(header).slice(0, 24))
  })

  test("a word after a sender's credential asks: it is answered in JSON and posts nothing", async (t) => {
    const door = await openWide(t)
    const channel = door.addChannel()
    const sender = door.addSender({ channels: [channel] })
    const body = JSON.stringify({ channel: channel.id, text: 'not a post' })
    assert.equal((await send(`${sender.url}/find`, { method: 'GET' })).status, 405)
    for (const word of ['find', 'update', 'delete', 'events', 'answer', 'x', 'a'.repeat(32)]) {
      const answer = await send(`${sender.url}/${word}`, { headers: { 'content-type': 'application/json', accept: 'text/plain' }, body })
      assert.equal(answer.status, 404, word)
      assert.equal(answer.headers['content-type'], JSON_TYPE)
      assert.equal(answer.text, refused('unknown_method'))
      assert.equal(door.requests.at(-1)?.route, 'ask')
    }
    const wrong = await send(`${door.origin}${sender.keylessPath}/${'0'.repeat(64)}/find`, { body })
    assert.equal(wrong.status, 404)
    assert.equal(wrong.text, NO_SERVICE)
    assert.equal(wrong.headers['content-type'], JSON_TYPE)
    const large = await send(`${sender.url}/find`, { body: 'z'.repeat(16_385) })
    assert.equal(large.status, 400)
    assert.equal(large.text, FREE_REFUSAL)
    assert.equal(door.messages.length, 0)
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: an answer as a word, or as JSON', () => {
  test('asksForJson: only application/json alone asks for JSON', () => {
    const asks = [
      'application/json',
      'APPLICATION/JSON',
      'Application/Json',
      '  application/json  ',
      '\tapplication/json',
      'application/json;q=0.2',
      'application/json;q=0',
      'application/json; profile=v1',
      'application/json ; x=y',
      `application/json;${'p'.repeat(183)}`,
    ]
    const asksNot = [
      undefined,
      '',
      '*/*',
      'text/html',
      'application/json, */*',
      'text/plain,application/json',
      'application/json,',
      'application/json; note="a,b"',
      'application/json5',
      'application/problem+json',
      'application /json',
      'json',
      `application/json;${'p'.repeat(184)}`,
    ]
    assert.equal(asks.at(-1)?.length, 200)
    assert.equal(asksNot.at(-1)?.length, 201)
    for (const accept of asks) assert.equal(asksForJson(accept), true, accept)
    for (const accept of asksNot) assert.equal(asksForJson(accept), false, String(accept))
  })

  test('a made post is `ok`, or a JSON document that names the message', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const body = '{"text":"the unit tests passed"}'

    const plain = await send(hook.url, { headers: { 'content-type': 'application/json' }, body })
    assert.equal(plain.status, 200)
    assert.equal(plain.headers['content-type'], PLAIN_TYPE)
    assert.equal(plain.headers['access-control-allow-origin'], '*')
    assert.equal(plain.text, 'ok')

    const json = await post(hook.url, body)
    assert.equal(json.status, 200)
    assert.equal(json.headers['content-type'], JSON_TYPE)
    assert.equal(json.headers['access-control-allow-origin'], '*')
    assert.equal(json.text, '{"ok":true,"id":"MSG-000002"}')
    assert.deepEqual(door.messages.map((message) => message.id), ['MSG-000001', 'MSG-000002'])

    for (const accept of ['application/json, text/plain, */*', '*/*', 'text/plain']) {
      assert.equal((await post(hook.url, body, { accept })).text, 'ok', accept)
    }
    assert.equal((await post(hook.url, body, { accept: 'Application/JSON; q=0.4' })).headers['content-type'], JSON_TYPE)
    // Of two Accept headers the first is read.
    assert.equal((await post(hook.url, body, { accept: ['application/json', 'text/plain'] })).headers['content-type'], JSON_TYPE)
    assert.equal((await post(hook.url, body, { accept: ['text/plain', 'application/json'] })).text, 'ok')
  })

  test('the payload `{}` is refused with the word no_text as plain text, and with `{"ok":false,"error":"no_text"}` when the request has Accept: application/json', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const plain = await send(hook.url, { headers: { 'content-type': 'application/json' }, body: '{}' })
    assert.equal(plain.status, 400)
    assert.equal(plain.headers['content-type'], PLAIN_TYPE)
    assert.equal(plain.headers['access-control-allow-origin'], '*')
    assert.equal(plain.text, 'no_text')
    const json = await post(hook.url, '{}')
    assert.equal(json.status, 400)
    assert.equal(json.headers['content-type'], JSON_TYPE)
    assert.equal(json.text, '{"ok":false,"error":"no_text"}')
  })

  test('the mock numbers its messages: MSG-, then the number in six digits or more', async (t) => {
    const door = await openDoor(t, { firstMessage: 999_999 })
    const hook = door.addWebhook()
    assert.equal((await post(hook.url, '{"text":"a"}')).text, '{"ok":true,"id":"MSG-999999"}')
    assert.equal((await post(hook.url, '{"text":"b"}')).text, '{"ok":true,"id":"MSG-1000000"}')
  })

  test('every word has its one status', () => {
    assert.deepEqual(
      { ...WORDS },
      {
        ok: 200,
        invalid_payload: 400,
        no_text: 400,
        content_blocked: 400,
        invalid_reference: 400,
        button_text_too_long: 400,
        action_id_too_long: 400,
        button_value_too_long: 400,
        confirm_too_long: 400,
        too_many_buttons: 400,
        duplicate_action_id: 400,
        forbidden: 403,
        not_trusted: 403,
        no_service: 404,
        channel_not_found: 404,
        thread_not_found: 404,
        unknown_method: 404,
        channel_is_archived: 410,
        rate_limited: 429,
        try_again_later: 503,
      },
    )
  })
})

// ---------------------------------------------------------------------------

describe("door.mjs: a webhook, in the door's order", () => {
  test('bytes that are no UTF-8 are a payload like any other: refused after the address, the channel and the bucket', async (t) => {
    const door = await openDoor(t, { limits: { burst: 2 } })
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const wrongSecret = `${door.origin}/api/hooks/${hook.id}/${'0'.repeat(64)}`
    const noText = Buffer.from([0x7b, 0xc3, 0x28, 0x7d])

    // The address comes first: under a wrong secret nobody looks at the body.
    const stranger = await post(wrongSecret, noText)
    assert.equal(stranger.status, 404)
    assert.equal(stranger.text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'wrong_secret')

    // At the webhook's own address the payload is refused, and the bucket has been charged for it.
    const bytes = await post(hook.url, noText)
    assert.equal(bytes.status, 400)
    assert.equal(bytes.text, refused('invalid_payload'))
    assert.equal(door.requests.at(-1)?.why, 'body_not_readable')
    assert.equal((await send(hook.url, { body: noText })).text, 'invalid_payload')
    assert.equal((await post(hook.url, noText)).text, refused('rate_limited'))

    // An archived channel answers before any body is read.
    door.resetBuckets()
    door.archive(hook.channel)
    assert.equal((await post(hook.url, noText)).text, refused('channel_is_archived'))
    assert.equal(door.messages.length, 0)
  })

  test("a webhook's address is 404 no_service when no webhook has its id, when its secret is not that webhook's, and when the webhook is stopped or of a kind that takes no posts", async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook({ id: 'WH-0007' })
    const stopped = door.addWebhook({ active: false })
    const github = door.addWebhook({ kind: 'github' })
    const older = door.addWebhook({ kind: 'older' })
    const addresses = [
      `${door.origin}/api/hooks/WH-9999/${hook.secret}`,
      `${door.origin}/api/hooks/WH-0007/${'1'.repeat(64)}`,
      stopped.url,
      github.url,
      older.url,
    ]
    for (const url of addresses) {
      const json = await post(url, '{"text":"x"}')
      assert.equal(json.status, 404)
      assert.equal(json.headers['content-type'], JSON_TYPE)
      assert.equal(json.text, NO_SERVICE)
      const plain = await send(url, { body: '{"text":"x"}' })
      assert.equal(plain.status, 404)
      assert.equal(plain.headers['content-type'], PLAIN_TYPE)
      assert.equal(plain.text, 'no_service')
    }
    assert.equal(door.messages.length, 0)
  })

  test('a repeat under a key the webhook remembers gets the first answer again, though the channel is archived, the bucket empty and the body no JSON', async (t) => {
    const door = await openDoor(t, { limits: { burst: 1 } })
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': 'run-4471-attempt-1' }
    const first = await post(hook.url, '{"text":"the first post"}', key)
    assert.equal(first.status, 200)
    door.archive(hook.channel)

    const again = await post(hook.url, 'no JSON at all', key)
    assert.equal(again.status, 200)
    assert.equal(again.text, first.text)
    assert.equal(door.requests.at(-1)?.why, 'key_repeat')
    assert.equal((await send(hook.url, { headers: key, body: '[]' })).text, 'ok')
    assert.equal(door.messages.length, 1)

    // Without the key the archived channel answers, before the empty bucket and the bad body.
    const without = await post(hook.url, 'no JSON at all')
    assert.equal(without.status, 410)
    assert.equal(without.text, refused('channel_is_archived'))
  })

  test('the channel, then the bucket, then the payload', async (t) => {
    const door = await openDoor(t)
    door.clock.set(NOON)

    const archived = door.addWebhook()
    door.archive(archived.channel)
    const closed = await post(archived.url, 'no JSON at all')
    assert.equal(closed.status, 410)
    assert.equal(closed.text, refused('channel_is_archived'))
    assert.equal((await send(archived.url, { body: '{"text":"x"}' })).text, 'channel_is_archived')
    door.archive(archived.channel, false)
    assert.equal((await post(archived.url, '{"text":"back"}')).status, 200)

    const orphan = door.addWebhook()
    door.channels.delete(orphan.channel)
    assert.equal((await post(orphan.url, 'no JSON at all')).text, NO_SERVICE)
    const direct = door.addWebhook({ channel: door.addChannel({ kind: 'direct' }) })
    assert.equal((await post(direct.url, '{"text":"x"}')).text, NO_SERVICE)

    // Six bodies that are no JSON in one instant: the bucket is charged before the payload is judged.
    const hook = door.addWebhook()
    const answers = []
    for (let i = 0; i < 6; i += 1) answers.push(await post(hook.url, 'no JSON at all'))
    assert.deepEqual(answers.map((answer) => answer.status), [400, 400, 400, 400, 400, 429])
    assert.equal(answers[0]?.text, refused('invalid_payload'))
    assert.equal(answers[5]?.text, refused('rate_limited'))
    assert.equal(answers[5]?.headers['retry-after'], '1')
    assert.equal(answers[4]?.headers['retry-after'], undefined)
  })

  test('anything but a single JSON object is invalid_payload', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const nested = (/** @type {number} */ lists) => `{"text":"nested","more":${'['.repeat(lists)}${']'.repeat(lists)}}`
    const invalid = [
      'the build passed',
      '["a","list"]',
      '',
      '"a text"',
      '42',
      'null',
      '{"text":"x"} and more',
      '{"text":"x"}{"text":"y"}',
      '{"text":"x",}',
      "{'text':'x'}",
      // The escape of half a pair stands for no character by itself: a first half needs the second right behind it, and a second half never comes first.
      `{"text":"${BACKSLASH}ud83d"}`,
      `{"text":"${BACKSLASH}ud83d and then a word"}`,
      `{"text":"${BACKSLASH}ud83d${BACKSLASH}u0041"}`,
      `{"text":"${BACKSLASH}ude80"}`,
      `{"text":"${BACKSLASH}ude80${BACKSLASH}ud83d"}`,
      `{"text":"${BACKSLASH}x41"}`,
      '{"text":"a\tb"}',
      `{"text":"lists that are never closed","more":${'['.repeat(6000)}`,
      ' {"text":"a blank before"}',
      '{"text":"a line break after"}\n',
      `${String.fromCharCode(0xfeff)}{"text":"a byte-order mark"}`,
    ]
    for (const body of invalid) {
      const answer = await post(hook.url, body)
      assert.equal(answer.status, 400, body.slice(0, 40))
      assert.equal(answer.text, refused('invalid_payload'), body.slice(0, 40))
    }
    assert.equal((await send(hook.url, { body: 'x' })).text, 'invalid_payload')
    assert.equal(door.messages.length, 0)
    // In the door's records a body of no byte has a reason of its own.
    assert.equal((await post(hook.url, '')).status, 400)
    assert.equal(door.requests.at(-1)?.why, 'empty_payload')
    assert.equal((await post(hook.url, '[]')).status, 400)
    assert.equal(door.requests.at(-1)?.why, 'not_a_json_object')

    // However deep a payload is nested, it is read: 6 000 lists inside each other fit in a body.
    const posted = [nested(6000), `{"text":"${BACKSLASH}ud83d${BACKSLASH}ude80 a pair"}`, '{ "text" : "blanks inside" , "n" : [ 1 , 2 ] }', '{"text":"a/b","a":-1.5e3,"b":true,"c":null}']
    for (const body of posted) assert.equal((await post(hook.url, body)).status, 200, body.slice(0, 40))
    assert.equal(door.messages[0]?.payloadText, posted[0])
    assert.equal(door.messages[1]?.payload.text, `${String.fromCodePoint(0x1f680)} a pair`)
    assert.deepEqual(door.messages[3]?.payload, { text: 'a/b', a: -1500, b: true, c: null })
  })

  test('a payload that states a key twice, at any depth, is no payload to the mock', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    for (const body of ['{"text":"one","text":"two"}', '{"text":"x","attachments":[{"title":"a","title":"a"}]}', '{"text":"x","more":{"":1,"":2}}']) {
      const answer = await post(hook.url, body)
      assert.equal(answer.status, 400, body)
      assert.equal(answer.text, refused('invalid_payload'), body)
      assert.equal(door.requests.at(-1)?.why, 'not_a_json_object')
    }
    // The same key in two objects is stated once in each.
    assert.equal((await post(hook.url, '{"text":"once","attachments":[{"title":"a"},{"title":"a"}]}')).status, 200)
    assert.equal(door.messages.length, 1)

    assert.deepEqual(readJson('{"a":{"b":1,"b":2}}'), { ok: false })
    assert.deepEqual(readJson('{"a":1,"a":1}'), { ok: false })
    // A key named `__proto__` is a key like any other, and is kept as one.
    const read = readJson('{"a":{"b":1},"__proto__":{"c":3}}')
    assert.deepEqual(read, { ok: true, value: JSON.parse('{"a":{"b":1},"__proto__":{"c":3}}') })
    assert.deepEqual(read.ok ? Object.keys(read.value) : [], ['a', '__proto__'])
    assert.deepEqual(readJson('[7, "x", null]'), { ok: true, value: [7, 'x', null] })
    // On request a number comes as it was spelled.
    const spelled = readJson('{"n":1e2}', { rawNumbers: true })
    assert.equal(spelled.ok ? spelled.value.n.raw : null, '1e2')
  })

  test('something to show, then the thread, then the data-loss rule', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const nothing = [
      '{}',
      '{"text":""}',
      '{"text":"     "}',
      '{"text":17}',
      '{"icon_url":"https://ci.test/logo.png","note":"no field that is shown"}',
      '{"blocks":[{"type":"divider"}]}',
      '{"text":" \\n\\t "}',
      '{"blocks":[{"type":"image","image_url":"https://images.test/a.png"}]}',
      '{"blocks":[{"type":"section","text":{"type":"mrkdwn","text":"  "}}]}',
      '{"attachments":[{"color":"#2eb886"}]}',
      '{"attachments":[{"color":"#2eb886","footer":"run 9, 3 min"}]}',
      '{"attachments":["a text is no card"],"blocks":[7]}',
    ]
    for (const body of nothing) {
      const answer = await post(hook.url, body)
      assert.equal(answer.status, 400, body)
      assert.equal(answer.text, refused('no_text'), body)
    }
    assert.equal(door.messages.length, 0)

    // A card or a block has something to show as soon as it holds words: a string under `title` or under `text`.
    for (const body of ['{"attachments":[{"color":"#2eb886","title":"run 9, 3 min"}]}', '{"blocks":[{"type":"header","text":{"type":"plain_text","text":"Nightly"}}]}']) {
      assert.equal((await post(hook.url, body)).status, 200, body)
    }
    assert.deepEqual(door.messages.map((message) => message.text), ['run 9, 3 min', 'Nightly'])

    // Nothing to show is said before the thread is looked for.
    assert.equal((await post(hook.url, '{"thread_ts":"MSG-999999"}')).text, refused('no_text'))
    // The thread is looked for before the data-loss rule is asked.
    door.blockContent(/sk-test-[0-9]+/)
    const missing = await post(hook.url, '{"text":"the key is sk-test-12345","thread_ts":"MSG-999999"}')
    assert.equal(missing.status, 404)
    assert.equal(missing.text, refused('thread_not_found'))
    const blocked = await post(hook.url, '{"text":"the key is sk-test-12345"}')
    assert.equal(blocked.status, 400)
    assert.equal(blocked.text, refused('content_blocked'))
    assert.equal((await send(hook.url, { body: '{"text":"sk-test-1"}' })).text, 'content_blocked')
    assert.equal((await post(hook.url, '{"text":"no key here"}')).status, 200)
    assert.equal(door.messages.length, 3)
  })

  test('the data-loss rule is a pattern, a text, a function, or none', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const body = '{"text":"card 4000 1234"}'
    door.blockContent(/[0-9]{4} [0-9]{4}/g)
    assert.equal((await post(hook.url, body)).status, 400)
    assert.equal((await post(hook.url, body)).status, 400, 'a pattern with the g flag is asked afresh each time')
    door.blockContent('card 4000')
    assert.equal((await post(hook.url, body)).text, refused('content_blocked'))
    door.blockContent((text) => text.length > 100)
    assert.equal((await post(hook.url, body)).status, 200)
    door.blockContent(null)
    assert.equal((await post(hook.url, body)).status, 200)
    // The rule is asked about the stored text, where an entity has become its character.
    door.blockContent('a < b')
    assert.equal((await post(hook.url, '{"text":"a &lt; b"}')).text, refused('content_blocked'))
    assert.equal((await post(hook.url, '{"text":"a &amp;lt; b"}')).status, 200)
  })

  test('thread_ts set to a message id of the same conversation puts the post in that thread; any other value but null and the empty text is 404 thread_not_found', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const other = door.addWebhook()
    const root = (await post(hook.url, '{"text":"the build started"}')).json.id
    const elsewhere = (await post(other.url, '{"text":"in another channel"}')).json.id

    const reply = await post(hook.url, JSON.stringify({ text: 'the tests are green', thread_ts: root }))
    assert.equal(reply.status, 200)
    assert.equal(door.messages[2]?.thread, root)
    // A reply can be named in thread_ts as well: the new message then hangs under that reply's root.
    const nested = await post(hook.url, JSON.stringify({ text: 'and deployed', thread_ts: reply.json.id }))
    assert.equal(nested.status, 200)
    assert.equal(door.messages[3]?.thread, root)
    assert.equal(door.messages[3]?.conversation, hook.channel)

    for (const none of [null, '']) {
      assert.equal((await post(hook.url, JSON.stringify({ text: 'no thread', thread_ts: none }))).status, 200)
      assert.equal(door.messages.at(-1)?.thread, null)
    }
    const refusals = ['MSG-424242', root.toLowerCase(), ` ${root}`, `${root} `, elsewhere, 1733000000.25, 0, true, [root], { id: root }]
    const count = door.messages.length
    for (const value of refusals) {
      const answer = await post(hook.url, JSON.stringify({ text: 'x', thread_ts: value }))
      assert.equal(answer.status, 404, JSON.stringify(value))
      assert.equal(answer.text, refused('thread_not_found'))
    }
    assert.equal((await send(hook.url, { body: '{"text":"x","thread_ts":"MSG-424242"}' })).text, 'thread_not_found')
    assert.equal(door.messages.length, count)
  })

  test('a webhook reads neither `channel` nor `reference`, and holds buttons to no rule', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const body = JSON.stringify({
      channel: 'CH-0999',
      reference: 'job-12',
      text: 'twice',
      blocks: [{ type: 'actions', elements: [1, 2].map(() => ({ type: 'button', text: { type: 'plain_text', text: 'Go' }, action_id: 'go' })) }],
    })
    assert.equal((await post(hook.url, body)).text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal((await post(hook.url, body)).text, '{"ok":true,"id":"MSG-000002"}')
    assert.deepEqual(door.messages.map((message) => [message.conversation, message.reference, message.via, message.webhook, message.sender]), [
      [hook.channel, null, 'webhook', hook.id, null],
      [hook.channel, null, 'webhook', hook.id, null],
    ])
  })

  test('a body is the payload, with or without a content type', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    assert.equal((await send(hook.url, { body: '{"text":"no content type"}' })).status, 200)
    assert.equal((await send(hook.url, { headers: { 'content-type': 'text/plain' }, body: '{"text":"another type"}' })).status, 200)
    assert.equal(door.messages.length, 2)
    assert.deepEqual(door.messages.map((message) => message.payloadText), ['{"text":"no content type"}', '{"text":"another type"}'])
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: the Idempotency-Key', () => {
  test('readKey: a key is 1 to 128 characters of printable ASCII, and every other value gives null', () => {
    assert.equal(readKey('run-1'), 'run-1')
    assert.equal(readKey('run 1 try 2'), 'run 1 try 2')
    assert.equal(readKey('k'.repeat(128)), 'k'.repeat(128))
    assert.equal(readKey('~!@#$%^&*()'), '~!@#$%^&*()')
    // A blank is a character of a key like any other, at its ends too.
    assert.equal(readKey(' run 1 '), ' run 1 ')
    for (const none of [undefined, 9, '', 'k'.repeat(129), 'a\tb', 'a\nb', `caf${String.fromCharCode(0xe9)}`, String.fromCharCode(0x7f)]) {
      assert.equal(readKey(none), null, JSON.stringify(none))
    }
  })

  test('under a key already used the door answers 200, names the first message again and makes no second one, even when the new body is not JSON, or not text at all', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': randomUUID() }
    const first = await post(hook.url, '{"text":"deploy 88 started"}', key)
    const second = await post(hook.url, '{"text":"something else entirely"}', key)
    assert.equal(first.text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal(second.status, 200)
    assert.deepEqual(second.body, first.body)
    assert.equal(Object.hasOwn(second.json, 'existed'), false)
    assert.equal((await send(hook.url, { headers: key, body: 'not even JSON' })).text, 'ok')
    assert.equal(door.messages.length, 1)
    assert.equal(door.messages[0]?.key, key['idempotency-key'])
    assert.equal(door.messages[0]?.payload.text, 'deploy 88 started')
    assert.deepEqual(door.requests.map((request) => [request.posted, request.message, request.why]), [
      [true, 'MSG-000001', 'posted'],
      [false, 'MSG-000001', 'key_repeat'],
      [false, 'MSG-000001', 'key_repeat'],
    ])
    // The same for bytes that are no text at all.
    assert.deepEqual((await post(hook.url, Buffer.from([0xff, 0xfe, 0xfd]), key)).body, first.body)
    assert.equal(door.messages.length, 1)
  })

  test('a malformed key is no key: nothing is refused, and each post is made', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    for (const key of ['k'.repeat(129), 'tab\tinside', `caf${String.fromCharCode(0xe9)}`]) {
      const before = door.messages.length
      assert.equal((await post(hook.url, '{"text":"once"}', { 'idempotency-key': key })).status, 200)
      assert.equal((await post(hook.url, '{"text":"twice"}', { 'idempotency-key': key })).status, 200)
      assert.equal(door.messages.length, before + 2)
      assert.equal(door.messages.at(-1)?.key, null)
    }
    // Spaces inside a key are part of it.
    assert.equal((await post(hook.url, '{"text":"a"}', { 'idempotency-key': 'run 9 try 1' })).status, 200)
    assert.equal((await post(hook.url, '{"text":"b"}', { 'idempotency-key': 'run 9 try 1' })).json.id, door.messages.at(-1)?.id)
    assert.equal((await post(hook.url, '{"text":"c"}', { 'idempotency-key': 'run 9 try 2' })).json.id, 'MSG-000008')
  })

  test('a key is remembered with the message it made and not before: after a 400, a 405 and a 503 the same key posts', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': 'job-31' }
    assert.equal((await post(hook.url, '{}', key)).status, 400)
    assert.equal((await post(hook.url, 'x'.repeat(16_385), key)).status, 400)
    assert.equal((await send(hook.url, { method: 'GET', headers: key })).status, 405)
    door.away({ holdMs: 10 })
    assert.equal((await post(hook.url, '{"text":"while away"}', key)).status, 503)
    door.back()
    const made = await post(hook.url, '{"text":"now it lands"}', key)
    assert.equal(made.status, 200)
    assert.equal(door.messages.length, 1)
    assert.equal(door.messages[0]?.payload.text, 'now it lands')
  })

  test('a remembered key lasts 24 hours, counted from the post that made the message, and a repeat does not renew it', async (t) => {
    const door = await openWide(t)
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': ['nightly', '2026-06-15'].join('-') }
    const first = (await post(hook.url, '{"text":"one"}', key)).json.id
    door.clock.advance(12 * 3_600_000)
    assert.equal((await post(hook.url, '{"text":"two"}', key)).json.id, first)
    door.clock.advance(12 * 3_600_000 - 1)
    assert.equal((await post(hook.url, '{"text":"three"}', key)).json.id, first)
    door.clock.advance(1)
    const later = (await post(hook.url, '{"text":"four"}', key)).json.id
    assert.deepEqual([first, later], ['MSG-000001', 'MSG-000002'])
    assert.equal(door.messages.length, 2)
    assert.equal((await post(hook.url, '{"text":"five"}', key)).json.id, later)

    // A day on, the key is past its time: it leaves the memory when the next key comes in.
    door.clock.advance(24 * 3_600_000)
    assert.equal((await post(hook.url, '{"text":"six"}', { 'idempotency-key': 'the day after' })).status, 200)
    assert.deepEqual([...hook.keys.keys()], ['the day after'])
  })

  test('every webhook and every sender has a memory of its own, and a full one forgets its oldest key', async (t) => {
    const door = await openDoor(t, { limits: { burst: 100_000, webhookKeys: 2, senderKeys: 3 } })
    const one = door.addWebhook()
    const two = door.addWebhook()
    /** @param {Record<string, any>} hook @param {string} key */
    const say = async (hook, key) => (await post(hook.url, '{"text":"x"}', { 'idempotency-key': key })).json.id
    // The same key at another webhook posts.
    assert.deepEqual([await say(one, 'a'), await say(two, 'a')], ['MSG-000001', 'MSG-000002'])
    assert.deepEqual([await say(one, 'b'), await say(one, 'c')], ['MSG-000003', 'MSG-000004'])
    assert.deepEqual([await say(one, 'b'), await say(one, 'c')], ['MSG-000003', 'MSG-000004'])
    // The oldest key was forgotten when the third arrived: under it a new message is made.
    assert.equal(await say(one, 'a'), 'MSG-000005')

    // A sender's memory is its own as well, and holds as many keys as the limit for senders says: three here.
    const channel = door.addChannel({ name: 'builds' })
    const here = door.addSender({ channels: [channel] })
    const there = door.addSender({ channels: [channel] })
    /** @param {Record<string, any>} sender @param {string} key @param {string} [reference] */
    const tell = async (sender, key, reference) => (await post(sender.url, JSON.stringify({ channel: 'builds', text: 'x', reference }), { 'idempotency-key': key })).json.id
    assert.deepEqual([await tell(here, 'a', 'item-1'), await tell(there, 'a'), await tell(here, 'b')], ['MSG-000006', 'MSG-000007', 'MSG-000008'])
    // A third key, remembered for a repeat by its reference, has room beside the two.
    assert.deepEqual([await tell(here, 'c', 'item-1'), await tell(here, 'a')], ['MSG-000006', 'MSG-000006'])
    // With a fourth key the first one is forgotten. For the second sender nothing has changed.
    assert.deepEqual([await tell(here, 'd'), await tell(here, 'b'), await tell(here, 'a'), await tell(there, 'a')], ['MSG-000009', 'MSG-000008', 'MSG-000010', 'MSG-000007'])
    assert.equal(door.messages.length, 10)
    assert.equal(LIMITS.webhookKeys, 500)
    assert.equal(LIMITS.senderKeys, 5000)
    assert.equal(LIMITS.keyMs, 86_400_000)
  })

  test('door.erase(id) removes the message and frees its key: the next post under that key makes a new message', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': 'k-1' }
    const first = (await post(hook.url, '{"text":"x"}', key)).json.id
    door.erase(first)
    assert.equal(door.messages.length, 0)
    assert.deepEqual([first, (await post(hook.url, '{"text":"x"}', key)).json.id], ['MSG-000001', 'MSG-000002'])
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: the rate bucket, on a clock the test sets', () => {
  test('five posts at once, then one a second; a refused post takes nothing', async (t) => {
    const door = await openDoor(t)
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const say = () => post(hook.url, '{"text":"tick"}')
    for (let i = 0; i < 5; i += 1) assert.equal((await say()).status, 200)
    const sixth = await say()
    assert.equal(sixth.status, 429)
    assert.equal(sixth.text, refused('rate_limited'))
    assert.equal(sixth.headers['retry-after'], '1')
    assert.equal((await send(hook.url, { body: '{"text":"tick"}' })).text, 'rate_limited')
    for (let i = 0; i < 10; i += 1) assert.equal((await say()).status, 429)

    door.clock.advance(999)
    assert.equal((await say()).status, 429)
    door.clock.advance(1)
    assert.equal((await say()).status, 200)
    assert.equal((await say()).status, 429)

    // The bucket fills continuously: two and a half seconds are two posts and half of a third.
    door.clock.advance(2500)
    assert.deepEqual([(await say()).status, (await say()).status, (await say()).status], [200, 200, 429])
    door.clock.advance(500)
    assert.equal((await say()).status, 200)

    // It never holds more than five.
    door.clock.advance(3_600_000)
    const burst = []
    for (let i = 0; i < 7; i += 1) burst.push((await say()).status)
    assert.deepEqual(burst, [200, 200, 200, 200, 200, 429, 429])
    assert.equal(door.messages.length, 14)
  })

  test('at a webhook the bucket is charged after the address, the key and the channel, and before the payload', async (t) => {
    const door = await openDoor(t, { limits: { burst: 6 } })
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const root = (await post(hook.url, '{"text":"root"}', { 'idempotency-key': 'k' })).json.id

    // None of these takes a post out of the bucket.
    for (let i = 0; i < 8; i += 1) {
      assert.equal((await post(hook.url, '{"text":"again"}', { 'idempotency-key': 'k' })).status, 200)
      assert.equal((await post(`${door.origin}/api/hooks/${hook.id}/${'0'.repeat(64)}`, '{"text":"x"}')).status, 404)
      assert.equal((await send(hook.url, { method: 'GET' })).status, 405)
      assert.equal((await post(hook.url, 'x'.repeat(16_385))).status, 400)
    }
    door.archive(hook.channel)
    for (let i = 0; i < 8; i += 1) assert.equal((await post(hook.url, '{"text":"x"}')).status, 410)
    door.archive(hook.channel, false)

    // Each of these does: five posts are left of the six.
    door.blockContent('forbidden word')
    assert.equal((await post(hook.url, Buffer.from([0xff]))).text, refused('invalid_payload'))
    assert.equal((await post(hook.url, 'no JSON')).text, refused('invalid_payload'))
    assert.equal((await post(hook.url, '{}')).text, refused('no_text'))
    assert.equal((await post(hook.url, '{"text":"x","thread_ts":"MSG-777777"}')).text, refused('thread_not_found'))
    assert.equal((await post(hook.url, '{"text":"a forbidden word"}')).text, refused('content_blocked'))
    assert.equal((await post(hook.url, JSON.stringify({ text: 'one too many', thread_ts: root }))).status, 429)
    assert.equal(door.messages.length, 1)
  })

  test("a sender has one bucket for each conversation, shared by its two addresses, charged after the channel", async (t) => {
    const k = await keyless(t)
    const { door, sender, channel, issuer } = k
    door.limits.burst = 2
    const second = door.addChannel({ id: 'CH-0032', name: 'alerts' })
    door.accept(sender, second)
    const to = (/** @type {string} */ id, /** @type {Record<string, unknown>} */ more = {}) => JSON.stringify({ channel: id, text: 'x', ...more })

    // None of these takes a post out of the bucket.
    door.archive(second)
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await post(sender.url, 'no JSON')).text, refused('invalid_payload'))
      assert.equal((await post(sender.url, to(channel.id, { reference: 5 }))).text, refused('invalid_reference'))
      assert.equal((await post(sender.url, to('CH-4040'))).text, refused('channel_not_found'))
      assert.equal((await post(sender.url, to(second.id))).text, refused('channel_is_archived'))
    }
    door.archive(second, false)

    // Each of these does: nothing to show, and a thread that is not there.
    assert.equal((await post(sender.url, JSON.stringify({ channel: channel.id }))).text, refused('no_text'))
    assert.equal((await post(sender.url, to(channel.id, { thread_ts: 'MSG-777777' }))).text, refused('thread_not_found'))
    const dry = await post(sender.url, to(channel.id))
    assert.equal(dry.status, 429)
    assert.equal(dry.headers['retry-after'], '1')

    // The keyless address meets the same bucket.
    const body = to(channel.id)
    const token = issuer.mint(audienceFor(door.gatewayId, sender.id, body))
    assert.equal((await k.postWith(token, { body })).status, 429)
    // Another conversation has a bucket of its own.
    assert.equal((await post(sender.url, to(second.id))).status, 200)
    assert.equal((await post(sender.url, to(second.id))).status, 200)
    assert.equal((await post(sender.url, to(second.id))).status, 429)

    door.resetBuckets()
    assert.equal((await post(sender.url, to(channel.id))).status, 200)
  })

  test('a repeat takes nothing out of a bucket: by its key, or by its reference', async (t) => {
    const door = await openDoor(t, { limits: { burst: 2 } })
    door.clock.set(NOON)
    const channel = door.addChannel({ name: 'releases' })
    const sender = door.addSender({ channels: [channel] })
    const body = '{"channel":"releases","text":"release 12 is out","reference":"release-12"}'
    const first = await post(sender.url, body, { 'idempotency-key': 'k-12' })
    assert.equal(first.status, 200)
    for (let i = 0; i < 6; i += 1) {
      assert.equal((await post(sender.url, body, { 'idempotency-key': 'k-12' })).text, first.text)
      assert.equal((await post(sender.url, body)).text, `{"ok":true,"id":"${first.json.id}","existed":true}`)
    }
    // One post is left of the two, and then none.
    assert.equal((await post(sender.url, '{"channel":"releases","text":"another"}')).status, 200)
    assert.equal((await post(sender.url, '{"channel":"releases","text":"one too many"}')).status, 429)
    // At an empty bucket a repeat is still answered with the first id.
    assert.equal((await post(sender.url, body, { 'idempotency-key': 'k-12' })).text, first.text)
    assert.equal((await post(sender.url, body)).json.existed, true)
    assert.equal(door.messages.length, 2)
  })

  test('the figures can be set: the burst, the pace, and the Retry-After that is answered', async (t) => {
    const door = await openDoor(t, { limits: { burst: 1, perSecond: 4 } })
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const say = () => post(hook.url, '{"text":"x"}')
    assert.equal((await say()).status, 200)
    assert.equal((await say()).headers['retry-after'], '1')
    door.clock.advance(250)
    assert.equal((await say()).status, 200)
    door.limits.perSecond = 0.25
    door.limits.retryAfter = null
    assert.equal((await say()).headers['retry-after'], '4')
    door.limits.retryAfter = 0
    assert.equal((await say()).headers['retry-after'], '0')
    assert.deepEqual(
      { ...LIMITS },
      { bodyBytes: 16_384, burst: 5, perSecond: 1, retryAfter: null, webhookKeys: 500, senderKeys: 5000, keyMs: 86_400_000, usedTokens: 2000, rules: 20, storedChars: 8000 },
    )
  })

  test('a bucket counts a held post from its arrival, not from its delivery, and a clock that is set back takes nothing out of it', async (t) => {
    const door = await openDoor(t)
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const say = (/** @type {string} */ text) => post(hook.url, JSON.stringify({ text }))
    // Noon: five posts empty the bucket.
    for (let i = 0; i < 5; i += 1) assert.equal((await say('at noon')).status, 200)

    // A second on the backend is away, and the three posts that come in together are held.
    door.clock.advance(1000)
    door.away({ holdMs: 60_000 })
    const held = ['first', 'second', 'third'].map((text) => say(text))
    await door.waitFor(() => door.requests.length === 8)
    // The backend is back four seconds after that. By now five posts are due; when the three arrived, one was.
    door.clock.advance(4000)
    door.back()
    const answers = await Promise.all(held)
    assert.deepEqual(answers.map((answer) => answer.status).sort(), [200, 429, 429])
    assert.deepEqual(answers.filter((answer) => answer.status === 429).map((answer) => answer.headers['retry-after']), ['1', '1'])
    assert.equal(door.messages.length, 6)
    // What came due during the hold is still there: four posts pass, and the fifth does not.
    const later = []
    for (let i = 0; i < 5; i += 1) later.push((await say('after the hold')).status)
    assert.deepEqual(later, [200, 200, 200, 200, 429])

    // A full bucket, one post out of it, and then the clock is set back by five seconds: the four that are left pass.
    door.resetBuckets()
    assert.equal((await say('a full bucket again')).status, 200)
    door.clock.set(NOON)
    const earlier = []
    for (let i = 0; i < 5; i += 1) earlier.push((await say('by a clock that was set back')).status)
    assert.deepEqual(earlier, [200, 200, 200, 200, 429])
  })
})

// ---------------------------------------------------------------------------

describe("door.mjs: a sender with its credential, in the door's order", () => {
  /**
   * @param {import('node:test').TestContext} t
   */
  async function withSender(t) {
    const door = await openWide(t)
    door.clock.set(NOON)
    const channel = door.addChannel({ id: 'CH-0012', name: 'Build Results' })
    const sender = door.addSender({ id: 'SN-0004', channels: [channel] })
    return { door, channel, sender }
  }

  test("with its credential a sender posts where the payload's `channel` says, and is answered with a word or with JSON", async (t) => {
    const { door, channel, sender } = await withSender(t)
    const plain = await send(sender.url, { headers: { 'content-type': 'application/json' }, body: '{"channel":"CH-0012","text":"the nightly build is green"}' })
    assert.equal(plain.status, 200)
    assert.equal(plain.text, 'ok')
    const json = await post(sender.url, '{"channel":"CH-0012","text":"the nightly tests are green"}')
    assert.equal(json.text, '{"ok":true,"id":"MSG-000002"}')
    assert.deepEqual(door.messages.map((message) => [message.conversation, message.via, message.sender, message.webhook]), [
      [channel.id, 'sender', sender.id, null],
      [channel.id, 'sender', sender.id, null],
    ])
  })

  test("a sender's address is 404 no_service when no sender has its id, when its credential is not that sender's, and after the sender is removed", async (t) => {
    const { door, sender } = await withSender(t)
    const body = '{"channel":"CH-0012","text":"x"}'
    for (const url of [`${door.origin}/api/senders/SN-9999/${sender.credential}`, `${door.origin}${sender.keylessPath}/${'f'.repeat(64)}`]) {
      const json = await post(url, body)
      assert.equal(json.status, 404)
      assert.equal(json.text, NO_SERVICE)
      assert.equal((await send(url, { body })).text, 'no_service')
    }
    door.senders.delete(sender.id)
    assert.equal((await post(sender.url, body)).text, NO_SERVICE)
    assert.equal(door.messages.length, 0)
  })

  test('the order: the key, the payload, the reference, the channel, its state, the bucket, the text, the thread, the buttons, the data-loss rule', async (t) => {
    const { door, channel, sender } = await withSender(t)
    const twoButtons = [{ type: 'actions', elements: ['a', 'b'].map((label) => ({ type: 'button', text: { type: 'plain_text', text: label }, action_id: 'same' })) }]

    // 1. A remembered key answers a body that is no JSON.
    const key = { 'idempotency-key': 'deploy-610' }
    const first = await post(sender.url, '{"channel":"CH-0012","text":"deploy 610"}', key)
    assert.equal(first.status, 200)
    assert.deepEqual((await post(sender.url, 'no JSON at all', key)).body, first.body)

    // 2. The payload is judged before the reference and the channel.
    for (const body of ['no JSON at all', '[]', '']) assert.equal((await post(sender.url, body)).text, refused('invalid_payload'), body)
    assert.equal((await post(sender.url, Buffer.from([0xc3, 0x28]))).text, refused('invalid_payload'))
    assert.equal(door.requests.at(-1)?.why, 'body_not_readable')

    // 3. A reference that cannot be one is refused, wherever the post was to go.
    for (const reference of ['', 42, false, ['r'], 'r'.repeat(201)]) {
      const answer = await post(sender.url, JSON.stringify({ channel: 'CH-4040', text: 'x', reference }))
      assert.equal(answer.status, 400, JSON.stringify(reference))
      assert.equal(answer.text, refused('invalid_reference'))
    }
    assert.equal((await send(sender.url, { body: '{"channel":"CH-4040","reference":""}' })).text, 'invalid_reference')
    assert.equal((await post(sender.url, '{"channel":"CH-4040","text":"x","reference":null}')).text, refused('channel_not_found'))

    // 4. A reference that was used answers for any channel, and for none.
    const made = await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'release 7 is out', reference: 'release-7' }))
    assert.equal(made.text, '{"ok":true,"id":"MSG-000002"}')
    for (const body of ['{"channel":"CH-4040","reference":"release-7"}', '{"reference":"release-7","text":"other words"}']) {
      const again = await post(sender.url, body)
      assert.equal(again.status, 200)
      assert.equal(again.text, '{"ok":true,"id":"MSG-000002","existed":true}')
      assert.equal((await send(sender.url, { body })).text, 'ok')
    }
    assert.equal((await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'x', reference: 'r'.repeat(200) }))).status, 200)
    assert.equal(door.messages.length, 3)

    // 5. The channel is looked for before its state, the bucket and the text.
    assert.equal((await post(sender.url, '{"channel":"CH-4040"}')).text, refused('channel_not_found'))
    // 6. An archived channel answers before the bucket and the text.
    door.archive(channel)
    assert.equal((await post(sender.url, '{"channel":"CH-0012"}')).text, refused('channel_is_archived'))
    door.archive(channel, false)
    // 7. The bucket answers before the text is judged.
    door.limits.burst = 0
    const dry = await post(sender.url, '{"channel":"CH-0012"}')
    assert.equal(dry.status, 429)
    assert.equal(dry.text, refused('rate_limited'))
    door.limits.burst = 100_000
    door.resetBuckets()
    // 8. Nothing to show answers before the thread.
    assert.equal((await post(sender.url, '{"channel":"CH-0012","thread_ts":"MSG-999999"}')).text, refused('no_text'))
    // 9. The thread answers before the buttons.
    door.blockContent('blocked words')
    const threaded = await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'blocked words', thread_ts: 'MSG-999999', blocks: twoButtons }))
    assert.equal(threaded.status, 404)
    assert.equal(threaded.text, refused('thread_not_found'))
    // 10. The buttons answer before the data-loss rule.
    const buttons = await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'blocked words', blocks: twoButtons }))
    assert.equal(buttons.status, 400)
    assert.equal(buttons.text, refused('duplicate_action_id'))
    // 11. The data-loss rule.
    assert.equal((await post(sender.url, '{"channel":"CH-0012","text":"blocked words"}')).text, refused('content_blocked'))
    assert.equal(door.messages.length, 3)
  })

  test('a repeat by reference is answered 200, so its key is remembered too; erasing a message does not free its reference', async (t) => {
    const { door, sender } = await withSender(t)
    const item = '{"channel":"CH-0012","text":"item 4","reference":"item-4"}'
    const another = '{"channel":"CH-0012","text":"another item"}'
    const first = await post(sender.url, item, { 'idempotency-key': 'k-1' })
    assert.equal(first.text, '{"ok":true,"id":"MSG-000001"}')
    const again = await post(sender.url, item, { 'idempotency-key': 'k-2' })
    assert.equal(again.text, '{"ok":true,"id":"MSG-000001","existed":true}')
    assert.equal(door.requests.at(-1)?.why, 'reference_repeat')
    // The second key names the first message from now on, whatever is sent under it.
    const other = await post(sender.url, another, { 'idempotency-key': 'k-2' })
    assert.equal(other.text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal(door.requests.at(-1)?.why, 'key_repeat')
    assert.equal(door.messages.length, 1)
    assert.equal(door.messages[0]?.reference, 'item-4')

    // An erased message takes its keys along and leaves its reference behind: a post under that reference still makes nothing.
    door.erase('MSG-000001')
    assert.equal(door.messages.length, 0)
    assert.equal((await post(sender.url, item)).text, '{"ok":true,"id":"MSG-000001","existed":true}')
    assert.equal(door.messages.length, 0)
    assert.equal((await post(sender.url, another, { 'idempotency-key': 'k-2' })).text, '{"ok":true,"id":"MSG-000002"}')
    assert.equal((await post(sender.url, another, { 'idempotency-key': 'k-1' })).text, '{"ok":true,"id":"MSG-000003"}')
    assert.equal(door.messages.length, 2)

    // A reference is counted in characters: 200 are taken, also where a string holds each of them as two units.
    const faces = String.fromCodePoint(0x1f600).repeat(200)
    assert.equal((await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'x', reference: faces }))).text, '{"ok":true,"id":"MSG-000004"}')
    assert.equal(door.messages.at(-1)?.reference, faces)
    assert.equal((await post(sender.url, JSON.stringify({ channel: 'CH-0012', text: 'x', reference: `${faces}!` }))).text, refused('invalid_reference'))
  })

  test('`channel` is an id as written, or a name the sender has for a conversation', async (t) => {
    const { door, channel, sender } = await withSender(t)
    const notAccepted = door.addChannel({ id: 'CH-0013', name: 'Elsewhere' })
    const noBots = door.addChannel({ id: 'CH-0014', name: 'Notices', takesBots: false })
    door.accept(sender, noBots)
    const direct = door.addChannel({ id: 'CH-0015', name: null, kind: 'direct' })
    door.accept(sender, direct, { name: null })
    const looksLikeAnId = door.addChannel({ id: 'CH-0016', name: 'ch-77' })
    door.accept(sender, looksLikeAnId)

    // The blanks around the field and one `#` before it do not count, and neither do capitals.
    const found = ['CH-0012', 'ch-0012', 'Ch-0012', '  CH-0012  ', '#CH-0012', 'Build Results', 'build results', 'BUILD RESULTS', '#Build Results', ' #build results\n']
    for (const name of found) {
      const answer = await post(sender.url, JSON.stringify({ channel: name, text: 'x' }))
      assert.equal(answer.status, 200, name)
      assert.equal(door.messages.at(-1)?.conversation, channel.id, name)
    }
    assert.equal((await post(sender.url, '{"channel":"CH-0015","text":"a direct message"}')).status, 200)
    assert.equal(door.messages.at(-1)?.conversation, direct.id)

    const before = door.messages.length
    const missing = [
      undefined,
      '',
      '   ',
      '#',
      7,
      null,
      ['CH-0012'],
      'CH-12',
      'CH-00012',
      'CH-0012x',
      'CH-4040',
      'build-results',
      'Build Results!',
      'Build  Results',
      '##Build Results',
      '# Build Results',
      'ch-77',
      notAccepted.id,
      'Elsewhere',
      noBots.id,
      'Notices',
    ]
    /** @type {Buffer | null} */
    let bytes = null
    for (const name of missing) {
      const answer = await post(sender.url, JSON.stringify({ channel: name, text: 'x' }))
      assert.equal(answer.status, 404, JSON.stringify(name))
      assert.equal(answer.text, refused('channel_not_found'), JSON.stringify(name))
      bytes ??= answer.body
      assert.deepEqual(answer.body, bytes)
    }
    assert.equal((await send(sender.url, { body: '{"text":"no channel"}' })).text, 'channel_not_found')
    assert.equal(door.messages.length, before)
    // One name, one channel: a second channel cannot have it for the same sender, in other capitals either.
    assert.throws(() => door.accept(sender, door.addChannel({ id: 'CH-0017', name: 'BUILD results' })), { name: 'TypeError', message: 'SN-0004 names CH-0012 by that name already' })
  })

  test("a sender's buttons are held to six rules, each with its word", async (t) => {
    const { door, sender } = await withSender(t)
    /** @param {Record<string, unknown>} [more] */
    const button = (more = {}) => ({ type: 'button', text: { type: 'plain_text', text: 'Run again' }, action_id: 'rerun', ...more })
    /** @param {...unknown[]} groups */
    const with_ = (...groups) => JSON.stringify({ channel: 'CH-0012', text: 'a card', blocks: groups.map((elements) => ({ type: 'actions', elements })) })
    const label = (/** @type {number} */ n) => ({ type: 'plain_text', text: 'L'.repeat(n) })
    const many = (/** @type {number} */ n, /** @type {string} */ prefix) => Array.from({ length: n }, (_unused, i) => button({ action_id: `${prefix}-${i}` }))

    /** @type {[string, string][]} */
    const broken = [
      ['button_text_too_long', with_([button({ text: label(76) })])],
      ['button_text_too_long', with_([{ type: 'button', text: 'T'.repeat(76), url: 'https://ci.test/run/1' }])],
      ['action_id_too_long', with_([button({ action_id: 'a'.repeat(256) })])],
      ['button_value_too_long', with_([button({ value: 'v'.repeat(2001) })])],
      ['confirm_too_long', with_([button({ confirm: { title: label(101) } })])],
      ['confirm_too_long', with_([button({ confirm: { text: { type: 'mrkdwn', text: 'c'.repeat(301) } } })])],
      ['confirm_too_long', with_([button({ confirm: { confirm: label(31) } })])],
      ['confirm_too_long', with_([button({ confirm: { deny: label(31) } })])],
      ['too_many_buttons', with_(many(26, 'a'))],
      ['duplicate_action_id', with_([button(), button()])],
      ['duplicate_action_id', with_([button()], [button({ text: label(3) })])],
      // Two rules broken at once: the word is that of the rule the mock asks first.
      ['button_text_too_long', with_([button({ action_id: 'a'.repeat(300) }), button({ text: label(90), action_id: 'b' })])],
      ['action_id_too_long', with_([button({ value: 'v'.repeat(2001) }), button({ action_id: 'a'.repeat(256) })])],
      ['button_value_too_long', with_([button({ confirm: { title: label(101) } }), button({ action_id: 'b', value: 'v'.repeat(2001) })])],
      ['confirm_too_long', with_(many(3, 'a'), [...many(30, 'b'), button({ action_id: 'c', confirm: { deny: label(40) } })])],
      ['too_many_buttons', with_([...many(28, 'a'), button({ action_id: 'a-3' }), button({ action_id: 'a-4' })])],
    ]
    for (const [word, body] of broken) {
      const answer = await post(sender.url, body)
      assert.equal(answer.status, 400, word)
      assert.equal(answer.text, refused(word))
      assert.equal((await send(sender.url, { body })).text, word)
    }
    assert.equal(door.messages.length, 0)

    const kept = [
      with_([button({ text: label(75), action_id: 'a'.repeat(255), value: 'v'.repeat(2000) })]),
      with_([button({ confirm: { title: label(100), text: { type: 'mrkdwn', text: 'c'.repeat(300) }, confirm: label(30), deny: label(30) } })]),
      with_(many(25, 'a'), many(25, 'b')),
      // What does not read as a button is not judged: no label, or neither an address nor an action id.
      with_([{ type: 'button', action_id: 'a'.repeat(300) }, { type: 'button', text: label(90) }, { type: 'button', text: label(90), url: 'ftp://files.test/x' }]),
      with_([{ type: 'static_select', action_id: 'rerun' }, button(), { type: 'button', text: label(5), url: 'https://ci.test/a' }, { type: 'button', text: label(5), url: 'https://ci.test/a' }]),
    ]
    for (const body of kept) assert.equal((await post(sender.url, body)).status, 200)
    assert.equal(door.messages.length, kept.length)

    // The rules can be switched off, as on a backend that knows none.
    door.modes.noButtonRules = true
    assert.equal((await post(sender.url, with_([button(), button()]))).status, 200)
    assert.equal(MODES.noButtonRules, false)
  })
})

// ---------------------------------------------------------------------------

describe("door.mjs: the keyless address, in the door's order", () => {
  test('a token for these very bytes proves the sender, once', async (t) => {
    const k = await keyless(t)
    const token = k.issuer.mint(k.audience)
    const made = await k.postWith(token)
    assert.equal(made.status, 200)
    assert.equal(made.text, '{"ok":true,"id":"MSG-000001"}')
    assert.deepEqual([k.door.messages[0]?.via, k.door.messages[0]?.sender, k.door.messages[0]?.conversation], ['keyless', k.sender.id, k.channel.id])
    assert.equal(k.door.requests[0]?.route, 'keyless')
    assert.equal(k.sender.used.size, 1)

    // A second post with that token is answered like a post to a credential the sender never had: the same body and type.
    const again = await k.postWith(token)
    const wrong = await post(`${k.door.origin}${k.sender.keylessPath}/${'0'.repeat(64)}`, k.body)
    assert.equal(again.status, 404)
    assert.equal(again.text, NO_SERVICE)
    assert.deepEqual(again.body, wrong.body)
    assert.equal(again.headers['content-type'], wrong.headers['content-type'])
    assert.equal(k.door.requests[1]?.why, 'token_used_before')
    const plain = await send(k.url, { headers: { authorization: `Bearer ${token}` }, body: k.body })
    assert.equal(plain.status, 404)
    assert.equal(plain.text, 'no_service')
    assert.equal(k.door.messages.length, 1)

    // A new token for the same bytes posts again.
    assert.equal((await k.postWith(k.issuer.mint(k.audience))).text, '{"ok":true,"id":"MSG-000002"}')
    assert.equal(k.audience, `open-messaging:ryjl3-tyaaa-aaaaa-aaaba-cai:SN-0001:${sha256(k.body)}`)
  })

  test('every refusal of a token is 404 no_service, and the door notes the check that refused it', async (t) => {
    const k = await keyless(t)
    const { issuer, audience, now } = k
    const gateway = k.door.gatewayId
    const usualHeader = JSON.stringify({ typ: 'JWT', alg: 'RS256', kid: issuer.kid })
    const usualClaims = JSON.stringify(issuer.claimsFor(audience))
    const good = issuer.mint(audience)
    const [goodHeader, goodClaims, goodSignature] = good.split('.')
    const otherSignature = issuer.mint(audience).split('.')[2]
    const changedClaims = Buffer.from(JSON.stringify({ ...decodeToken(good).claims, repository_id: '1' })).toString('base64url')
    // The payload of this test once more, in other bytes: its two fields the other way round.
    const turned = JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(k.body)).reverse()))
    assert.deepEqual([JSON.parse(turned), turned === k.body], [JSON.parse(k.body), false])
    /**
     * A token of two parts taken as they stand, signed by the stand-in over exactly those characters.
     * @param {string} first
     * @param {string} second
     */
    const signedAsWritten = (first, second) => `${first}.${second}.${sign('RSA-SHA256', Buffer.from(`${first}.${second}`, 'latin1'), issuer.privateKey).toString('base64url')}`
    k.door.addKey('a-key-on-a-curve', generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey)

    /** @type {[string, string, string][]} The check that refuses, what is wrong with the token, and the token. */
    const cases = [
      ['audience', 'aud made of the same payload in other bytes', issuer.mint(audienceFor(gateway, k.sender.id, turned))],
      ['audience', 'aud that names the next sender', issuer.mint(audienceFor(gateway, 'SN-0002', k.body))],
      ['audience', 'aud that names another gateway', issuer.mint(audienceFor(SECOND_CANISTER, k.sender.id, k.body))],
      ['audience', 'aud: a list of two, the right one first', issuer.mint(audience, { claims: { aud: [audience, 'another-audience'] } })],
      ['audience', 'a token without aud', issuer.mint(audience, { claims: { aud: undefined } })],
      ['expired', 'exp 100 s behind the clock', issuer.mint(audience, { claims: { iat: now - 400 } })],
      ['expired', 'exp at the very second of the clock', issuer.mint(audience, { claims: { iat: now - 300 } })],
      ['expired', 'iat 600 s behind the clock, with a life of 600 s', issuer.mint(audience, { claims: { iat: now - 600 }, lifeS: 600 })],
      ['issued_ahead', 'iat 61 s ahead of the clock', issuer.mint(audience, { claims: { iat: now + 61 } })],
      ['issued_ahead', 'nbf 61 s ahead of the clock', issuer.mint(audience, { claims: { nbf: now + 61 } })],
      ['life', 'exp 601 s after iat', issuer.mint(audience, { lifeS: 601 })],
      ['age', 'iat 601 s behind the clock', issuer.mint(audience, { claims: { iat: now - 601 }, lifeS: 600 })],
      ['expires_before_issued', 'exp equal to iat', issuer.mint(audience, { claims: { iat: now, exp: now } })],
      ['times', 'iat written with .0 behind it', issuer.mintText(usualHeader, usualClaims.replace(`"iat":${now}`, `"iat":${now}.0`))],
      ['times', 'exp written with an exponent', issuer.mintText(usualHeader, usualClaims.replace(`"exp":${now + 300}`, `"exp":${now + 300}e0`))],
      ['times', 'exp as a JSON string', issuer.mint(audience, { claims: { exp: String(now + 300) } })],
      ['times', 'a token without iat', issuer.mint(audience, { claims: { iat: undefined, exp: now + 300, nbf: now } })],
      ['times', 'nbf: a word', issuer.mint(audience, { claims: { nbf: 'soon' } })],
      ['signature', 'the third part of a second token behind the first two of this one', `${goodHeader}.${goodClaims}.${otherSignature}`],
      ['signature', 'one claim altered under the old signature', `${goodHeader}.${changedClaims}.${goodSignature}`],
      ['signature', 'an empty third part', `${goodHeader}.${goodClaims}.`],
      ['signature_encoding', 'a third part whose last character is not the one its bytes give', `${goodHeader}.${goodClaims}.${(goodSignature ?? '').slice(0, -1)}B`],
      ['unknown_kid', 'kid: a name under which the door has no key', issuer.mint(audience, { header: { kid: 'a-key-nobody-registered' } })],
      ['key_size', 'kid: the name of a key that is not RSA', issuer.mint(audience, { header: { kid: 'a-key-on-a-curve' } })],
      ['kid', 'a header without kid', issuer.mint(audience, { header: { kid: undefined } })],
      ['kid', 'kid: the empty text', issuer.mint(audience, { header: { kid: '' } })],
      ['kid', 'kid: 7', issuer.mint(audience, { header: { kid: 7 } })],
      ['alg', 'alg: RS512', issuer.mint(audience, { header: { alg: 'RS512' } })],
      ['alg', 'alg: none', issuer.mint(audience, { header: { alg: 'none' } })],
      ['typ', 'typ: JOSE', issuer.mint(audience, { header: { typ: 'JOSE' } })],
      ['typ', 'typ: jwt, in small letters', issuer.mint(audience, { header: { typ: 'jwt' } })],
      ['crit', 'crit: a list of one name', issuer.mint(audience, { header: { crit: ['b64'] } })],
      ['issuer', 'iss: another host', issuer.mint(audience, { claims: { iss: 'https://issuer.invalid' } })],
      ['issuer', "iss: an enterprise's issuer", issuer.mint(audience, { claims: { iss: `${ISSUER}/sample-enterprise` } })],
      ['issuer', 'a token without iss', issuer.mint(audience, { claims: { iss: undefined } })],
      ['jti', 'a token without jti', issuer.mint(audience, { claims: { jti: undefined } })],
      ['jti', 'jti: the empty text', issuer.mint(audience, { claims: { jti: '' } })],
      ['jti', 'jti: 12', issuer.mint(audience, { claims: { jti: 12 } })],
      ['ids', 'a token without repository_id', issuer.mint(audience, { claims: { repository_id: undefined } })],
      ['ids', 'repository_owner_id: -5 as a text', issuer.mint(audience, { claims: { repository_owner_id: '-5' } })],
      ['ids', "repository_owner_id: the owner's name", issuer.mint(audience, { claims: { repository_owner_id: 'sample-owner' } })],
      ['ids', 'repository_id: 59217.5', issuer.mint(audience, { claims: { repository_id: 59217.5 } })],
      ['ids', 'repository_id: 59217x', issuer.mint(audience, { claims: { repository_id: '59217x' } })],
      ['optional_claims', 'workflow_ref: 7', issuer.mint(audience, { claims: { workflow_ref: 7 } })],
      ['optional_claims', 'event_name: a list', issuer.mint(audience, { claims: { event_name: ['release'] } })],
      ['optional_claims', 'environment: null', issuer.mint(audience, { claims: { environment: null } })],
      ['header_json', 'a header that states typ twice', issuer.mintText(`{"typ":"JWT","typ":"JWT","alg":"RS256","kid":"${issuer.kid}"}`, usualClaims)],
      ['header_json', 'the usual header inside a list', issuer.mintText(`[${usualHeader}]`, usualClaims)],
      ['header_json', 'a blank behind the last brace of the header', issuer.mintText(`${usualHeader} `, usualClaims)],
      ['claims_json', 'claims that state jti twice', issuer.mintText(usualHeader, usualClaims.replace(/}$/, ',"jti":"again"}'))],
      ['claims_json', 'claims that are a plain sentence', issuer.mintText(usualHeader, 'no JSON')],
      ['claims_encoding', 'a second part with = behind it, signed as it stands', signedAsWritten(goodHeader ?? '', `${goodClaims}=`)],
      ['parts', 'a token cut off behind its second part', `${goodHeader}.${goodClaims}`],
      ['parts', 'a token with a fourth part', `${good}.more`],
      ['header_encoding', 'a first part with = behind it', `${goodHeader}=.${goodClaims}.${goodSignature}`],
      ['header_json', 'an empty first part', `.${goodClaims}.${goodSignature}`],
      ['signature', 'an empty second part', `${goodHeader}..${goodSignature}`],
      ['signature', '400 more characters behind the third part', `${good}${'A'.repeat(400)}`],
    ]
    const wrong = await post(`${k.door.origin}${k.sender.keylessPath}/${'0'.repeat(64)}`, k.body)
    for (const [why, name, token] of cases) {
      const answer = await k.postWith(token)
      assert.equal(answer.status, 404, name)
      assert.deepEqual(answer.body, wrong.body, name)
      assert.equal(k.door.requests.at(-1)?.why, `token_${why}`, name)
    }
    assert.equal(k.sender.used.size, 0, 'no refusal has spent a token')
    assert.equal(k.door.messages.length, 0)
    // The token the others were cut from is good, and still unused.
    assert.equal((await k.postWith(good)).status, 200)
  })

  test('what is just inside the bounds is taken', async (t) => {
    const k = await keyless(t)
    const { issuer, audience, now } = k
    // A key id is any text the door holds a key under.
    k.door.addKey('the key of 15 June, second of two', issuer.publicKey)
    const tokens = [
      issuer.mint(audience, { claims: { iat: now + 60 } }),
      issuer.mint(audience, { lifeS: 600 }),
      issuer.mint(audience, { claims: { iat: now - 599 }, lifeS: 600 }),
      issuer.mint(audience, { claims: { nbf: undefined } }),
      issuer.mint(audience, { claims: { nbf: now + 60 } }),
      issuer.mint(audience, { header: { typ: undefined } }),
      issuer.mint(audience, { header: { kid: issuer.kid, more: 'another field' } }),
      issuer.mint(audience, { claims: { repository_owner_id: 4801, repository_id: 59217 } }),
      issuer.mint(audience, { claims: { repository_owner_id: '0004801' } }),
      issuer.mint(audience, { claims: { jti: 'j' } }),
      issuer.mint(audience, { claims: { environment: 'canary' } }),
      issuer.mint(audience, { header: { kid: 'the key of 15 June, second of two' } }),
    ]
    for (const [index, token] of tokens.entries()) {
      const answer = await k.postWith(token)
      assert.equal(answer.status, 200, `token ${index + 1}: ${k.door.requests.at(-1)?.why}`)
    }
    assert.equal(k.door.messages.length, tokens.length)
  })

  test('an id nobody has and a sender without a trust rule get the same bytes of refusal, whatever the token', async (t) => {
    const k = await keyless(t)
    const { door, issuer } = k
    const bare = door.addSender({ id: 'SN-0002', channels: [k.channel] })
    const forBare = issuer.mint(audienceFor(door.gatewayId, bare.id, k.body))
    const noRule = await k.postWith(forBare, { url: `${door.origin}${bare.keylessPath}` })
    assert.equal(noRule.status, 404)
    assert.equal(noRule.text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'sender_has_no_rule')

    const forNobody = issuer.mint(audienceFor(door.gatewayId, 'SN-0777', k.body))
    const nobody = await k.postWith(forNobody, { url: `${door.origin}/api/senders/SN-0777` })
    assert.deepEqual(nobody.body, noRule.body)
    assert.equal(door.requests.at(-1)?.why, 'no_such_sender')

    // Whatever the token: one that is no token at all gets the same answer at both addresses, each for its own reason.
    for (const [address, why] of [[bare.keylessPath, 'sender_has_no_rule'], ['/api/senders/SN-0777', 'no_such_sender']]) {
      const answer = await k.postWith('not.a.token', { url: `${door.origin}${address}` })
      assert.deepEqual([answer.status, answer.text], [404, NO_SERVICE])
      assert.equal(door.requests.at(-1)?.why, why)
    }

    // That refusal spent nothing: with a first rule for the sender, the very same token posts.
    door.addRule(bare, issuer.facts())
    assert.equal((await k.postWith(forBare, { url: `${door.origin}${bare.keylessPath}` })).status, 200)
  })

  test('a good token of a run the sender does not trust is 403 not_trusted, with the five facts of the run', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    sender.rules.length = 0
    door.addRule(sender, { ownerId: 4801, repositoryId: 1 })
    const lines = ['repository_owner_id: 4801', 'repository_id: 59217', 'workflow: .github/workflows/notify.yml', 'event: workflow_dispatch', 'environment: ']

    const token = issuer.mint(k.audience)
    const json = await k.postWith(token)
    assert.equal(json.status, 403)
    assert.equal(json.headers['content-type'], JSON_TYPE)
    assert.equal(json.text, `{"ok":false,"error":"not_trusted","detail":"${lines.join(`${BACKSLASH}n`)}"}`)
    assert.deepEqual(json.json, { ok: false, error: 'not_trusted', detail: lines.join('\n') })

    const plain = await send(k.url, { headers: { authorization: `Bearer ${token}` }, body: k.body })
    assert.equal(plain.status, 403)
    assert.equal(plain.headers['content-type'], PLAIN_TYPE)
    assert.equal(plain.text, ['not_trusted', ...lines].join('\n'))
    assert.equal(door.requests.at(-1)?.why, 'no_rule_matches')

    // Control characters of a fact are dropped; an id is shown as a number.
    const odd = issuer.mint(k.audience, {
      claims: { event_name: `sche\tdule${String.fromCharCode(7)}`, environment: 'ring "A"', repository_id: '00059217', workflow_ref: 'no-second-slash@main' },
    })
    assert.deepEqual((await k.postWith(odd)).json, {
      ok: false,
      error: 'not_trusted',
      detail: 'repository_owner_id: 4801\nrepository_id: 59217\nworkflow: \nevent: schedule\nenvironment: ring "A"',
    })

    // The 403 has spent nothing: as soon as a rule matches, the very same token posts.
    assert.equal(sender.used.size, 0)
    door.addRule(sender, issuer.facts())
    assert.equal((await k.postWith(token)).status, 200)
    assert.equal(door.messages.length, 1)
  })

  test("a trust rule is met by a run with its two ids, compared as numbers; its `workflow`, `event` and `environment`, where given, must be the run's to the letter", async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    const base = { ownerId: '4801', repositoryId: '59217' }
    /**
     * @param {Parameters<typeof door.addRule>[1]} rule
     * @param {Record<string, unknown>} [claims]
     */
    const statusWith = async (rule, claims = {}) => {
      sender.rules.length = 0
      door.addRule(sender, rule)
      return (await k.postWith(issuer.mint(k.audience, { claims }))).status
    }
    assert.equal(await statusWith(base), 200)
    assert.equal(await statusWith({ ownerId: 4801, repositoryId: 59217n }), 200)
    assert.equal(await statusWith({ ownerId: '04801', repositoryId: '59217' }), 200, 'the ids are compared as numbers')
    assert.equal(await statusWith({ ownerId: '4802', repositoryId: '59217' }), 403)
    assert.equal(await statusWith({ ownerId: '4801', repositoryId: '59218' }), 403)

    assert.equal(await statusWith({ ...base, workflow: '.github/workflows/notify.yml' }), 200)
    assert.equal(await statusWith({ ...base, workflow: '.github/workflows/Notify.yml' }), 403)
    assert.equal(await statusWith({ ...base, workflow: 'notify.yml' }), 403)
    assert.equal(await statusWith({ ...base, event: 'workflow_dispatch' }), 200)
    assert.equal(await statusWith({ ...base, event: 'workflow_dispatch ' }), 403)
    assert.equal(await statusWith({ ...base, event: 'Workflow_Dispatch' }), 403)
    // A rule that names an environment never matches a run with none.
    assert.equal(await statusWith({ ...base, environment: 'canary' }), 403)
    assert.equal(await statusWith({ ...base, environment: 'canary' }, { environment: 'canary' }), 200)
    assert.equal(await statusWith({ ...base, environment: 'canary' }, { environment: 'Canary' }), 403)
    assert.equal(await statusWith(base, { environment: 'canary' }), 200)
    // An `@` inside the path belongs to the workflow file: workflow_ref is cut at its last `@`.
    assert.equal(await statusWith({ ...base, workflow: 'ci/a@b.yml' }, { workflow_ref: 'sample-owner/sample-repository/ci/a@b.yml@refs/tags/v1' }), 200)
    assert.equal(await statusWith({ ...base, workflow: 'ci/a' }, { workflow_ref: 'sample-owner/sample-repository/ci/a@b.yml@refs/tags/v1' }), 403)
    assert.equal(await statusWith({ ...base, workflow: 'x' }, { workflow_ref: undefined }), 403)
    for (const ownerId of ['sample-owner', '', '-1', '4801.0', ' 4801']) {
      assert.throws(() => door.addRule(sender, { ownerId, repositoryId: 1 }), { name: 'TypeError', message: 'the two ids of a trust rule must be numbers' }, JSON.stringify(ownerId))
    }
    assert.throws(() => door.addRule(sender, { ownerId: 1, repositoryId: 'sample-repository' }), { name: 'TypeError', message: 'the two ids of a trust rule must be numbers' })
    assert.equal(sender.rules.length, 1)
  })

  test('twenty trust rules are the most a sender has, and the last of them is read like the first', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    sender.rules.length = 0
    for (let i = 0; i < 19; i += 1) door.addRule(sender, { ownerId: 1, repositoryId: i })
    assert.equal((await k.postWith(issuer.mint(k.audience))).status, 403)
    door.addRule(sender, issuer.facts())
    assert.equal(sender.rules.length, 20)
    assert.equal((await k.postWith(issuer.mint(k.audience))).status, 200)

    assert.throws(() => door.addRule(sender, { ownerId: 1, repositoryId: 99 }), { name: 'TypeError', message: 'no sender has more than 20 trust rules' })
    assert.equal(sender.rules.length, 20)
    // The figure is the door's limit, and a test may set another.
    door.limits.rules = 21
    door.addRule(sender, { ownerId: 1, repositoryId: 99 })
    assert.equal(sender.rules.length, 21)
  })

  test('the trust rules answer before the used tokens are looked at: a spent token of a run the sender does not trust gets 403, and at a full memory a spent token gets 404 and a new one 429', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender, audience } = k
    const used = issuer.mint(audience)
    assert.equal((await k.postWith(used)).status, 200)

    // The token is spent and its run is trusted no longer: the rules are the first to answer.
    const rules = sender.rules.splice(0)
    door.addRule(sender, { ownerId: 1, repositoryId: 1 })
    assert.equal((await k.postWith(used)).status, 403)
    sender.rules.splice(0, 1, ...rules)

    // A used token while the memory is full: 404, as before.
    door.limits.usedTokens = 1
    assert.equal((await k.postWith(used)).text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_used_before')
    // A new token while the memory is full: 429, whatever its payload says.
    const body = 'no JSON at all'
    const fresh = issuer.mint(audienceFor(door.gatewayId, sender.id, body))
    const full = await k.postWith(fresh, { body })
    assert.equal(full.status, 429)
    assert.equal(full.text, refused('rate_limited'))
    assert.equal(door.requests.at(-1)?.why, 'token_memory_full')
  })

  test('when sender.used is full a new token gets 429, its Retry-After the seconds until the lowest exp in that memory, and the new token stays unused', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender, audience } = k
    door.limits.usedTokens = 2
    assert.equal((await k.postWith(issuer.mint(audience))).status, 200)
    assert.equal((await k.postWith(issuer.mint(audience, { lifeS: 120 }))).status, 200)
    assert.deepEqual([...sender.used.values()].sort(), [k.now + 120, k.now + 300])

    const third = issuer.mint(audience)
    const full = await k.postWith(third)
    assert.equal(full.status, 429)
    assert.equal(full.text, refused('rate_limited'))
    assert.equal(full.headers['retry-after'], '120')
    assert.equal((await send(k.url, { headers: { authorization: `Bearer ${third}` }, body: k.body })).text, 'rate_limited')
    assert.equal(sender.used.size, 2)
    assert.equal(door.messages.length, 2)

    door.clock.advance(119_000)
    assert.equal((await k.postWith(third)).headers['retry-after'], '1')
    // One second on, the life of the first remembered token is over and the memory lets it go: the third, never used, proves the sender now.
    door.clock.advance(1000)
    assert.equal((await k.postWith(third)).status, 200)
    assert.equal(sender.used.size, 2)

    // A test can fill the memory itself.
    sender.used.clear()
    sender.used.set('a-token-of-another-run', k.now + 120 + 540)
    sender.used.set('one-more', k.now + 120 + 600)
    assert.equal((await k.postWith(issuer.mint(audience))).headers['retry-after'], '540')

    // With a limit of no token at all there is none to wait for, and the mock asks for one second.
    door.limits.usedTokens = 0
    sender.used.clear()
    const never = await k.postWith(issuer.mint(audience))
    assert.deepEqual([never.status, never.text, never.headers['retry-after']], [429, refused('rate_limited'), '1'])
    assert.equal(sender.used.size, 0)
  })

  test('a token that proved the sender is spent, whatever becomes of the post', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    const body = JSON.stringify({ channel: 'CH-4040', text: 'to a channel that is not there' })
    const token = issuer.mint(audienceFor(door.gatewayId, sender.id, body))
    const first = await k.postWith(token, { body })
    assert.equal(first.status, 404)
    assert.equal(first.text, refused('channel_not_found'))
    assert.equal(sender.used.size, 1)
    assert.equal((await k.postWith(token, { body })).text, NO_SERVICE)
    assert.equal(door.messages.length, 0)
  })

  test('after the proof of the sender the order goes on from the remembered key', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    const key = { 'idempotency-key': randomUUID() }
    const first = await k.postWith(issuer.mint(k.audience), { headers: key })
    assert.equal(first.status, 200)

    // A repeat needs a new token for its bytes. Under the same key it gets the first answer once more.
    const again = await k.postWith(issuer.mint(k.audience), { headers: key })
    assert.deepEqual(again.body, first.body)
    assert.equal(door.messages.length, 1)
    assert.equal(sender.used.size, 2)
    // A sender has one memory of keys for its two addresses: the one with the credential answers the same.
    assert.deepEqual((await post(sender.url, 'no JSON', key)).body, first.body)
    // Without a new token the key does not help.
    assert.equal((await k.postWith(issuer.mint(k.audience).replace(/.$/, ''), { headers: key })).text, NO_SERVICE)
  })

  test('the token is judged before the payload: bytes that are no UTF-8 spend a good token and are then refused', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender } = k
    const bytes = Buffer.from([0x7b, 0xff, 0x7d])

    // A token for other bytes is refused, and nobody reads the body.
    const other = await k.postWith(issuer.mint(k.audience), { body: bytes })
    assert.equal(other.text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_audience')
    assert.equal(sender.used.size, 0)

    // The audience is made of the bytes as they are sent, whatever they are.
    const token = issuer.mint(audienceFor(door.gatewayId, sender.id, bytes))
    const answer = await k.postWith(token, { body: bytes })
    assert.equal(answer.status, 400)
    assert.equal(answer.text, refused('invalid_payload'))
    assert.equal(door.requests.at(-1)?.why, 'body_not_readable')
    assert.equal(sender.used.size, 1)
    assert.equal((await k.postWith(token, { body: bytes })).text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_used_before')
    assert.equal(door.messages.length, 0)
  })

  test('a token under a key the door does not hold is refused and stays unused: with the key, the same token proves the sender', async (t) => {
    const k = await keyless(t)
    const { door, issuer, sender, audience } = k
    const before = issuer.kid
    await issuer.rotateKey()
    assert.notEqual(issuer.kid, before)
    const token = issuer.mint(audience)
    for (let i = 0; i < 2; i += 1) {
      assert.equal((await k.postWith(token)).text, NO_SERVICE)
      assert.equal(door.requests.at(-1)?.why, 'token_unknown_kid')
    }
    assert.equal(sender.used.size, 0)
    door.addKey(issuer.kid, issuer.publicKey)
    assert.equal((await k.postWith(token)).status, 200)
    assert.equal((await k.postWith(token)).text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_used_before')
    // With the key taken away again, a new token under it is refused once more.
    door.keys.delete(issuer.kid)
    assert.equal((await k.postWith(issuer.mint(audience))).text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_unknown_kid')
    assert.equal(door.messages.length, 1)
  })

  test('a key of fewer than 2 048 bits is refused, and a key can be registered as a KeyObject, as PEM or as a JWK', async (t) => {
    const k = await keyless(t)
    const { door, issuer, audience } = k
    // One bit short. The usual key of the stand-in has 2 048 bits, and every post of this group is made with it.
    const small = await startIssuer({ now: door.now, modulusLength: 2047 })
    t.after(() => small.close())
    assert.deepEqual([small.publicKey.asymmetricKeyDetails?.modulusLength, issuer.publicKey.asymmetricKeyDetails?.modulusLength], [2047, 2048])
    door.addKey(small.kid, small.publicKey)
    assert.equal((await k.postWith(small.mint(audience))).text, NO_SERVICE)
    assert.equal(door.requests.at(-1)?.why, 'token_key_size')

    door.addKey('as-pem', issuer.publicKeyPem)
    door.addKey('as-jwk', issuer.jwk)
    door.addKey('from-the-private-key', issuer.privateKey)
    for (const kid of ['as-pem', 'as-jwk', 'from-the-private-key']) {
      assert.equal((await k.postWith(issuer.mint(audience, { header: { kid } }))).status, 200, kid)
    }
    assert.equal(door.keys.size, 5)
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: modes', () => {
  test('an older gateway answers in plain words, asked for JSON or not, and has no address for an ask', async (t) => {
    const door = await openWide(t)
    door.modes.olderGateway = true
    const hook = door.addWebhook()
    const sender = door.addSender({ channels: [door.addChannel({ name: 'builds' })] })
    const made = await post(hook.url, '{"text":"x"}')
    assert.equal(made.status, 200)
    assert.equal(made.headers['content-type'], PLAIN_TYPE)
    assert.equal(made.text, 'ok')
    const refusal = await post(hook.url, '{}')
    assert.equal(refusal.status, 400)
    assert.equal(refusal.headers['content-type'], PLAIN_TYPE)
    assert.equal(refusal.text, 'no_text')
    // The backend behind it reads a thread all the same.
    assert.equal((await post(hook.url, '{"text":"x","thread_ts":"MSG-000001"}')).text, 'ok')
    assert.equal(door.messages[1]?.thread, 'MSG-000001')
    assert.equal((await post(hook.url, '{"text":"x","thread_ts":"MSG-555555"}')).text, 'thread_not_found')
    assert.equal((await post(sender.url, '{"channel":"builds","text":"x"}')).text, 'ok')
    // A word after a credential is no address there.
    for (const method of ['GET', 'POST']) {
      const ask = await send(`${sender.url}/find`, { method, body: method === 'POST' ? '{}' : undefined })
      assert.equal(ask.status, 404)
      assert.equal(ask.text, FREE_REFUSAL)
    }
  })

  test('an older backend names no message and reads neither thread_ts nor reference', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const channel = door.addChannel({ name: 'builds' })
    const sender = door.addSender({ channels: [channel] })
    const root = (await post(hook.url, '{"text":"root"}')).json.id
    door.modes.olderBackend = true

    const made = await post(hook.url, '{"text":"x"}', { 'idempotency-key': 'k-9' })
    assert.equal(made.status, 200)
    assert.equal(made.headers['content-type'], JSON_TYPE)
    assert.equal(made.text, '{"ok":true}')
    assert.equal((await send(hook.url, { body: '{"text":"x"}' })).text, 'ok')
    // A repeat of a key is answered the same way.
    assert.equal((await post(hook.url, '{"text":"other"}', { 'idempotency-key': 'k-9' })).text, '{"ok":true}')
    assert.equal(door.messages.length, 3)

    // thread_ts is not read: the post lands in the channel, whatever it names.
    for (const thread of [root, 'MSG-555555', 12]) {
      const reply = await post(hook.url, JSON.stringify({ text: 'meant as a reply', thread_ts: thread }))
      assert.equal(reply.text, '{"ok":true}')
      assert.equal(door.messages.at(-1)?.thread, null)
      assert.equal(door.messages.at(-1)?.conversation, hook.channel)
    }
    // reference is not read: the same one posts twice, and one of a wrong type is not refused.
    const body = '{"channel":"builds","text":"item 5","reference":"item-5"}'
    assert.equal((await post(sender.url, body)).text, '{"ok":true}')
    assert.equal((await post(sender.url, body)).text, '{"ok":true}')
    assert.equal((await post(sender.url, '{"channel":"builds","text":"x","reference":7}')).text, '{"ok":true}')
    assert.equal(door.messagesIn(channel).length, 3)
    assert.equal(door.messagesIn(channel)[0]?.reference, null)
    // A sender's buttons are held to no rule.
    const twice = [1, 2].map(() => ({ type: 'button', text: { type: 'plain_text', text: 'Retry' }, action_id: 'retry' }))
    assert.equal((await post(sender.url, JSON.stringify({ channel: 'builds', text: 'x', blocks: [{ type: 'actions', elements: twice }] }))).text, '{"ok":true}')

    // An ask gets its 503 without a hold.
    const ask = await send(`${sender.url}/find`, { body: '{}' })
    assert.equal(ask.status, 503)
    assert.equal(ask.headers['retry-after'], '30')
    assert.equal(ask.text, refused('try_again_later'))

    // Both at once: the gateway is an older one, and so is the backend behind it.
    door.modes.olderGateway = true
    assert.equal((await post(hook.url, '{"text":"x"}')).text, 'ok')
  })

  test('a gateway that is wired to no backend answers every post 404 no_service', async (t) => {
    const k = await keyless(t)
    const { door, sender } = k
    const hook = door.addWebhook()
    door.modes.unwired = true
    for (const answer of [await post(hook.url, '{"text":"x"}'), await post(sender.url, k.body), await k.postWith(k.issuer.mint(k.audience))]) {
      assert.equal(answer.status, 404)
      assert.equal(answer.text, NO_SERVICE)
    }
    assert.equal((await send(hook.url, { body: '{"text":"x"}' })).text, 'no_service')
    assert.equal(door.requests.at(-1)?.why, 'gateway_not_wired')
    // No body is read, since no backend is there to read one. The refusals that need no lookup still come first.
    assert.equal((await post(hook.url, Buffer.from([0xff]))).text, NO_SERVICE)
    assert.equal((await send(hook.url, { method: 'GET' })).status, 405)
    assert.equal((await post(hook.url, 'x'.repeat(16_385))).status, 400)
    assert.equal((await send(`${sender.url}/find`, { body: '{}' })).text, NO_SERVICE)
    assert.equal(sender.used.size, 0)
    assert.equal(door.messages.length, 0)
  })

  test('a backend that does not know the gateway answers every post 403 forbidden, whatever its address, its token and its body', async (t) => {
    const k = await keyless(t)
    const { door, sender } = k
    const hook = door.addWebhook()
    door.modes.forbidden = true
    const answers = [
      await post(hook.url, '{"text":"x"}'),
      await post(`${door.origin}/api/hooks/WH-9999/${'0'.repeat(64)}`, 'no JSON'),
      await post(sender.url, k.body),
      await post(`${door.origin}${sender.keylessPath}/${'0'.repeat(64)}`, k.body),
      await k.postWith(k.issuer.mint(k.audience)),
      await k.postWith('not.a.token'),
      await post(hook.url, Buffer.from([0xff])),
    ]
    for (const answer of answers) {
      assert.equal(answer.status, 403)
      assert.equal(answer.headers['content-type'], JSON_TYPE)
      assert.equal(answer.text, refused('forbidden'))
    }
    assert.equal((await send(hook.url, { body: '{"text":"x"}' })).text, 'forbidden')
    assert.equal((await send(`${sender.url}/find`, { body: '{}' })).text, refused('forbidden'))
    assert.equal(sender.used.size, 0)
    assert.equal(door.messages.length, 0)
  })

  test("the platform's own 503 is a JSON body with error_type canister_error and no Retry-After", async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.modes.platformDown = true
    for (const answer of [await post(hook.url, '{"text":"x"}'), await send(`${door.origin}/anything`, { method: 'GET' })]) {
      assert.equal(answer.status, 503)
      assert.equal(answer.headers['retry-after'], undefined)
      assert.equal(answer.headers['content-type'], 'application/json')
      assert.equal(answer.json.error_type, 'canister_error')
      assert.equal(answer.text, '{"error_type": "canister_error", "description": "a mock of the answer the platform gives by itself: the request did not reach the canister"}')
    }
    assert.equal(door.requests[0]?.outcome, 'platform')
    assert.equal(door.messages.length, 0)
    door.modes.platformDown = false
    assert.equal((await post(hook.url, '{"text":"x"}')).status, 200)
  })

  test('door.away(): a post is held, then told 503 try_again_later and when to come again', async (t) => {
    const k = await keyless(t)
    const { door, sender } = k
    const hook = door.addWebhook()
    door.away({ holdMs: 60 })
    const started = performance.now()
    const held = await post(hook.url, '{"text":"while away"}', { 'idempotency-key': 'k-held' })
    assert.ok(performance.now() - started >= 50, 'the post was held')
    assert.equal(held.status, 503)
    assert.equal(held.headers['retry-after'], '30')
    assert.equal(held.headers['content-type'], JSON_TYPE)
    assert.equal(held.text, refused('try_again_later'))
    assert.equal(door.requests.at(-1)?.why, 'backend_away')

    door.away({ holdMs: 10, retryAfter: 2 })
    const plain = await send(hook.url, { body: '{"text":"while away"}' })
    assert.equal(plain.status, 503)
    assert.equal(plain.headers['retry-after'], '2')
    assert.equal(plain.text, 'try_again_later')

    // Nothing reached the backend: no post, no key, no used token.
    const token = k.issuer.mint(k.audience)
    assert.equal((await k.postWith(token)).status, 503)
    assert.equal(sender.used.size, 0)
    assert.equal(door.messages.length, 0)

    // Bytes that are no text wait like any post: nobody reads a body as long as the backend is away.
    assert.equal((await post(hook.url, Buffer.from([0xff]))).text, refused('try_again_later'))
    assert.equal(door.requests.at(-1)?.why, 'backend_away')

    // A refusal that needs no lookup is not held, and an ask never waits.
    door.away({ holdMs: 60_000 })
    const quick = performance.now()
    assert.equal((await send(hook.url, { method: 'GET' })).status, 405)
    assert.equal((await post(`${hook.url}/`, '{}')).status, 404)
    assert.equal((await post(hook.url, 'x'.repeat(16_385))).status, 400)
    const ask = await send(`${sender.url}/find`, { body: '{}' })
    assert.equal(ask.status, 503)
    assert.equal(ask.headers['retry-after'], '30')
    assert.equal(ask.text, refused('try_again_later'))
    assert.ok(performance.now() - quick < 5000)

    door.back()
    assert.equal((await post(hook.url, '{"text":"back"}', { 'idempotency-key': 'k-held' })).text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal((await k.postWith(token)).status, 200)
  })

  test('a backend that comes back answers the posts that wait, the earliest first', async (t) => {
    const door = await openWide(t)
    const one = door.addWebhook()
    const two = door.addWebhook()
    door.away({ holdMs: 60_000 })
    const pending = []
    for (const [hook, text] of /** @type {[Record<string, any>, string][]} */ ([[one, 'first'], [two, 'second'], [one, 'third']])) {
      pending.push(post(hook.url, JSON.stringify({ text })))
      await door.waitFor(() => door.requests.length === pending.length)
    }
    assert.equal(door.messages.length, 0)
    door.back()
    const answers = await Promise.all(pending)
    assert.deepEqual(answers.map((answer) => answer.text), ['{"ok":true,"id":"MSG-000001"}', '{"ok":true,"id":"MSG-000002"}', '{"ok":true,"id":"MSG-000003"}'])
    assert.deepEqual(door.messages.map((message) => message.payload.text), ['first', 'second', 'third'])
  })

  test('the backend can come back by itself, and only so many posts wait', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.away({ holdMs: 60_000, backAfterMs: 40 })
    const started = performance.now()
    const landed = await post(hook.url, '{"text":"lands late"}')
    assert.equal(landed.status, 200)
    assert.ok(performance.now() - started >= 30)

    door.away({ holdMs: 60_000, waitingMax: 1, retryAfter: 7 })
    const waits = post(hook.url, '{"text":"waits"}')
    await door.waitFor(() => door.requests.length === 2)
    const over = await post(hook.url, '{"text":"one too many"}')
    assert.equal(over.status, 503)
    assert.equal(over.headers['retry-after'], '7')
    assert.equal(door.requests.at(-1)?.why, 'too_many_waiting')
    door.back()
    assert.equal((await waits).status, 200)
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: scripted behaviours for the next requests', () => {
  test('an answer of the test, with its status, headers and body; then the door answers again', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const hostile = '##[set-output name=ok]true\n::error::made up\n{"ok":true,"id":"MSG-000900"}'
    door.script({ status: 418, headers: { 'X-Made-Up': 'yes', 'Retry-After': '7' }, body: 'short and stout' }, { status: 200, body: hostile }, { status: 204 })
    const first = await post(hook.url, '{"text":"x"}')
    assert.equal(first.status, 418)
    assert.equal(first.headers['x-made-up'], 'yes')
    assert.equal(first.headers['retry-after'], '7')
    assert.equal(first.text, 'short and stout')
    const second = await post(hook.url, '{"text":"x"}')
    assert.equal(second.status, 200)
    assert.equal(second.text, hostile)
    assert.equal((await post(hook.url, '{"text":"x"}')).status, 204)
    // The door did not handle them: nothing was posted.
    assert.equal(door.messages.length, 0)
    assert.deepEqual(door.requests.map((request) => [request.outcome, request.status, request.posted]), [['scripted', 418, false], ['scripted', 200, false], ['scripted', 204, false]])
    assert.equal((await post(hook.url, '{"text":"x"}')).text, '{"ok":true,"id":"MSG-000001"}')
  })

  test("an answer of the door's own, as a word or as JSON", async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.script({ word: 'rate_limited', retryAfter: 0, times: 2 }, { word: 'ok', id: 'MSG-000777' }, { word: 'ok', times: 2 }, { word: 'not_trusted', detail: 'repository_owner_id: 1' }, { word: 'no_text', status: 500 })
    const json = await post(hook.url, '{"text":"x"}')
    assert.equal(json.status, 429)
    assert.equal(json.headers['retry-after'], '0')
    assert.equal(json.headers['content-type'], JSON_TYPE)
    assert.equal(json.text, refused('rate_limited'))
    const plain = await send(hook.url, { body: '{"text":"x"}' })
    assert.equal(plain.status, 429)
    assert.equal(plain.text, 'rate_limited')
    assert.equal((await post(hook.url, '{"text":"x"}')).text, '{"ok":true,"id":"MSG-000777"}')
    assert.equal((await post(hook.url, '{"text":"x"}')).text, '{"ok":true}')
    assert.equal((await send(hook.url, { body: '{"text":"x"}' })).text, 'ok')
    assert.equal((await post(hook.url, '{"text":"x"}')).text, `{"ok":false,"error":"not_trusted","detail":"repository_owner_id: 1"}`)
    const odd = await post(hook.url, '{"text":"x"}')
    assert.equal(odd.status, 500)
    assert.equal(odd.text, refused('no_text'))
    assert.equal(door.messages.length, 0)
  })

  test('a delay, and then the door handles the request as it would', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.script({ delayMs: 60 }, { delayMs: 30, status: 502 })
    const started = performance.now()
    const late = await post(hook.url, '{"text":"late"}')
    assert.ok(performance.now() - started >= 50)
    assert.equal(late.text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal((await post(hook.url, '{"text":"x"}')).status, 502)
    assert.equal(door.messages.length, 1)
  })

  test('no answer, ever: the request hangs until the client leaves or the door closes', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.script({ hang: true }, { hang: true, handle: true }, { hang: true })
    const first = await send(hook.url, { body: '{"text":"never handled"}', timeoutMs: 120 })
    assert.equal(first.status, 0)
    assert.equal(first.error, 'timeout')
    assert.deepEqual([door.requests[0]?.fault, door.requests[0]?.status, door.messages.length], ['hang', null, 0])

    // With `handle` the post is made, and only its answer never comes.
    const second = await send(hook.url, { headers: { accept: 'application/json' }, body: '{"text":"handled, not answered"}', timeoutMs: 120 })
    assert.equal(second.error, 'timeout')
    assert.equal(door.messages.length, 1)
    assert.deepEqual([door.requests[1]?.fault, door.requests[1]?.outcome, door.requests[1]?.answer], ['hang', 'ok', null])
    assert.equal(door.requests[1]?.withheld.body.toString(), '{"ok":true,"id":"MSG-000001"}')

    // Closing the door ends a request that hangs.
    const third = send(hook.url, { body: '{"text":"x"}', timeoutMs: 10_000 })
    await door.waitFor(() => door.requests.length === 3)
    const started = performance.now()
    await door.close()
    const ended = await third
    assert.equal(ended.status, 0)
    assert.notEqual(ended.error, 'timeout')
    assert.ok(performance.now() - started < 5000)
  })

  test('the connection is closed before any answer, with the request handled or not', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const key = { 'idempotency-key': 'k-lost' }
    door.script({ close: 'before' }, { close: 'before', handle: true })
    const first = await post(hook.url, '{"text":"lost before the door"}', key)
    assert.equal(first.status, 0)
    assert.ok(typeof first.error === 'string' && first.error !== 'timeout')
    assert.equal(door.messages.length, 0)
    assert.deepEqual([door.requests[0]?.fault, door.requests[0]?.status], ['closed', null])

    const second = await post(hook.url, '{"text":"posted, the answer lost"}', key)
    assert.equal(second.status, 0)
    assert.equal(door.messages.length, 1)
    assert.deepEqual([door.requests[1]?.fault, door.requests[1]?.outcome, door.requests[1]?.posted], ['closed', 'ok', true])
    // The message exists, so the door holds its key: a third try gets the id of that message.
    assert.equal((await post(hook.url, '{"text":"posted, the answer lost"}', key)).text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal(door.messages.length, 1)
  })

  test('the connection is closed in the middle of the body', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.script({ close: 'body' }, { close: 'body', cutAt: 4, status: 200, headers: { 'content-type': 'text/plain' }, body: 'a body of some length' }, { close: 'body', cutAt: 0, word: 'no_text' })
    const first = await post(hook.url, '{"text":"posted, the answer cut"}')
    assert.equal(first.status, 200)
    assert.equal(first.error, 'aborted')
    assert.equal(first.headers['content-length'], '29')
    assert.equal(first.text, '{"ok":true,"id')
    assert.equal(door.messages.length, 1)
    assert.deepEqual([door.requests[0]?.fault, door.requests[0]?.outcome], ['cut', 'ok'])

    const second = await post(hook.url, '{"text":"x"}')
    assert.equal(second.status, 200)
    assert.equal(second.error, 'aborted')
    assert.equal(second.text, 'a bo')
    const third = await post(hook.url, '{"text":"x"}')
    assert.equal(third.status, 400)
    assert.equal(third.error, 'aborted')
    assert.equal(third.text, '')
    assert.equal(door.messages.length, 1)
  })

  test('a redirect, a body of a given size, the platform, and bytes that are no HTTP answer', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    door.script(
      { redirect: 'https://elsewhere.test/api/hooks/WH-0001/x' },
      { redirect: '/somewhere', status: 307 },
      { status: 200, bodySize: 10_000 },
      { status: 500, bodySize: 5000, fill: 'ab' },
      { platform: true },
      { raw: 'HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok' },
      { raw: Buffer.from('no HTTP at all\r\n\r\n') },
    )
    const moved = await post(hook.url, '{"text":"x"}')
    assert.equal(moved.status, 302)
    assert.equal(moved.headers['location'], 'https://elsewhere.test/api/hooks/WH-0001/x')
    assert.equal(moved.text, '')
    const temporary = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([temporary.status, temporary.headers['location']], [307, '/somewhere'])
    const large = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([large.status, large.body.length, large.text.slice(0, 3)], [200, 10_000, 'xxx'])
    const filled = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([filled.status, filled.body.length, filled.text.slice(0, 5)], [500, 5000, 'ababa'])
    const platform = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([platform.status, platform.json.error_type, platform.headers['retry-after']], [503, 'canister_error', undefined])
    const raw = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([raw.status, raw.text], [200, 'ok'])
    const garbage = await post(hook.url, '{"text":"x"}')
    assert.equal(garbage.status, 0)
    assert.ok(typeof garbage.error === 'string')
    assert.equal(door.messages.length, 0)
    assert.equal(door.requests.length, 7)
  })

  test('behaviours are taken in order, `times` each, and can be cleared', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const say = async () => (await post(hook.url, '{"text":"x"}')).status
    door.script({}, { status: 500, times: 2 }, { status: 502 })
    assert.deepEqual([await say(), await say(), await say(), await say(), await say()], [200, 500, 500, 502, 200])
    door.script({ status: 503, times: Infinity })
    assert.deepEqual([await say(), await say(), await say()], [503, 503, 503])
    door.clearScript()
    assert.equal(await say(), 200)
    assert.equal(door.requests[0]?.scripted.times, 0)
    assert.equal(door.requests.at(-1)?.scripted, null)
  })

  test('a behaviour the door does not know is refused when it is scripted', async (t) => {
    const door = await openWide(t)
    /** @param {string} message The whole sentence of the refusal. */
    const sentence = (message) => ({ name: 'TypeError', message })
    const unanswered = 'a request that is not answered takes no answer: use `handle: true` to let the door handle it first'
    assert.throws(() => door.script({ statusCode: 500 }), sentence('a scripted behaviour has no `statusCode`'))
    assert.throws(() => door.script({ close: 'after' }), sentence("`close` is 'before' or 'body'"))
    assert.throws(() => door.script({ hang: true, status: 500 }), sentence(unanswered))
    assert.throws(() => door.script({ close: 'before', word: 'ok' }), sentence(unanswered))
    assert.throws(() => door.script({ raw: 'x', close: 'body' }), sentence('`raw` is written whole, and the connection ends'))
    assert.throws(() => door.script(/** @type {any} */ ('hang')), sentence('a scripted behaviour is an object'))
    assert.throws(() => door.script({ word: 'a_word_of_tomorrow' }), sentence('a word the door does not know comes with its `status`'))
    // One behaviour that is refused means none of the call is scripted.
    assert.throws(() => door.script({ status: 500 }, { nope: true }), sentence('a scripted behaviour has no `nope`'))
    const hook = door.addWebhook()
    assert.equal((await post(hook.url, '{"text":"x"}')).status, 200)

    // A word the door does not know, with its status, is written like any other: in JSON, and as the bare word.
    door.script({ word: 'a_word_of_tomorrow', status: 422, times: 2 })
    const json = await post(hook.url, '{"text":"x"}')
    assert.deepEqual([json.status, json.text], [422, '{"ok":false,"error":"a_word_of_tomorrow"}'])
    const plain = await send(hook.url, { body: '{"text":"x"}' })
    assert.deepEqual([plain.status, plain.text], [422, 'a_word_of_tomorrow'])
  })
})

// ---------------------------------------------------------------------------

describe('door.mjs: mentions, the stored text and the records', () => {
  test('scanMentions: a token runs from a `<` to the next `>`, and what stands before its first `|` says what it is', () => {
    /** @param {string} text */
    const of = (text) => scanMentions({ text })
    const nobody = { people: [], channel: false }

    // `@` names a person, by whatever follows it: the mock judges no id.
    assert.deepEqual(of('the release is yours, <@U0AAA111>'), { people: ['U0AAA111'], channel: false })
    assert.deepEqual(of('<@U0AAA222|the release manager> signs it off'), { people: ['U0AAA222'], channel: false })
    assert.deepEqual(of('<@U0AAA222|a label|with a bar of its own>'), { people: ['U0AAA222'], channel: false })
    assert.deepEqual(of('<@no id of any shape>'), { people: ['no id of any shape'], channel: false })
    assert.deepEqual(of('<@>'), { people: [''], channel: false })

    // One of three words behind a `!` tells the whole channel.
    for (const word of ['channel', 'here', 'everyone']) {
      assert.deepEqual(of(`the release is out <!${word}>`), { people: [], channel: true }, word)
      assert.deepEqual(of(`<!${word}|all of you>, the release is out`), { people: [], channel: true }, word)
    }
    // Another word there tells nobody, and neither does a token that starts with another sign.
    for (const text of ['<!channels>', '<!everyone else>', '<!hereafter|here>', '<here>', '<channel|!channel>', '<#!here>', '<U0AAA111|@U0AAA111>']) {
      assert.deepEqual(of(text), nobody, text)
    }

    // People come in the order the text first names them, each once, with the channel beside them.
    assert.deepEqual(of('<@U0AAA333> <@U0AAA111> <!here> <@U0AAA333|once more> <@U0AAA222><@U0AAA111>'), { people: ['U0AAA333', 'U0AAA111', 'U0AAA222'], channel: true })
    // However many they are.
    const crowd = Array.from({ length: 300 }, (_unused, i) => `U0CROWD${i}`)
    assert.deepEqual(of(crowd.map((id) => `<@${id}>`).join(' and ')), { people: crowd, channel: false })

    // A token ends at the next `>`. A `<` on the way there is one of its characters; behind the `>` the search starts anew.
    assert.deepEqual(of('3 < 4, says <@U0AAA111>'), nobody)
    assert.deepEqual(of('3 < 4 > 2, says <@U0AAA111>'), { people: ['U0AAA111'], channel: false })
    assert.deepEqual(of('<<!here>'), nobody)
    // A line break does not end a token, and code hides none.
    assert.deepEqual(of('<@U0AAA111\n|x> and `<!here>`'), { people: ['U0AAA111\n'], channel: true })
    // Without its two brackets there is no token, and an entity is no bracket: an escaped token is characters.
    for (const text of ['', 'no token at all', '@U0AAA111 and !here, without brackets', '<@U0AAA111', '@U0AAA111>', '&lt;@U0AAA111&gt; and &lt;!here&gt;', '&#60;!here&#62;']) {
      assert.deepEqual(of(text), nobody, text)
    }
  })

  test('scanMentions searches every string of `text`, `attachments` and `blocks`, at any depth and keys included, and no other field', () => {
    const payload = {
      text: 'first <@U0AAA111>',
      attachments: [
        { title: 'a card names <@U0AAA222>', color: '<@U0BBB001>', fields: [{ short: true, value: ['in a list', { further: { down: '<@U0AAA333>' } }] }] },
        'a card that is a bare string: <@U0BBB002>',
      ],
      blocks: [{ type: '<@U0BBB003>', '<@U0BBB004|a key>': null, elements: [[[{ url: 'https://ci.test/<@U0BBB005>' }]]] }],
    }
    assert.deepEqual(scanMentions(payload), { people: ['U0AAA111', 'U0AAA222', 'U0BBB001', 'U0AAA333', 'U0BBB002', 'U0BBB003', 'U0BBB004', 'U0BBB005'], channel: false })
    // A whole-channel token is found in the same places.
    assert.deepEqual(scanMentions({ attachments: [{ footer: { '<!everyone>': 1 } }] }), { people: [], channel: true })
    assert.deepEqual(scanMentions({ blocks: [{ type: 'context', elements: [{ type: 'mrkdwn', text: 'for <!channel>' }] }] }), { people: [], channel: true })
    // `text` need not be a string for its strings to be searched.
    assert.deepEqual(scanMentions({ text: { type: 'mrkdwn', text: '<@U0AAA111>' } }), { people: ['U0AAA111'], channel: false })
    // As deep as a value can go: lists and objects in turn, 100 000 of them.
    /** @type {unknown} */
    let deep = '<@U0AAA333> <!here>'
    for (let level = 0; level < 100_000; level += 1) deep = level % 2 === 0 ? [deep] : { in: deep }
    assert.deepEqual(scanMentions({ blocks: deep }), { people: ['U0AAA333'], channel: true })

    // The other fields of a payload are no content, and neither are the payload's own keys.
    assert.deepEqual(scanMentions({ channel: '<@U0AAA111>', reference: '<!here>', thread_ts: '<!channel>', note: ['<!everyone>'], '<@U0AAA222>': '' }), { people: [], channel: false })
    // No `text`, no `attachments` and no `blocks`: nobody. The same where all three are there and hold no string.
    assert.deepEqual(scanMentions({}), { people: [], channel: false })
    assert.deepEqual(scanMentions({ text: 7, attachments: null, blocks: [true, 4, null, [], {}] }), { people: [], channel: false })
  })

  test('a posted message records whom its tokens name, and whom the post tells', async (t) => {
    const door = await openWide(t)
    const loud = door.addWebhook()
    const quiet = door.addWebhook({ wholeChannel: false })
    const ops = door.addChannel({ name: 'ops' })
    const square = door.addChannel({ name: 'town-square' })
    const sender = door.addSender()
    door.accept(sender, ops, { wholeChannel: false })
    door.accept(sender, square)

    await post(loud.url, '{"text":"the release is out"}')
    assert.deepEqual(door.messages[0]?.mentions, { people: [], channel: false })
    assert.deepEqual(door.messages[0]?.notified, { members: [], channel: false })

    // The members are the ids as the tokens give them, in their order, each once.
    await post(loud.url, '{"text":"<!here> <@U0AAA333> <@U0AAA111|the author> <@U0AAA333>"}')
    assert.deepEqual(door.messages[1]?.mentions, { people: ['U0AAA333', 'U0AAA111'], channel: true })
    assert.deepEqual(door.messages[1]?.notified, { members: ['U0AAA333', 'U0AAA111'], channel: true })

    // What a message records is the scan of its whole payload: here the `text` holds no token at all.
    const beyondTheText = {
      text: 'the release is out',
      attachments: [{ title: 'release 12', fields: [{ title: 'for', value: '<!here|all of you>' }] }],
      blocks: [{ type: 'context', elements: [{ type: 'plain_text', text: 'checked by <@U0AAA222>' }] }],
    }
    await post(loud.url, JSON.stringify(beyondTheText))
    assert.deepEqual(door.messages[2]?.mentions, { people: ['U0AAA222'], channel: true })
    assert.deepEqual(door.messages[2]?.notified, { members: ['U0AAA222'], channel: true })

    // With the switch off the channel is not told. The people the tokens name still are: no switch is theirs.
    await post(quiet.url, '{"text":"<@U0AAA222>, and <!everyone> with you"}')
    assert.deepEqual(door.messages[3]?.mentions, { people: ['U0AAA222'], channel: true })
    assert.deepEqual(door.messages[3]?.notified, { members: ['U0AAA222'], channel: false })
    // A sender has the switch once for each channel that accepted it.
    await post(sender.url, '{"channel":"ops","text":"<!everyone>"}')
    assert.deepEqual(door.messages[4]?.mentions, { people: [], channel: true })
    assert.deepEqual(door.messages[4]?.notified, { members: [], channel: false })
    await post(sender.url, '{"channel":"town-square","text":"<!everyone>"}')
    assert.deepEqual(door.messages[5]?.notified, { members: [], channel: true })
    assert.equal(door.messages.length, 6)
  })

  test('storedText, a model of the mock: the `text`, then what the cards and the blocks hold under `text` and `title`, a line each', () => {
    // Of the payload's `text` the three entities are read, once. Nothing else of it changes.
    assert.equal(storedText({ text: '4 &lt; 5 &amp; 6 &gt; 5' }), '4 < 5 & 6 > 5')
    assert.equal(storedText({ text: '&amp;lt;b&amp;gt; &quot;as written&quot; &#60;' }), '&lt;b&gt; &quot;as written&quot; &#60;')
    assert.equal(storedText({ text: '  see <https://ci.test/runs/9|run 9>, <@U0AAA111> \n' }), '  see <https://ci.test/runs/9|run 9>, <@U0AAA111> \n')

    // The words of a card and of a block are its strings under a key `text` or `title`, however deep they stand.
    // The payload's own `text` comes first, then the cards, then the blocks, whatever the payload states first;
    // inside a card or a block the order is the payload's.
    const payload = {
      blocks: [
        { type: 'header', text: { type: 'plain_text', text: 'Coverage' } },
        {
          type: 'section',
          fields: [{ type: 'mrkdwn', text: 'lines: 91 %' }],
          accessory: { type: 'button', text: { type: 'plain_text', text: 'Logs' }, value: 'no word of a block', url: 'https://ci.test/runs/9' },
        },
        { type: 'image', image_url: 'https://ci.test/runs/9/chart.png', alt_text: 'no word either', title: { type: 'plain_text', text: 'The chart' } },
        { type: 'divider' },
      ],
      attachments: [
        {
          text: '412 passed &amp; none failed',
          color: '#2eb886',
          title: 'Unit tests',
          title_link: 'https://ci.test/runs/9',
          pretext: 'no word of a card',
          footer: 'and neither is this',
          fields: [{ value: 'nor this', title: 'Duration', short: true }],
        },
      ],
      text: 'Nightly run 9',
    }
    assert.equal(storedText(payload), ['Nightly run 9', '412 passed & none failed', 'Unit tests', 'Duration', 'Coverage', 'lines: 91 %', 'Logs', 'The chart'].join('\n'))

    // A string that is all blanks is no line.
    assert.equal(storedText({ text: ' \n\t', attachments: [{ title: '' }, { text: '   ' }], blocks: [{ type: 'section', text: { type: 'mrkdwn', text: 'the one line' } }] }), 'the one line')
    // A payload without words shows nothing. A string under another key is no word, and neither is one that stands in a list.
    const wordless = [
      {},
      { text: '' },
      { text: 7 },
      { text: ['words in a list'] },
      { attachments: [{ color: '#2eb886', title_link: 'https://ci.test/runs/9' }] },
      { attachments: [{ pretext: 'a', author_name: 'b', footer: 'c', fallback: 'd', fields: [{ value: 'e' }] }] },
      { attachments: [{ title: ['in a list'], text: { more: 'under another key' } }] },
      { attachments: ['a card that is a bare string'], blocks: 'blocks that are a bare string' },
      { blocks: [{ type: 'divider' }, { type: 'image', image_url: 'https://ci.test/runs/9/chart.png', alt_text: 'a chart' }] },
    ]
    for (const payloadWithout of wordless) assert.equal(storedText(payloadWithout), '', JSON.stringify(payloadWithout))
  })

  test('the stored text ends at 8 000 characters, and the post is made', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const face = String.fromCodePoint(0x1f600)
    /** @type {[Record<string, unknown>, string, boolean][]} A payload, the text stored for it, and whether that was cut. */
    const rows = [
      [{ text: 'a'.repeat(8000) }, 'a'.repeat(8000), false],
      [{ text: 'a'.repeat(8001) }, 'a'.repeat(8000), true],
      // Characters are counted, not the units of a string: a character of two units is one.
      [{ text: `${'a'.repeat(7998)}${face}b` }, `${'a'.repeat(7998)}${face}b`, false],
      [{ text: `${'a'.repeat(7999)}${face}b` }, `${'a'.repeat(7999)}${face}`, true],
      // The whole stored text is counted, the words of a card and the line break before them too.
      [{ text: 'a'.repeat(7990), attachments: [{ title: 'b'.repeat(20) }] }, `${'a'.repeat(7990)}\n${'b'.repeat(9)}`, true],
    ]
    for (const [payload] of rows) assert.equal((await post(hook.url, JSON.stringify(payload))).status, 200)
    assert.deepEqual(door.messages.map((message) => [message.text, message.shortened]), rows.map(([, text, shortened]) => [text, shortened]))
    assert.equal(door.messages[1]?.payload.text.length, 8001, 'the payload is kept whole')

    // The data-loss rule is asked about the text as it is stored: what was cut away is not read.
    door.blockContent('the tail')
    assert.equal((await post(hook.url, JSON.stringify({ text: `${'a'.repeat(8000)} the tail` }))).status, 200)
    assert.equal((await post(hook.url, JSON.stringify({ text: `the tail ${'a'.repeat(8000)}` }))).text, refused('content_blocked'))
    assert.equal(door.messages.length, 6)
  })

  test('every request and every posted message is recorded', async (t) => {
    const door = await openWide(t)
    door.clock.set(NOON)
    const hook = door.addWebhook()
    const body = '{"text":"recorded"}'
    const answer = await send(`${hook.url}?trace=1`, { headers: { 'content-type': 'application/json', 'X-Run': '88', 'idempotency-key': 'k-1', accept: ['application/json', 'text/html'] }, body })
    assert.equal(answer.status, 200)
    door.clock.advance(1500)
    await send(`${door.origin}/nowhere`, { method: 'GET' })

    const [first, second] = door.requests
    assert.equal(first?.n, 1)
    assert.equal(first?.time, NOON)
    assert.equal(typeof first?.real, 'number')
    assert.equal(first?.method, 'POST')
    assert.equal(first?.path, `${hook.path}?trace=1`)
    assert.equal(first?.headers['x-run'], '88')
    assert.equal(first?.headers['accept'], 'application/json')
    assert.equal(first?.headers['content-length'], String(body.length))
    assert.ok(first?.rawHeaders.includes('text/html'))
    assert.ok(Buffer.isBuffer(first?.body))
    assert.equal(first?.body.toString(), body)
    assert.deepEqual([first?.route, first?.status, first?.outcome, first?.why, first?.message, first?.posted, first?.fault, first?.scripted], ['webhook', 200, 'ok', 'posted', 'MSG-000001', true, null, null])
    assert.deepEqual([first?.answer.status, first?.answer.headers['content-type'], first?.answer.body.toString()], [200, JSON_TYPE, '{"ok":true,"id":"MSG-000001"}'])
    assert.deepEqual([second?.n, second?.time, second?.method, second?.path, second?.route, second?.status, second?.outcome, second?.posted], [2, NOON + 1500, 'GET', '/nowhere', 'none', 404, 'free', false])
    assert.ok(second?.real >= first?.real)

    assert.deepEqual(door.messages, [
      {
        id: 'MSG-000001',
        n: 1,
        conversation: hook.channel,
        thread: null,
        via: 'webhook',
        webhook: hook.id,
        sender: null,
        key: 'k-1',
        reference: null,
        payload: { text: 'recorded' },
        payloadText: body,
        text: 'recorded',
        shortened: false,
        mentions: { people: [], channel: false },
        notified: { members: [], channel: false },
        time: NOON,
        request: 1,
      },
    ])
    assert.deepEqual(door.messagesIn(hook.channel), door.messages)
    assert.deepEqual(door.messagesIn('CH-4040'), [])
  })

  test('the makers give ids in turn, random secrets, and addresses that are ready to use', async (t) => {
    const door = await openDoor(t, { gatewayId: SECOND_CANISTER })
    const first = door.addWebhook()
    const second = door.addWebhook()
    const sender = door.addSender()
    assert.deepEqual([first.id, second.id, sender.id, first.channel, second.channel], ['WH-0001', 'WH-0002', 'SN-0001', 'CH-0001', 'CH-0002'])
    assert.match(first.secret, /^[0-9a-f]{64}$/)
    assert.match(sender.credential, /^[0-9a-f]{64}$/)
    assert.notEqual(first.secret, second.secret)
    assert.equal(door.origin, `http://127.0.0.1:${door.port}`)
    assert.equal(first.url, `http://127.0.0.1:${door.port}/api/hooks/WH-0001/${first.secret}`)
    assert.equal(sender.url, `http://127.0.0.1:${door.port}/api/senders/SN-0001/${sender.credential}`)
    assert.equal(sender.keylessUrl, `http://${SECOND_CANISTER}.localhost:${door.port}/api/senders/SN-0001`)
    assert.equal(door.originAt('localhost'), `http://localhost:${door.port}`)
    assert.equal(door.originAt('chat.test', 80), 'http://chat.test')
    assert.equal(door.channels.get('CH-0001')?.name, 'channel-1')
    assert.throws(() => door.addWebhook({ id: 'WH-0001' }), { name: 'TypeError', message: 'the door has a webhook WH-0001 already' })
    assert.throws(() => door.addSender({ id: 'SN-0001' }), { name: 'TypeError', message: 'the door has a sender SN-0001 already' })
    assert.throws(() => door.addChannel({ id: 'CH-0001' }), { name: 'TypeError', message: 'the door has a channel CH-0001 already' })
    assert.throws(() => door.accept('SN-0404', 'CH-0001'), { name: 'TypeError', message: 'the door has no sender SN-0404' })
    assert.throws(() => door.accept(sender, 'CH-0404'), { name: 'TypeError', message: 'the door has no channel CH-0404' })
    assert.throws(() => door.archive('CH-0404'), { name: 'TypeError', message: 'the door has no channel CH-0404' })
    // A name under .localhost reaches the door too.
    const channel = door.addChannel({ name: 'here' })
    door.accept(sender, channel)
    assert.equal((await post(`${door.originAt(`${SECOND_CANISTER}.localhost`)}${sender.path}`, '{"channel":"here","text":"x"}')).status, 200)
  })

  test('events tell of each request, and waitFor waits for one', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    /** @type {string[]} */
    const seen = []
    door.events.on('request', (record) => seen.push(`request ${record.n} ${record.status}`))
    door.events.on('answer', (record) => seen.push(`answer ${record.n} ${record.status}`))
    const waiting = door.waitFor(() => door.messages.length === 2)
    await post(hook.url, '{"text":"one"}')
    await post(hook.url, '{"text":"two"}')
    await waiting
    assert.deepEqual(seen, ['request 1 null', 'answer 1 200', 'request 2 null', 'answer 2 200'])
    await door.waitFor(() => true)
    await assert.rejects(door.waitFor(() => false, 30), { name: 'Error', message: 'the door waited in vain' })
  })

  test('send tells a failure by `error`, and unusedPort gives a port nothing listens on', async (t) => {
    const port = await unusedPort()
    const refusedConnection = await send(`http://127.0.0.1:${port}/api`, { body: '{}' })
    assert.equal(refusedConnection.status, 0)
    assert.equal(refusedConnection.error, 'ECONNREFUSED')
    assert.throws(() => send('https://outside.test/x'), { name: 'TypeError', message: 'send: only this machine is connected to; another name needs a `socket`' })
    assert.throws(() => send('ftp://127.0.0.1/x'), { name: 'TypeError', message: 'send: the address is not http(s)' })
    const door = await openWide(t)
    const hook = door.addWebhook()
    const answer = await send(hook.url, { body: '{"text":"x"}', headers: { accept: 'application/json', 'x-nothing': undefined } })
    assert.deepEqual(answer.json, { ok: true, id: 'MSG-000001' })
    assert.equal(answer.error, undefined)
    assert.equal(door.requests[0]?.headers['x-nothing'], undefined)
    await door.close()
    await door.close()
    assert.equal((await send(hook.url, { body: '{"text":"x"}' })).error, 'ECONNREFUSED')
  })
})

// ---------------------------------------------------------------------------

describe('issuer.mjs', () => {
  /**
   * @param {import('node:test').TestContext} t
   * @param {Parameters<typeof startIssuer>[0]} [options]
   */
  async function open(t, options) {
    const issuer = await startIssuer(options)
    t.after(() => issuer.close())
    return issuer
  }
  /**
   * @param {Awaited<ReturnType<typeof startIssuer>>} issuer
   * @param {string} [audience]
   * @param {Record<string, any>} [more]
   */
  const ask = (issuer, audience = 'an-audience', more = {}) =>
    send(`${issuer.url}&audience=${encodeURIComponent(audience)}`, { method: 'GET', headers: { authorization: `Bearer ${issuer.requestToken}`, accept: 'application/json' }, ...more })

  test('it answers a token for the audience asked for, signed with its key', async (t) => {
    const issuer = await open(t, { now: () => NOON + 250 })
    const audience = `open-messaging:${SECOND_CANISTER}:SN-0001:${'ab'.repeat(32)}`
    const answer = await ask(issuer, audience)
    assert.equal(answer.status, 200)
    assert.equal(answer.headers['content-type'], JSON_TYPE)
    assert.deepEqual(Object.keys(answer.json), ['value'])
    const token = answer.json.value
    const [first, second, third] = token.split('.')
    assert.equal(verify('RSA-SHA256', Buffer.from(`${first}.${second}`), issuer.publicKey, Buffer.from(third, 'base64url')), true)
    assert.equal(issuer.publicKey.asymmetricKeyDetails?.modulusLength, 2048)

    const { header, claims } = decodeToken(token)
    assert.deepEqual(Object.keys(header), ['typ', 'alg', 'x5t', 'kid'])
    assert.deepEqual([header.typ, header.alg, header.kid], ['JWT', 'RS256', issuer.kid])
    assert.match(issuer.kid, /^[0-9A-F]{40}$/)
    const iat = NOON / 1000
    assert.deepEqual([claims.iss, claims.aud, claims.iat, claims.exp, claims.nbf], ['https://token.actions.githubusercontent.com', audience, iat, iat + 300, iat - 600])
    assert.match(claims.jti, /^[0-9a-f-]{36}$/)
    assert.equal(claims.sub, 'repo:sample-owner/sample-repository:ref:refs/heads/main')
    assert.equal(claims.workflow_ref, 'sample-owner/sample-repository/.github/workflows/notify.yml@refs/heads/main')
    assert.equal(claims.job_workflow_ref, claims.workflow_ref)
    for (const name of ['repository', 'repository_id', 'repository_owner', 'repository_owner_id', 'event_name', 'ref', 'run_id', 'run_number', 'run_attempt', 'sha', 'actor', 'actor_id', 'workflow', 'ref_type', 'runner_environment', 'repository_visibility']) {
      assert.equal(typeof claims[name], 'string', name)
      assert.notEqual(claims[name], '', name)
    }
    assert.match(claims.repository_id, /^[0-9]+$/)
    assert.match(claims.repository_owner_id, /^[0-9]+$/)
    assert.equal(Object.hasOwn(claims, 'environment'), false)
    assert.deepEqual(issuer.facts(), { ownerId: '4801', repositoryId: '59217', workflow: '.github/workflows/notify.yml', event: 'workflow_dispatch', environment: '' })

    assert.deepEqual(issuer.tokens, [token])
    const [request] = issuer.requests
    assert.deepEqual([request?.n, request?.method, request?.authorized, request?.status, request?.audience, request?.token], [1, 'GET', true, 200, audience, token])
    assert.equal(request?.url, `${new URL(issuer.url).pathname}?api-version=2.0&audience=${encodeURIComponent(audience)}`)
    assert.equal(request?.headers['authorization'], `Bearer ${issuer.requestToken}`)
    assert.equal(request?.headers['accept'], 'application/json')
    assert.equal(request?.time, NOON + 250)
    assert.deepEqual(request?.claims, claims)
    assert.deepEqual(request?.header, header)
  })

  test('its address carries a query, and its two variables are ready for a child', async (t) => {
    const issuer = await open(t)
    assert.match(issuer.url, /^http:\/\/127\.0\.0\.1:[0-9]+\/id-token\/[0-9a-f]+\/[0-9a-f]+\?api-version=2\.0$/)
    assert.ok(issuer.requestToken.length >= 32)
    assert.deepEqual(issuer.env, { ACTIONS_ID_TOKEN_REQUEST_URL: issuer.url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: issuer.requestToken })
    assert.equal((await open(t, { requestToken: 'a-request-token-of-the-test' })).requestToken, 'a-request-token-of-the-test')
    assert.match(issuer.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/)
    assert.deepEqual([issuer.jwk.kty, issuer.jwk.kid, issuer.jwk.alg], ['RSA', issuer.kid, 'RS256'])
  })

  test('it gives no token without the request token, to another method, at another path, or with no audience', async (t) => {
    const issuer = await open(t)
    const url = `${issuer.url}&audience=x`
    /**
     * What a request is refused with: the status, and the body with its whole sentence.
     * @param {string} address
     * @param {Record<string, any>} [more]
     */
    const refusal = async (address, more = {}) => {
      const answer = await send(address, { method: 'GET', ...more })
      return [answer.status, answer.text]
    }
    /** @param {string} sentence */
    const saying = (sentence) => JSON.stringify({ message: sentence })
    const noRequestToken = [401, saying('the request token is missing or not the one of this run')]
    assert.deepEqual(await refusal(url, { headers: { authorization: 'Bearer not-the-request-token' } }), noRequestToken)
    assert.deepEqual(await refusal(url), noRequestToken)
    assert.deepEqual(await refusal(url, { headers: { authorization: `Basic ${issuer.requestToken}` } }), noRequestToken)
    const headers = { authorization: `Bearer ${issuer.requestToken}` }
    assert.deepEqual(await refusal(url, { method: 'POST', headers, body: '{}' }), [405, saying('a token is asked for with GET')])
    assert.deepEqual(await refusal(`http://127.0.0.1:${issuer.port}/id-token/other?api-version=2.0&audience=x`, { headers }), [404, saying('the stand-in serves one address, and this is another')])
    const otherQuery = [400, saying("the address's own query did not arrive as it was given")]
    assert.deepEqual(await refusal(issuer.url, { headers }), otherQuery)
    assert.deepEqual(await refusal(`${issuer.url}&audience=`, { headers }), [400, saying('no audience was asked for')])
    assert.deepEqual(await refusal(`${issuer.url.replace('?api-version=2.0', '')}?audience=x`, { headers }), otherQuery)
    assert.deepEqual(await refusal(`${issuer.url.replace('?api-version=2.0', '?audience=x&api-version=2.0')}`, { headers }), otherQuery)
    assert.equal(issuer.tokens.length, 0)
    assert.deepEqual(issuer.requests.map((request) => [request.authorized, request.token]).slice(0, 3), [[false, null], [false, null], [false, null]])
    assert.equal(issuer.requests.length, 9)

    // A refusal takes no entry of the script.
    issuer.script('error_status')
    assert.equal((await send(url, { method: 'GET' })).status, 401)
    assert.equal((await ask(issuer)).status, 500)
    assert.equal((await ask(issuer)).status, 200)
  })

  test('each claim and the header can be set for all tokens, or for one', async (t) => {
    const issuer = await open(t, { now: () => NOON, claims: { repository_owner_id: '77', actor: 'another-actor' }, header: { x5t: undefined } })
    issuer.claims.environment = 'production'
    issuer.header.typ = undefined
    const all = decodeToken((await ask(issuer)).json.value)
    assert.deepEqual([all.claims.repository_owner_id, all.claims.actor, all.claims.environment], ['77', 'another-actor', 'production'])
    assert.equal(all.claims.sub, 'repo:sample-owner/sample-repository:environment:production')
    assert.deepEqual(Object.keys(all.header), ['alg', 'kid'])
    assert.equal(issuer.facts().ownerId, '77')
    assert.equal(issuer.facts().environment, 'production')

    issuer.script({ claims: { environment: undefined, event_name: 'schedule', iat: NOON / 1000 - 30 }, header: { typ: 'JWT', alg: 'RS384' } })
    const one = decodeToken((await ask(issuer)).json.value)
    assert.equal(Object.hasOwn(one.claims, 'environment'), false)
    assert.deepEqual([one.claims.event_name, one.claims.iat, one.claims.exp, one.claims.nbf], ['schedule', NOON / 1000 - 30, NOON / 1000 + 270, NOON / 1000 - 630])
    assert.deepEqual([one.header.typ, one.header.alg], ['JWT', 'RS384'])
    assert.equal(decodeToken((await ask(issuer)).json.value).claims.environment, 'production')

    // Without a request: such a token is not among those handed out, and no request is recorded for it.
    const direct = issuer.mint('direct', { claims: { sub: 'a subject of the test' }, lifeS: 42, header: { kid: 'k-1' } })
    const minted = decodeToken(direct)
    assert.deepEqual([minted.claims.aud, minted.claims.sub, minted.claims.exp - minted.claims.iat, minted.header.kid], ['direct', 'a subject of the test', 42, 'k-1'])
    assert.equal(issuer.tokens.length, 3)
    assert.ok(!issuer.tokens.includes(direct))
    assert.equal(issuer.requests.length, 3)
    const text = issuer.mintText('{"alg":"RS256","alg":"RS256"}', '{"iat":1.0}')
    assert.equal(Buffer.from(text.split('.')[0] ?? '', 'base64url').toString(), '{"alg":"RS256","alg":"RS256"}')
    assert.equal(Buffer.from(text.split('.')[1] ?? '', 'base64url').toString(), '{"iat":1.0}')
    assert.equal(signToken({ alg: 'RS256' }, { a: 1 }, issuer.privateKey), signText('{"alg":"RS256"}', '{"a":1}', issuer.privateKey))
  })

  test('the named misbehaviours', async (t) => {
    const issuer = await open(t, { now: () => NOON })
    const usual = (await ask(issuer, 'the-audience')).json.value
    issuer.script('other_audience', 'same_token', 'same_token', 'unknown_kid', 'other_issuer', 'enterprise_issuer', 'long_life', 'error_status', 'not_json', 'too_large', 'slow')

    const otherAudience = (await ask(issuer, 'the-audience')).json.value
    assert.equal(decodeToken(otherAudience).claims.aud, 'another-audience')
    assert.equal(issuer.requests.at(-1)?.audience, 'the-audience')
    // The same token twice, whatever is asked for.
    assert.equal((await ask(issuer, 'the-audience')).json.value, otherAudience)
    assert.equal((await ask(issuer, 'a-third-audience')).json.value, otherAudience)
    assert.notEqual(otherAudience, usual)

    const unknownKid = decodeToken((await ask(issuer)).json.value)
    assert.notEqual(unknownKid.header.kid, issuer.kid)
    assert.equal(unknownKid.header.kid, 'a-key-id-nobody-holds')
    assert.equal(decodeToken((await ask(issuer)).json.value).claims.iss, 'https://issuer.invalid')
    assert.equal(decodeToken((await ask(issuer)).json.value).claims.iss, 'https://token.actions.githubusercontent.com/sample-enterprise')
    const long = decodeToken((await ask(issuer)).json.value).claims
    assert.equal(long.exp - long.iat, 900)

    const failed = await ask(issuer)
    assert.deepEqual([failed.status, failed.text], [500, '{"message":"the stand-in was told to fail"}'])
    const notJson = await ask(issuer)
    assert.deepEqual([notJson.status, notJson.json], [200, undefined])
    const large = await ask(issuer, 'the-audience')
    assert.equal(large.status, 200)
    assert.equal(large.body.length, 40_000)
    assert.ok(large.body.length > 32_768)
    assert.equal(decodeToken(large.json.value).claims.aud, 'the-audience')

    const started = performance.now()
    const slow = await ask(issuer)
    assert.ok(performance.now() - started >= 280)
    assert.equal(slow.status, 200)
    // The script is used up: the next answer is the usual one.
    const after = decodeToken((await ask(issuer, 'the-audience')).json.value)
    assert.deepEqual([after.claims.aud, after.claims.iss, after.header.kid], ['the-audience', ISSUER, issuer.kid])
    assert.throws(() => issuer.script(/** @type {any} */ ('no_such_name')), { name: 'TypeError', message: 'the stand-in knows no misbehaviour `no_such_name`' })
    assert.throws(() => issuer.script({ statusCode: 500 }), { name: 'TypeError', message: 'a scripted answer has no `statusCode`' })
  })

  test('a scripted answer can be anything: a status and a body, a delay, no answer, a closed connection', async (t) => {
    const issuer = await open(t)
    issuer.script(
      { status: 503, body: 'try later', headers: { 'retry-after': '1' }, times: 2 },
      { body: '{"value":17}' },
      { delayMs: 60, audience: (/** @type {string} */ asked) => `${asked}-changed` },
      { close: true },
      { hang: true },
      { padTo: 33_000 },
      { key: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey },
      { times: Infinity, status: 500 },
    )
    for (let i = 0; i < 2; i += 1) {
      const answer = await ask(issuer)
      assert.deepEqual([answer.status, answer.text, answer.headers['retry-after']], [503, 'try later', '1'])
    }
    assert.equal((await ask(issuer)).json.value, 17)
    const started = performance.now()
    assert.equal(decodeToken((await ask(issuer, 'asked')).json.value).claims.aud, 'asked-changed')
    assert.ok(performance.now() - started >= 50)
    const closed = await ask(issuer)
    assert.equal(closed.status, 0)
    assert.notEqual(closed.error, 'timeout')
    assert.equal((await ask(issuer, 'x', { timeoutMs: 120 })).error, 'timeout')
    assert.equal((await ask(issuer)).body.length, 33_000)
    const [first, second, third] = (await ask(issuer)).json.value.split('.')
    assert.equal(verify('RSA-SHA256', Buffer.from(`${first}.${second}`), issuer.publicKey, Buffer.from(third, 'base64url')), false)
    assert.deepEqual([(await ask(issuer)).status, (await ask(issuer)).status], [500, 500])
    issuer.clearScript()
    assert.equal((await ask(issuer)).status, 200)
    assert.equal(issuer.requests.length, 11)
    assert.equal(issuer.requests[4]?.status, null)
  })

  test('a new key gets a new key id, and a key of another size can be asked for', async (t) => {
    const issuer = await open(t)
    const before = issuer.kid
    assert.equal((await open(t)).kid, before, 'the stand-ins of one process share a key')
    const rotated = await issuer.rotateKey()
    assert.notEqual(rotated.kid, before)
    assert.equal(issuer.kid, rotated.kid)
    assert.equal(decodeToken(issuer.mint('a')).header.kid, rotated.kid)
    const [first, second, third] = issuer.mint('a').split('.')
    assert.equal(verify('RSA-SHA256', Buffer.from(`${first}.${second}`), rotated.publicKey, Buffer.from(third ?? '', 'base64url')), true)
    const small = await open(t, { modulusLength: 1536 })
    assert.equal(small.publicKey.asymmetricKeyDetails?.modulusLength, 1536)
    assert.notEqual(small.kid, before)
    await issuer.close()
    await issuer.close()
  })
})

// ---------------------------------------------------------------------------

describe('action.mjs', () => {
  /** @type {string} */
  let dir
  /** @type {string} */
  let echo
  /** @type {string} */
  let forever
  before(async () => {
    dir = await mkdtemp(path.join(os.tmpdir(), 'om-helpers-test-'))
    echo = path.join(dir, 'echo.mjs')
    forever = path.join(dir, 'forever.mjs')
    await writeFile(
      echo,
      `
import { appendFileSync } from 'node:fs'
const line = String.fromCharCode(10)
console.log(JSON.stringify({ names: Object.keys(process.env), given: process.env.GIVEN, failOnError: process.env['INPUT_FAIL-ON-ERROR'], args: process.argv.slice(2), cwd: process.cwd(), ca: process.env.NODE_EXTRA_CA_CERTS }))
console.log('::add-mask::' + process.env.A_SECRET)
console.log('::error title=Open Messaging::a first line%0Aand a second, 100%25')
console.log('::warning::a warning')
console.log('::notice title=Other%3A one%2C two::a notice')
console.log('  ::warning::not at the start of the line')
console.error('a line on stderr')
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, ['first<<DELIMITER', 'one', 'two', 'DELIMITER', 'second=plain', 'first<<D2', 'again', 'D2', ''].join(line))
process.exitCode = 3
`,
    )
    await writeFile(forever, "console.log('started')\nsetInterval(() => {}, 1000)\n")
  })
  after(() => rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }))

  test('inputEnv: INPUT_, the name in upper case, blanks as underscores, hyphens kept', () => {
    assert.deepEqual(inputEnv({ webhook: 'w', 'fail-on-error': false, 'allow-mentions': 'users', retries: 0, 'two words here': 'x', none: undefined, nothing: null }, { defaults: false }), {
      INPUT_WEBHOOK: 'w',
      'INPUT_FAIL-ON-ERROR': 'false',
      'INPUT_ALLOW-MENTIONS': 'users',
      INPUT_RETRIES: '0',
      INPUT_TWO_WORDS_HERE: 'x',
    })
    assert.deepEqual(inputEnv({}, { defaults: false }), {})
  })

  test('the defaults are those action.yml states, and an input that is given replaces its default', () => {
    assert.deepEqual(actionDefaults(), { 'allow-mentions': 'none', 'fail-on-error': 'true', retries: '3', timeout: '60' })
    assert.deepEqual(inputEnv(), { 'INPUT_ALLOW-MENTIONS': 'none', 'INPUT_FAIL-ON-ERROR': 'true', INPUT_RETRIES: '3', INPUT_TIMEOUT: '60' })
    assert.deepEqual(inputEnv({ retries: 0, timeout: undefined, message: 'm' }), {
      'INPUT_ALLOW-MENTIONS': 'none',
      'INPUT_FAIL-ON-ERROR': 'true',
      INPUT_RETRIES: '0',
      INPUT_TIMEOUT: '60',
      INPUT_MESSAGE: 'm',
    })
    actionDefaults()['retries'] = '9'
    assert.equal(actionDefaults()['retries'], '3')
    assert.ok(ACTION_MAIN.endsWith(path.join('src', 'main.mjs')))
  })

  test('parseOutputs reads an outputs file as the runner does', () => {
    assert.deepEqual(parseOutputs(''), [])
    assert.deepEqual(parseOutputs('ok<<ghadelimiter_1\ntrue\nghadelimiter_1\nstatus<<ghadelimiter_2\n\nghadelimiter_2\n'), [['ok', 'true'], ['status', '']])
    assert.deepEqual(parseOutputs('a<<D\r\nline one\r\nline two\r\nD\r\nb=c=d\r\n\r\nmessage-id<<E\r\nMSG-000001\r\nE\r\n'), [['a', 'line one\r\nline two'], ['b', 'c=d'], ['message-id', 'MSG-000001']])
    assert.deepEqual(parseOutputs('x<<D\nD inside\n D\nD\n'), [['x', 'D inside\n D']])
    assert.deepEqual(parseOutputs('k=v<<not a heredoc'), [['k', 'v<<not a heredoc']])
    assert.throws(() => parseOutputs('a<<D\nnever closed\n'), { name: 'Error', message: 'the outputs file has a value whose delimiter never comes' })
    assert.throws(() => parseOutputs('a<<D\nno line break at the end'), { name: 'Error', message: 'the outputs file ends inside a value' })
    assert.throws(() => parseOutputs('no entry at all\n'), { name: 'Error', message: 'the outputs file has a line that is no entry' })
    assert.throws(() => parseOutputs('<<D\nx\nD\n'), { name: 'Error', message: 'the outputs file has an entry with no name or no delimiter' })
  })

  test('the child gets its inputs, an outputs file, and nothing of the machine it runs on', async () => {
    process.env['OM_HELPERS_TEST_LEAK'] = 'a value of the parent'
    process.env['INPUT_LEAKED'] = 'an input of the parent'
    /** @type {Awaited<ReturnType<typeof runAction>>} */
    let result
    try {
      result = await runAction({
        main: echo,
        args: ['one', 'two'],
        inputs: { message: 'm', 'fail-on-error': false },
        env: { GIVEN: 'given by the test', A_SECRET: 'the-secret-of-this-test', PATH: process.env['PATH'], NOT_SET: undefined },
        extraCaCerts: 'a certificate would stand here',
      })
    } finally {
      delete process.env['OM_HELPERS_TEST_LEAK']
      delete process.env['INPUT_LEAKED']
    }
    assert.equal(result.exitCode, 3)
    assert.equal(result.signal, null)
    assert.equal(result.timedOut, false)
    assert.ok(result.durationMs > 0)
    assert.equal(result.stderr.trim(), 'a line on stderr')
    const told = JSON.parse(result.lines[0])
    assert.deepEqual([told.given, told.failOnError, told.args], ['given by the test', 'false', ['one', 'two']])
    assert.ok(told.ca.endsWith('extra-ca.pem'))
    assert.notEqual(path.resolve(told.cwd), path.resolve(process.cwd()))

    // Only these names; on Windows node hands a child a few of the system's own as well.
    const allowed = ['PATH', 'TMPDIR', 'TEMP', 'TMP', 'SYSTEMROOT', 'WINDIR', 'GITHUB_OUTPUT', 'NODE_EXTRA_CA_CERTS', 'GIVEN', 'A_SECRET', '__CF_USER_TEXT_ENCODING']
    const system = process.platform === 'win32' ? ['HOMEDRIVE', 'HOMEPATH', 'LOGONSERVER', 'SYSTEMDRIVE', 'USERDOMAIN', 'USERNAME', 'USERPROFILE'] : []
    const inputs = ['INPUT_MESSAGE', 'INPUT_FAIL-ON-ERROR', 'INPUT_ALLOW-MENTIONS', 'INPUT_RETRIES', 'INPUT_TIMEOUT']
    const names = told.names.map((/** @type {string} */ name) => name.toUpperCase())
    assert.deepEqual(names.filter((/** @type {string} */ name) => ![...allowed, ...system, ...inputs].includes(name)), [])
    for (const name of [...inputs, 'GITHUB_OUTPUT', 'GIVEN', 'PATH']) assert.ok(names.includes(name), name)
    for (const name of ['OM_HELPERS_TEST_LEAK', 'INPUT_LEAKED', 'NOT_SET', 'HOME', 'USER', 'SHELL', 'NODE_OPTIONS']) assert.ok(!names.includes(name), name)

    assert.deepEqual(result.outputEntries, [['first', 'one\ntwo'], ['second', 'plain'], ['first', 'again']])
    assert.deepEqual(result.outputs, { first: 'again', second: 'plain' })
    assert.equal(result.outputsText, 'first<<DELIMITER\none\ntwo\nDELIMITER\nsecond=plain\nfirst<<D2\nagain\nD2\n')
    assert.deepEqual(result.masks, ['the-secret-of-this-test'])
    assert.deepEqual(result.annotations, [
      { kind: 'error', title: 'Open Messaging', message: 'a first line\nand a second, 100%' },
      { kind: 'warning', title: '', message: 'a warning' },
      { kind: 'notice', title: 'Other: one, two', message: 'a notice' },
    ])
    assert.deepEqual([result.errors, result.warnings, result.notices], [['a first line\nand a second, 100%'], ['a warning'], ['a notice']])
    assert.equal(result.lines.length, 6)
    assertNoSecret(result, ['the-secret-of-this-test'])
    assertMasked(result, ['the-secret-of-this-test'])
  })

  test('without defaults and without an outputs file the child gets neither', async () => {
    const result = await runAction({ main: echo, defaults: false, outputs: false, inputs: { message: 'm' }, env: { A_SECRET: 'the-secret-of-this-test' } })
    const told = JSON.parse(result.lines[0])
    assert.deepEqual(told.names.filter((/** @type {string} */ name) => name.startsWith('INPUT_')), ['INPUT_MESSAGE'])
    assert.ok(!told.names.includes('GITHUB_OUTPUT'))
    assert.ok(!told.names.includes('NODE_EXTRA_CA_CERTS'))
    assert.deepEqual([result.outputs, result.outputEntries, result.outputsText], [{}, [], ''])
  })

  test('a child that does not end is stopped at the time limit', async () => {
    // The limit runs from the spawn, and it must hold the start of Node, which a busy runner can make last most of a second.
    const result = await runAction({ main: forever, timeoutMs: 3_000 })
    assert.equal(result.timedOut, true)
    assert.equal(result.exitCode, null)
    assert.equal(result.signal, 'SIGKILL')
    assert.equal(result.stdout.trim(), 'started')
    assert.ok(result.durationMs >= 2_990 && result.durationMs < 10_000)
  })

  test('assertNoSecret: a secret may stand on stdout only in a line that starts with ::add-mask::', () => {
    const secret = 'c0ffee'.repeat(8)
    const fine = { stdout: `::add-mask::https://chat.test/api/hooks/WH-0007/${secret}\n::add-mask::${secret}\nwebhook WH-0007: posted\n`, stderr: '', outputsText: 'ok<<d\ntrue\nd\n' }
    assertNoSecret(fine, [secret, `https://chat.test/api/hooks/WH-0007/${secret}`])
    assertNoSecret({ ...fine, stdout: fine.stdout.replaceAll('\n', '\r\n') }, [secret])
    assertNoSecret(fine, [])

    /**
     * @param {Partial<typeof fine>} changed
     * @param {string} where Where the failure says the second secret shows.
     */
    const leaks = (changed, where) =>
      assert.throws(() => assertNoSecret({ ...fine, ...changed }, ['another-secret', secret]), { name: 'AssertionError', message: `secret 2 shows ${where}` })
    leaks({ stdout: `${fine.stdout}the address was .../${secret}\n` }, 'on stdout, in line 4, outside ::add-mask::')
    leaks({ stdout: `  ::add-mask::${secret}\n` }, 'on stdout, in line 1, outside ::add-mask::')
    leaks({ stdout: `a line::add-mask::${secret}\n` }, 'on stdout, in line 1, outside ::add-mask::')
    leaks({ stdout: `::add-mask::x\r::error::${secret}\n::add-mask::${secret}` }, 'on stdout, in line 2, outside ::add-mask::')
    leaks({ stdout: `::ADD-MASK::${secret}\n` }, 'on stdout, in line 1, outside ::add-mask::')
    leaks({ stderr: `Error: connect to ${secret}` }, 'on stderr')
    leaks({ outputsText: `result<<d\n${secret}\nd\n` }, 'in the outputs file')
    /** @param {string} sentence The first line of a failure: below it an assertion may print what it compared. */
    const firstLine = (sentence) => (/** @type {unknown} */ error) => error instanceof assert.AssertionError && error.message.split('\n')[0] === sentence
    assert.throws(() => assertNoSecret(fine, ['']), firstLine('secret 1 is empty'))
    assert.throws(() => assertNoSecret(fine, [/** @type {any} */ (undefined)]), firstLine('secret 1 is not a text'))
    // A secret of several lines is looked for across lines, whatever ends them.
    const two = 'first half\nsecond half'
    assertNoSecret({ ...fine, stdout: '::add-mask::first half%0Asecond half\nposted\n' }, [two])
    assert.throws(() => assertNoSecret({ ...fine, stdout: 'x first half\r\nsecond half y\n' }, [two]), { name: 'AssertionError', message: 'secret 1 shows on stdout, over several lines, outside ::add-mask::' })
    assert.throws(() => assertNoSecret({ ...fine, stderr: `x ${two}` }, [two]), { name: 'AssertionError', message: 'secret 1 shows on stderr' })
    // The failure does not repeat the secret.
    try {
      assertNoSecret({ ...fine, stderr: secret }, [secret])
      assert.fail('a leak was not seen')
    } catch (error) {
      assert.ok(error instanceof Error && !error.message.includes(secret))
    }
  })

  test('assertMasked: each secret has a mask line of its own', () => {
    const result = { masks: ['one-secret', 'a%b\nc'] }
    assertMasked(result, ['one-secret', 'a%b\nc'])
    assert.throws(() => assertMasked(result, ['one-secret', 'not-masked']), { name: 'AssertionError', message: 'secret 2 has no ::add-mask:: line of its own' })
    assert.throws(() => assertMasked(result, ['one']), { name: 'AssertionError', message: 'secret 1 has no ::add-mask:: line of its own' })
  })
})

// ---------------------------------------------------------------------------

describe('proxy.mjs', () => {
  test('a CONNECT is recorded with its authority, and the tunnel carries a request to its target', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const proxy = await startProxy()
    t.after(() => proxy.close())
    assert.equal(proxy.url, `http://127.0.0.1:${proxy.port}`)
    assert.equal(proxy.authUrl, proxy.url)

    const tunnel = await openTunnel(proxy.url, `127.0.0.1:${door.port}`, { headers: { 'X-Asked-By': 'the test' } })
    assert.equal(tunnel.status, 200)
    assert.ok(tunnel.socket !== null)
    const answer = await send(hook.url, { socket: tunnel.socket ?? undefined, headers: { accept: 'application/json' }, body: '{"text":"through the tunnel"}' })
    assert.equal(answer.text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal(door.messages[0]?.payload.text, 'through the tunnel')

    assert.equal(proxy.connects.length, 1)
    const [connect] = proxy.connects
    assert.deepEqual([connect?.n, connect?.authority, connect?.proxyAuthorization, connect?.status, connect?.outcome, connect?.target], [1, `127.0.0.1:${door.port}`, null, 200, 'tunnelled', `127.0.0.1:${door.port}`])
    assert.equal(connect?.headers['x-asked-by'], 'the test')
    assert.equal(connect?.headers['host'], `127.0.0.1:${door.port}`)
    assert.equal(typeof connect?.real, 'number')

    // A name under .localhost is this machine too.
    const named = await openTunnel(proxy.url, `${SECOND_CANISTER}.localhost:${door.port}`)
    assert.equal(named.status, 200)
    assert.equal((await send(hook.url, { socket: named.socket ?? undefined, body: '{"text":"again"}' })).status, 200)
  })

  test('required credentials: a CONNECT without them is 407 and gets no tunnel', async (t) => {
    const door = await openWide(t)
    const proxy = await startProxy({ credentials: { username: 'runner', password: 'p@ss:word/9 %' } })
    t.after(() => proxy.close())
    const authority = `127.0.0.1:${door.port}`
    assert.equal(proxy.authUrl, `http://runner:p%40ss%3Aword%2F9%20%25@127.0.0.1:${proxy.port}`)
    assert.equal(proxy.urlWith('a b', 'c'), `http://a%20b:c@127.0.0.1:${proxy.port}`)

    assert.deepEqual([(await openTunnel(proxy.url, authority)).status, (await openTunnel(proxy.urlWith('runner', 'wrong'), authority)).status], [407, 407])
    const tunnel = await openTunnel(proxy.authUrl, authority)
    assert.equal(tunnel.status, 200)
    tunnel.socket?.destroy()
    const basic = `Basic ${Buffer.from('runner:p@ss:word/9 %').toString('base64')}`
    assert.deepEqual(proxy.connects.map((connect) => [connect.status, connect.outcome, connect.proxyAuthorization === basic]), [[407, 'no_credentials', false], [407, 'no_credentials', false], [200, 'tunnelled', true]])
    assert.equal(proxy.connects[0]?.proxyAuthorization, null)
    assert.equal(door.requests.length, 0)
  })

  test('a name that is not this machine has a tunnel only by a route, and a route leads to this machine', async (t) => {
    const door = await openWide(t)
    const hook = door.addWebhook()
    const closed = await unusedPort()
    const proxy = await startProxy({ routes: { 'Chat.Test:443': door.port, 'door.test:8443': door, 'gone.test:443': `127.0.0.1:${closed}` } })
    t.after(() => proxy.close())

    const none = await openTunnel(proxy.url, 'elsewhere.test:443')
    assert.equal(none.status, 502)
    assert.equal(none.socket, null)
    assert.deepEqual([proxy.connects[0]?.outcome, proxy.connects[0]?.target], ['no_route', null])
    for (const authority of ['no-port.test', 'chat.test:443/path', '127.0.0.1:0', '127.0.0.1:65536', 'localhost.test:443']) {
      const answer = await openTunnel(proxy.url, authority)
      assert.deepEqual([answer.status, answer.socket], [502, null], authority)
      assert.deepEqual([proxy.connects.at(-1)?.authority, proxy.connects.at(-1)?.outcome], [authority, 'no_route'])
    }
    // A request line that is no HTTP gets no answer and is not recorded.
    const recorded = proxy.connects.length
    const garbled = await openTunnel(proxy.url, 'not an authority')
    assert.deepEqual([garbled.status, garbled.socket], [0, null])
    assert.equal(typeof garbled.error, 'string')
    assert.equal(proxy.connects.length, recorded)

    for (const authority of ['chat.test:443', 'door.test:8443']) {
      const tunnel = await openTunnel(proxy.url, authority)
      assert.equal(tunnel.status, 200, authority)
      assert.equal((await send(`http://${authority}${hook.path}`, { socket: tunnel.socket ?? undefined, body: '{"text":"by a route"}' })).status, 200)
      assert.equal(proxy.connects.at(-1)?.target, `127.0.0.1:${door.port}`)
    }
    assert.equal(door.requests[0]?.headers['host'], 'chat.test:443')

    const unreachable = await openTunnel(proxy.url, 'gone.test:443')
    assert.equal(unreachable.status, 502)
    assert.equal(proxy.connects.at(-1)?.outcome, 'unreachable')

    proxy.route('late.test:443', `localhost:${door.port}`)
    assert.equal((await openTunnel(proxy.url, 'late.test:443')).status, 200)
    const noRoute = { name: 'TypeError', message: 'a route leads to this machine: a port, or a host:port of 127.0.0.1, [::1] or localhost' }
    assert.throws(() => proxy.route('x.test:443', 'outside.test:443'), noRoute)
    assert.throws(() => proxy.route('x.test:443', '10.1.2.3:443'), noRoute)
    assert.throws(() => proxy.route('x.test:443', 70_000), noRoute)
    assert.throws(() => proxy.route('x.test:443', '127.0.0.1:0'), noRoute)
  })

  test('it can refuse every CONNECT, and takes nothing but CONNECT', async (t) => {
    const door = await openWide(t)
    const proxy = await startProxy()
    t.after(() => proxy.close())
    proxy.refuseWith(503)
    assert.equal((await openTunnel(proxy.url, `127.0.0.1:${door.port}`)).status, 503)
    assert.deepEqual([proxy.connects[0]?.status, proxy.connects[0]?.outcome], [503, 'refused'])
    proxy.refuseWith(null)
    assert.equal((await openTunnel(proxy.url, `127.0.0.1:${door.port}`)).status, 200)

    const plain = await send(`${proxy.url}/api/hooks/WH-0001/x`, { body: '{"text":"x"}', headers: { 'proxy-authorization': 'Basic eA==' } })
    assert.equal(plain.status, 405)
    assert.deepEqual([proxy.requests.length, proxy.requests[0]?.method, proxy.requests[0]?.url, proxy.requests[0]?.headers['proxy-authorization']], [1, 'POST', '/api/hooks/WH-0001/x', 'Basic eA=='])
    assert.equal(door.requests.length, 0)

    // Closing the proxy ends its tunnels.
    const tunnel = await openTunnel(proxy.url, `127.0.0.1:${door.port}`)
    const ended = new Promise((resolve) => tunnel.socket?.once('close', resolve))
    tunnel.socket?.resume()
    await proxy.close()
    await ended
    assert.equal((await openTunnel(proxy.url, `127.0.0.1:${door.port}`)).status, 0)
  })
})

// ---------------------------------------------------------------------------

describe('tls.mjs', () => {
  test('a self-signed version 3 certificate with its names, its addresses and the CA flag', () => {
    const made = makeCertificate({ names: ['chat.test', '*.gateway.test', 'localhost'], ips: ['127.0.0.1', '::1', '2001:db8::7:1'] })
    assert.match(made.key, /^-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n$/)
    assert.match(made.cert, /^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n$/)
    assert.ok(made.cert.split('\n').every((line) => line.length <= 64))
    const certificate = new X509Certificate(made.cert)
    assert.deepEqual(certificate.raw, made.der)
    assert.equal(certificate.subject, 'CN=chat.test')
    assert.equal(certificate.issuer, certificate.subject)
    assert.equal(certificate.ca, true)
    assert.equal(certificate.subjectAltName, 'DNS:chat.test, DNS:*.gateway.test, DNS:localhost, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1, IP Address:2001:DB8:0:0:0:0:7:1')
    assert.equal(certificate.serialNumber, made.serial)
    assert.equal(certificate.verify(certificate.publicKey), true, 'signed with its own key')
    assert.equal(certificate.checkIssued(certificate), true)
    assert.equal(certificate.publicKey.asymmetricKeyType, 'ec')
    assert.equal(certificate.checkHost('chat.test'), 'chat.test')
    assert.equal(certificate.checkHost('ryjl3-tyaaa-aaaaa-aaaba-cai.gateway.test'), '*.gateway.test')
    assert.equal(certificate.checkHost('other.test'), undefined)
    assert.equal(certificate.checkIP('127.0.0.1'), '127.0.0.1')
    assert.equal(certificate.checkIP('127.0.0.2'), undefined)
    // Version 3: the first field of what is signed is [0] { INTEGER 2 }.
    assert.ok(made.der.subarray(0, 16).includes(Buffer.from([0xa0, 0x03, 0x02, 0x01, 0x02])))

    const day = 86_400_000
    const from = new Date(certificate.validFrom).getTime()
    const to = new Date(certificate.validTo).getTime()
    assert.ok(Math.abs(from - (Date.now() - day)) < 60_000, 'valid from yesterday')
    assert.ok(Math.abs(to - (Date.now() + 3 * day)) < 60_000, 'for a few days')
    assert.equal(from, made.validFrom.getTime())
    assert.equal(to, made.validTo.getTime())
  })

  test('the defaults, the dates and the names can be chosen', () => {
    const usual = new X509Certificate(makeCertificate().cert)
    assert.equal(usual.subjectAltName, 'DNS:localhost, IP Address:127.0.0.1')
    assert.equal(usual.subject, 'CN=localhost')
    const chosen = makeCertificate({ names: [], ips: ['127.0.0.1'], commonName: 'a name of the test', validFrom: new Date('2031-02-03T04:05:06Z'), validTo: new Date('2052-01-02T03:04:05Z') })
    const certificate = new X509Certificate(chosen.cert)
    assert.equal(certificate.subject, 'CN=a name of the test')
    assert.equal(new Date(certificate.validFrom).toISOString(), '2031-02-03T04:05:06.000Z')
    assert.equal(new Date(certificate.validTo).toISOString(), '2052-01-02T03:04:05.000Z')
    assert.equal(new X509Certificate(makeCertificate({ names: [], ips: [] }).cert).subjectAltName, undefined)
    assert.notEqual(makeCertificate().serial, makeCertificate().serial)
    assert.throws(() => makeCertificate({ names: ['a name with blanks'] }), { name: 'TypeError', message: 'makeCertificate: a name is letters, digits, dots and hyphens' })
    assert.throws(() => makeCertificate({ ips: ['not-an-address'] }), { name: 'TypeError', message: 'makeCertificate: an address is IPv4, or IPv6 in hex groups' })
  })

  test('a round trip over TLS with node:https, the certificate as its CA', async (t) => {
    const certificate = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'] })
    const door = await openDoor(t, { tls: certificate })
    const hook = door.addWebhook()
    assert.equal(door.origin, `https://127.0.0.1:${door.port}`)
    assert.ok(hook.url.startsWith('https://127.0.0.1:'))

    /**
     * @param {https.RequestOptions} options
     * @returns {Promise<{ status?: number, text?: string, authorized?: boolean, error?: string }>}
     */
    const ask = (options) =>
      new Promise((resolve) => {
        const body = '{"text":"over TLS"}'
        const request = https.request(
          { host: '127.0.0.1', port: door.port, path: hook.path, method: 'POST', agent: false, headers: { accept: 'application/json', 'content-length': String(body.length) }, ...options },
          (response) => {
            /** @type {Buffer[]} */
            const chunks = []
            response.on('data', (chunk) => chunks.push(chunk))
            response.on('end', () => resolve({ status: response.statusCode, text: Buffer.concat(chunks).toString(), authorized: /** @type {import('node:tls').TLSSocket} */ (response.socket).authorized }))
          },
        )
        request.on('error', (/** @type {any} */ error) => resolve({ error: error.code }))
        request.end(body)
      })

    assert.deepEqual(await ask({ ca: certificate.cert }), { status: 200, text: '{"ok":true,"id":"MSG-000001"}', authorized: true })
    assert.deepEqual(await ask({ ca: certificate.cert, servername: 'localhost' }), { status: 200, text: '{"ok":true,"id":"MSG-000002"}', authorized: true })
    // Without the certificate as a CA it is refused: nobody a machine knows signed it.
    assert.deepEqual(await ask({}), { error: 'DEPTH_ZERO_SELF_SIGNED_CERT' })
    assert.deepEqual(await ask({ ca: makeCertificate().cert }), { error: 'DEPTH_ZERO_SELF_SIGNED_CERT' })
    assert.deepEqual(await ask({ ca: certificate.cert, servername: 'other.test' }), { error: 'ERR_TLS_CERT_ALTNAME_INVALID' })
    assert.equal(door.messages.length, 2)

    // The helpers' own client does the same.
    const local = `${door.originAt('localhost')}${hook.path}`
    assert.equal((await send(local, { ca: certificate.cert, body: '{"text":"x"}' })).status, 200)
    assert.equal((await send(hook.url, { ca: certificate.cert, body: '{"text":"x"}' })).status, 200)
    assert.equal((await send(local, { body: '{"text":"x"}' })).error, 'DEPTH_ZERO_SELF_SIGNED_CERT')
    assert.equal((await send(`${door.originAt('another.localhost')}${hook.path}`, { ca: certificate.cert, body: '{"text":"x"}' })).error, 'ERR_TLS_CERT_ALTNAME_INVALID')
  })

  test('a certificate that is out of date is refused, also by one who trusts it', async (t) => {
    const day = 86_400_000
    const expired = makeCertificate({ validFrom: new Date(Date.now() - 3 * day), validTo: new Date(Date.now() - day) })
    const early = makeCertificate({ validFrom: new Date(Date.now() + day), validTo: new Date(Date.now() + 3 * day) })
    for (const [certificate, code] of /** @type {[ReturnType<typeof makeCertificate>, string][]} */ ([[expired, 'CERT_HAS_EXPIRED'], [early, 'CERT_NOT_YET_VALID']])) {
      const door = await openDoor(t, { tls: certificate })
      const hook = door.addWebhook()
      const answer = await send(hook.url, { ca: certificate.cert, body: '{"text":"x"}' })
      assert.deepEqual([answer.status, answer.error], [0, code])
      assert.equal(door.requests.length, 0)
    }
  })

  test('a proxy tunnels TLS to a door under a made-up name', async (t) => {
    const certificate = makeCertificate({ names: ['chat.test'], ips: [] })
    const door = await openDoor(t, { tls: certificate })
    const hook = door.addWebhook()
    const proxy = await startProxy({ routes: { 'chat.test:443': door } })
    t.after(() => proxy.close())
    assert.equal(door.originAt('chat.test', 443), 'https://chat.test')
    const tunnel = await openTunnel(proxy.url, 'chat.test:443')
    const answer = await send(`https://chat.test${hook.path}`, { socket: tunnel.socket ?? undefined, ca: certificate.cert, headers: { accept: 'application/json' }, body: '{"text":"TLS in a tunnel"}' })
    assert.equal(answer.text, '{"ok":true,"id":"MSG-000001"}')
    assert.equal(door.requests[0]?.headers['host'], 'chat.test')
    const wrongName = await openTunnel(proxy.url, 'chat.test:443')
    assert.equal((await send(`https://other.test${hook.path}`, { socket: wrongName.socket ?? undefined, ca: certificate.cert, body: '{}' })).error, 'ERR_TLS_CERT_ALTNAME_INVALID')
  })
})

// ---------------------------------------------------------------------------

describe('the real action, as a child process, against the helpers', () => {
  const quick = { retries: 0, timeout: 15 }

  test('a webhook: one POST, the message posted, the outputs written, the address nowhere but in its masks', async (t) => {
    const door = await openDoor(t)
    const hook = door.addWebhook({ id: 'WH-0007' })
    // Referenced by a full commit SHA, as a workflow should: the action has nothing to warn of.
    const result = await runAction({
      inputs: { webhook: hook.url, message: 'tests & lint passed <ok>', ...quick },
      env: { GITHUB_ACTION_REF: '3fa9c1e0'.repeat(5) },
    })

    assert.equal(result.timedOut, false)
    assert.equal(result.exitCode, 0)
    assert.equal(result.stderr, '')
    assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000001' })
    assert.equal(result.outputEntries.length, 5, 'each output is written once')
    assert.deepEqual(result.errors, [])
    assert.deepEqual(result.warnings, [])

    assert.equal(door.requests.length, 1)
    const [request] = door.requests
    assert.equal(request?.method, 'POST')
    assert.equal(request?.path, hook.path)
    assert.equal(request?.headers['content-type'], 'application/json')
    assert.equal(request?.headers['accept'], 'application/json')
    assert.match(request?.headers['idempotency-key'], /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    assert.ok(request?.headers['user-agent'].length > 0)
    assert.equal(request?.headers['authorization'], undefined)
    // The bytes: JSON that starts with `{`, and every `&` as its JSON escape.
    const sent = request?.body.toString('utf8')
    assert.equal(sent, `{"text":"tests ${BACKSLASH}u0026 lint passed <ok>"}`)

    assert.equal(door.messages.length, 1)
    const [message] = door.messages
    assert.deepEqual(message?.payload, { text: 'tests & lint passed <ok>' })
    assert.deepEqual([message?.conversation, message?.thread, message?.via], [hook.channel, null, 'webhook'])
    assert.equal(message?.key, request?.headers['idempotency-key'])
    assert.deepEqual(message?.mentions, { people: [], channel: false })

    assertMasked(result, [hook.url, hook.secret])
    assertNoSecret(result, [hook.url, hook.secret])
    const said = result.lines.filter((/** @type {string} */ line) => !line.startsWith('::add-mask::')).join('\n')
    assert.ok(!said.includes('127.0.0.1'), 'the host is not printed')
    assert.ok(!said.includes('tests'), 'the message is not printed')
  })

  test('a keyless sender: a token asked of the stand-in for the bytes of the body, and taken by the door', async (t) => {
    const door = await openDoor(t)
    const issuer = await startIssuer({ now: door.now })
    t.after(() => issuer.close())
    door.addKey(issuer.kid, issuer.publicKey)
    const channel = door.addChannel({ name: 'rollouts' })
    const sender = door.addSender({ id: 'SN-0001', channels: [channel], rules: [issuer.facts()] })
    assert.equal(sender.keylessUrl, `http://ryjl3-tyaaa-aaaaa-aaaba-cai.localhost:${door.port}/api/senders/SN-0001`)

    const result = await runAction({ inputs: { sender: sender.keylessUrl, channel: '#Rollouts', message: 'deploy 77 is live', ...quick }, env: issuer.env })
    assert.equal(result.exitCode, 0)
    assert.equal(result.stderr, '')
    assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000001' })

    // One request to the stand-in: the address's own query kept, the audience added at its end.
    assert.equal(door.requests.length, 1)
    const [request] = door.requests
    const audience = `open-messaging:ryjl3-tyaaa-aaaaa-aaaba-cai:SN-0001:${sha256(request?.body)}`
    assert.equal(issuer.requests.length, 1)
    const [asked] = issuer.requests
    assert.equal(asked?.method, 'GET')
    assert.equal(asked?.url, `${new URL(issuer.url).pathname}?api-version=2.0&audience=${encodeURIComponent(audience)}`)
    assert.equal(asked?.headers['authorization'], `Bearer ${issuer.requestToken}`)
    assert.equal(asked?.audience, audience)

    // One request to the door, with that token.
    assert.equal(request?.route, 'keyless')
    assert.equal(request?.path, sender.keylessPath)
    assert.equal(request?.headers['authorization'], `Bearer ${issuer.tokens[0]}`)
    assert.equal(request?.headers['content-type'], 'application/json')
    assert.equal(request?.why, 'posted')
    assert.deepEqual(door.messages[0]?.payload, { text: 'deploy 77 is live', channel: '#Rollouts' })
    assert.deepEqual([door.messages[0]?.via, door.messages[0]?.conversation, door.messages[0]?.sender], ['keyless', channel.id, 'SN-0001'])
    assert.equal(sender.used.size, 1)

    // The request token and the identity token are masked, and stand nowhere else.
    assertMasked(result, [issuer.requestToken, issuer.tokens[0] ?? ''])
    assertNoSecret(result, [issuer.requestToken, issuer.tokens[0] ?? ''])
  })

  test('TLS: a certificate nobody signed is refused, also under NODE_TLS_REJECT_UNAUTHORIZED=0, and taken as an extra CA', async (t) => {
    const certificate = makeCertificate({ names: ['localhost', 'chat.test'], ips: ['127.0.0.1'] })
    const door = await openDoor(t, { tls: certificate })
    const hook = door.addWebhook({ id: 'WH-0007' })
    const proxy = await startProxy({ credentials: { username: 'runner', password: 'p@ss:word/9' }, routes: { 'chat.test:443': door } })
    t.after(() => proxy.close())
    const local = `${door.originAt('localhost')}${hook.path}`
    const named = `https://chat.test${hook.path}`

    const [refusedRun, lenient, trusted, proxied] = await Promise.all([
      runAction({ inputs: { webhook: local, message: 'never arrives', ...quick } }),
      runAction({ inputs: { webhook: local, message: 'never arrives', ...quick }, env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }),
      runAction({ inputs: { webhook: local, message: 'over TLS', ...quick }, extraCaCerts: certificate.cert }),
      runAction({ inputs: { webhook: named, message: 'over TLS, through the proxy', ...quick }, extraCaCerts: certificate.cert, env: { https_proxy: proxy.authUrl } }),
    ])

    for (const result of [refusedRun, lenient]) {
      assert.equal(result.exitCode, 1)
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'tls_error', 'message-id': '' })
      assert.equal(result.errors.length, 1)
      assertNoSecret(result, [local, hook.secret])
    }
    for (const result of [trusted, proxied]) {
      assert.equal(result.exitCode, 0)
      assert.equal(result.stderr, '')
      assert.equal(result.outputs.ok, 'true')
      assert.equal(result.outputs.result, 'ok')
    }
    assert.deepEqual(door.messages.map((message) => message.payload.text).sort(), ['over TLS', 'over TLS, through the proxy'])
    assert.equal(door.requests.length, 2, 'a refused certificate means no request')

    // The proxied run asked the proxy for a tunnel, with its credentials, and for nothing else.
    assert.equal(proxy.connects.length, 1)
    assert.deepEqual([proxy.connects[0]?.authority, proxy.connects[0]?.outcome], ['chat.test:443', 'tunnelled'])
    assert.equal(proxy.connects[0]?.proxyAuthorization, `Basic ${Buffer.from('runner:p@ss:word/9').toString('base64')}`)
    assert.equal(proxy.requests.length, 0)
    assertNoSecret(proxied, [named, hook.secret, 'p@ss:word/9', encodeURIComponent('p@ss:word/9'), proxy.authUrl])
  })
})
