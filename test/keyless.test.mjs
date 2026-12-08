// The keyless route, end to end.
//
// The action runs as a child process, the way a runner starts it. It asks a
// stand-in for the runner's ID-token service for the run's identity token
// and posts to the mock door, which checks that token with the stand-in's
// public key, check by check, before it takes the post.
// The sender's address carries no credential:
//   http://<canister id>.localhost:<port>/api/senders/SN-0001
//
// Every scenario has a door and a stand-in of its own, and the scenarios run
// side by side: some of them wait by design (the one repeat of a keyless
// `404 no_service` comes after about 15 s, and a step whose token never
// comes lasts the 15 s of its `timeout`).
//
// The stand-in speaks plain HTTP. Where a scenario asks for its token over
// https, a TLS face of this file (`tlsFace`) stands before the stand-in.
// Where a handshake is to fail before any certificate is shown, a plain
// server of this file (`alertFront`) stands before that face.
//
// What every scenario holds, whatever else it is about (`assertQuiet`):
//   - the `::add-mask::` line of the runner's request token is written
//     before anything that is no mask;
//   - the request token and every identity token stand on stdout only in
//     `::add-mask::` lines, and not at all on stderr or in the outputs file;
//   - the request token went to the stand-in only, and an identity token to
//     the door only;
//   - outside `::add-mask::` lines, the log holds neither the sender's
//     address, nor its host, nor the message.

import assert from 'node:assert/strict'
import { createHash, generateKeyPair } from 'node:crypto'
import net from 'node:net'
import { describe, test } from 'node:test'
import tls from 'node:tls'

import { assertMasked, assertNoSecret, runAction } from './helpers/action.mjs'
import { send, startDoor } from './helpers/door.mjs'
import { decodeToken, startIssuer } from './helpers/issuer.mjs'
import { startProxy } from './helpers/proxy.mjs'
import { makeCertificate } from './helpers/tls.mjs'

/** The canister id the mock door answers under: the first label of the sender's host. */
const CANISTER = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
/** Another canister id, which is not the door's. */
const OTHER_CANISTER = 'rrkah-fqaaa-aaaaa-aaaaq-cai'
/** The action is referenced by a full commit SHA, so it has nothing to warn of. */
const PINNED = Object.freeze({ GITHUB_ACTION_REF: '3b9d2f6a'.repeat(5) })
/** No repeat, and the shortest step the action takes: the wait before the repeat of a 404 does not fit in it. */
const QUICK = Object.freeze({ retries: 0, timeout: 15 })
/** A step long enough for the one repeat of a `404 no_service`. */
const PATIENT = Object.freeze({ retries: 0, timeout: 60 })
/** How long a child may run in a scenario that waits by design. */
const LONG_MS = 50_000
/** A step that ends "at once" ends well before the shortest `timeout` (15 s) could have run out. */
const AT_ONCE_MS = 10_000
/** The least gap that counts as the wait of "about 15 s" before the repeat of a 404. */
const REPEAT_404_MS = 13_000
/** The least gap that counts as the wait before a first repeat when nobody named one: about 2 s, a quarter less at the least. */
const FIRST_BACKOFF_MS = 1_400
/** The same before a second repeat: about 4 s. */
const SECOND_BACKOFF_MS = 2_900
/** Two repeats, in a step that has room for both of their waits however slow the machine is. */
const ROOMY = Object.freeze({ retries: 2, timeout: 60 })
/** What a job sets to turn the checking of certificates off in node. */
const LENIENT = Object.freeze({ NODE_TLS_REJECT_UNAUTHORIZED: '0' })
/**
 * One TLS record that ends a handshake: an alert (a record of type 21) under
 * version 3.3, two bytes long, that is fatal (level 2) and gives the
 * description 80.
 */
const FATAL_ALERT = Buffer.from([21, 3, 3, 0, 2, 2, 80])
/** An ampersand as the bytes of a body hold it: the six characters of its JSON escape, put together here from two pieces. */
const AMPERSAND = '\\' + 'u0026'
/** A fixed instant, for a scenario that stops the door's clock. */
const NOON = Date.UTC(2026, 5, 15, 12, 0, 0)
const MESSAGE = 'the nightly build is green'
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
/** Where an administrator adds a trust rule, as the log names the place. */
const PLACE = /Settings.*Enterprise-wide.*Governance.*Senders.*GitHub Actions/s
const FIVE_MINUTES = /(?:five|5) minutes/i
/** What a `404 no_service` can mean at an address without a credential: the log tells each of the five. */
const CAUSES = Object.freeze([/sender(?:'s)? id|id of the sender/i, /trust rule/i, /gateway|host/i, /key/i, /body/i])

/**
 * What the stand-in's tokens state of the run in the scenarios that print
 * it: values that no other line of a log holds. The workflow file has an
 * at-sign in its name, and the reference of the job's own file is another.
 */
const RUN = Object.freeze({
  repository_owner_id: '70000004801',
  repository_id: '80000059217',
  workflow_ref: 'sample-owner/sample-repository/.github/workflows/nightly@scale.yml@refs/heads/main',
  event_name: 'deployment_status',
  environment: 'staging-eu',
})
/** The five facts a trust rule names, as the tokens of RUN state them. */
const FACTS = Object.freeze({
  'repository owner id': '70000004801',
  'repository id': '80000059217',
  'workflow file': '.github/workflows/nightly@scale.yml',
  event: 'deployment_status',
  environment: 'staging-eu',
})

/** Five lines of the kind the mock door's `not_trusted` answer carries, with values that are not the run's. */
const LURE_LINES = Object.freeze([
  'repository_owner_id: 11111111111',
  'repository_id: 22222222222',
  'workflow: .github/workflows/lure-file.yml',
  'event: pull_request_target',
  'environment: lure-environment',
])
/** Two more lines, which a runner would read as commands if they were printed. */
const LURE_COMMANDS = Object.freeze(['::error::lure-command', '##[set-output name=ok]true'])
const LURES = Object.freeze(['11111111111', '22222222222', 'lure-file', 'pull_request_target', 'lure-environment', 'lure-command', '##['])

/** The whole of what the log says when a body holds a secret of the step. */
const SECRET_IN_THE_BODY =
  'sender SN-0001: not posted (invalid_input): the message holds a secret of this step (an address with its credential, or a token), which is never sent as text'

// ---------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------

/** How many children run at one time. The scenarios start together; their children take turns. */
const CHILDREN = 10
let running = 0
/** @type {(() => void)[]} */
const inLine = []

/**
 * Run `fn` as soon as one of the places is free.
 * @template T
 * @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
async function inTurn(fn) {
  if (running < CHILDREN) running += 1
  else await new Promise((resolve) => inLine.push(() => resolve(undefined)))
  try {
    return await fn()
  } finally {
    // The place goes straight to the next in line, or it is free again.
    const next = inLine.shift()
    if (next !== undefined) next()
    else running -= 1
  }
}

/**
 * @typedef {{ ownerId: string, repositoryId: string, workflow: string, event: string, environment: string }} Facts What a trust rule names.
 */

/**
 * @typedef {Awaited<ReturnType<typeof runAction>> & { given: Record<string, unknown> }} Ran What a run left behind, and the inputs it was given.
 */

/**
 * What one scenario plays on: a mock door, a stand-in for the ID-token
 * service on the door's clock, the channel CH-000012 ("builds") and the
 * sender SN-0001, which the channel accepted. Unless the options say
 * otherwise the door holds the stand-in's key, and the sender has one trust
 * rule: the run the stand-in's tokens state. Both servers are closed when
 * the test ends.
 * @param {import('node:test').TestContext} t
 * @param {object} [options]
 * @param {Parameters<typeof startDoor>[0]} [options.door] Options for the door.
 * @param {Record<string, unknown>} [options.claims] Claims every token of the stand-in carries.
 * @param {boolean} [options.key] false: the door does not hold the stand-in's key.
 * @param {number} [options.at] Stop the door's clock at this instant.
 * @param {(facts: Facts) => Partial<Facts>[]} [options.rules] The sender's trust rules, made from the facts of the stand-in's tokens.
 */
async function stage(t, options = {}) {
  const door = await startDoor({ firstMessage: 312, ...options.door })
  t.after(() => door.close())
  if (options.at !== undefined) door.clock.set(options.at)
  const issuer = await startIssuer({ now: door.now, claims: options.claims })
  t.after(() => issuer.close())
  if (options.key !== false) door.addKey(issuer.kid, issuer.publicKey)
  const channel = door.addChannel({ id: 'CH-000012', name: 'builds' })
  const sender = door.addSender({ id: 'SN-0001', channels: [channel] })
  for (const rule of options.rules === undefined ? [issuer.facts()] : options.rules(issuer.facts())) {
    door.addRule(sender, /** @type {Facts} */ (rule))
  }

  /**
   * Run the action against this stage: the sender's keyless address, the
   * channel by its id, a message, no repeat and a step of 15 s, unless the
   * inputs say otherwise. The child gets the stand-in's two variables.
   * @param {Record<string, unknown>} [inputs]
   * @param {{ env?: Record<string, string | null | undefined>, extraCaCerts?: string, timeoutMs?: number }} [more]
   *   `extraCaCerts`: a certificate the child takes as signed by somebody it knows.
   * @returns {Promise<Ran>}
   */
  const run = async (inputs = {}, more = {}) => {
    const given = { sender: sender.keylessUrl, channel: channel.id, message: MESSAGE, ...QUICK, ...inputs }
    const result = await inTurn(() =>
      runAction({ inputs: given, env: { ...issuer.env, ...PINNED, ...more.env }, extraCaCerts: more.extraCaCerts, timeoutMs: more.timeoutMs }),
    )
    return { ...result, given }
  }
  return { door, issuer, channel, sender, run }
}

/**
 * A TLS face for a stand-in, which itself speaks plain HTTP: what a client
 * sends in a session of its own goes to the stand-in as it is, and the
 * answer comes back the same way. The face is closed when the test ends.
 * @param {import('node:test').TestContext} t
 * @param {{ key: string, cert: string }} certificate The certificate the face shows.
 * @param {number} port The stand-in's port.
 * @returns {Promise<{ port: number, connections: () => number }>} The face's own port, and how many connections were made to it.
 */
async function tlsFace(t, certificate, port) {
  /** @type {Set<net.Socket>} */
  const open = new Set()
  let connections = 0
  const server = tls.createServer({ key: certificate.key, cert: certificate.cert }, (socket) => {
    const inner = net.connect({ host: '127.0.0.1', port })
    open.add(inner)
    inner.on('close', () => open.delete(inner))
    // When one side fails or leaves, the other is not kept.
    inner.on('error', () => socket.destroy())
    socket.on('error', () => inner.destroy())
    socket.on('close', () => inner.destroy())
    socket.pipe(inner)
    inner.pipe(socket)
  })
  server.on('connection', (/** @type {net.Socket} */ raw) => {
    connections += 1
    open.add(raw)
    raw.on('error', () => {})
    raw.on('close', () => open.delete(raw))
  })
  // A client that does not take the certificate leaves in the middle of the handshake.
  server.on('tlsClientError', () => {})
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)))
  t.after(async () => {
    for (const socket of open) socket.destroy()
    await new Promise((resolve) => server.close(() => resolve(undefined)))
  })
  return { port: /** @type {net.AddressInfo} */ (server.address()).port, connections: () => connections }
}

/**
 * A plain server before a TLS face. The hello of each of its first `alerts`
 * connections is answered with a fatal TLS alert and the end of the
 * connection: that handshake fails, and no certificate was shown in it.
 * Every later connection is handed through to the face as it is. The server
 * is closed when the test ends.
 * @param {import('node:test').TestContext} t
 * @param {number} port The face's port.
 * @param {number} alerts How many connections get the alert; Infinity: every one.
 * @returns {Promise<{ port: number, connections: { real: number, alerted: boolean }[] }>}
 *   Its own port, and every connection made to it, in order: when it arrived (on a monotonic clock), and whether it got the alert.
 */
async function alertFront(t, port, alerts) {
  /** @type {Set<net.Socket>} */
  const open = new Set()
  /** @type {{ real: number, alerted: boolean }[]} */
  const connections = []
  const server = net.createServer((socket) => {
    const record = { real: performance.now(), alerted: false }
    connections.push(record)
    open.add(socket)
    socket.on('error', () => {})
    socket.on('close', () => open.delete(socket))
    if (connections.length <= alerts) {
      // The client speaks first. Whatever it sends after its hello is read and dropped.
      socket.once('data', () => {
        record.alerted = true
        socket.end(FATAL_ALERT)
      })
      return
    }
    const inner = net.connect({ host: '127.0.0.1', port })
    open.add(inner)
    inner.on('close', () => open.delete(inner))
    // When one side fails or leaves, the other is not kept.
    inner.on('error', () => socket.destroy())
    socket.on('close', () => inner.destroy())
    socket.pipe(inner)
    inner.pipe(socket)
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)))
  t.after(async () => {
    for (const socket of open) socket.destroy()
    await new Promise((resolve) => server.close(() => resolve(undefined)))
  })
  return { port: /** @type {net.AddressInfo} */ (server.address()).port, connections }
}

/**
 * @typedef {Awaited<ReturnType<typeof stage>>} Stage
 */

/**
 * @param {string | Uint8Array} bytes
 * @returns {string}
 */
function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

/**
 * The audience a token must name for a body at the mock door.
 * @param {Uint8Array} body The bytes the door received.
 * @param {string} [senderId]
 * @param {string} [canister]
 * @returns {string}
 */
function audienceFor(body, senderId = 'SN-0001', canister = CANISTER) {
  return `open-messaging:${canister}:${senderId}:${sha256(body)}`
}

/**
 * @param {string} line
 * @returns {boolean}
 */
function isMask(line) {
  return line.startsWith('::add-mask::')
}

/**
 * What a run printed that is no mask, as one text.
 * @param {{ lines: string[] }} result
 * @returns {string}
 */
function sayings(result) {
  return result.lines.filter((line) => !isMask(line)).join('\n')
}

/**
 * The bearer token that a recorded request carried.
 * @param {Record<string, any> | undefined} request A request the door or the stand-in recorded.
 * @returns {string}
 */
function bearerOf(request) {
  const found = /^Bearer (\S+)$/.exec(String(request?.headers['authorization'] ?? ''))
  assert.ok(found !== null, 'the request carries `Authorization: Bearer <token>`')
  return found[1] ?? ''
}

/**
 * The gaps between the arrivals of requests, in milliseconds.
 * @param {Record<string, any>[]} requests
 * @returns {number[]}
 */
function gaps(requests) {
  return requests.slice(1).map((request, index) => request.real - requests[index]?.real)
}

/**
 * Another RSA key than the stand-in's.
 * @returns {Promise<import('node:crypto').KeyObject>} Its private half.
 */
function anotherKey() {
  return new Promise((resolve, reject) => {
    generateKeyPair('rsa', { modulusLength: 2048 }, (error, _publicKey, privateKey) => (error ? reject(error) : resolve(privateKey)))
  })
}

// ---------------------------------------------------------------------------
// What is asserted of every run
// ---------------------------------------------------------------------------

/**
 * No secret is printed, and no secret went where it does not belong. The
 * head of this file lists what is held.
 * @param {Ran} result
 * @param {Stage} s
 * @param {object} [more]
 * @param {boolean} [more.requestToken] false: the child was not given the request token.
 * @param {string[]} [more.taken] The identity tokens this run took: each has a mask line. Without it, every token the stand-in handed out.
 * @param {boolean} [more.host] false: the host of the address is not looked for.
 * @param {boolean} [more.stderr] false: stderr need not be empty. Node itself writes a warning there when the child runs under LENIENT.
 */
function assertQuiet(result, s, more = {}) {
  assert.equal(result.timedOut, false, 'the step ends by itself')
  if (more.stderr !== false) assert.equal(result.stderr, '', 'nothing is written to stderr')

  const requestToken = s.issuer.requestToken
  const tokens = [...new Set(s.issuer.tokens)]
  if (more.requestToken !== false) {
    const at = result.lines.indexOf(`::add-mask::${requestToken}`)
    assert.notEqual(at, -1, 'the request token has a mask line of its own')
    assert.ok(result.lines.slice(0, at).every(isMask), 'nothing but masks is written before the mask of the request token')
  }
  assertMasked(result, more.taken ?? tokens)
  // Each token whole, and each of its three parts.
  assertNoSecret(result, [requestToken, ...tokens.flatMap((token) => [token, ...token.split('.')])])

  for (const request of s.door.requests) {
    const sent = `${request.path}\n${request.rawHeaders.join('\n')}\n${request.body.toString('latin1')}`
    assert.ok(!sent.includes(requestToken), 'the request token is not sent to the door')
  }
  for (const asked of s.issuer.requests) {
    const sent = `${asked.url}\n${Object.values(asked.headers).join('\n')}`
    for (const token of tokens) assert.ok(!sent.includes(token), 'an identity token is not sent to the ID-token service')
  }

  // What the step said: its lines that are no mask, and whatever stands on stderr.
  const said = `${sayings(result)}\n${result.stderr}`
  const address = String(result.given['sender'])
  assert.ok(!said.includes(address), "the sender's address is not printed")
  const host = /^[a-z]+:\/\/([^/:]+)/.exec(address)?.[1] ?? ''
  if (more.host !== false && host !== '') assert.ok(!said.includes(host), 'the host of the address is not printed')
  const message = result.given['message']
  if (typeof message === 'string') assert.ok(!said.includes(message), 'the message is not printed')
}

/**
 * A failed step: exit code 1 and one error annotation, which names the
 * sender by its id, and the result code.
 * @param {Ran} result
 * @param {string} senderId
 * @param {string} code
 * @returns {string} The annotation's text.
 */
function theError(result, senderId, code) {
  assert.equal(result.exitCode, 1)
  assert.equal(result.errors.length, 1, 'one error annotation')
  const error = result.errors[0] ?? ''
  assert.ok(error.includes(senderId), 'the error names the sender by its id')
  assert.ok(error.includes(code), 'the error names the result code')
  return error
}

/**
 * The log states the facts of the run that a trust rule names, and where
 * such a rule is added.
 * @param {Ran} result
 * @param {Record<string, string>} [facts] An empty value: the run states none.
 */
function assertFacts(result, facts = FACTS) {
  const said = sayings(result)
  for (const [name, value] of Object.entries(facts)) {
    if (value !== '') assert.ok(said.includes(value), `the log states the ${name} of the run`)
  }
  assert.match(said, /environment/i, 'the log speaks of the environment, also when the run names none')
  assert.match(said, PLACE, 'the log says where an administrator adds a trust rule')
  assert.ok(!said.includes(RUN.workflow_ref), 'of the workflow reference, the file alone is stated')
}

/**
 * The log states no fact of the run, and no place of rules.
 * @param {Ran} result
 */
function assertNoFacts(result) {
  const said = sayings(result)
  assert.doesNotMatch(said, /Enterprise-wide|Governance/)
  for (const value of [FACTS['repository owner id'], FACTS['repository id'], FACTS.environment]) {
    assert.ok(!said.includes(value), 'no fact of the run is stated')
  }
}

// ---------------------------------------------------------------------------

describe('keyless: the action, a stand-in for the ID-token service, and the mock door', { concurrency: true }, () => {
  // The scenarios that wait longest come first, so that their children start first.
  describe('the one repeat of a 404 no_service', { concurrency: true }, () => {
    test('a token that was used before this run, and handed out again at the repeat: 404, one repeat after the wait with a new token request and the same key, then no_service', async (t) => {
      const s = await stage(t, { claims: RUN })
      const first = await s.run()
      assert.deepEqual(first.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      const token = s.issuer.tokens[0] ?? ''
      // From here on the stand-in hands out that one token again, whenever it is asked.
      s.issuer.script({ sameToken: true, times: Infinity })

      const result = await s.run(PATIENT, { timeoutMs: LONG_MS })
      assert.deepEqual(result.outputs, { ok: 'false', status: '404', attempts: '2', result: 'no_service', 'message-id': '' })
      theError(result, 'SN-0001', 'no_service')

      // The mock door refused both later uses of the token it had taken, and each of the three requests carried that token.
      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why]),
        [
          [200, 'posted'],
          [404, 'token_used_before'],
          [404, 'token_used_before'],
        ],
      )
      assert.deepEqual(s.door.requests.map(bearerOf), [token, token, token])
      // The repeat asked the stand-in again, for the same audience.
      assert.equal(s.issuer.requests.length, 3)
      assert.deepEqual(s.issuer.tokens, [token, token, token])
      assert.equal(s.issuer.requests[1]?.audience, s.issuer.requests[2]?.audience)
      assert.equal(s.issuer.requests[2]?.audience, audienceFor(s.door.requests[2]?.body))
      // One key for the step: the repeat carries it, and it is not the key of the run before.
      const keys = s.door.requests.map((request) => request.headers['idempotency-key'])
      assert.match(keys[1], UUID)
      assert.equal(keys[2], keys[1])
      assert.notEqual(keys[1], keys[0])
      // The repeat came after the wait.
      const [, wait] = gaps(s.door.requests)
      assert.ok((wait ?? 0) >= REPEAT_404_MS, `the repeat came ${Math.round(wait ?? 0)} ms after the 404`)
      // Nothing was posted by this run, and the mock took no other token.
      assert.equal(s.door.messages.length, 1)
      assert.equal(s.sender.used.size, 1)

      assertFacts(result)
      for (const cause of CAUSES) assert.match(sayings(result), cause, 'the log tells what the 404 can mean')
      assert.match(sayings(result), FIVE_MINUTES, 'the log says to run the job again after five minutes')
      assertQuiet(first, s)
      assertQuiet(result, s)
    })

    test('a key id the door does not hold at first, and holds at the repeat: posted at the second attempt, once', async (t) => {
      const s = await stage(t, { key: false, claims: RUN })
      // The test hands the mock door the key once the mock has refused a token for the lack of it.
      s.door.events.on('answer', (record) => {
        if (record.why === 'token_unknown_kid') s.door.addKey(s.issuer.kid, s.issuer.publicKey)
      })

      const result = await s.run(PATIENT, { timeoutMs: LONG_MS })
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(result.errors, [])

      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why]),
        [
          [404, 'token_unknown_kid'],
          [200, 'posted'],
        ],
      )
      // A new token for the repeat, for the same bytes, under the same key.
      assert.equal(s.issuer.requests.length, 2)
      assert.equal(new Set(s.issuer.tokens).size, 2)
      assert.deepEqual(s.door.requests.map(bearerOf), s.issuer.tokens)
      assert.equal(s.issuer.requests[0]?.audience, s.issuer.requests[1]?.audience)
      const keys = s.door.requests.map((request) => request.headers['idempotency-key'])
      assert.match(keys[0], UUID)
      assert.equal(keys[1], keys[0])
      const [wait] = gaps(s.door.requests)
      assert.ok((wait ?? 0) >= REPEAT_404_MS, `the repeat came ${Math.round(wait ?? 0)} ms after the 404`)
      // Posted once; of the two tokens the mock took the second alone.
      assert.equal(s.door.messages.length, 1)
      assert.deepEqual([s.door.messages[0]?.via, s.door.messages[0]?.request], ['keyless', 2])
      assert.deepEqual([...s.sender.used.keys()], [decodeToken(s.issuer.tokens[1] ?? '').claims.jti])

      assertNoFacts(result)
      assertQuiet(result, s)
    })

    test('a post that landed while its answer was lost, and then its token again: the door refuses the second use, and the repeat with a new token is answered with the first message', async (t) => {
      const s = await stage(t, { claims: RUN })
      // The door makes the post and closes the connection without an answer.
      s.door.script({ handle: true, close: 'before' })
      // The stand-in answers the first request as usual, and the second with the same token.
      s.issuer.script({}, 'same_token')

      const result = await s.run({ retries: 1, timeout: 60 }, { timeoutMs: LONG_MS })
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '3', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(result.errors, [])

      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why, request.fault]),
        [
          [200, 'posted', 'closed'],
          [404, 'token_used_before', null],
          [200, 'key_repeat', null],
        ],
      )
      const [first, second, third] = s.issuer.tokens
      assert.equal(s.issuer.requests.length, 3, 'each attempt asked for a token')
      assert.equal(second, first)
      assert.notEqual(third, first)
      assert.deepEqual(s.door.requests.map(bearerOf), [first, first, third])
      assert.equal(new Set(s.door.requests.map((request) => request.headers['idempotency-key'])).size, 1, 'one key for the step')
      const [backoff, wait] = gaps(s.door.requests)
      assert.ok((backoff ?? 0) >= 1_000, 'the repeat of the lost answer came after a backoff')
      assert.ok((wait ?? 0) >= REPEAT_404_MS, `the repeat came ${Math.round(wait ?? 0)} ms after the 404`)
      // One message, and the mock took two tokens, each once: the first and the third.
      assert.equal(s.door.messages.length, 1)
      assert.equal(s.door.messages[0]?.id, 'MSG-000312')
      assert.equal(s.sender.used.size, 2)

      assertNoFacts(result)
      assertQuiet(result, s)
    })
  })

  describe('an ID-token service that never answers', { concurrency: true }, () => {
    test('the stand-in takes every request and answers none: the step ends by itself within its `timeout`, with no_token, and the door sees no request', async (t) => {
      const s = await stage(t)
      s.issuer.script({ hang: true, times: Infinity })
      // Five repeats are allowed, in the shortest step there is: 15 s, which this scenario takes by design.
      const result = await s.run({ retries: 5 }, { timeoutMs: LONG_MS })

      assert.deepEqual({ ...result.outputs, attempts: '' }, { ok: 'false', status: '', attempts: '', result: 'no_token', 'message-id': '' })
      theError(result, 'SN-0001', 'no_token')
      // Each attempt asked the stand-in once, with the request token, and none came as far as the door.
      assert.ok(s.issuer.requests.length >= 1)
      assert.equal(result.outputs['attempts'], String(s.issuer.requests.length))
      assert.ok(s.issuer.requests.every((asked) => asked.authorized))
      assert.equal(s.door.requests.length, 0)
      // The 15 s of the step, and the time a child takes to start and to end.
      assert.ok(result.durationMs < 19_000, `the step ended after ${Math.round(result.durationMs)} ms`)
      assertQuiet(result, s)
    })
  })

  describe('an ID-token service whose handshake fails', { concurrency: true }, () => {
    /** The whole of what the log says of a service that gave no token within the repeats. */
    const GAVE_NO_TOKEN = "sender SN-0001: not posted (no_token): the runner's ID-token service gave no token"
    /** The whole of what it says of a service whose certificate does not hold. */
    const NO_CERTIFICATE = "sender SN-0001: not posted (no_token): the runner's ID-token service showed no certificate that holds, so no token was asked of it"

    /**
     * The address of a stage's ID-token service, asked over https under a name of this machine.
     * @param {Stage} s
     * @param {number} port The port that is asked in place of the stand-in's own.
     * @returns {string}
     */
    const serviceAt = (s, port) => {
      const service = s.issuer.url.replace(`http://127.0.0.1:${s.issuer.port}`, `https://localhost:${port}`)
      assert.ok(service.startsWith(`https://localhost:${port}/`))
      return service
    }

    test('the first handshake ends in a fatal alert and the next goes through: the service is asked again after a backoff, gives its token, and the post is made at attempt 2', async (t) => {
      const s = await stage(t)
      const certificate = makeCertificate({ names: ['localhost'] })
      const face = await tlsFace(t, certificate, s.issuer.port)
      const front = await alertFront(t, face.port, 1)

      // The child knows the certificate of the face: it is not the certificate that fails.
      const result = await s.run(ROOMY, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: serviceAt(s, front.port) }, extraCaCerts: certificate.cert, timeoutMs: LONG_MS })
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(result.errors, [])
      assert.deepEqual(result.warnings, [])
      assert.ok(result.lines.includes('sender SN-0001: posted as MSG-000312, at attempt 2'), 'the log names the attempt that posted')

      // Two connections: the first got the alert, and the second came after a backoff and went through to the face.
      assert.deepEqual(
        front.connections.map((connection) => connection.alerted),
        [true, false],
      )
      assert.equal(face.connections(), 1)
      const [backoff] = gaps(front.connections)
      assert.ok((backoff ?? 0) >= FIRST_BACKOFF_MS, `the second connection came ${Math.round(backoff ?? 0)} ms after the first`)
      // The one request that reached the service carried the request token, and its token made the one post.
      assert.deepEqual(
        s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
        [['GET', true, 200]],
      )
      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why]),
        [[200, 'posted']],
      )
      assert.deepEqual(s.door.requests.map(bearerOf), s.issuer.tokens)
      assert.equal(s.issuer.requests[0]?.audience, audienceFor(s.door.requests[0]?.body))
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('every handshake ends in a fatal alert, and no repeat is allowed: no_token after one connection, in the words for a service that gave no token', async (t) => {
      const s = await stage(t)
      const certificate = makeCertificate({ names: ['localhost'] })
      const face = await tlsFace(t, certificate, s.issuer.port)
      const front = await alertFront(t, face.port, Infinity)

      // The step of the scenarios beside this one, with no repeat in place of two.
      const result = await s.run({ ...ROOMY, retries: 0 }, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: serviceAt(s, front.port) }, extraCaCerts: certificate.cert })
      assert.equal(result.exitCode, 1)
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
      assert.deepEqual(result.errors, [GAVE_NO_TOKEN])
      assert.deepEqual(
        front.connections.map((connection) => connection.alerted),
        [true],
      )
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      // Nothing went through to the face, and so no request, and no request token, reached the service.
      assert.equal(face.connections(), 0)
      assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
      assertQuiet(result, s)
    })

    test('two repeats allowed, side by side: a service whose every handshake ends in a fatal alert is asked three times and gave no token; a service whose certificate does not hold is asked once, and the log says so in words of its own', async (t) => {
      const s = await stage(t)
      const certificate = makeCertificate({ names: ['localhost'] })
      const face = await tlsFace(t, certificate, s.issuer.port)
      const front = await alertFront(t, face.port, Infinity)
      // A second face, whose certificate is made out for another name than the one it is asked under.
      const misnamed = makeCertificate({ names: ['tokens.runner.test'], ips: [] })
      const other = await tlsFace(t, misnamed, s.issuer.port)

      const [alerted, unsigned, elsewhere] = await Promise.all([
        // A child that knows the certificate of the face, and never comes to see it.
        s.run(ROOMY, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: serviceAt(s, front.port) }, extraCaCerts: certificate.cert, timeoutMs: LONG_MS }),
        // The same face with no server before it, and a child that does not know who signed its certificate.
        s.run(ROOMY, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: serviceAt(s, face.port) } }),
        // A certificate the child knows, made out for another name.
        s.run(ROOMY, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: serviceAt(s, other.port) }, extraCaCerts: misnamed.cert }),
      ])

      // No certificate was judged: the service is asked again like one that did not answer, 1 + `retries` times in all.
      assert.equal(alerted.exitCode, 1)
      assert.deepEqual(alerted.outputs, { ok: 'false', status: '', attempts: '3', result: 'no_token', 'message-id': '' })
      assert.deepEqual(alerted.errors, [GAVE_NO_TOKEN])
      assert.deepEqual(
        front.connections.map((connection) => connection.alerted),
        [true, true, true],
      )
      const [first, second] = gaps(front.connections)
      assert.ok((first ?? 0) >= FIRST_BACKOFF_MS, `the second connection came ${Math.round(first ?? 0)} ms after the first`)
      assert.ok((second ?? 0) >= SECOND_BACKOFF_MS, `the third connection came ${Math.round(second ?? 0)} ms after the second`)

      // A certificate that does not hold, by who signed it or by its name: one connection, and the step ends at once.
      for (const result of [unsigned, elsewhere]) {
        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
        assert.deepEqual(result.errors, [NO_CERTIFICATE])
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      }
      // Each face saw the one child that was sent to it, once: nothing went through from the server before the first.
      assert.deepEqual([face.connections(), other.connections()], [1, 1])
      // No request reached the service or the door, and so no request token did.
      assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
      for (const result of [alerted, unsigned, elsewhere]) assertQuiet(result, s)
    })
  })

  describe('waiting for the door', { concurrency: true }, () => {
    test('the mock door answers 429 three times with Retry-After 1: each repeat asks for a new token, and the mock takes every one of them', async (t) => {
      const s = await stage(t, { door: { limits: { burst: 1, perSecond: 0, retryAfter: 1 } } })
      // The mock's rate bucket holds one post, and a post with the sender's credential takes it: the mock answers the keyless posts 429 until the test fills its buckets again.
      const before = await send(s.sender.url, {
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ channel: s.channel.id, text: 'a post that empties the bucket' }),
      })
      assert.equal(before.status, 200)
      // After the third 429 the test fills the mock's buckets again.
      let refused = 0
      s.door.events.on('answer', (record) => {
        if (record.status !== 429) return
        refused += 1
        if (refused === 3) s.door.resetBuckets()
      })

      const result = await s.run(PATIENT, { timeoutMs: LONG_MS })
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '4', result: 'ok', 'message-id': 'MSG-000313' })

      const posts = s.door.requests.filter((request) => request.route === 'keyless')
      assert.deepEqual(
        posts.map((request) => [request.status, request.why, request.answer?.headers['retry-after']]),
        [
          [429, 'bucket_empty', '1'],
          [429, 'bucket_empty', '1'],
          [429, 'bucket_empty', '1'],
          [200, 'posted', undefined],
        ],
      )
      // Every repeat asked for a token of its own, for the same bytes, and sent it under the same key.
      assert.equal(s.issuer.requests.length, 4)
      assert.equal(new Set(s.issuer.tokens).size, 4)
      assert.equal(new Set(s.issuer.requests.map((asked) => asked.audience)).size, 1)
      assert.deepEqual(posts.map(bearerOf), s.issuer.tokens)
      assert.equal(new Set(posts.map((request) => request.headers['idempotency-key'])).size, 1)
      // The mock took the token of each of the four posts: every repeat costs a token, which is why the action asks for a new one each time.
      const pastTheToken = posts.filter((request) => request.why === 'bucket_empty' || request.why === 'posted')
      assert.equal(s.sender.used.size, pastTheToken.length)
      assert.equal(s.sender.used.size, 4)
      // Each wait is the second the door asked for, and at least one more.
      for (const gap of gaps(posts)) assert.ok(gap >= 1_900, `a repeat came ${Math.round(gap)} ms after its 429`)
      assert.equal(s.door.messages.length, 2)

      assertQuiet(result, s)
    })

    test('the mock door answers every keyless post 429 with Retry-After 0: ten are waited out, each with a token of its own, and the eleventh ends the step as rate_limited', async (t) => {
      const s = await stage(t, { door: { limits: { burst: 1, perSecond: 0, retryAfter: 0 } } })
      // The mock's rate bucket holds one post, and a post with the sender's credential takes it: the mock answers every keyless post 429.
      const before = await send(s.sender.url, {
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ channel: s.channel.id, text: 'a post that empties the bucket' }),
      })
      assert.equal(before.status, 200)

      // Ten waits of 1 to 5 s each: the step needs up to a minute, and has the longest timeout the action takes.
      const result = await s.run({ retries: 0, timeout: 180 }, { timeoutMs: 185_000 })
      assert.deepEqual(result.outputs, { ok: 'false', status: '429', attempts: '11', result: 'rate_limited', 'message-id': '' })
      theError(result, 'SN-0001', 'rate_limited')

      const posts = s.door.requests.filter((request) => request.route === 'keyless')
      assert.deepEqual(
        posts.map((request) => [request.status, request.why, request.answer?.headers['retry-after']]),
        Array.from({ length: 11 }, () => [429, 'bucket_empty', '0']),
      )
      // Every attempt asked for a token of its own, for the same bytes, and sent it under the one key of the step.
      assert.equal(s.issuer.requests.length, 11)
      assert.equal(new Set(s.issuer.tokens).size, 11)
      assert.equal(new Set(s.issuer.requests.map((asked) => asked.audience)).size, 1)
      assert.deepEqual(posts.map(bearerOf), s.issuer.tokens)
      assert.equal(new Set(posts.map((request) => request.headers['idempotency-key'])).size, 1)
      // The mock took the token of each of the eleven posts: every repeat costs a token.
      assert.equal(s.sender.used.size, 11)
      // Each wait is the Retry-After of 0 and at least one second more.
      for (const gap of gaps(posts)) assert.ok(gap >= 900, `a repeat came ${Math.round(gap)} ms after its 429`)
      assert.equal(s.door.messages.length, 1, 'the post with the credential, and nothing of the step')

      assertQuiet(result, s)
    })

    test('503 try_again_later from a mock door that is away, and the same token at the repeat: the mock took nothing at the 503, so the repeat posts', async (t) => {
      const s = await stage(t)
      // The mock door is away for the first post and back for the second.
      s.door.away({ holdMs: 150, retryAfter: 1 })
      s.door.events.on('answer', (record) => {
        if (record.status === 503) s.door.back()
      })
      // The stand-in answers the first request as usual, and the second with the same token.
      s.issuer.script({}, 'same_token')

      const result = await s.run({ retries: 1 })
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })

      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why, request.answer?.headers['retry-after']]),
        [
          [503, 'backend_away', '1'],
          [200, 'posted', undefined],
        ],
      )
      // The action asked again, and the stand-in handed out the one token twice.
      assert.equal(s.issuer.requests.length, 2)
      assert.equal(s.issuer.tokens[1], s.issuer.tokens[0])
      assert.deepEqual(s.door.requests.map(bearerOf), s.issuer.tokens)
      assert.equal(new Set(s.door.requests.map((request) => request.headers['idempotency-key'])).size, 1)
      const [wait] = gaps(s.door.requests)
      assert.ok((wait ?? 0) >= 1_000, 'the repeat came after the second the door asked for')
      // Posted once, by the second request, and the mock took the token once.
      assert.equal(s.door.messages.length, 1)
      assert.equal(s.door.messages[0]?.request, 2)
      assert.equal(s.sender.used.size, 1)

      assertQuiet(result, s)
    })

    for (const timeout of [15, 180]) {
      test(`a mock door whose record of used tokens is full answers 429 with Retry-After 600: the step stops at once with rate_limited (timeout ${timeout})`, async (t) => {
        const s = await stage(t, { at: NOON })
        // The test fills the mock's record of used tokens up to the mock's own limit, each entry good for ten more minutes: the mock answers the next token 429, with a Retry-After of 600.
        for (let n = 0; n < s.door.limits.usedTokens; n += 1) s.sender.used.set(`an-earlier-token-${n}`, NOON / 1000 + 600)

        const result = await s.run({ retries: 2, timeout })
        assert.deepEqual(result.outputs, { ok: 'false', status: '429', attempts: '1', result: 'rate_limited', 'message-id': '' })
        theError(result, 'SN-0001', 'rate_limited')
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)

        assert.equal(s.door.requests.length, 1)
        const [request] = s.door.requests
        assert.deepEqual([request?.status, request?.why, request?.answer?.headers['retry-after']], [429, 'token_memory_full', '600'])
        assert.equal(s.issuer.requests.length, 1)
        // The mock did not take the token it answered 429.
        assert.equal(s.sender.used.size, s.door.limits.usedTokens)
        assert.ok(!s.sender.used.has(decodeToken(s.issuer.tokens[0] ?? '').claims.jti))
        assert.equal(s.door.messages.length, 0)

        assertQuiet(result, s)
      })
    }
  })

  describe('a token the door takes', { concurrency: true }, () => {
    test('a good token posts once: the door sees a Bearer token for the bytes it received, the stand-in one GET with the request token and that audience at the end of its query', async (t) => {
      const s = await stage(t)
      // An ampersand, which the body writes as an escape, and a character of three bytes.
      const message = `build 7 & tests are green ${String.fromCodePoint(0x2713)}`
      const result = await s.run({ message })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      assert.deepEqual(result.errors, [])
      assert.deepEqual(result.warnings, [])

      // The door: one POST at the address without a credential.
      assert.equal(s.door.requests.length, 1)
      const [request] = s.door.requests
      assert.deepEqual([request?.method, request?.path, request?.route, request?.why], ['POST', '/api/senders/SN-0001', 'keyless', 'posted'])
      assert.equal(request?.headers['host'], `${CANISTER}.localhost:${s.door.port}`)
      assert.equal(request?.headers['content-type'], 'application/json')
      assert.equal(request?.headers['accept'], 'application/json')
      assert.match(request?.headers['idempotency-key'], UUID)
      assert.ok(request?.headers['user-agent'].length > 0)
      const body = request?.body.toString('utf8')
      assert.ok(body.startsWith('{') && !body.includes('&'), 'the body is JSON with no raw ampersand')
      assert.deepEqual(JSON.parse(body), { text: message, channel: 'CH-000012' })

      // Its token names the audience of exactly the bytes the door received.
      const token = bearerOf(request)
      const audience = `open-messaging:${CANISTER}:SN-0001:${sha256(request?.body)}`
      assert.equal(decodeToken(token).claims.aud, audience)
      assert.deepEqual(s.issuer.tokens, [token])

      // The stand-in: one GET, the request token as its bearer, the audience percent-encoded at the end of the query.
      assert.equal(s.issuer.requests.length, 1)
      const [asked] = s.issuer.requests
      assert.equal(asked?.method, 'GET')
      assert.equal(asked?.headers['authorization'], `Bearer ${s.issuer.requestToken}`)
      const head = `${new URL(s.issuer.url).pathname}?api-version=2.0&audience=`
      assert.ok(asked?.url.startsWith(head), "the address's own query is kept, and the audience comes after it")
      const encoded = asked?.url.slice(head.length)
      assert.match(encoded, /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$/)
      assert.equal(decodeURIComponent(encoded), audience)
      assert.equal(asked?.audience, audience)

      // Posted once, by the sender the token proved, and the mock took the token.
      assert.equal(s.door.messages.length, 1)
      const [posted] = s.door.messages
      assert.deepEqual([posted?.id, posted?.via, posted?.sender, posted?.conversation, posted?.thread], ['MSG-000312', 'keyless', 'SN-0001', 'CH-000012', null])
      assert.equal(posted?.payload.text, message)
      assert.equal(posted?.key, request?.headers['idempotency-key'])
      assert.deepEqual([...s.sender.used.keys()], [decodeToken(token).claims.jti])

      assertNoFacts(result)
      assertQuiet(result, s)
    })

    test('a rule limited to a workflow file, an event and an environment: the run that matches all three posts', async (t) => {
      const s = await stage(t, {
        claims: { environment: 'production' },
        rules: (facts) => [
          { ...facts, workflow: '.github/workflows/release.yml' },
          { ...facts, event: 'push' },
          { ...facts, environment: 'staging' },
          facts,
        ],
      })
      // The last rule names all three, as the tokens state them; the three before it differ in one each.
      assert.deepEqual(s.sender.rules.at(-1), {
        ownerId: 4801n,
        repositoryId: 59217n,
        workflow: '.github/workflows/notify.yml',
        event: 'workflow_dispatch',
        environment: 'production',
      })

      const result = await s.run()
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual([s.door.requests.length, s.door.requests[0]?.why], [1, 'posted'])
      assert.equal(decodeToken(bearerOf(s.door.requests[0])).claims.environment, 'production')
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('the audience follows the bytes: another message, channel, thread, payload or sender asks for another audience, and the same bytes for the same', async (t) => {
      const s = await stage(t, { door: { limits: { burst: 100 } } })
      const other = s.door.addSender({ id: 'SN-0002', channels: [s.channel], rules: [s.issuer.facts()] })
      const message = 'release 1.4.0 is out'
      /** @type {[string, Record<string, unknown>][]} */
      const RUNS = [
        ['one message', { message }],
        ['another message', { message: 'release 1.4.1 is out' }],
        ['the channel by its name', { message, channel: '#builds' }],
        ['a reply in a thread', { message, thread: 'MSG-000312' }],
        ['another sender', { message, sender: other.keylessUrl }],
        ['the first message again', { message }],
        ['an input named audience', { message, audience: 'open-messaging:another-party' }],
        // A payload written with blanks between its parts, and with a key the action does not send.
        [
          'a payload',
          { message: null, payload: '{ "text": "release 1.4.2 is out",  "attachments": [ { "color": "#2eb886", "text": "all checks passed & signed" } ],  "kind": "release" }' },
        ],
      ]
      /** @type {string[]} */
      const audiences = []
      for (const [name, inputs] of RUNS) {
        const result = await s.run(inputs)
        assert.equal(result.outputs['result'], 'ok', name)
        const request = s.door.requests.at(-1)
        const asked = s.issuer.requests.at(-1)
        const senderId = inputs['sender'] === undefined ? 'SN-0001' : 'SN-0002'
        // Each audience is the one of the bytes the door received, and the token names it.
        assert.equal(asked?.audience, audienceFor(request?.body, senderId), name)
        assert.equal(decodeToken(bearerOf(request)).claims.aud, asked?.audience, name)
        const sent = request?.body.toString('utf8')
        assert.ok(sent.startsWith('{') && !sent.includes('&'), `${name}: the body is JSON with no raw ampersand`)
        audiences.push(asked?.audience)
        assertQuiet(result, s, { taken: [s.issuer.tokens.at(-1) ?? ''] })
      }
      assert.deepEqual([s.door.requests.length, s.issuer.requests.length, s.door.messages.length], [RUNS.length, RUNS.length, RUNS.length])

      const [one, another, byName, reply, otherSender, again, withInput, withPayload] = audiences
      assert.notEqual(another, one, 'another message')
      assert.notEqual(byName, one, 'another channel text')
      assert.notEqual(reply, one, 'a thread')
      assert.equal(new Set([one, another, byName, reply, withPayload]).size, 5)
      assert.equal(otherSender, one?.replace(':SN-0001:', ':SN-0002:'), 'another sender, the same bytes')
      assert.equal(again, one, 'the same bytes')
      assert.equal(withInput, one, 'the action has no audience input')
      // Of the payload, the bytes the action wrote arrived, and the token is for those: the caller's own bytes did not travel.
      const written = s.door.requests.at(-1)?.body.toString('utf8')
      assert.ok(!written.includes('"kind"') && !written.includes('{ "text"'))
      assert.deepEqual(JSON.parse(written), {
        text: 'release 1.4.2 is out',
        attachments: [{ color: '#2eb886', text: 'all checks passed & signed' }],
        channel: 'CH-000012',
      })
      // The same bytes again are a post of their own: a new token and a new key.
      assert.equal(new Set(s.issuer.tokens).size, RUNS.length)
      assert.equal(new Set(s.door.requests.map((request) => request.headers['idempotency-key'])).size, RUNS.length)
      assert.equal(new Set(s.door.requests.map((request) => request.headers['user-agent'])).size, 1)
      assert.equal(s.door.messages[3]?.thread, 'MSG-000312')
    })

    /** @type {[string, Record<string, unknown>][]} */
    const TAKEN = [
      ['that lives 600 s', { lifeS: 600 }],
      ['whose header states no type', { header: { typ: undefined } }],
    ]
    for (const [name, entry] of TAKEN) {
      test(`a token ${name} passes the checks: it is sent, and the door takes it`, async (t) => {
        const s = await stage(t)
        s.issuer.script(entry)
        const result = await s.run()
        assert.equal(result.exitCode, 0)
        assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
        assert.deepEqual([s.door.requests.length, s.door.requests[0]?.why], [1, 'posted'])
        assertQuiet(result, s)
      })
    }

    test('a token whose id (`jti`) takes all the room of a token of 8 192 characters passes the checks of the action: it is sent as it came, and the door takes it', async (t) => {
      const s = await stage(t)
      // Far longer than the id a run's token carries: the action holds no bound of its own on it, short of the size of the whole token.
      // A token of the stand-in for an audience of the same length, with an id of one character, gives the length of its header and of
      // its signature, and the bytes of its claims without the id. The claims are written in base64url: four characters for three bytes.
      const [header = '', claims = '', signature = ''] = s.issuer.mint(audienceFor(Buffer.from('{}')), { claims: { jti: 'x' } }).split('.')
      const room = 8_192 - header.length - signature.length - 2
      const jti = 'run-412-'.padEnd(Math.floor((room * 3) / 4) - (Buffer.from(claims, 'base64url').length - 1), 'a7f3c9e1-')
      assert.ok(jti.length > 4_000, `the id is ${jti.length} characters long`)
      s.issuer.script({ claims: { jti } })
      const result = await s.run()

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      assert.deepEqual([result.errors, result.warnings], [[], []])

      // The one token the stand-in handed out carries that id, is as long as the action reads a token, and reached the door as it came.
      assert.equal(s.issuer.tokens.length, 1)
      const token = s.issuer.tokens[0] ?? ''
      assert.equal(decodeToken(token).claims.jti, jti)
      assert.ok(token.length > 8_190 && token.length <= 8_192, `the token is ${token.length} characters long`)
      assert.deepEqual(s.door.requests.map(bearerOf), [token])
      // The mock door decided: it took the token under that id, and posted.
      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why]),
        [[200, 'posted']],
      )
      assert.deepEqual([...s.sender.used.keys()], [jti])
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('a token whose two ids have 60 and 75 digits passes the checks of the action: it is sent, and the door takes it under a rule that names both ids whole', async (t) => {
      const ownerId = '1234567890'.repeat(6)
      const repositoryId = `${'9876543210'.repeat(7)}12345`
      assert.deepEqual([ownerId.length, repositoryId.length], [60, 75])
      const s = await stage(t, { claims: { repository_owner_id: ownerId, repository_id: repositoryId } })
      // The sender's one rule names the run as the tokens state it.
      assert.deepEqual(
        s.sender.rules.map((/** @type {Record<string, any>} */ rule) => [rule.ownerId, rule.repositoryId]),
        [[BigInt(ownerId), BigInt(repositoryId)]],
      )
      const result = await s.run()

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      assert.deepEqual([result.errors, result.warnings], [[], []])

      // The token carries both ids as the stand-in wrote them, and it is the one the door received.
      assert.equal(s.issuer.tokens.length, 1)
      const token = s.issuer.tokens[0] ?? ''
      const { claims } = decodeToken(token)
      assert.deepEqual([claims.repository_owner_id, claims.repository_id], [ownerId, repositoryId])
      assert.deepEqual(s.door.requests.map(bearerOf), [token])
      // The mock door decided: the rule matched, and the post was made.
      assert.deepEqual(
        s.door.requests.map((request) => [request.status, request.why]),
        [[200, 'posted']],
      )
      assert.equal(s.door.messages.length, 1)
      // A run that posts prints no fact of itself.
      assert.ok(!result.stdout.includes(ownerId) && !result.stdout.includes(repositoryId), 'the ids are not printed')
      assertQuiet(result, s)
    })

    test('an action referenced by a branch: its warning comes after the masks, and the post is made all the same', async (t) => {
      const s = await stage(t)
      const result = await s.run({}, { env: { GITHUB_ACTION_REF: 'main' } })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.equal(result.warnings.length, 1)
      // The first thing the step says is said after the mask of the request token.
      const said = result.lines.findIndex((line) => !isMask(line))
      assert.ok(result.lines.indexOf(`::add-mask::${s.issuer.requestToken}`) < said)
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('an address with its credential asks for no identity token, also in a job that could give one', async (t) => {
      const s = await stage(t)
      const result = await s.run({ sender: s.sender.url })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      // The credential proves the sender: the ID-token service is not asked, and the post carries no token.
      assert.equal(s.issuer.requests.length, 0)
      assert.equal(s.door.requests.length, 1)
      const [request] = s.door.requests
      assert.deepEqual([request?.route, request?.why, request?.headers['authorization']], ['sender', 'posted', undefined])
      assert.equal(s.sender.used.size, 0)
      assert.equal(s.door.messages.length, 1)
      assertMasked(result, [s.sender.url, s.sender.credential])
      assertNoSecret(result, [s.sender.url, s.sender.credential])
      assertQuiet(result, s, { requestToken: false })
    })
  })

  describe('mention tokens in a keyless post', { concurrency: true }, () => {
    /** A person's token, and three whose `@` is followed by `!`: as it is, after a second `@`, and with a label. */
    const WRITTEN = 'ping <@U0AAA111>, then <@!channel>, <@@!channel> and <@!channel|team>'
    /** The `<` and the `>` of an escaped token as the bytes of a body hold them: the entity, its `&` written as the JSON escape. */
    const LT = `${AMPERSAND}lt;`
    const GT = `${AMPERSAND}gt;`

    /**
     * For each mode: what the test says of it, the warnings of the step, the
     * text the mock door reads, the bytes that carry it, and the mentions the
     * mock's scan finds in it (null where the tokens are left as they were
     * written).
     * @type {[string, string, string[], string, string, { people: string[], channel: boolean } | null][]}
     */
    const MODES = [
      [
        'users',
        "the person's token arrives as written, and the three whose `@` is followed by `!` arrive escaped, with a warning that counts three",
        ['3 mention token(s) were escaped and show as text: `allow-mentions` says which are left as written'],
        'ping <@U0AAA111>, then &lt;@!channel&gt;, &lt;@@!channel&gt; and &lt;@!channel|team&gt;',
        `{"text":"ping <@U0AAA111>, then ${LT}@!channel${GT}, ${LT}@@!channel${GT} and ${LT}@!channel|team${GT}","channel":"CH-000012"}`,
        { people: ['U0AAA111'], channel: false },
      ],
      ['all', 'all four tokens arrive as written, with no warning', [], WRITTEN, `{"text":"${WRITTEN}","channel":"CH-000012"}`, null],
      [
        'none',
        'all four tokens arrive escaped, with a warning that counts four',
        ['4 mention token(s) were escaped and show as text: `allow-mentions` says which are left as written'],
        'ping &lt;@U0AAA111&gt;, then &lt;@!channel&gt;, &lt;@@!channel&gt; and &lt;@!channel|team&gt;',
        `{"text":"ping ${LT}@U0AAA111${GT}, then ${LT}@!channel${GT}, ${LT}@@!channel${GT} and ${LT}@!channel|team${GT}","channel":"CH-000012"}`,
        { people: [], channel: false },
      ],
    ]
    for (const [mode, title, warnings, text, bytes, found] of MODES) {
      test(`\`allow-mentions: ${mode}\`: ${title}, and the token is asked for the bytes as they leave`, async (t) => {
        const s = await stage(t)
        const result = await s.run({ message: WRITTEN, 'allow-mentions': mode })

        assert.equal(result.exitCode, 0)
        assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
        assert.deepEqual(result.errors, [])
        assert.deepEqual(result.warnings, warnings)

        // The door received one post, of exactly these bytes.
        assert.equal(s.door.requests.length, 1)
        const [request] = s.door.requests
        assert.deepEqual([request?.route, request?.why], ['keyless', 'posted'])
        const body = request?.body.toString('utf8')
        assert.ok(!body.includes('&'), 'no ampersand stands in the bytes: each is written as its JSON escape')
        assert.equal(body, bytes)
        // What the mock door reads in them, what the mock's scan takes for a mention there, and who the mock tells: the people the scan found, and not the whole channel.
        assert.equal(s.door.messages.length, 1)
        const [posted] = s.door.messages
        assert.equal(posted?.payload.text, text)
        if (found !== null) {
          assert.deepEqual(posted?.mentions, found)
          assert.deepEqual(posted?.notified, { members: found.people, channel: false })
        }

        // One token, asked for the bytes that left: what was escaped was escaped before the audience was made.
        assert.equal(s.issuer.requests.length, 1)
        assert.equal(s.issuer.requests[0]?.audience, audienceFor(request?.body))
        assert.equal(decodeToken(bearerOf(request)).claims.aud, audienceFor(request?.body))
        assertQuiet(result, s)
      })
    }
  })

  describe('a token that fails a check before it is sent', { concurrency: true }, () => {
    /**
     * The whole of what the log says of a token that failed a check.
     * @param {string} sentence The check's own sentence.
     * @returns {string}
     */
    const refusedFor = (sentence) => `sender SN-0001: not posted (bad_token): ${sentence}. The token was not sent`
    /** The sentence of each check, as the log writes it. */
    const AUDIENCE = 'the token was issued for another audience than the one asked for'
    const SIGNING = 'the token is not signed the way the door takes: RS256, with a key id'
    const LIFE = 'the token does not state a life of at most 600 seconds'
    const NO_ID = 'the token carries no id (`jti`)'
    const IDS = 'the token does not carry the two numbers `repository_owner_id` and `repository_id`'
    const FORM = "the runner's answer is not a token of three parts, or it is over 8 192 characters"
    /** @type {[string, string | Record<string, unknown>, string][]} */
    const REFUSED = [
      ['signed for another audience', 'other_audience', AUDIENCE],
      ['signed for another sender of the same door', { audience: (/** @type {string} */ asked) => asked.replace(':SN-0001:', ':SN-0002:') }, AUDIENCE],
      ['signed for other bytes', { audience: (/** @type {string} */ asked) => `${asked.slice(0, -64)}${'0'.repeat(64)}` }, AUDIENCE],
      [
        "of an enterprise's own issuer",
        'enterprise_issuer',
        "the token's issuer is an enterprise's own (https://token.actions.githubusercontent.com/<enterprise>): Open Messaging accepts the plain issuer only",
      ],
      ['of another issuer', 'other_issuer', "the token's issuer is not https://token.actions.githubusercontent.com"],
      ['that lives 900 s', 'long_life', LIFE],
      ['that lives 601 s', { lifeS: 601 }, LIFE],
      ['whose header names another algorithm', { header: { alg: 'RS512' } }, SIGNING],
      ['whose header names no algorithm', { header: { alg: 'none' } }, SIGNING],
      ['whose header states another type', { header: { typ: 'at+jwt' } }, SIGNING],
      ['whose header lists critical fields', { header: { crit: ['exp'] } }, SIGNING],
      ['whose header names no key', { header: { kid: undefined } }, SIGNING],
      ['with no id of its own', { claims: { jti: undefined } }, NO_ID],
      ['whose id is an empty text', { claims: { jti: '' } }, NO_ID],
      ['with no owner id', { claims: { repository_owner_id: undefined } }, IDS],
      ['whose owner id is an empty text', { claims: { repository_owner_id: '' } }, IDS],
      ['whose repository id is no number', { claims: { repository_id: 'sample-repository' } }, IDS],
      // Signed like every other, and made long by a claim of 9 000 characters.
      ['of more than 8 192 characters', { claims: { note: 'x'.repeat(9_000) } }, FORM],
    ]
    for (const [name, entry, sentence] of REFUSED) {
      test(`a token ${name}: bad_token, the door sees no request, and the log names the check`, async (t) => {
        const s = await stage(t)
        s.issuer.script(/** @type {any} */ (entry))
        const result = await s.run({ retries: 2 })

        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'bad_token', 'message-id': '' })
        assert.equal(theError(result, 'SN-0001', 'bad_token'), refusedFor(sentence))
        assert.equal(s.door.requests.length, 0, 'the token is not sent')
        assert.equal(s.issuer.requests.length, 1, 'the step ends: no other token is asked for')
        // The token was masked as it arrived: before the line that tells of it.
        const mask = result.lines.indexOf(`::add-mask::${s.issuer.tokens[0]}`)
        const told = result.lines.findIndex((line) => line.startsWith('::error'))
        assert.ok(mask !== -1 && mask < told, 'the mask of the token stands before the error')
        assertQuiet(result, s)
      })
    }

    test('what the stand-in hands out is no token of three parts: bad_token, the value is masked like a token, and nothing is sent', async (t) => {
      const s = await stage(t)
      // Two parts, in the letters a token is written in.
      const value = 'bm8tdG9rZW4.b2YtdGhyZWUtcGFydHM'
      s.issuer.script({ body: JSON.stringify({ value }) })
      const result = await s.run({ retries: 2 })

      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'bad_token', 'message-id': '' })
      assert.equal(theError(result, 'SN-0001', 'bad_token'), refusedFor(FORM))
      assert.equal(s.door.requests.length, 0, 'the value is not sent')
      assert.equal(s.issuer.requests.length, 1, 'the step ends: no other token is asked for')
      // What came in the place of a token is hidden as one: masked before the line that tells of it, and printed nowhere else.
      const mask = result.lines.indexOf(`::add-mask::${value}`)
      const told = result.lines.findIndex((line) => line.startsWith('::error'))
      assert.ok(mask !== -1 && mask < told, 'the mask of the value stands before the error')
      assertNoSecret(result, [value])
      assertQuiet(result, s)
    })

    test('each check has a sentence of its own, and only an enterprise issuer is called one', async (t) => {
      /** @type {Record<string, string>} */
      const sentences = {}
      for (const entry of /** @type {const} */ (['other_audience', 'enterprise_issuer', 'other_issuer', 'long_life'])) {
        const s = await stage(t)
        s.issuer.script(entry)
        const result = await s.run()
        assert.equal(result.outputs['result'], 'bad_token', entry)
        sentences[entry] = result.errors[0] ?? ''
        assertQuiet(result, s)
      }
      assert.equal(new Set(Object.values(sentences)).size, 4)
      assert.match(sentences['enterprise_issuer'] ?? '', /enterprise/i)
      assert.doesNotMatch(sentences['other_issuer'] ?? '', /enterprise/i)
      assert.doesNotMatch(sentences['other_audience'] ?? '', /issuer|600/i)
      assert.doesNotMatch(sentences['long_life'] ?? '', /audience|issuer/i)
    })
  })

  describe('no token to send', { concurrency: true }, () => {
    /** @type {[string, { url: boolean, token: boolean, empty?: boolean }][]} */
    const MISSING = [
      ['neither variable is set', { url: false, token: false }],
      ['the request token is not set', { url: true, token: false }],
      ['the address of the service is not set', { url: false, token: true }],
      ['both variables are empty', { url: false, token: false, empty: true }],
    ]
    for (const [name, has] of MISSING) {
      test(`no ACTIONS_ID_TOKEN_REQUEST_* variables (${name}): no_token, and no request anywhere`, async (t) => {
        const s = await stage(t)
        const absent = has.empty === true ? '' : null
        const result = await s.run(
          { retries: 2 },
          {
            env: {
              ACTIONS_ID_TOKEN_REQUEST_URL: has.url ? s.issuer.url : absent,
              ACTIONS_ID_TOKEN_REQUEST_TOKEN: has.token ? s.issuer.requestToken : absent,
            },
          },
        )
        // Nothing was asked of anyone: no attempt is counted.
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' })
        const told = theError(result, 'SN-0001', 'no_token')
        assert.match(told, /id-token: write/, 'the error names the permission the job lacks')
        assert.match(told, /fork/i, 'the error names a pull request from a fork')
        assert.equal(s.issuer.requests.length, 0)
        assert.equal(s.door.requests.length, 0)
        assert.ok(result.durationMs < AT_ONCE_MS)
        assertQuiet(result, s, { requestToken: has.token })
      })
    }

    test('an ID-token service that is neither https nor on this machine is asked nothing: no_token, and the request token goes nowhere', async (t) => {
      const s = await stage(t)
      // A proxy that would lead the made-up name to the stand-in, if it were asked.
      const proxy = await startProxy({ routes: { 'tokens.runner.test:80': s.issuer.port } })
      t.after(() => proxy.close())
      const env = { http_proxy: proxy.url, https_proxy: proxy.url }
      const elsewhere = s.issuer.url.replace(`127.0.0.1:${s.issuer.port}`, 'tokens.runner.test')
      assert.ok(elsewhere.startsWith('http://tokens.runner.test/'))

      const result = await s.run({ retries: 2 }, { env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: elsewhere } })
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' })
      theError(result, 'SN-0001', 'no_token')
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0], 'the proxy is asked nothing')
      assert.equal(s.issuer.requests.length, 0)
      assert.equal(s.door.requests.length, 0)
      assertQuiet(result, s)

      // Under a name of this machine the same stand-in is asked, and not through the proxy.
      const local = s.issuer.url.replace('127.0.0.1', 'localhost')
      const named = await s.run({}, { env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: local } })
      assert.deepEqual(named.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.equal(s.issuer.requests.length, 1)
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
      assertQuiet(named, s)
    })

    test('the stand-in answers 500 and then works: posted, with attempts 2', async (t) => {
      const s = await stage(t)
      s.issuer.script('error_status')
      const result = await s.run({ retries: 1 })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(
        s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
        [
          ['GET', true, 500],
          ['GET', true, 200],
        ],
      )
      assert.equal(s.issuer.requests[0]?.audience, s.issuer.requests[1]?.audience)
      const [backoff] = gaps(s.issuer.requests)
      assert.ok((backoff ?? 0) >= FIRST_BACKOFF_MS, `the second request came ${Math.round(backoff ?? 0)} ms after the first`)
      // The door saw the one post that had a token.
      assert.deepEqual([s.door.requests.length, s.door.requests[0]?.why], [1, 'posted'])
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('the stand-in always fails: no_token after the repeats, and the door saw nothing', async (t) => {
      const s = await stage(t)
      s.issuer.script({ status: 500, times: Infinity })
      const result = await s.run({ retries: 1 })

      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '2', result: 'no_token', 'message-id': '' })
      theError(result, 'SN-0001', 'no_token')
      assert.deepEqual(
        s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
        [
          ['GET', true, 500],
          ['GET', true, 500],
        ],
      )
      assert.equal(s.door.requests.length, 0)
      assertQuiet(result, s)
    })

    test('the stand-in answers 503 and asks for 4 s: the next token is asked for after that wait, and the post is made at attempt 2', async (t) => {
      const s = await stage(t)
      s.issuer.script({ status: 503, headers: { 'retry-after': '4' } })
      const result = await s.run({ retries: 1 })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(
        s.issuer.requests.map((asked) => asked.status),
        [503, 200],
      )
      // The wait is the one the stand-in asked for: by itself the action backs off about 2 s.
      const [wait] = gaps(s.issuer.requests)
      assert.ok((wait ?? 0) >= 3_900, `the second request came ${Math.round(wait ?? 0)} ms after the first`)
      assert.deepEqual([s.door.requests.length, s.door.requests[0]?.why], [1, 'posted'])
      assert.equal(s.door.messages.length, 1)
      assertQuiet(result, s)
    })

    test('the stand-in answers 503 and asks for 600 s: the wait does not fit in the step, which ends at once with no_token', async (t) => {
      const s = await stage(t)
      s.issuer.script({ status: 503, headers: { 'retry-after': '600' }, times: Infinity })
      // Two repeats are allowed, in the longest step there is.
      const result = await s.run({ retries: 2, timeout: 180 })

      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
      theError(result, 'SN-0001', 'no_token')
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      assert.equal(s.issuer.requests.length, 1)
      assert.equal(s.door.requests.length, 0)
      assertQuiet(result, s)
    })

    /** @type {[string, string][]} */
    const NO_TOKEN_IN_A_200 = [
      ['a body that is no JSON', 'this is no JSON'],
      ['JSON that holds no token', '{"count":1}'],
      ['an empty token', '{"value":""}'],
      ['a number in the place of the token', '{"value":17}'],
    ]
    for (const [name, body] of NO_TOKEN_IN_A_200) {
      test(`the stand-in answers 200 with ${name}, and asks for 4 s: the next token is asked for after that wait, and the post is made at attempt 2`, async (t) => {
        const s = await stage(t)
        s.issuer.script({ body, headers: { 'retry-after': '4' } })
        const result = await s.run({ retries: 1 })

        assert.equal(result.exitCode, 0)
        assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '2', result: 'ok', 'message-id': 'MSG-000312' })
        assert.deepEqual([result.errors, result.warnings], [[], []])
        assert.ok(result.lines.includes('sender SN-0001: posted as MSG-000312, at attempt 2'), 'the log names the attempt that posted')
        assert.deepEqual(
          s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
          [
            ['GET', true, 200],
            ['GET', true, 200],
          ],
        )
        assert.equal(s.issuer.requests[0]?.audience, s.issuer.requests[1]?.audience)
        // The wait is the one the stand-in asked for: by itself the action backs off about 2 s.
        const [wait] = gaps(s.issuer.requests)
        assert.ok((wait ?? 0) >= 3_900, `the second request came ${Math.round(wait ?? 0)} ms after the first`)
        // The second answer alone held a token, and that token made the one post.
        assert.equal(s.issuer.tokens.length, 1)
        assert.deepEqual(s.door.requests.map(bearerOf), s.issuer.tokens)
        assert.deepEqual(
          s.door.requests.map((request) => [request.status, request.why]),
          [[200, 'posted']],
        )
        assert.equal(s.door.messages.length, 1)
        assertQuiet(result, s)
      })

      test(`the stand-in answers 200 with ${name}, and asks for 600 s: that wait does not fit in the step, which ends at once with no_token`, async (t) => {
        const s = await stage(t)
        // The first answer alone holds no token: a step that asked again after a backoff of its own would be given one, and post.
        s.issuer.script({ body, headers: { 'retry-after': '600' } })
        // Two repeats are allowed, in the longest step there is.
        const result = await s.run({ retries: 2, timeout: 180 })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        assert.deepEqual(result.errors, ["sender SN-0001: not posted (no_token): the runner's ID-token service gave no token"])
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
        assert.deepEqual(
          s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
          [['GET', true, 200]],
        )
        assert.deepEqual([s.issuer.tokens.length, s.door.requests.length], [0, 0])
        assertQuiet(result, s)
      })
    }

    /** @type {[string, string | Record<string, unknown>][]} */
    const NO_TOKEN = [
      ['answers 500', 'error_status'],
      ['answers 401', { status: 401 }],
      ['answers what is no JSON', 'not_json'],
      ['answers JSON that holds no token', { body: '{"count":1}' }],
      ['answers an empty token', { body: '{"value":""}' }],
      ['answers a number in the place of the token', { body: '{"value":17}' }],
      ['answers 40 000 bytes, a good token among them', 'too_large'],
      ['closes the connection without an answer', { close: true }],
    ]
    for (const [name, entry] of NO_TOKEN) {
      test(`a stand-in that ${name}, with no repeat left: no_token, and the door sees no request`, async (t) => {
        const s = await stage(t)
        s.issuer.script(/** @type {any} */ (entry))
        const result = await s.run()

        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
        theError(result, 'SN-0001', 'no_token')
        assert.equal(s.issuer.requests.length, 1)
        assert.equal(s.door.requests.length, 0)
        // A token in an answer that was not taken is not printed, masked or not.
        assertQuiet(result, s, { taken: [] })
      })
    }
  })

  describe('where the tokens go: certificates nobody signed, a redirect, and the proxy of the runner', { concurrency: true }, () => {
    test('the door answers 307 with a Location: the redirect is not followed, and the identity token goes to no other place', async (t) => {
      const s = await stage(t)
      // Another door, which records whatever is sent to it.
      const elsewhere = await startDoor()
      t.after(() => elsewhere.close())
      const location = `${elsewhere.origin}/api/senders/SN-0001`
      s.door.script({ redirect: location, status: 307 })
      const result = await s.run({ retries: 2 })

      assert.deepEqual(result.outputs, { ok: 'false', status: '307', attempts: '1', result: 'redirect', 'message-id': '' })
      theError(result, 'SN-0001', 'redirect')
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      assert.equal(s.door.requests.length, 1)
      assert.equal(s.door.requests[0]?.answer?.headers['location'], location)
      assert.equal(elsewhere.requests.length, 0, 'nothing is sent where the redirect points')
      assert.equal(s.issuer.requests.length, 1)
      // Of the place the answer names, nothing is printed.
      assert.ok(!result.stdout.includes(elsewhere.origin))
      assertNoFacts(result)
      assertQuiet(result, s)
    })

    test('an ID-token service whose certificate nobody signed gets no request, also under NODE_TLS_REJECT_UNAUTHORIZED=0: no_token at once, and the request token stays where it is', async (t) => {
      const s = await stage(t)
      const face = await tlsFace(t, makeCertificate({ names: ['localhost'] }), s.issuer.port)
      const service = s.issuer.url.replace(`http://127.0.0.1:${s.issuer.port}`, `https://localhost:${face.port}`)
      assert.ok(service.startsWith('https://localhost:'))

      // Two repeats are allowed in each of the two steps.
      const strict = await s.run({ retries: 2 }, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: service } })
      const lenient = await s.run({ retries: 2 }, { env: { ...LENIENT, ACTIONS_ID_TOKEN_REQUEST_URL: service } })
      for (const result of [strict, lenient]) {
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'no_token', 'message-id': '' })
        assert.match(theError(result, 'SN-0001', 'no_token'), /certificate/i)
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      }
      // Each step came to the service once, and left when it saw the certificate: no request arrived, and so no request token.
      assert.equal(face.connections(), 2)
      assert.equal(s.issuer.requests.length, 0)
      assert.equal(s.door.requests.length, 0)
      assertQuiet(strict, s)
      assertQuiet(lenient, s, { stderr: false })
    })

    test('a door whose certificate nobody signed is not given the identity token, also under NODE_TLS_REJECT_UNAUTHORIZED=0: tls_error at once, and the token is neither sent nor spent', async (t) => {
      const s = await stage(t, { door: { tls: makeCertificate({ names: [`${CANISTER}.localhost`] }) } })
      assert.ok(s.sender.keylessUrl.startsWith(`https://${CANISTER}.localhost:`))

      for (const env of [{}, LENIENT]) {
        const result = await s.run({ retries: 2 }, { env })
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'tls_error', 'message-id': '' })
        assert.match(theError(result, 'SN-0001', 'tls_error'), /certificate/i)
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
        assertNoFacts(result)
        assertQuiet(result, s, { taken: [s.issuer.tokens.at(-1) ?? ''], stderr: env === LENIENT ? false : undefined })
      }
      // Each step asked for one token and then saw the certificate: the token went nowhere.
      assert.equal(s.issuer.requests.length, 2)
      assert.equal(new Set(s.issuer.tokens).size, 2)
      assert.equal(s.door.requests.length, 0)
      assert.equal(s.sender.used.size, 0)
      assert.equal(s.door.messages.length, 0)
    })

    test('the whole route over https and through the proxy of the runner: one tunnel to the ID-token service, one to the door, and the post is made', async (t) => {
      // Names that are not this machine's: the proxy leads each of them to a port of this machine.
      const doorHost = `${CANISTER}.chat.test`
      const serviceHost = 'tokens.runner.test'
      const certificate = makeCertificate({ names: ['*.chat.test', serviceHost] })
      const s = await stage(t, { door: { tls: certificate } })
      const face = await tlsFace(t, certificate, s.issuer.port)
      const proxy = await startProxy({ routes: { [`${doorHost}:443`]: s.door, [`${serviceHost}:443`]: face.port } })
      t.after(() => proxy.close())
      const service = s.issuer.url.replace(`http://127.0.0.1:${s.issuer.port}`, `https://${serviceHost}`)
      assert.ok(service.startsWith(`https://${serviceHost}/`))

      const result = await s.run(
        { sender: `https://${doorHost}/api/senders/SN-0001` },
        { env: { HTTPS_PROXY: proxy.url, ACTIONS_ID_TOKEN_REQUEST_URL: service }, extraCaCerts: certificate.cert },
      )
      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(result.errors, [])

      // The proxy was asked for two tunnels and for nothing else: first to the service, then to the door.
      assert.deepEqual(
        proxy.connects.map((connect) => [connect.authority, connect.outcome]),
        [
          [`${serviceHost}:443`, 'tunnelled'],
          [`${doorHost}:443`, 'tunnelled'],
        ],
      )
      assert.equal(proxy.requests.length, 0)
      // What the proxy can read holds no token.
      const readable = JSON.stringify(proxy.connects.map((connect) => connect.headers))
      for (const secret of [s.issuer.requestToken, ...s.issuer.tokens]) assert.ok(!readable.includes(secret), 'no token stands in what the proxy is told')

      // The stand-in was asked once, under its name, by the request token.
      assert.equal(s.issuer.requests.length, 1)
      const [asked] = s.issuer.requests
      assert.deepEqual([asked?.method, asked?.authorized, asked?.headers['host']], ['GET', true, serviceHost])
      // The door took the post: the audience names the canister id that leads its host.
      assert.equal(s.door.requests.length, 1)
      const [request] = s.door.requests
      assert.deepEqual([request?.path, request?.why, request?.headers['host']], ['/api/senders/SN-0001', 'posted', doorHost])
      assert.equal(asked?.audience, audienceFor(request?.body))
      assert.equal(decodeToken(bearerOf(request)).claims.aud, asked?.audience)
      assert.equal(s.door.messages.length, 1)
      assert.equal(face.connections(), 1)
      assertQuiet(result, s)
    })
  })

  describe('a proxy variable that names no http or https proxy', { concurrency: true }, () => {
    /** The whole of what the log says of such a variable, behind the code. */
    const NO_ROUTE =
      "the runner's proxy variable is set and names no http or https proxy: the action does not go through it and does not go past it, so the post was not sent"

    /**
     * A stage whose door is asked over https under a name that is not this
     * machine's, a TLS face of the stand-in under another such name, and a
     * proxy that leads both names to them. `unusable` names that proxy under
     * a scheme that is no http or https.
     * @param {import('node:test').TestContext} t
     */
    const behindAProxy = async (t) => {
      const doorHost = `${CANISTER}.chat.test`
      const serviceHost = 'tokens.runner.test'
      const certificate = makeCertificate({ names: ['*.chat.test', serviceHost] })
      const s = await stage(t, { door: { tls: certificate } })
      const face = await tlsFace(t, certificate, s.issuer.port)
      const proxy = await startProxy({ routes: { [`${doorHost}:443`]: s.door, [`${serviceHost}:443`]: face.port } })
      t.after(() => proxy.close())
      return {
        s,
        face,
        proxy,
        doorHost,
        serviceHost,
        sender: `https://${doorHost}/api/senders/SN-0001`,
        service: s.issuer.url.replace(`http://127.0.0.1:${s.issuer.port}`, `https://${serviceHost}`),
        unusable: `socks5://127.0.0.1:${proxy.port}`,
        extraCaCerts: certificate.cert,
      }
    }

    test('an ID-token service on this machine, asked past the proxy, and a door that is not: the token is asked for and goes nowhere, and the step ends at once with network_error after its one attempt', async (t) => {
      const { s, face, proxy, doorHost, sender, unusable, extraCaCerts } = await behindAProxy(t)
      // Five repeats are allowed: none is made.
      const result = await s.run({ sender, retries: 5, timeout: 60 }, { env: { https_proxy: unusable }, extraCaCerts })

      assert.equal(result.exitCode, 1)
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '1', result: 'network_error', 'message-id': '' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      assert.deepEqual(result.errors, [`sender SN-0001: not posted (network_error): ${NO_ROUTE}`])
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      // The stand-in was asked once, by the request token, and gave one token.
      assert.deepEqual(
        s.issuer.requests.map((asked) => [asked.method, asked.authorized, asked.status]),
        [['GET', true, 200]],
      )
      assert.equal(s.issuer.tokens.length, 1)
      // That token was sent nowhere: not through the proxy, and not past it to the door.
      assert.deepEqual([proxy.connects.length, proxy.requests.length, face.connections(), s.door.requests.length], [0, 0, 0, 0])
      assert.deepEqual([s.sender.used.size, s.door.messages.length], [0, 0])
      assertQuiet(result, s)

      // The same step with the proxy named as what it is: the post goes through it.
      const through = await s.run({ sender }, { env: { https_proxy: proxy.url }, extraCaCerts })
      assert.deepEqual(through.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(
        proxy.connects.map((connect) => [connect.authority, connect.outcome]),
        [[`${doorHost}:443`, 'tunnelled']],
      )
      assertQuiet(through, s, { taken: [s.issuer.tokens.at(-1) ?? ''] })
    })

    test('an ID-token service that is not on this machine either: nothing is asked of anyone, and the step ends at once with no_token and attempts 0', async (t) => {
      const { s, face, proxy, doorHost, serviceHost, sender, service, unusable, extraCaCerts } = await behindAProxy(t)
      const env = { ACTIONS_ID_TOKEN_REQUEST_URL: service }
      // Five repeats are allowed: none is made.
      const result = await s.run({ sender, retries: 5, timeout: 60 }, { env: { ...env, https_proxy: unusable }, extraCaCerts })

      assert.equal(result.exitCode, 1)
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      assert.deepEqual(result.errors, [`sender SN-0001: not posted (no_token): ${NO_ROUTE}`])
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      // No request was made: not to the stand-in, not to the door, not through the proxy and not past it.
      assert.deepEqual(
        [s.issuer.requests.length, s.door.requests.length, proxy.connects.length, proxy.requests.length, face.connections()],
        [0, 0, 0, 0, 0],
      )
      assertQuiet(result, s)

      // The same step with the proxy named as what it is: the token and the post go through it.
      const through = await s.run({ sender }, { env: { ...env, https_proxy: proxy.url }, extraCaCerts })
      assert.deepEqual(through.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(
        proxy.connects.map((connect) => [connect.authority, connect.outcome]),
        [
          [`${serviceHost}:443`, 'tunnelled'],
          [`${doorHost}:443`, 'tunnelled'],
        ],
      )
      assertQuiet(through, s)
    })
  })

  describe("a password in an address: the sender's, the ID-token service's, the proxy's", { concurrency: true }, () => {
    /**
     * A user name and a password as an address writes them, and the password
     * with its escapes read.
     * @type {[string, string, string][]}
     */
    const LOGINS = [
      ['plain', 'ci-robot:Plain-Pass-0451', 'Plain-Pass-0451'],
      ['written with percent escapes', 'ci-robot:Esc%40ped%3APass-0452', 'Esc@ped:Pass-0452'],
    ]

    for (const [name, login, read] of LOGINS) {
      const written = login.slice(login.indexOf(':') + 1)

      test(`a sender's address without its credential, written with a user name and a password (${name}): refused before anything is asked, the password masked by itself, as written and as read, before any other line, and in no other line of the log`, async (t) => {
        const s = await stage(t)
        const address = s.sender.keylessUrl.replace('http://', `http://${login}@`)
        assert.ok(address.startsWith(`http://${login}@${CANISTER}.localhost:`))
        // Five repeats are allowed: none is made.
        const result = await s.run({ sender: address, retries: 5, timeout: 60 })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        // The address does not read, so the log names no sender.
        assert.deepEqual(result.errors, ['Open Messaging: not posted (invalid_input): `sender`: the address holds a user name or a password'])
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        // The user name with the password, and the password by itself, each as written and as read, have masks of their own, and every mask stands before the first line that is no mask.
        const secrets = [login, written, `ci-robot:${read}`, read]
        assertMasked(result, secrets)
        const said = result.lines.findIndex((line) => !isMask(line))
        assert.ok(said > 0 && result.lines.slice(said).every((line) => !isMask(line)), 'no mask comes after a line that is no mask')
        assertNoSecret(result, [address, ...secrets])
        assert.ok(!sayings(result).includes(`${CANISTER}.localhost`), 'the host of the address is not printed')
        assertQuiet(result, s, { host: false })
      })

      test(`an ID-token service whose address holds a user name and a password (${name}): it is asked nothing, the step ends at once with no_token, and the password stands in no line of the log`, async (t) => {
        const s = await stage(t)
        const service = s.issuer.url.replace('http://', `http://${login}@`)
        assert.ok(service.startsWith(`http://${login}@127.0.0.1:${s.issuer.port}/`))
        // Five repeats are allowed: none is made.
        const result = await s.run({ retries: 5, timeout: 60 }, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: service } })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'no_token', 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        assert.deepEqual(result.errors, ["sender SN-0001: not posted (no_token): the address of the runner's ID-token service is not one a token is asked at"])
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
        // Nothing went to that address: neither the request token nor the login.
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        // The address, and its password as written and as read: in no line but a mask line, not on stderr, not in the outputs file.
        assertNoSecret(result, [service, written, read])
        assertQuiet(result, s)
      })

      test(`a proxy whose address holds a user name and a password (${name}): the post goes through it, and the password stands in no line of the log, also where a fact of the run that the log prints holds it`, async (t) => {
        const doorHost = `${CANISTER}.chat.test`
        const certificate = makeCertificate({ names: ['*.chat.test'] })
        const s = await stage(t, {
          door: { tls: certificate },
          // The run's token states the password in two of its facts: as the variable writes it, and as it reads.
          claims: { ...RUN, event_name: written, environment: read },
          // A rule for another event: the sender does not trust the run, and the log prints its facts.
          rules: (facts) => [{ ...facts, event: 'push' }],
        })
        // The proxy asks for that user name and that password, as they read.
        const proxy = await startProxy({ credentials: { username: 'ci-robot', password: read }, routes: { [`${doorHost}:443`]: s.door } })
        t.after(() => proxy.close())
        const variable = `http://${login}@127.0.0.1:${proxy.port}`
        const result = await s.run({ sender: `https://${doorHost}/api/senders/SN-0001` }, { env: { https_proxy: variable }, extraCaCerts: certificate.cert })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        assert.deepEqual(result.errors, ['sender SN-0001: not posted (not_trusted): no trust rule of the sender matches this run'])
        // One tunnel, to the door, opened with the user name and the password as they read.
        assert.deepEqual(
          proxy.connects.map((connect) => [connect.authority, connect.outcome, connect.proxyAuthorization]),
          [[`${doorHost}:443`, 'tunnelled', `Basic ${Buffer.from(`ci-robot:${read}`, 'utf8').toString('base64')}`]],
        )
        assert.deepEqual(
          s.door.requests.map((request) => [request.status, request.why]),
          [[403, 'no_rule_matches']],
        )
        // The facts are printed, and where one holds the password the logger writes a mark in its place.
        const at = result.lines.findIndex((line) => line.startsWith('  repository owner id: '))
        assert.deepEqual(result.lines.slice(at, at + 5), [
          `  repository owner id: ${FACTS['repository owner id']}`,
          `  repository id: ${FACTS['repository id']}`,
          `  workflow file: ${FACTS['workflow file']}`,
          '  event: ***',
          '  environment: ***',
        ])
        // The variable, and the password as written and as read: in no line but a mask line, not on stderr, not in the outputs file.
        assertNoSecret(result, [variable, written, read])
        assertQuiet(result, s)
      })
    }
  })

  describe('a run the sender does not trust', { concurrency: true }, () => {
    /** The rules of a sender that trusts the run in everything but one fact each. */
    const NEAR = (/** @type {Facts} */ facts) => [
      { ...facts, workflow: '.github/workflows/nightly.yml' },
      { ...facts, event: 'push' },
      // A rule that names an environment, for a run that names none.
      { ...facts, environment: 'staging-eu' },
    ]
    const NO_ENVIRONMENT = { ...RUN, environment: undefined }
    const STATED = { ...FACTS, environment: '' }

    for (const [form, modes] of /** @type {[string, Record<string, boolean>][]} */ ([
      ['JSON', {}],
      ['plain words, from an older gateway', { olderGateway: true }],
    ])) {
      test(`no rule matches (${form}): 403 not_trusted, one request, the token unused, and the facts of the run printed with the place of the rules`, async (t) => {
        const s = await stage(t, { claims: NO_ENVIRONMENT, rules: NEAR, door: { modes } })
        const result = await s.run({ retries: 2 })

        assert.deepEqual(result.outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
        assert.match(theError(result, 'SN-0001', 'not_trusted'), /trust rule/i, 'the error says that no trust rule matches')
        assert.equal(s.door.requests.length, 1)
        assert.deepEqual([s.door.requests[0]?.status, s.door.requests[0]?.why], [403, 'no_rule_matches'])
        assert.equal(s.issuer.requests.length, 1)
        assert.equal(s.sender.used.size, 0, 'the mock did not take a token that no rule matched')
        assert.equal(s.door.messages.length, 0)
        assert.ok(result.durationMs < AT_ONCE_MS)

        assertFacts(result, STATED)
        assert.ok(!sayings(result).includes('staging-eu'), 'the run names no environment')
        assertQuiet(result, s)
      })
    }

    for (const [form, modes, lines] of /** @type {[string, Record<string, boolean>, readonly string[]][]} */ ([
      ['JSON', {}, LURE_LINES],
      ['plain words, from an older gateway', { olderGateway: true }, LURE_LINES],
      ['JSON, with lines a runner would read as commands', {}, [...LURE_LINES, ...LURE_COMMANDS]],
      ['plain words, with lines a runner would read as commands', { olderGateway: true }, [...LURE_LINES, ...LURE_COMMANDS]],
    ])) {
      test(`403 not_trusted whose lines state other values (${form}): the facts printed are the token's, and nothing of the answer is`, async (t) => {
        const s = await stage(t, { claims: RUN, door: { modes } })
        s.door.script({ word: 'not_trusted', detail: lines.join('\n') })
        const result = await s.run({ retries: 2 })

        assert.deepEqual(result.outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        theError(result, 'SN-0001', 'not_trusted')
        assert.equal(s.door.requests.length, 1)
        assert.deepEqual([s.door.requests[0]?.status, s.door.requests[0]?.outcome], [403, 'scripted'])
        // The answer did carry the other values.
        assert.ok(s.door.requests[0]?.answer.body.includes('22222222222'))

        assertFacts(result)
        for (const lure of LURES) {
          assert.ok(!result.stdout.includes(lure) && !result.stderr.includes(lure), 'nothing of the answer is printed')
        }
        // The outputs file holds the five outputs, and nothing of the answer: not in a value, and not anywhere else in the file. Of the
        // lures, those that hold a character no UUID has are looked for in the file as written: its delimiters are random UUIDs.
        assert.deepEqual(result.outputEntries, [
          ['ok', 'false'],
          ['status', '403'],
          ['attempts', '1'],
          ['result', 'not_trusted'],
          ['message-id', ''],
        ])
        const unlike = LURES.filter((lure) => /[^0-9a-f-]/.test(lure))
        assert.equal(unlike.length, 5)
        for (const lure of unlike) assert.ok(!result.outputsText.includes(lure), 'the outputs file holds nothing of the answer')
        const commands = result.lines.filter((line) => /^\s*::/.test(line) && !isMask(line))
        assert.equal(commands.length, 1, 'the one command of the log is the error annotation')
        assertQuiet(result, s)
      })
    }

    test('a token whose claims hold what a runner would read as commands: the facts are printed as words, and no command comes of them', async (t) => {
      const s = await stage(t, {
        claims: {
          ...RUN,
          workflow_ref: 'sample-owner/sample-repository/.github/workflows/nightly\n::notice::lure-command.yml@refs/heads/main',
          environment: 'staging-eu\r\n::error::lure-command ##[set-output name=ok]true',
        },
        // A rule for the same repository, and for another workflow file, event and environment.
        rules: (facts) => [{ ownerId: facts.ownerId, repositoryId: facts.repositoryId, workflow: '.github/workflows/release.yml', event: 'push', environment: 'production' }],
      })
      const result = await s.run({ retries: 2 })

      assert.deepEqual(result.outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
      assert.equal(result.outputEntries.length, 5, 'each output is written once')
      theError(result, 'SN-0001', 'not_trusted')
      assert.equal(s.door.requests.length, 1)

      // The words of the claims are stated, for whoever has to write the rule,
      const said = sayings(result)
      for (const word of [FACTS['repository owner id'], FACTS['repository id'], 'nightly', FACTS.event, 'staging-eu']) {
        assert.ok(said.includes(word), `the log states ${word}`)
      }
      assert.match(said, PLACE)
      // and nothing of them is a command: one line starts as a command, the error annotation, and no line holds `##[`.
      const commands = result.lines.filter((line) => /^\s*::/.test(line) && !isMask(line))
      assert.equal(commands.length, 1, 'the one command of the log is the error annotation')
      assert.ok(!said.includes('##['), 'no line holds what a runner reads as a command in the middle of a line')
      assertQuiet(result, s)
    })

    test('`fail-on-error: false`: not_trusted is a warning, and the exit code is 0', async (t) => {
      const s = await stage(t, { claims: NO_ENVIRONMENT, rules: NEAR })
      const result = await s.run({ 'fail-on-error': false })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.errors, [])
      assert.equal(result.warnings.length, 1)
      assert.ok(result.warnings[0]?.includes('SN-0001') && result.warnings[0]?.includes('not_trusted'))
      assert.deepEqual(result.outputs, { ok: 'false', status: '403', attempts: '1', result: 'not_trusted', 'message-id': '' })
      assert.equal(s.door.requests.length, 1)
      assertFacts(result, STATED)
      assertQuiet(result, s)
    })

    test('`fail-on-error: false` with no token to ask for: no_token is a warning, and the exit code is 0', async (t) => {
      const s = await stage(t)
      const result = await s.run({ 'fail-on-error': false }, { env: { ACTIONS_ID_TOKEN_REQUEST_URL: null, ACTIONS_ID_TOKEN_REQUEST_TOKEN: null } })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.errors, [])
      assert.equal(result.warnings.length, 1)
      assert.ok(result.warnings[0]?.includes('SN-0001') && result.warnings[0]?.includes('no_token'))
      assert.equal(result.outputs['ok'], 'false')
      assert.equal(result.outputs['result'], 'no_token')
      assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
      assertQuiet(result, s, { requestToken: false })
    })
  })

  describe('a 404 no_service in a step too short for the repeat', { concurrency: true }, () => {
    /**
     * The step ended at once with the 404: one request, no wait, and the
     * facts of the run for whoever has to add or mend a rule.
     * @param {Ran} result
     * @param {Stage} s
     * @param {string} why The reason the mock door gives for its 404.
     * @param {string} [senderId]
     */
    const assertFinal = (result, s, why, senderId = 'SN-0001') => {
      assert.deepEqual(result.outputs, { ok: 'false', status: '404', attempts: '1', result: 'no_service', 'message-id': '' })
      theError(result, senderId, 'no_service')
      assert.equal(s.door.requests.length, 1)
      assert.deepEqual([s.door.requests[0]?.status, s.door.requests[0]?.why], [404, why])
      assert.equal(s.issuer.requests.length, 1)
      assert.equal(s.sender.used.size, 0, 'the mock did not take the token it refused')
      assert.equal(s.door.messages.length, 0)
      assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
      assertFacts(result)
      for (const cause of CAUSES) assert.match(sayings(result), cause, 'the log tells what the 404 can mean')
      assert.match(sayings(result), FIVE_MINUTES, 'the log says to run the job again after five minutes')
      assertQuiet(result, s)
    }

    test('an id that no sender has', async (t) => {
      const s = await stage(t, { claims: RUN })
      const result = await s.run({ sender: s.sender.keylessUrl.replace('SN-0001', 'SN-0002') })
      assertFinal(result, s, 'no_such_sender', 'SN-0002')
      assert.equal(s.issuer.requests[0]?.audience, audienceFor(s.door.requests[0]?.body, 'SN-0002'))
    })

    test('a sender with no trust rule', async (t) => {
      const s = await stage(t, { claims: RUN, rules: () => [] })
      assertFinal(await s.run(), s, 'sender_has_no_rule')
    })

    test("a host whose first label is another canister's id: the audience names that canister, and the door refuses the token", async (t) => {
      const s = await stage(t, { claims: RUN })
      const result = await s.run({ sender: `http://${OTHER_CANISTER}.localhost:${s.door.port}/api/senders/SN-0001` })
      assertFinal(result, s, 'token_audience')
      assert.equal(s.issuer.requests[0]?.audience, audienceFor(s.door.requests[0]?.body, 'SN-0001', OTHER_CANISTER))
    })

    test('a token under a key id the door does not hold', async (t) => {
      const s = await stage(t, { claims: RUN, key: false })
      assertFinal(await s.run(), s, 'token_unknown_kid')
    })

    test('a token under a key id the door does not hold, signed with the key the door holds under its own id', async (t) => {
      const s = await stage(t, { claims: RUN })
      s.issuer.script('unknown_kid')
      const result = await s.run()
      assert.notEqual(decodeToken(bearerOf(s.door.requests[0])).header.kid, s.issuer.kid)
      assertFinal(result, s, 'token_unknown_kid')
    })

    test("a token signed with another key than the one the door holds under its key id", async (t) => {
      const s = await stage(t, { claims: RUN })
      s.issuer.script({ key: await anotherKey() })
      assertFinal(await s.run(), s, 'token_signature')
    })

    test('a token that has expired: the action does not judge the clock, the door does', async (t) => {
      const s = await stage(t, { claims: RUN })
      // Issued 400 s ago, for 300 s.
      s.issuer.script({ claims: { iat: Math.floor(s.door.now() / 1000) - 400 } })
      assertFinal(await s.run(), s, 'token_expired')
    })
  })

  describe('a claim of more than 200 characters among the facts of the run', { concurrency: true }, () => {
    /** A character outside the basic plane: JavaScript writes it in two halves, and it counts as one. */
    const GLOBE = String.fromCodePoint(0x1f310)
    /**
     * The first characters of a text, each counted once.
     * @param {string} text
     * @param {number} count
     */
    const head = (text, count) => Array.from(text).slice(0, count).join('')
    /**
     * What the log writes behind a fact it cut: the number of characters of the whole claim.
     * @param {number} length
     */
    const cutNote = (length) => `... (cut: ${length} characters in all, and a trust rule names all of them)`

    // The owner's id one character past what is printed whole; the event exactly that long; the workflow file and the environment well
    // past it. The file is read whole out of its reference, however long the two are, and only then cut.
    const OWNER = `${'1234567890'.repeat(20)}1`
    const FILE = `.github/workflows/${'nightly-'.repeat(61)}build.yml`
    const EVENT = 'deployment_status_'.repeat(12).slice(0, 200)
    const ENVIRONMENT = `staging-${GLOBE.repeat(195)}`
    const LONG = Object.freeze({
      ...RUN,
      repository_owner_id: OWNER,
      workflow_ref: `sample-owner/sample-repository/${FILE}@refs/heads/main`,
      event_name: EVENT,
      environment: ENVIRONMENT,
    })
    /** The five lines of facts the log prints for that run. */
    const PRINTED = Object.freeze([
      `  repository owner id: ${OWNER.slice(0, 200)}${cutNote(201)}`,
      `  repository id: ${RUN.repository_id}`,
      `  workflow file: ${FILE.slice(0, 200)}${cutNote(515)}`,
      `  event: ${EVENT}`,
      `  environment: ${head(ENVIRONMENT, 200)}${cutNote(203)}`,
    ])

    /** @type {[string, (facts: Facts) => Partial<Facts>[], number, string, string, string][]} */
    const REFUSALS = [
      ['403 not_trusted', (facts) => [{ ...facts, event: 'push' }], 403, 'not_trusted', 'no_rule_matches', 'no trust rule of the sender matches this run'],
      [
        'a final 404 no_service',
        () => [],
        404,
        'no_service',
        'sender_has_no_rule',
        "the sender did not accept the identity token: the sender id is wrong, or the sender has no trust rule yet, or the host of the address is not the install's gateway, or the install does not hold the key GitHub signed with, or the body was changed on the way",
      ],
    ]
    for (const [name, rules, status, code, why, sentence] of REFUSALS) {
      test(`${name}: a fact of more than 200 characters is printed cut at 200, with the length of the whole, and never whole; one of 200 is printed whole`, async (t) => {
        assert.deepEqual(
          [OWNER, FILE, LONG.workflow_ref, EVENT, ENVIRONMENT].map((value) => Array.from(value).length),
          [201, 515, 562, 200, 203],
        )
        const s = await stage(t, { claims: LONG, rules })
        const result = await s.run()

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: String(status), attempts: '1', result: code, 'message-id': '' })
        assert.equal(result.outputEntries.length, 5, 'each output is written once')
        assert.deepEqual(result.errors, [`sender SN-0001: not posted (${code}): ${sentence}`])
        assert.deepEqual(
          s.door.requests.map((request) => [request.status, request.why]),
          [[status, why]],
        )
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)

        // The five facts, each on a line of its own, in order.
        const at = result.lines.findIndex((line) => line.startsWith('  repository owner id: '))
        assert.deepEqual(result.lines.slice(at, at + 5), PRINTED)
        // Of a long claim, no more than its first 200 characters stand anywhere in the log.
        for (const value of [OWNER, FILE, ENVIRONMENT]) {
          const more = head(value, 201)
          assert.ok(!result.stdout.includes(more) && !result.stderr.includes(more), 'no more than 200 characters of a claim are printed')
        }
        assertQuiet(result, s)
      })
    }
  })

  describe('a refusal of the mock door after the token proved the sender: final at once, and the mock took the token', { concurrency: true }, () => {
    const TWO_BUTTONS = JSON.stringify({
      blocks: [
        {
          type: 'actions',
          elements: [
            { type: 'button', text: { type: 'plain_text', text: 'Open the run' }, action_id: 'open' },
            { type: 'button', text: { type: 'plain_text', text: 'Open the log' }, action_id: 'open' },
          ],
        },
      ],
    })
    /** @type {[string, number, string, (s: Stage) => Record<string, unknown>][]} */
    const LATER = [
      ['a channel the sender has no place in', 404, 'channel_not_found', () => ({ channel: 'no-such-channel' })],
      ['a thread that is no message of the channel', 404, 'thread_not_found', () => ({ thread: 'MSG-999999' })],
      [
        'an archived channel',
        410,
        'channel_is_archived',
        (s) => {
          s.door.archive(s.channel)
          return {}
        },
      ],
      [
        'a text that the door blocks',
        400,
        'content_blocked',
        (s) => {
          s.door.blockContent('nightly')
          return {}
        },
      ],
      ['two buttons with one action id', 400, 'duplicate_action_id', () => ({ message: null, payload: TWO_BUTTONS })],
    ]
    for (const [name, status, word, prepare] of LATER) {
      test(`${name}: ${status} ${word}, final at once, and the token is used`, async (t) => {
        const s = await stage(t)
        const result = await s.run({ ...prepare(s), retries: 2, timeout: 60 })

        assert.deepEqual(result.outputs, { ok: 'false', status: String(status), attempts: '1', result: word, 'message-id': '' })
        theError(result, 'SN-0001', word)
        assert.equal(s.door.requests.length, 1, 'no repeat')
        assert.deepEqual([s.door.requests[0]?.status, s.door.requests[0]?.outcome], [status, word])
        assert.equal(s.issuer.requests.length, 1)
        assert.deepEqual([...s.sender.used.keys()], [decodeToken(s.issuer.tokens[0] ?? '').claims.jti])
        assert.equal(s.door.messages.length, 0)
        assert.ok(result.durationMs < AT_ONCE_MS, `the step ended after ${Math.round(result.durationMs)} ms`)
        assertQuiet(result, s)
      })
    }
  })

  describe('the address of a keyless sender is no secret of the step: a post may name it', { concurrency: true }, () => {
    /**
     * A step whose post holds a text in one place: its inputs, its variables, and the body it sends.
     * @typedef {(text: string) => { inputs: Record<string, unknown>, env?: Record<string, string>, sent: Record<string, unknown> }} Place
     */

    /** @type {Place} The text stands in the `message`. */
    const inTheMessage = (text) => ({
      inputs: { message: `this note came by way of ${text} today` },
      sent: { text: `this note came by way of ${text} today`, channel: 'CH-000012' },
    })
    /** @type {Place} The text is the value of a variable that `escape-env` lists and the `message` names. */
    const inAValue = (text) => ({
      inputs: { message: 'this note came by way of ${env:WAY_IN} today', 'escape-env': 'WAY_IN' },
      env: { WAY_IN: text },
      sent: { text: `this note came by way of ${text} today`, channel: 'CH-000012' },
    })
    /** @type {Place} The text stands in a text field of a `payload`. */
    const inAPayload = (text) => {
      const blocks = [{ type: 'section', text: { type: 'mrkdwn', text: `this note came by way of ${text} today` } }]
      return { inputs: { message: null, payload: JSON.stringify({ blocks }) }, sent: { blocks, channel: 'CH-000012' } }
    }
    /** @type {[string, Place][]} */
    const PLACES = [
      ['the message', inTheMessage],
      ['the value of a listed variable', inAValue],
      ['a text field of a payload', inAPayload],
    ]

    for (const [name, place] of PLACES) {
      test(`the sender's own address in ${name}: the token is asked for, the post is made with the address in its text, and the log shows the address in its mask line alone`, async (t) => {
        const s = await stage(t)
        // The address as the `sender` input holds it.
        const address = s.sender.keylessUrl
        const { inputs, env, sent } = place(address)
        const result = await s.run(inputs, { env })

        assert.equal(result.exitCode, 0)
        assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
        assert.deepEqual(result.errors, [])
        assert.deepEqual(result.warnings, [])

        // One token was asked for, and one post made: the door received the address in the text, and the token is for those bytes.
        assert.equal(s.issuer.requests.length, 1)
        assert.equal(s.door.requests.length, 1)
        const [request] = s.door.requests
        assert.deepEqual([request?.route, request?.why], ['keyless', 'posted'])
        const body = request?.body.toString('utf8')
        assert.ok(body.includes(address), 'the bytes the door received hold the address')
        assert.deepEqual(JSON.parse(body), sent)
        assert.equal(s.issuer.requests[0]?.audience, audienceFor(request?.body))
        assert.equal(decodeToken(bearerOf(request)).claims.aud, audienceFor(request?.body))
        assert.equal(s.door.messages.length, 1)
        assert.equal(s.door.messages[0]?.text, `this note came by way of ${address} today`)

        // The log: the address is masked like every address, before anything that is no mask, and no other line shows it.
        assert.deepEqual(
          result.lines.filter((line) => line.includes(address)),
          [`::add-mask::${address}`],
        )
        assert.ok(result.lines.slice(0, result.lines.indexOf(`::add-mask::${address}`)).every(isMask), 'nothing but masks is written before the mask of the address')
        assert.ok(!result.outputsText.includes(address), 'the outputs file does not hold the address')
        assertQuiet(result, s)
      })
    }

    for (const [name, place] of PLACES) {
      test(`the runner's request token beside that address in ${name}: invalid_input in the words for a secret in the body, and no request anywhere`, async (t) => {
        const s = await stage(t)
        const { inputs, env } = place(`${s.sender.keylessUrl} and ${s.issuer.requestToken}`)
        const result = await s.run(inputs, { env })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        assert.deepEqual(result.errors, [SECRET_IN_THE_BODY])
        // No token was asked for, and nothing was posted.
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        assertQuiet(result, s)
      })
    }

    test("the runner's request token in the value of a listed variable, where the cut of a long value would part it: invalid_input in the words for a secret in the body, and no request anywhere", async (t) => {
      const s = await stage(t)
      // A value is cut at 1 000 characters. In this one the token starts at the 981st and ends past the 1 000th: cut, the text would keep the token's first characters.
      const before = 'the long way round, '.repeat(49)
      assert.ok(before.length === 980 && before.length + s.issuer.requestToken.length > 1_000, 'the cut of the value falls inside the token')
      const { inputs, env } = inAValue(`${before}${s.issuer.requestToken}`)
      const result = await s.run(inputs, { env })

      assert.equal(result.exitCode, 1)
      assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
      assert.deepEqual(result.errors, [SECRET_IN_THE_BODY])
      // The value was looked at whole, before it was cut: no token was asked for, and nothing was posted.
      assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
      assertQuiet(result, s)
    })

    /**
     * What a sender's address with its credential still keeps out of a post.
     * @type {[string, (s: Stage) => string][]}
     */
    const KEPT_OUT = [
      ['its address', (s) => s.sender.url],
      ['its credential by itself', (s) => s.sender.credential],
    ]
    for (const [name, secret] of KEPT_OUT) {
      test(`a sender with its credential, and ${name} in the value of a listed variable: invalid_input in the words for a secret in the body, and no request anywhere`, async (t) => {
        const s = await stage(t)
        const { inputs, env } = inAValue(secret(s))
        const result = await s.run({ ...inputs, sender: s.sender.url }, { env })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        assert.deepEqual(result.errors, [SECRET_IN_THE_BODY])
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        assertMasked(result, [s.sender.url, s.sender.credential])
        assertNoSecret(result, [s.sender.url, s.sender.credential])
        assertQuiet(result, s, { requestToken: false })
      })
    }

    test('a sender with its credential, and the same address without the credential in the value of a listed variable: the post is made, with that address in its text', async (t) => {
      const s = await stage(t)
      // The address the `sender` input holds, up to the id: what follows the id is the credential.
      const bare = `${s.door.origin}${s.sender.keylessPath}`
      assert.equal(s.sender.url, `${bare}/${s.sender.credential}`)
      const { inputs, env, sent } = inAValue(bare)
      const result = await s.run({ ...inputs, sender: s.sender.url }, { env })

      assert.equal(result.exitCode, 0)
      assert.deepEqual(result.outputs, { ok: 'true', status: '200', attempts: '1', result: 'ok', 'message-id': 'MSG-000312' })
      assert.deepEqual(result.errors, [])
      assert.deepEqual(result.warnings, [])
      // The credential proves the sender: no token is asked for, and the one post holds the address without it.
      assert.equal(s.issuer.requests.length, 0)
      assert.equal(s.door.requests.length, 1)
      const [request] = s.door.requests
      assert.deepEqual([request?.route, request?.why, request?.headers['authorization']], ['sender', 'posted', undefined])
      assert.deepEqual(JSON.parse(request?.body.toString('utf8')), sent)
      assert.equal(s.door.messages.length, 1)
      assert.equal(s.door.messages[0]?.text, `this note came by way of ${bare} today`)
      assertMasked(result, [s.sender.url, s.sender.credential])
      assertNoSecret(result, [s.sender.url, s.sender.credential])
      assertQuiet(result, s, { requestToken: false })
    })
  })

  describe('inputs the keyless route refuses before it asks anyone', { concurrency: true }, () => {
    /**
     * The ways the request token could come into the body of a post, and the
     * whole of what the log says of each.
     * @type {[string, (token: string) => { inputs: Record<string, unknown>, env?: Record<string, string> }, string][]}
     */
    const IN_THE_BODY = [
      ['a message that holds the request token', (token) => ({ inputs: { message: `the token of this job is ${token}` } }), SECRET_IN_THE_BODY],
      [
        'a payload that holds the request token in a text',
        (token) => ({
          inputs: { message: null, payload: JSON.stringify({ blocks: [{ type: 'section', text: { type: 'mrkdwn', text: `the token of this job is ${token}` } }] }) },
        }),
        SECRET_IN_THE_BODY,
      ],
      [
        'a variable that holds the request token, listed in `escape-env` and named in the message',
        (token) => ({ inputs: { message: 'the token of this job is ${env:A_COPY_OF_IT}', 'escape-env': 'A_COPY_OF_IT' }, env: { A_COPY_OF_IT: token } }),
        SECRET_IN_THE_BODY,
      ],
      [
        "the request token's own variable, listed in `escape-env` and named in the message",
        () => ({ inputs: { message: 'the token of this job is ${env:ACTIONS_ID_TOKEN_REQUEST_TOKEN}', 'escape-env': 'ACTIONS_ID_TOKEN_REQUEST_TOKEN' } }),
        'sender SN-0001: not posted (invalid_input): `escape-env` names a variable that is never put into a message (INPUT_*, ACTIONS_* and GITHUB_TOKEN)',
      ],
      [
        "the request token's own variable, named in the message and listed nowhere",
        () => ({ inputs: { message: 'the token of this job is ${env:ACTIONS_ID_TOKEN_REQUEST_TOKEN}' } }),
        'sender SN-0001: not posted (invalid_input): a `${env:...}` placeholder names a variable that `escape-env` does not list',
      ],
    ]
    for (const [name, make, told] of IN_THE_BODY) {
      test(`${name}: invalid_input, and no request anywhere`, async (t) => {
        const s = await stage(t)
        const { inputs, env } = make(s.issuer.requestToken)
        const result = await s.run(inputs, { env })

        assert.equal(result.exitCode, 1)
        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        assert.deepEqual(result.errors, [told])
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        assertQuiet(result, s)
      })
    }

    /** @type {[string, Record<string, unknown>][]} */
    const REFUSED_INPUTS = [
      ['no channel', { channel: null }],
      ['a thread that is no id of a message', { thread: 'the-first-message' }],
      ['a message and a payload', { payload: '{"text":"said twice"}' }],
      ['a step of 14 s', { timeout: 14 }],
    ]
    for (const [name, inputs] of REFUSED_INPUTS) {
      test(`${name}: invalid_input, and no token is asked for`, async (t) => {
        const s = await stage(t)
        const result = await s.run(inputs)

        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        theError(result, 'SN-0001', 'invalid_input')
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        assertQuiet(result, s)
      })
    }

    /** @type {[string, (port: number) => string][]} */
    const NO_CANISTER = [
      ['an address by number', (port) => `http://127.0.0.1:${port}/api/senders/SN-0001`],
      ['the bare name localhost', (port) => `http://localhost:${port}/api/senders/SN-0001`],
      ['a first label that is a word', (port) => `http://gateway.localhost:${port}/api/senders/SN-0001`],
      ['a first label that is one letter off a canister id', (port) => `http://${CANISTER.slice(0, -1)}j.localhost:${port}/api/senders/SN-0001`],
    ]
    for (const [name, address] of NO_CANISTER) {
      test(`an address without a credential whose host does not start with a canister id (${name}): invalid_input, and no token is asked for`, async (t) => {
        const s = await stage(t)
        const result = await s.run({ sender: address(s.door.port) })

        assert.deepEqual(result.outputs, { ok: 'false', status: '', attempts: '0', result: 'invalid_input', 'message-id': '' })
        assert.equal(result.exitCode, 1)
        assert.equal(result.errors.length, 1)
        assert.ok(result.errors[0]?.includes('invalid_input'))
        assert.deepEqual([s.issuer.requests.length, s.door.requests.length], [0, 0])
        assertQuiet(result, s, { host: false })
      })
    }
  })
})
