// One request of the action over real sockets (src/transport.mjs): what
// leaves, what is read of the answer, when the transport gives up, whose
// certificate it takes and which way it goes.
//
// - Every server listens on a loopback address, on a port the system picks;
//   one test also tries to take port 80, to see that nothing goes there.
//   A server of this file never ends a connection by itself unless its test
//   says so: a connection that is gone was closed by the transport, and after
//   a call the test counts that none is left open.
// - No name is handed to a resolver. While the tests run, a lookup of a name
//   is written down and refused. A name that must lead somewhere is one under
//   .localhost, which the transport connects to loopback itself, or one that
//   only a proxy of the test knows.
// - A certificate is made in the test (helpers/tls.mjs). The transport takes
//   no certificate from its caller, so the cases in which one is trusted run
//   in a child process that is started with NODE_EXTRA_CA_CERTS.
// - Where a machine cannot give a test what it asks for (port 80, the address
//   ::1, a listener that leaves a connection attempt unanswered, a server of
//   TLS that stops at version 1.1 or takes one unusual cipher alone), the
//   test says so in a diagnostic line and checks what is left to check; a
//   test that is left with nothing to check is skipped, with that reason.
// - A handshake that fails is mostly the work of a server that writes its
//   answer to the ClientHello by hand: an alert, the ServerHello of an old
//   version, or bytes that are no TLS. Such a server leaves the connection
//   open too. A few are real servers of TLS that ask for what the transport
//   does not offer; a client of the test gets its handshake with each first.
// - Values that are generated follow from a seed that the test names: the
//   same values every run.

import assert from 'node:assert/strict'
import { X509Certificate, sign } from 'node:crypto'
import dns from 'node:dns'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { after, before, beforeEach, describe, test } from 'node:test'
import tls from 'node:tls'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'

import { run } from '../src/run.mjs'
import { ANSWER_MAX_BYTES, USER_AGENT, bypassed, httpRequest as transport, proxyFor, proxySecrets, targetOf } from '../src/transport.mjs'
import { inputEnv, runAction } from './helpers/action.mjs'
import { startDoor, unusedPort } from './helpers/door.mjs'
import { startProxy } from './helpers/proxy.mjs'
import { makeCertificate } from './helpers/tls.mjs'

/** @typedef {import('node:test').TestContext} T */
/** @typedef {import('../src/transport.mjs').Target} Target */
/** @typedef {import('../src/transport.mjs').HttpRequest} HttpRequest */
/** @typedef {import('../src/transport.mjs').HttpAnswer} HttpAnswer */
/** @typedef {import('../src/transport.mjs').HttpFailure} HttpFailure */

// ---------------------------------------------------------------------------
// Made-up values
// ---------------------------------------------------------------------------

/** A webhook's secret: 64 lower-case hex digits. */
const SECRET = `${'c0ffee'.repeat(10)}f00d`
const HOOK_PATH = `/api/hooks/WH-0007/${SECRET}`
const KEYLESS_PATH = '/api/senders/SN-0001'
// Not made up: the id of a well-known system canister stands in for a gateway's. Any canister id will do.
const CANISTER = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
/** The key of a post: a UUID. */
const KEY = ['3f2b8c1e', '9a47', '4d0b', '8e65', '0c7d1a9b', '4f23'].join('-')
/** What stands in for an identity token: three parts, long enough to be told apart. */
const TOKEN = `${'h'.repeat(40)}.${'c'.repeat(400)}.${'s'.repeat(340)}`
const BODY = Buffer.from('{"text":"the nightly build is green"}', 'utf8')
const OK_JSON = '{"ok":true,"id":"MSG-000312"}'
const JSON_TYPE = 'application/json; charset=utf-8'
const DAY = 24 * 60 * 60 * 1000

/** The headers a post of the action carries, with the key of this file. */
const HEADERS = Object.freeze({
  'content-type': 'application/json',
  accept: 'application/json',
  'user-agent': USER_AGENT,
  'idempotency-key': KEY,
})

/** A certificate for the names and the address a TLS server of this file is reached under. Nobody signed it. */
const CERT = makeCertificate({ names: ['localhost', 'gateway.localhost', `${CANISTER}.localhost`, 'chat.test'], ips: ['127.0.0.1'] })

// ---------------------------------------------------------------------------
// No name goes to a resolver
// ---------------------------------------------------------------------------

/** Every name a lookup was asked for since the test began. */
const lookups = /** @type {string[]} */ ([])
/** The names whose lookup gets no answer at all. */
const unanswered = /** @type {Set<string>} */ (new Set())
const dnsModule = /** @type {{ lookup: Function }} */ (/** @type {unknown} */ (dns))
const realLookup = dnsModule.lookup

/**
 * What stands in for `dns.lookup` while the tests run: an address is passed
 * on (a server that listens on 127.0.0.1 asks for it), a name is written down
 * and refused, or left without an answer when a test says so.
 * @param {string} hostname
 * @param {unknown} options
 * @param {unknown} callback
 */
function guardedLookup(hostname, options, callback) {
  if (net.isIP(hostname) !== 0) return Reflect.apply(realLookup, dns, [hostname, options, callback])
  lookups.push(hostname)
  if (unanswered.has(hostname)) return {}
  const done = /** @type {(error: Error) => void} */ (typeof options === 'function' ? options : callback)
  process.nextTick(done, Object.assign(new Error(`a test asked a resolver for ${hostname}`), { code: 'ENOTFOUND' }))
  return {}
}

/** The names asked for so far; the list starts over. */
function asked() {
  return lookups.splice(0)
}

// ---------------------------------------------------------------------------
// Servers of this file
// ---------------------------------------------------------------------------

/**
 * @typedef {object} Seen A request as a server of this file read it off the wire.
 * @property {string} line The request line.
 * @property {string} method
 * @property {string} path
 * @property {string} version
 * @property {[string, string][]} headers Every header line in order: its name in lower case, and its value.
 * @property {Buffer} body Every byte after the head.
 * @property {string | false} servername The name the client asked for in the TLS handshake.
 */

/**
 * @typedef {object} Server
 * @property {number} port
 * @property {number} connections How many connections it took.
 * @property {number} open How many of them are open now.
 * @property {Seen[]} requests
 * @property {Buffer[]} wire What arrived on each connection, after TLS when the server speaks it.
 * @property {() => Promise<void>} close
 */

/**
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/**
 * The bytes of an HTTP answer. Its length is stated unless the headers say
 * how the body is framed.
 * @param {number} status
 * @param {Record<string, string>} [headers]
 * @param {string | Uint8Array} [body]
 * @returns {Buffer}
 */
function answer(status, headers = {}, body = '') {
  const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body)
  const names = Object.keys(headers).map((name) => name.toLowerCase())
  const lines = [`HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? 'Status'}`, ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`)]
  if (!names.includes('content-length') && !names.includes('transfer-encoding')) lines.push(`content-length: ${bytes.length}`)
  return Buffer.concat([Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1'), bytes])
}

/**
 * Bytes that are not text, and differ from place to place.
 * @param {number} length
 * @returns {Buffer}
 */
function pattern(length) {
  const bytes = Buffer.alloc(length)
  for (let i = 0; i < length; i += 1) bytes[i] = (i * 7 + 3) % 251
  return bytes
}

/**
 * Read a request from what has arrived so far; null while it is not whole.
 * @param {Buffer} bytes
 * @param {net.Socket} socket
 * @returns {Seen | null}
 */
function readRequest(bytes, socket) {
  const end = bytes.indexOf('\r\n\r\n')
  if (end === -1) return null
  const lines = bytes.subarray(0, end).toString('latin1').split('\r\n')
  const first = /^([A-Z]+) (\S+) (HTTP\/1\.[01])$/.exec(lines[0] ?? '')
  /** @type {[string, string][]} */
  const headers = []
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':')
    headers.push(colon === -1 ? ['', line] : [line.slice(0, colon).toLowerCase(), line.slice(colon + 1).trim()])
  }
  const stated = headers.find(([name]) => name === 'content-length')
  const body = bytes.subarray(end + 4)
  if (stated !== undefined && body.length < Number(stated[1])) return null
  const servername = /** @type {{ servername?: string | false }} */ (socket).servername
  return {
    line: lines[0] ?? '',
    method: first?.[1] ?? '',
    path: first?.[2] ?? '',
    version: first?.[3] ?? '',
    headers,
    body: Buffer.from(body),
    servername: servername ?? false,
  }
}

/**
 * Every value a request carries under a header name.
 * @param {Seen | undefined} seen
 * @param {string} name In lower case.
 * @returns {string[]}
 */
function header(seen, name) {
  return (seen?.headers ?? []).filter(([n]) => n === name).map(([, value]) => value)
}

/**
 * A server on a loopback address. It reads each request itself, answers with
 * the bytes `respond` writes, and leaves the connection open.
 * @param {T} t The server is closed when the test ends.
 * @param {object} [options]
 * @param {string} [options.host] `127.0.0.1`.
 * @param {number} [options.port] A port the system picks.
 * @param {{ key: string, cert: string }} [options.tls] Speak TLS with this certificate.
 * @param {boolean} [options.mute] Only write down what arrives.
 * @param {(socket: net.Socket) => void} [options.greet] Called with each connection (after its handshake, when the server speaks TLS).
 * @param {(socket: net.Socket, seen: Seen) => void} [options.respond] Called when a whole request has arrived; a `200` in JSON when not given.
 * @returns {Promise<Server>}
 */
async function startServer(t, options = {}) {
  /** @type {Set<net.Socket>} */
  const sockets = new Set()
  const respond = options.respond ?? ((socket) => socket.write(answer(200, { 'content-type': JSON_TYPE }, OK_JSON)))
  const server = options.tls === undefined ? net.createServer() : tls.createServer({ key: options.tls.key, cert: options.tls.cert })
  /** @type {Server} */
  const state = {
    port: 0,
    connections: 0,
    open: 0,
    requests: [],
    wire: [],
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve())
        for (const socket of sockets) socket.destroy()
      }),
  }
  server.on('connection', (/** @type {net.Socket} */ socket) => {
    state.connections += 1
    state.open += 1
    sockets.add(socket)
    socket.on('error', () => {})
    socket.on('close', () => {
      state.open -= 1
      sockets.delete(socket)
    })
  })
  server.on(options.tls === undefined ? 'connection' : 'secureConnection', (/** @type {net.Socket} */ socket) => {
    const index = state.wire.push(Buffer.alloc(0)) - 1
    let whole = false
    socket.on('error', () => {})
    socket.on('data', (/** @type {Buffer} */ chunk) => {
      state.wire[index] = Buffer.concat([state.wire[index] ?? Buffer.alloc(0), chunk])
      if (options.mute === true || whole) return
      const seen = readRequest(state.wire[index] ?? chunk, socket)
      if (seen === null) return
      whole = true
      state.requests.push(seen)
      respond(socket, seen)
    })
    options.greet?.(socket)
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(options.port ?? 0, options.host ?? '127.0.0.1', () => {
      server.removeListener('error', reject)
      resolve(undefined)
    })
  })
  state.port = /** @type {net.AddressInfo} */ (server.address()).port
  t.after(() => state.close())
  return state
}

/**
 * A way for a server of this file to answer CONNECT: it joins the connection
 * to a port of this machine, as a proxy does.
 * @param {number} port
 * @param {string[]} [head] The answer to CONNECT, in the pieces it is written in.
 * @returns {(client: net.Socket) => void}
 */
function tunnelTo(port, head = ['HTTP/1.1 200 Connection Established\r\n\r\n']) {
  return (client) => {
    const upstream = net.connect({ host: '127.0.0.1', port })
    upstream.on('error', () => client.destroy())
    upstream.once('connect', () => {
      head.forEach((piece, i) => {
        setTimeout(() => {
          client.write(piece)
          if (i < head.length - 1) return
          client.pipe(upstream)
          upstream.pipe(client)
        }, 15 * i)
      })
    })
    upstream.once('close', () => client.destroy())
    client.once('close', () => upstream.destroy())
  }
}

/**
 * The mock proxy of the helpers, closed when the test ends.
 * @param {T} t
 * @param {Parameters<typeof startProxy>[0]} [options]
 */
async function openProxy(t, options) {
  const proxy = await startProxy(options)
  t.after(() => proxy.close())
  return proxy
}

/**
 * Wait until no connection of these servers is open; fail when one stays.
 * @param {...Server} servers
 */
async function closed(...servers) {
  const until = performance.now() + 2000
  while (servers.some((server) => server.open > 0)) {
    if (performance.now() > until) {
      assert.fail(`${servers.reduce((n, server) => n + server.open, 0)} connection(s) of the call are still open: the transport left a socket behind`)
    }
    await sleep(5)
  }
}

// ---------------------------------------------------------------------------
// Requests and what comes of them
// ---------------------------------------------------------------------------

/**
 * @param {string} url
 * @returns {Target}
 */
function to(url) {
  const target = targetOf(url)
  if (target === null) throw new Error('a test wrote an address the transport does not read')
  return target
}

/**
 * @param {Server} server
 * @param {string} [host]
 * @param {string} [pathname]
 * @returns {string}
 */
function urlOf(server, host = '127.0.0.1', pathname = HOOK_PATH) {
  return `http://${host}:${server.port}${pathname}`
}

/**
 * A post as the action makes it.
 * @param {string | Target} where
 * @param {Partial<HttpRequest>} [more]
 * @returns {HttpRequest}
 */
function post(where, more = {}) {
  return { method: 'POST', target: typeof where === 'string' ? to(where) : where, headers: { ...HEADERS }, body: BODY, deadlineMs: 5000, env: {}, ...more }
}

/**
 * One call of the transport. A call must end by its deadline: one that is
 * still open three seconds later fails its test here, so that no test waits
 * without end.
 * @param {HttpRequest} request
 * @returns {Promise<HttpAnswer | HttpFailure>}
 */
function httpRequest(request) {
  return new Promise((resolve, reject) => {
    const late = setTimeout(() => reject(new Error(`the call did not end: its deadline of ${request.deadlineMs} ms is long past`)), Math.max(0, request.deadlineMs) + 3000)
    transport(request).then(
      (result) => {
        clearTimeout(late)
        resolve(result)
      },
      (error) => {
        clearTimeout(late)
        reject(error)
      },
    )
  })
}

/**
 * @param {HttpRequest} request
 * @returns {Promise<{ result: HttpAnswer | HttpFailure, ms: number }>}
 */
async function timed(request) {
  const from = performance.now()
  const result = await httpRequest(request)
  return { result, ms: performance.now() - from }
}

/**
 * The answer a call ended with; the test fails when it ended otherwise.
 * @param {HttpAnswer | HttpFailure} result
 * @returns {{ status: number, retryAfter: string | undefined, body: Buffer, text: string, truncated: boolean }}
 */
function answerOf(result) {
  if (result.kind !== 'answer') assert.fail(`the call ended as ${JSON.stringify(result)}, not with an answer`)
  const body = Buffer.from(result.body)
  return { status: result.status, retryAfter: result.retryAfter, body, text: body.toString('utf8'), truncated: result.truncated }
}

/**
 * @param {HttpFailure['code']} code
 * @param {boolean} sent
 * @returns {HttpFailure}
 */
function failure(code, sent) {
  return { kind: 'failure', code, sent }
}

/**
 * A call that ran into its deadline ended about then.
 * @param {number} ms How long the call took.
 * @param {number} deadlineMs
 */
function about(ms, deadlineMs) {
  assert.ok(ms >= deadlineMs - 25, `the call ended after ${Math.round(ms)} ms, before its deadline of ${deadlineMs} ms`)
  assert.ok(ms < deadlineMs + 1500, `the call ended after ${Math.round(ms)} ms, long after its deadline of ${deadlineMs} ms`)
}

/**
 * The header lines of a request, sorted, for a comparison that does not
 * depend on their order.
 * @param {[string, string][]} headers
 * @returns {string[]}
 */
function sortedLines(headers) {
  return headers.map(([name, value]) => `${name}: ${value}`).sort()
}

/**
 * What `proxyFor` gives, with a proxy as its address.
 * @param {Target} target
 * @param {Record<string, string | undefined>} env
 * @returns {string | null}
 */
function proxyOf(target, env) {
  const proxy = proxyFor(target, env)
  return proxy instanceof URL ? proxy.href : proxy
}

// ---------------------------------------------------------------------------
// A listener that takes no connection
// ---------------------------------------------------------------------------

const DEAF_LISTENER = [
  "const { parentPort, workerData } = require('node:worker_threads')",
  "const net = require('node:net')",
  'const server = net.createServer()',
  "server.listen({ port: 0, host: '127.0.0.1', backlog: 1 }, () => {",
  '  parentPort.postMessage(server.address().port)',
  '  // The thread sleeps here: nothing is taken from the queue of the listener.',
  '  Atomics.wait(new Int32Array(workerData.gate), 0, 0, workerData.ms)',
  '  server.close()',
  '})',
  '',
].join('\n')

/**
 * One connection attempt of the test itself.
 * @param {number} port
 * @param {number} patienceMs
 * @param {net.Socket[]} kept The socket is put here, for the test to destroy.
 * @returns {Promise<string>} `connected`, `stalled`, or how it failed.
 */
function attempt(port, patienceMs, kept) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: '127.0.0.1', port })
    kept.push(socket)
    const timer = setTimeout(() => resolve('stalled'), patienceMs)
    /** @param {string} outcome */
    const done = (outcome) => {
      clearTimeout(timer)
      resolve(outcome)
    }
    socket.on('error', (/** @type {{ code?: string }} */ error) => done(error.code ?? 'error'))
    socket.once('connect', () => done('connected'))
    socket.once('close', () => done('closed'))
  })
}

/**
 * A listener whose thread sleeps, so that it takes no connection. Once its
 * queue is full, a system either leaves a new attempt unanswered or refuses
 * it; `stalls` says which this one does.
 * @param {T} t
 * @returns {Promise<{ port: number, stalls: boolean, why: string }>}
 */
async function startDeafListener(t) {
  const gate = new SharedArrayBuffer(4)
  const worker = new Worker(DEAF_LISTENER, { eval: true, workerData: { gate, ms: 9000 } })
  /** @type {net.Socket[]} */
  const fillers = []
  t.after(async () => {
    for (const socket of fillers) socket.destroy()
    Atomics.store(new Int32Array(gate), 0, 1)
    Atomics.notify(new Int32Array(gate), 0)
    await worker.terminate()
  })
  const port = /** @type {number} */ (
    await new Promise((resolve, reject) => {
      worker.once('message', resolve)
      worker.once('error', reject)
    })
  )
  for (let i = 0; i < 16; i += 1) {
    const outcome = await attempt(port, 500, fillers)
    if (outcome === 'stalled') return { port, stalls: true, why: '' }
    if (outcome !== 'connected') return { port, stalls: false, why: `an attempt ended as ${outcome}` }
  }
  return { port, stalls: false, why: 'every attempt was taken' }
}

// ---------------------------------------------------------------------------
// The transport in a process of its own
// ---------------------------------------------------------------------------

const TRANSPORT_URL = pathToFileURL(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'transport.mjs')).href

/** What the child runs: the calls of a job, one after the other, and then probes of its own. */
const CHILD_SOURCE = [
  "import dns from 'node:dns'",
  "import { readFileSync } from 'node:fs'",
  "import net from 'node:net'",
  "import tls from 'node:tls'",
  '',
  "const job = JSON.parse(readFileSync(process.argv[2], 'utf8'))",
  '// No name goes to a resolver: a lookup of a name is written down and refused.',
  'const lookups = []',
  'const realLookup = dns.lookup',
  'dns.lookup = (hostname, options, callback) => {',
  '  if (net.isIP(hostname) !== 0) return Reflect.apply(realLookup, dns, [hostname, options, callback])',
  '  lookups.push(hostname)',
  "  const done = typeof options === 'function' ? options : callback",
  "  process.nextTick(done, Object.assign(new Error('no lookup in a test'), { code: 'ENOTFOUND' }))",
  '  return {}',
  '}',
  'const { httpRequest } = await import(job.module)',
  'const results = []',
  'for (const call of job.calls) {',
  '  const from = performance.now()',
  "  const result = await httpRequest({ ...call, body: call.body === null ? null : Buffer.from(call.body, 'base64') })",
  '  const ms = performance.now() - from',
  "  results.push({ ms, result: result.kind === 'answer' ? { ...result, body: Buffer.from(result.body).toString('base64') } : result })",
  '}',
  '// What a client that states no check of its own says of a server.',
  'const probes = []',
  'for (const probe of job.probes) {',
  '  probes.push(',
  '    await new Promise((resolve) => {',
  "      const socket = tls.connect({ host: '127.0.0.1', port: probe.port, servername: probe.servername })",
  "      socket.once('error', (error) => resolve({ connected: false, authorized: false, code: String(error.code) }))",
  "      socket.once('secureConnect', () => {",
  "        resolve({ connected: true, authorized: socket.authorized, code: '' })",
  '        socket.destroy()',
  '      })',
  '    }),',
  '  )',
  '}',
  'process.stdout.write(JSON.stringify({ results, probes, lookups }))',
  '',
].join('\n')

/** @type {string | null} */
let childDirectory = null
let jobs = 0

/**
 * Make calls in a child process, which trusts the certificates it is given.
 * The child must end by itself.
 * @param {object} job
 * @param {HttpRequest[]} job.calls
 * @param {{ port: number, servername: string }[]} [job.probes] Plain TLS connections the child makes after the calls.
 * @param {string} [job.trust] Certificates in PEM, for NODE_EXTRA_CA_CERTS.
 * @param {Record<string, string>} [job.env] More variables of the child's own environment.
 * @returns {Promise<{ results: { ms: number, result: HttpAnswer | HttpFailure }[], probes: { connected: boolean, authorized: boolean, code: string }[], lookups: string[] }>}
 */
async function inChild(job) {
  childDirectory ??= await mkdtemp(path.join(os.tmpdir(), 'om-transport-'))
  const script = path.join(childDirectory, 'calls.mjs')
  jobs += 1
  const file = path.join(childDirectory, `job-${jobs}.json`)
  await writeFile(script, CHILD_SOURCE)
  await writeFile(
    file,
    JSON.stringify({
      module: TRANSPORT_URL,
      calls: job.calls.map((call) => ({ ...call, body: call.body === null ? null : Buffer.from(call.body).toString('base64') })),
      probes: job.probes ?? [],
    }),
  )
  const ran = await runAction({
    main: script,
    args: [file],
    defaults: false,
    outputs: false,
    env: job.env ?? {},
    timeoutMs: 15_000,
    ...(job.trust === undefined ? {} : { extraCaCerts: job.trust }),
  })
  assert.equal(ran.timedOut, false, 'the child did not end by itself: something of the transport kept it alive')
  assert.equal(ran.exitCode, 0, `the child failed: ${ran.stderr}`)
  const out = /** @type {{ results: { ms: number, result: any }[], probes: { connected: boolean, authorized: boolean, code: string }[], lookups: string[] }} */ (JSON.parse(ran.stdout))
  return {
    results: out.results.map(({ ms, result }) => ({ ms, result: result.kind === 'answer' ? { ...result, body: Buffer.from(result.body, 'base64') } : result })),
    probes: out.probes,
    lookups: out.lookups,
  }
}

/**
 * Run with NODE_TLS_REJECT_UNAUTHORIZED=0 in the environment of this process.
 * Node says once, on stderr, what the variable does; that line is kept out of
 * the output of the tests.
 * @template R
 * @param {() => Promise<R>} run
 * @returns {Promise<R>}
 */
async function underTheSwitch(run) {
  const was = process.env['NODE_TLS_REJECT_UNAUTHORIZED']
  const emitWarning = process.emitWarning
  process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0'
  process.emitWarning = /** @type {typeof process.emitWarning} */ (
    (/** @type {unknown} */ warning, /** @type {unknown[]} */ ...rest) => {
      if (!String(warning).includes('NODE_TLS_REJECT_UNAUTHORIZED')) Reflect.apply(emitWarning, process, [warning, ...rest])
    }
  )
  try {
    return await run()
  } finally {
    process.emitWarning = emitWarning
    if (was === undefined) delete process.env['NODE_TLS_REJECT_UNAUTHORIZED']
    else process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = was
  }
}

/**
 * A plain TLS connection of the test itself, with no check stated.
 * @param {number} port
 * @param {string} servername
 * @returns {Promise<{ connected: boolean, authorized: boolean, code: string }>}
 */
function probe(port, servername) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: '127.0.0.1', port, servername })
    socket.once('error', (/** @type {{ code?: string }} */ error) => resolve({ connected: false, authorized: false, code: String(error.code) }))
    socket.once('secureConnect', () => {
      resolve({ connected: true, authorized: socket.authorized, code: '' })
      socket.destroy()
    })
  })
}

/**
 * @param {Buffer} der
 * @returns {string} The certificate in PEM.
 */
function pemOf(der) {
  return `-----BEGIN CERTIFICATE-----\n${(der.toString('base64').match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE-----\n`
}

// ---------------------------------------------------------------------------
// A handshake that goes wrong
// ---------------------------------------------------------------------------

/** Alerts a server gives when it will not go on with a handshake, each with its number in the protocol. */
const ALERTS = /** @type {[number, string][]} */ ([
  [80, 'internal_error'],
  [40, 'handshake_failure'],
  [70, 'protocol_version'],
  [112, 'unrecognized_name'],
])

/**
 * A TLS alert as it is written before any key is agreed: one record of
 * type 21, in version 3.3, two bytes long (the level and the description).
 * @param {number} description
 * @param {number} [level] 2, fatal, when not given.
 * @returns {Buffer}
 */
function alertRecord(description, level = 2) {
  return Buffer.from([21, 3, 3, 0, 2, level, description])
}

/**
 * The ServerHello of a server that settles on one version of the protocol,
 * in a record of that version: the version, 32 bytes of the server's own, no
 * session id, one cipher suite and no compression.
 * @param {number} minor 0 for SSL 3.0, 1 for TLS 1.0, 2 for TLS 1.1, 3 for TLS 1.2.
 * @returns {Buffer}
 */
function serverHello(minor) {
  const body = Buffer.concat([Buffer.from([3, minor]), pattern(32), Buffer.from([0, 0x00, 0x2f, 0])])
  const message = Buffer.concat([Buffer.from([2, 0, 0, body.length]), body])
  return Buffer.concat([Buffer.from([22, 3, minor, 0, message.length]), message])
}

/**
 * The TLS records in what arrived on a connection.
 * @param {Buffer} wire
 * @returns {{ type: number, payload: Buffer }[]}
 */
function recordsOf(wire) {
  /** @type {{ type: number, payload: Buffer }[]} */
  const records = []
  let at = 0
  while (at + 5 <= wire.length) {
    const length = wire.readUInt16BE(at + 3)
    records.push({ type: wire[at] ?? 0, payload: wire.subarray(at + 5, at + 5 + length) })
    at += 5 + length
  }
  return records
}

/**
 * A server for a handshake that goes wrong: it takes a connection, waits for
 * its first bytes (the ClientHello) and then does what `then` says. It does
 * not end the connection unless `then` does.
 * @param {T} t
 * @param {(socket: net.Socket) => void} then
 * @returns {Promise<Server>}
 */
function startPeer(t, then) {
  return startServer(t, { mute: true, greet: (socket) => socket.once('data', () => then(socket)) })
}

/** What a server and a client state to speak no version of TLS above 1.1: the old versions, and the ciphers they need. */
const OLD_VERSIONS = Object.freeze({ minVersion: /** @type {tls.SecureVersion} */ ('TLSv1'), maxVersion: /** @type {tls.SecureVersion} */ ('TLSv1.1'), ciphers: 'DEFAULT@SECLEVEL=0' })

/**
 * A real server of TLS that asks of a client what the transport does not
 * offer, when this Node builds one. A client of the test that states the same
 * terms gets its handshake first, so the server is known to speak: `met` is
 * what that client and the server settled on, and `handshakes` counts the
 * handshakes the server completed.
 * @param {T} t
 * @param {{ minVersion?: tls.SecureVersion, maxVersion?: tls.SecureVersion, ciphers?: string, ALPNProtocols?: string[] }} terms
 * @returns {Promise<{ server: Server, handshakes: () => number, met: { version: string, protocol: string, cipher: string } } | { server: null, why: string }>}
 */
async function startExactingServer(t, terms) {
  /** @param {unknown} error */
  const codeOf = (error) => String(/** @type {{ code?: string }} */ (error).code)
  /** @type {tls.Server} */
  let server
  try {
    server = tls.createServer({ key: CERT.key, cert: CERT.cert, ...terms })
  } catch (error) {
    return { server: null, why: `no such server is made (${codeOf(error)})` }
  }
  /** @type {Set<net.Socket>} */
  const sockets = new Set()
  let handshakes = 0
  /** @type {Server} */
  const state = {
    port: 0,
    connections: 0,
    open: 0,
    requests: [],
    wire: [],
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve())
        for (const socket of sockets) socket.destroy()
      }),
  }
  server.on('connection', (/** @type {net.Socket} */ socket) => {
    state.connections += 1
    state.open += 1
    sockets.add(socket)
    socket.on('error', () => {})
    socket.on('close', () => {
      state.open -= 1
      sockets.delete(socket)
    })
  })
  server.on('tlsClientError', () => {})
  server.on('secureConnection', (/** @type {net.Socket} */ socket) => {
    handshakes += 1
    socket.on('error', () => {})
    socket.resume()
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject)
      resolve(undefined)
    })
  })
  state.port = /** @type {net.AddressInfo} */ (server.address()).port
  t.after(() => state.close())
  /** @type {{ version: string, protocol: string, cipher: string } | string} What the client of the test settled on, or why it got no handshake. */
  const met = await new Promise((resolve) => {
    /** @type {tls.TLSSocket} */
    let socket
    try {
      // This client takes the certificate of the test for an authority: what is tried here is the terms alone.
      socket = tls.connect({ host: '127.0.0.1', port: state.port, servername: 'localhost', ca: CERT.cert, ...terms })
    } catch (error) {
      resolve(`no client states these terms (${codeOf(error)})`)
      return
    }
    socket.once('error', (error) => resolve(`a client that states these terms gets no handshake (${codeOf(error)})`))
    socket.once('secureConnect', async () => {
      const settled = socket.authorized ? { version: socket.getProtocol() ?? '', protocol: socket.alpnProtocol || '', cipher: socket.getCipher().name } : 'the certificate of the test was not taken'
      // In TLS 1.3 the client has its handshake before the server has: the connection is kept until the server has counted it.
      const until = performance.now() + 2000
      while (handshakes === 0 && performance.now() < until) await sleep(5)
      socket.destroy()
      resolve(handshakes === 0 ? 'the server did not see the handshake of that client end' : settled)
    })
  })
  if (typeof met === 'string') return { server: null, why: met }
  return { server: state, handshakes: () => handshakes, met }
}

// ---------------------------------------------------------------------------
// A certificate that an authority signed
// ---------------------------------------------------------------------------

/** The names of two authorities of the tests, and the name of a certificate one of them signs: all three equally long. */
const AUTHORITY_NAMES = /** @type {const} */ (['authority no. 1 of a test', 'authority no. 2 of a test'])
const ISSUED_NAME = 'a door that it has signed'

/**
 * Where the content of one DER value starts, and where the value ends.
 * @param {Buffer} bytes
 * @param {number} at Where the value starts.
 * @returns {{ content: number, end: number }}
 */
function derAt(bytes, at) {
  const first = bytes[at + 1] ?? 0
  if (first < 0x80) return { content: at + 2, end: at + 2 + first }
  const count = first & 0x7f
  let length = 0
  for (let i = 0; i < count; i += 1) length = length * 256 + (bytes[at + 2 + i] ?? 0)
  return { content: at + 2 + count, end: at + 2 + count + length }
}

/**
 * One DER value: its tag, its length and its content.
 * @param {number} tag
 * @param {...Uint8Array} parts
 * @returns {Buffer}
 */
function derOf(tag, ...parts) {
  const content = Buffer.concat(parts)
  const n = content.length
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]
  return Buffer.concat([Buffer.from([tag, ...length]), content])
}

/**
 * An authority of the test's own: a key, and the certificate it signed for
 * itself.
 * @param {string} name
 * @returns {{ name: string, key: string, cert: string }}
 */
function makeAuthority(name) {
  const made = makeCertificate({ names: [], ips: [], commonName: name })
  return { name, key: made.key, cert: made.cert }
}

/**
 * A certificate that an authority issued: it names the authority as its
 * issuer and is signed with the authority's key. The helper of the tests
 * makes certificates that are signed with their own key, so one of those is
 * taken here: the name of its issuer is written over with the authority's
 * (the names are equally long, so no length in the certificate changes), and
 * what is signed is signed again. What comes of it is read back before it is
 * given: a certificate that the authority did not issue fails its test here.
 * @param {{ name: string, key: string, cert: string }} authority
 * @param {{ names: string[], ips: string[] }} options
 * @returns {{ key: string, cert: string }}
 */
function issuedBy(authority, options) {
  if (Buffer.byteLength(authority.name) !== Buffer.byteLength(ISSUED_NAME)) throw new Error('a test gave an authority a name that is not as long as the name of what it signs')
  const made = makeCertificate({ ...options, commonName: ISSUED_NAME })
  // A certificate is a sequence of three: what is signed, the algorithm, the signature.
  const whole = derAt(made.der, 0)
  const signed = derAt(made.der, whole.content)
  const algorithm = derAt(made.der, signed.end)
  const toBeSigned = Buffer.from(made.der.subarray(whole.content, signed.end))
  // The helper writes the one name twice: the issuer comes first, the subject second.
  const issuer = toBeSigned.indexOf(ISSUED_NAME)
  if (issuer === -1) throw new Error('the certificate of the helper does not hold its name where a test looks for it')
  toBeSigned.write(authority.name, issuer, 'utf8')
  const signature = sign('sha256', toBeSigned, authority.key)
  const cert = pemOf(derOf(0x30, toBeSigned, made.der.subarray(signed.end, algorithm.end), derOf(0x03, Buffer.from([0]), signature)))
  const read = new X509Certificate(cert)
  const issuedIt = new X509Certificate(authority.cert)
  if (read.subject === read.issuer || !read.checkIssued(issuedIt) || !read.verify(issuedIt.publicKey)) {
    throw new Error('the certificate a test made is not one that its authority issued: the helper writes a certificate otherwise than the test reads it')
  }
  return { key: made.key, cert }
}

// ---------------------------------------------------------------------------
// Values that are made up by a rule
// ---------------------------------------------------------------------------

/** Characters that are no ASCII, made from their numbers: a file of the tests holds ASCII alone. */
const E_ACUTE = String.fromCharCode(0xe9)
const KEY_SIGN = String.fromCodePoint(0x1f511)
/** What a reader of UTF-8 shows in place of a byte that is none. */
const NOT_TEXT = String.fromCharCode(0xfffd)
/** A blank that is no ASCII: a reader of addresses keeps it where it drops a blank or a tab. */
const NO_BREAK_SPACE = String.fromCharCode(0xa0)

/** The four variables a proxy, and its password, can stand in. */
const PROXY_VARIABLES = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY']

/**
 * Numbers in [0, 1) that follow from a seed alone: a run that fails is made
 * again with the same values.
 * @param {number} seed
 * @returns {() => number}
 */
function seeded(seed) {
  let state = seed >>> 0
  return () => {
    state = (state + 0x6d2b79f5) >>> 0
    let z = state
    z = Math.imul(z ^ (z >>> 15), z | 1)
    z ^= z + Math.imul(z ^ (z >>> 7), z | 61)
    return ((z ^ (z >>> 14)) >>> 0) / 4294967296
  }
}

/**
 * @template X
 * @param {() => number} random
 * @param {readonly X[]} items
 * @returns {X}
 */
function pick(random, items) {
  return /** @type {X} */ (items[Math.floor(random() * items.length)])
}

/**
 * A text of up to `most` pieces, one after the other.
 * @param {() => number} random
 * @param {readonly string[]} items
 * @param {number} most
 * @returns {string}
 */
function pieces(random, items, most) {
  let out = ''
  for (let n = Math.floor(random() * (most + 1)); n > 0; n -= 1) out += pick(random, items)
  return out
}

/**
 * The bytes a user name or a password of a proxy is sent as, worked out here
 * and not by the transport: a percent sign with two hex digits behind it is
 * the byte they write, and every other character is itself, in UTF-8.
 * @param {string} text As an address holds it.
 * @returns {Buffer}
 */
function sentBytes(text) {
  /** @type {number[]} */
  const bytes = []
  const characters = [...text]
  for (let i = 0; i < characters.length; i += 1) {
    const digits = `${characters[i + 1] ?? ''}${characters[i + 2] ?? ''}`
    if (characters[i] === '%' && /^[0-9A-Fa-f]{2}$/.test(digits)) {
      bytes.push(Number.parseInt(digits, 16))
      i += 2
    } else {
      bytes.push(...Buffer.from(characters[i] ?? '', 'utf8'))
    }
  }
  return Buffer.from(bytes)
}

/**
 * Bytes written as texts (in UTF-8) and as single bytes, one after the other.
 * @param {(string | number)[]} parts
 * @returns {Buffer}
 */
function bytesOf(parts) {
  return Buffer.concat(parts.map((part) => (typeof part === 'string' ? Buffer.from(part, 'utf8') : Buffer.from([part]))))
}

/**
 * The texts of a list in one fixed order: two lists that hold the same texts,
 * each as often, read the same.
 * @param {readonly string[]} texts
 * @returns {string[]}
 */
function inOrder(texts) {
  return [...texts].sort()
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

describe('the transport', () => {
  before(async () => {
    dnsModule.lookup = guardedLookup
    // Node must ask the lookup put in place here, or a made-up name of a later test would go to a resolver: then no test runs.
    const outcome = await new Promise((resolve) => {
      const socket = net.connect({ host: 'guard.localhost', port: 9 })
      socket.once('error', (/** @type {{ code?: string }} */ error) => resolve(error.code ?? 'error'))
      socket.once('connect', () => {
        socket.destroy()
        resolve('connected')
      })
    })
    assert.deepEqual([outcome, lookups.splice(0)], ['ENOTFOUND', ['guard.localhost']], 'Node did not ask the lookup that this file put in place')
  })
  after(async () => {
    dnsModule.lookup = realLookup
    if (childDirectory !== null) await rm(childDirectory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  })
  beforeEach(() => {
    lookups.length = 0
    unanswered.clear()
  })

  // -------------------------------------------------------------------------
  describe('what the module states', () => {
    test('an answer is read up to 4 096 bytes', () => {
      assert.equal(ANSWER_MAX_BYTES, 4096)
    })

    test('every request goes out under one fixed name, which is printable and holds no blank', () => {
      assert.equal(typeof USER_AGENT, 'string')
      assert.match(USER_AGENT, /^[!-~]+$/)
    })
  })

  // -------------------------------------------------------------------------
  describe('targetOf: an address read into a target', () => {
    /** @type {[string, Target][]} */
    const read = [
      [`https://chat.example.test${HOOK_PATH}`, { protocol: 'https:', hostname: 'chat.example.test', port: 443, hostHeader: 'chat.example.test', path: HOOK_PATH, local: false }],
      [
        `https://chat.example.test:8443${KEYLESS_PATH}`,
        { protocol: 'https:', hostname: 'chat.example.test', port: 8443, hostHeader: 'chat.example.test:8443', path: KEYLESS_PATH, local: false },
      ],
      [`http://localhost:8000${HOOK_PATH}`, { protocol: 'http:', hostname: 'localhost', port: 8000, hostHeader: 'localhost:8000', path: HOOK_PATH, local: true }],
      [
        `http://${CANISTER}.localhost:8000${KEYLESS_PATH}`,
        { protocol: 'http:', hostname: `${CANISTER}.localhost`, port: 8000, hostHeader: `${CANISTER}.localhost:8000`, path: KEYLESS_PATH, local: true },
      ],
      ['http://127.0.0.1/x', { protocol: 'http:', hostname: '127.0.0.1', port: 80, hostHeader: '127.0.0.1', path: '/x', local: true }],
      ['https://127.0.0.1:8443/x', { protocol: 'https:', hostname: '127.0.0.1', port: 8443, hostHeader: '127.0.0.1:8443', path: '/x', local: true }],
      ['http://[::1]:8080/x', { protocol: 'http:', hostname: '::1', port: 8080, hostHeader: '[::1]:8080', path: '/x', local: true }],
      ['https://[::1]/x', { protocol: 'https:', hostname: '::1', port: 443, hostHeader: '[::1]', path: '/x', local: true }],
      ['https://[2001:db8::7]:8443/x', { protocol: 'https:', hostname: '2001:db8::7', port: 8443, hostHeader: '[2001:db8::7]:8443', path: '/x', local: false }],
    ]
    for (const [url, target] of read) {
      test(`${url.replace(SECRET, '<secret>')}`, () => {
        assert.deepEqual(targetOf(url), target)
      })
    }

    test('a query stays in the path as it is written, and a fragment is left out', () => {
      const query = '?api-version=2.0&audience=open-messaging%3Aryjl3%3ASN-0001%3A0a1b'
      assert.equal(targetOf(`https://runner.example.test/token/7${query}`)?.path, `/token/7${query}`)
      assert.equal(targetOf(`https://runner.example.test/token/7${query}#part`)?.path, `/token/7${query}`)
      assert.equal(targetOf('https://chat.example.test/x#part')?.path, '/x')
    })

    test('an address with no path has the path /', () => {
      assert.equal(targetOf('https://chat.example.test')?.path, '/')
      assert.equal(targetOf('http://localhost:8000')?.path, '/')
    })

    test('the scheme and the host are read in lower case, the path as it is written', () => {
      assert.deepEqual(targetOf('HTTPS://Chat.Example.TEST:8443/Api/Hooks'), {
        protocol: 'https:',
        hostname: 'chat.example.test',
        port: 8443,
        hostHeader: 'chat.example.test:8443',
        path: '/Api/Hooks',
        local: false,
      })
    })

    test('the port of the scheme is the port when none is written, and is not named in the Host header', () => {
      assert.deepEqual([targetOf('https://chat.example.test/x')?.port, targetOf('http://localhost/x')?.port], [443, 80])
      assert.deepEqual([targetOf('https://chat.example.test:443/x')?.port, targetOf('https://chat.example.test:443/x')?.hostHeader], [443, 'chat.example.test'])
      assert.deepEqual([targetOf('http://localhost:80/x')?.port, targetOf('http://localhost:80/x')?.hostHeader], [80, 'localhost'])
      assert.deepEqual([targetOf('https://chat.example.test:80/x')?.port, targetOf('https://chat.example.test:80/x')?.hostHeader], [80, 'chat.example.test:80'])
      assert.deepEqual([targetOf('http://localhost:443/x')?.port, targetOf('http://localhost:443/x')?.hostHeader], [443, 'localhost:443'])
    })

    test('this machine is localhost, a name under .localhost, 127.0.0.1 and ::1, however the address spells them', () => {
      for (const url of [
        'http://localhost/x',
        'http://LOCALHOST:8000/x',
        'http://gateway.localhost/x',
        'http://Gateway.LocalHost:8000/x',
        'http://a.b.c.localhost/x',
        'https://localhost/x',
        'http://127.0.0.1:8000/x',
        'http://127.1:8000/x',
        'http://[::1]:8000/x',
        'http://[0:0:0:0:0:0:0:1]:8000/x',
      ]) {
        assert.equal(targetOf(url)?.local, true, url)
      }
      assert.equal(targetOf('http://127.1:8000/x')?.hostname, '127.0.0.1')
      assert.equal(targetOf('http://[0:0:0:0:0:0:0:1]:8000/x')?.hostname, '::1')
      assert.equal(targetOf('http://[0:0:0:0:0:0:0:1]:8000/x')?.hostHeader, '[::1]:8000')
    })

    test('any other host is not this machine', () => {
      for (const url of [
        'https://chat.example.test/x',
        'https://localhost.example.test/x',
        'https://notlocalhost/x',
        'https://my-localhost/x',
        'https://localhost.test/x',
        'https://10.0.0.7/x',
        'https://[2001:db8::7]/x',
      ]) {
        assert.equal(targetOf(url)?.local, false, url)
      }
    })

    test('what is no http(s) address of a host is null', () => {
      for (const text of [
        '',
        ' ',
        'chat.example.test',
        'chat.example.test/api/hooks',
        '//chat.example.test/x',
        '/api/hooks/WH-0007',
        'not an address',
        'ftp://chat.example.test/x',
        'ws://chat.example.test/x',
        'wss://chat.example.test/x',
        'file:///etc/hosts',
        'mailto:someone@example.test',
        'data:text/plain,posted',
        'https://',
        'http://',
        'https://exa mple.test/x',
        'https://chat.example.test:99999/x',
      ]) {
        assert.equal(targetOf(text), null, JSON.stringify(text))
      }
    })

    test('an address with a user name or a password in it is null', () => {
      for (const text of [
        'https://someone@chat.example.test/x',
        'https://someone:hunter2@chat.example.test/x',
        'https://:hunter2@chat.example.test/x',
        'http://someone:hunter2@localhost:8000/x',
      ]) {
        assert.equal(targetOf(text), null, text)
      }
    })
  })

  // -------------------------------------------------------------------------
  describe('bypassed: what no_proxy takes out of the hands of a proxy', () => {
    const named = to('https://chat.example.test/x')
    const other = to('https://chat.example.test:8443/x')
    const plain = to('http://chat.example.test/x')

    test('with no list, or an empty one, nothing is taken out', () => {
      assert.equal(bypassed(named, {}), false)
      assert.equal(bypassed(named, { no_proxy: '' }), false)
      assert.equal(bypassed(named, { NO_PROXY: '' }), false)
      assert.equal(bypassed(named, { no_proxy: ' , ,' }), false)
      // An empty item lists no host: also not one whose name is written with a dot at its end.
      const dotted = to('https://chat.example.test./x')
      assert.equal(dotted.hostname, 'chat.example.test.')
      assert.equal(bypassed(dotted, { no_proxy: ' , ,' }), false)
      assert.equal(bypassed(dotted, { no_proxy: 'another.example.test,' }), false)
      assert.equal(bypassed(dotted, { NO_PROXY: ',another.example.test' }), false)
    })

    test('this machine is always taken out, list or no list', () => {
      for (const url of ['http://localhost:8000/x', `http://${CANISTER}.localhost:8000/x`, 'http://127.0.0.1:8000/x', 'http://[::1]:8000/x', 'https://localhost/x']) {
        assert.equal(bypassed(to(url), {}), true, url)
        assert.equal(bypassed(to(url), { no_proxy: 'another.example.test' }), true, url)
      }
    })

    test('a host that is listed, in any letter case', () => {
      assert.equal(bypassed(named, { no_proxy: 'chat.example.test' }), true)
      assert.equal(bypassed(named, { no_proxy: 'CHAT.Example.Test' }), true)
      assert.equal(bypassed(named, { no_proxy: 'another.example.test' }), false)
    })

    test('a host under a listed domain, with or without a dot before the domain', () => {
      assert.equal(bypassed(named, { no_proxy: 'example.test' }), true)
      assert.equal(bypassed(named, { no_proxy: '.example.test' }), true)
      assert.equal(bypassed(named, { no_proxy: 'test' }), true)
      assert.equal(bypassed(to('https://a.b.chat.example.test/x'), { no_proxy: 'chat.example.test' }), true)
    })

    test('a domain listed with a dot before it does not list itself', () => {
      assert.equal(bypassed(to('https://example.test/x'), { no_proxy: '.example.test' }), false)
      assert.equal(bypassed(to('https://example.test/x'), { no_proxy: 'example.test' }), true)
    })

    test('a host that merely ends, or begins, with a listed name is not under it', () => {
      assert.equal(bypassed(named, { no_proxy: 'ample.test' }), false)
      assert.equal(bypassed(named, { no_proxy: 'at.example.test' }), false)
      assert.equal(bypassed(to('https://badexample.test/x'), { no_proxy: 'example.test' }), false)
      assert.equal(bypassed(to('https://example.test.elsewhere.test/x'), { no_proxy: 'example.test' }), false)
      assert.equal(bypassed(to('https://chat.example.test.elsewhere.test/x'), { no_proxy: 'chat.example.test' }), false)
    })

    test('the star takes every host out', () => {
      assert.equal(bypassed(named, { no_proxy: '*' }), true)
      assert.equal(bypassed(named, { no_proxy: 'another.example.test, *' }), true)
      assert.equal(bypassed(to('https://10.0.0.7/x'), { no_proxy: '*' }), true)
    })

    test('a list is read item by item, blanks and empty items aside', () => {
      assert.equal(bypassed(named, { no_proxy: 'another.example.test, chat.example.test ,third.example.test:8080' }), true)
      assert.equal(bypassed(named, { no_proxy: ' ,, chat.example.test,' }), true)
      assert.equal(bypassed(named, { no_proxy: 'another.example.test,third.example.test' }), false)
    })

    test('an item with a port lists the host at that port only', () => {
      assert.equal(bypassed(other, { no_proxy: 'chat.example.test:8443' }), true)
      assert.equal(bypassed(other, { no_proxy: 'chat.example.test:9443' }), false)
      assert.equal(bypassed(named, { no_proxy: 'chat.example.test:8443' }), false)
      assert.equal(bypassed(other, { no_proxy: 'example.test:8443' }), true)
      assert.equal(bypassed(other, { no_proxy: '.example.test:8443' }), true)
    })

    test('the port of the scheme counts as written: 443 for https, 80 for http', () => {
      assert.equal(bypassed(named, { no_proxy: 'chat.example.test:443' }), true)
      assert.equal(bypassed(named, { no_proxy: 'chat.example.test:80' }), false)
      assert.equal(bypassed(plain, { no_proxy: 'chat.example.test:80' }), true)
      assert.equal(bypassed(plain, { no_proxy: 'chat.example.test:443' }), false)
    })

    test('an item without a port lists the host at every port', () => {
      assert.equal(bypassed(other, { no_proxy: 'chat.example.test' }), true)
      assert.equal(bypassed(plain, { no_proxy: 'chat.example.test' }), true)
    })

    test('an address is listed as it is written', () => {
      assert.equal(bypassed(to('https://10.0.0.7/x'), { no_proxy: '10.0.0.7' }), true)
      assert.equal(bypassed(to('https://10.0.0.7/x'), { no_proxy: '10.0.0.8' }), false)
      assert.equal(bypassed(to('https://10.0.0.7:8443/x'), { no_proxy: '10.0.0.7:8443' }), true)
    })

    test('an IPv6 address is listed as an address holds it: in brackets, with or without the port', () => {
      const six = to('https://[2001:db8::7]:8443/x')
      assert.equal(bypassed(six, { no_proxy: '[2001:db8::8]' }), false)
      assert.equal(bypassed(six, { no_proxy: '[2001:db8::7]:9443' }), false)
      assert.equal(bypassed(six, { no_proxy: '[2001:db8::7]' }), true, 'the address in brackets is not read as this host')
      assert.equal(bypassed(six, { no_proxy: '[2001:DB8::7]:8443' }), true, 'the address in brackets with its port is not read as this host')
    })

    describe('an IPv6 host in the list', () => {
      const short = to('https://[2001:db8::7]:8443/x')
      const whole = to('https://[2001:db8:85a3:8d3:1319:8a2e:370:7348]:8443/x')
      const local = to('https://[fe80::1]/x')
      const lowest = to('http://[::2]/x')

      /** @type {[string, Target, string, boolean][]} */
      const inBrackets = [
        ['a short address', short, '[2001:db8::7]', true],
        ['a short address in capitals', short, '[2001:DB8::7]', true],
        ['a short address with the port', short, '[2001:db8::7]:8443', true],
        ['a short address in capitals with the port', short, '[2001:DB8::7]:8443', true],
        ['a short address with another port', short, '[2001:db8::7]:443', false],
        ['another short address', short, '[2001:db8::8]', false],
        ['an address of eight groups', whole, '[2001:db8:85a3:8d3:1319:8a2e:370:7348]', true],
        ['an address of eight groups in capitals', whole, '[2001:DB8:85A3:8D3:1319:8A2E:370:7348]', true],
        ['an address of eight groups with the port', whole, '[2001:db8:85a3:8d3:1319:8a2e:370:7348]:8443', true],
        ['an address of eight groups in capitals with the port', whole, '[2001:DB8:85A3:8D3:1319:8A2E:370:7348]:8443', true],
        ['an address of eight groups with another port', whole, '[2001:db8:85a3:8d3:1319:8a2e:370:7348]:9443', false],
        ['another address of eight groups', whole, '[2001:db8:85a3:8d3:1319:8a2e:370:7349]', false],
        ['an address at the port of https, which the request does not write', local, '[fe80::1]:443', true],
        ['the same in capitals', local, '[FE80::1]:443', true],
        ['an address at the port of http, for a request over https', local, '[fe80::1]:80', false],
        ['an address at the port of http, which the request does not write', lowest, '[::2]:80', true],
        ['an address at the port of https, for a request over http', lowest, '[::2]:443', false],
        ['an address that begins with two colons', lowest, '[::2]', true],
      ]
      for (const [what, target, item, listed] of inBrackets) {
        test(`${what}, in brackets (${item}): ${listed ? 'the host is taken out' : 'the host is not taken out'}`, () => {
          assert.equal(bypassed(target, { no_proxy: item }), listed)
          assert.equal(bypassed(target, { NO_PROXY: item }), listed)
          assert.equal(bypassed(target, { no_proxy: `another.example.test, ${item} ,third.example.test:8080` }), listed)
        })
      }

      test('an address written without its brackets lists no host, with or without a port', () => {
        /** @type {[Target, string, string][]} The host, the item without brackets, and the same item with them. */
        const bare = [
          [short, '2001:db8::7', '[2001:db8::7]'],
          [short, '2001:DB8::7', '[2001:DB8::7]'],
          [short, '2001:db8::7:8443', '[2001:db8::7]:8443'],
          [whole, '2001:db8:85a3:8d3:1319:8a2e:370:7348', '[2001:db8:85a3:8d3:1319:8a2e:370:7348]'],
          [whole, '2001:DB8:85A3:8D3:1319:8A2E:370:7348', '[2001:DB8:85A3:8D3:1319:8A2E:370:7348]'],
          [whole, '2001:db8:85a3:8d3:1319:8a2e:370:7348:8443', '[2001:db8:85a3:8d3:1319:8a2e:370:7348]:8443'],
          [local, 'fe80::1', '[fe80::1]'],
          [local, 'fe80::1:443', '[fe80::1]:443'],
          [lowest, '::2', '[::2]'],
          [lowest, '::2:80', '[::2]:80'],
        ]
        for (const [target, item, bracketed] of bare) {
          assert.equal(bypassed(target, { no_proxy: item }), false, `no_proxy ${item}`)
          assert.equal(bypassed(target, { NO_PROXY: item }), false, `NO_PROXY ${item}`)
          assert.equal(bypassed(target, { no_proxy: `another.example.test, ${item}` }), false, `no_proxy ${item}, in a list`)
          // The brackets are all that is missing: with them the same item lists the host.
          assert.equal(bypassed(target, { no_proxy: bracketed }), true, `no_proxy ${bracketed}`)
        }
      })

      test('one bracket alone, or a piece of the address, lists no host', () => {
        for (const item of ['[2001:db8::7', '2001:db8::7]', '[2001:db8::7:8443', '2001:db8::7]:8443', '::7]', '7]', ':7]:8443', 'db8::7]', '[2001:db8', '[2001:db8::]', '[]', '[', ']']) {
          assert.equal(bypassed(short, { no_proxy: item }), false, item)
        }
      })

      test('the host is compared as an address holds it, in lower case and at its shortest, however the address of the request wrote it', () => {
        const written = to('https://[2001:DB8:0:0:0:0:0:7]:8443/x')
        assert.equal(written.hostname, '2001:db8::7')
        assert.equal(bypassed(written, { no_proxy: '[2001:db8::7]' }), true)
        assert.equal(bypassed(written, { no_proxy: '[2001:DB8::7]:8443' }), true)
        assert.equal(bypassed(written, { no_proxy: '2001:db8::7' }), false)
        assert.equal(bypassed(written, { no_proxy: '[2001:db8::7]:9443' }), false)
      })

      test('an item is compared as it is written: one that writes the address at length, or with zeros before a group, lists no host', () => {
        for (const item of ['[2001:db8:0:0:0:0:0:7]', '[2001:DB8:0:0:0:0:0:7]:8443', '[2001:0db8::0007]', '[2001:0db8:0000:0000:0000:0000:0000:0007]:8443']) {
          assert.equal(bypassed(short, { no_proxy: item }), false, item)
          assert.equal(bypassed(short, { NO_PROXY: item }), false, item)
        }
        // The same address as an address holds it lists the host.
        assert.equal(bypassed(short, { no_proxy: '[2001:db8::7]' }), true)
      })

      test('the star takes an IPv6 host out, and an empty list takes none', () => {
        for (const target of [short, whole, local, lowest]) {
          assert.equal(bypassed(target, { no_proxy: '*' }), true)
          assert.equal(bypassed(target, {}), false)
          assert.equal(bypassed(target, { no_proxy: ' , ' }), false)
        }
      })

      test('::1 is this machine, whatever the list holds', () => {
        for (const list of ['', 'another.example.test', '[::2]', '::1', '[::1]:9']) {
          assert.equal(bypassed(to('https://[::1]:8443/x'), { no_proxy: list }), true, list)
          assert.equal(bypassed(to('http://[0:0:0:0:0:0:0:1]:8080/x'), { NO_PROXY: list }), true, list)
        }
      })
    })

    test('NO_PROXY is read when no_proxy is not set or is empty, and not when it is set', () => {
      assert.equal(bypassed(named, { NO_PROXY: 'chat.example.test' }), true)
      assert.equal(bypassed(named, { no_proxy: '', NO_PROXY: 'chat.example.test' }), true)
      assert.equal(bypassed(named, { no_proxy: 'another.example.test', NO_PROXY: 'chat.example.test' }), false)
      assert.equal(bypassed(named, { no_proxy: 'chat.example.test', NO_PROXY: 'another.example.test' }), true)
    })
  })

  // -------------------------------------------------------------------------
  describe('proxyFor: the proxy a request goes through', () => {
    const secure = to(`https://chat.example.test${HOOK_PATH}`)
    const plain = to('http://chat.example.test:8080/x')
    const A = 'http://proxy-a.example.test:3128'
    const B = 'http://proxy-b.example.test:3128'

    test('with no variable set, none', () => {
      assert.equal(proxyFor(secure, {}), null)
      assert.equal(proxyFor(plain, {}), null)
      assert.equal(proxyFor(secure, { https_proxy: '', HTTPS_PROXY: '' }), null)
    })

    test('the blanks around the value of a variable are no part of it, and a value of blanks alone is no value', () => {
      assert.equal(proxyOf(secure, { https_proxy: `  ${A} \t` }), `${A}/`)
      // A blank that an address does not drop by itself is dropped as well.
      assert.equal(proxyOf(secure, { https_proxy: `${NO_BREAK_SPACE}${A}${NO_BREAK_SPACE}` }), `${A}/`)
      assert.equal(proxyOf(secure, { HTTPS_PROXY: `${NO_BREAK_SPACE}${B} ` }), `${B}/`)
      assert.equal(proxyFor(secure, { https_proxy: ' \t ', HTTPS_PROXY: '  ' }), null)
      assert.equal(proxyOf(secure, { https_proxy: ' \t ', HTTPS_PROXY: B }), `${B}/`)
    })

    test('an https address: https_proxy, or HTTPS_PROXY when that is not set or is empty', () => {
      assert.equal(proxyOf(secure, { https_proxy: A }), `${A}/`)
      assert.equal(proxyOf(secure, { HTTPS_PROXY: B }), `${B}/`)
      assert.equal(proxyOf(secure, { https_proxy: '', HTTPS_PROXY: B }), `${B}/`)
      assert.equal(proxyOf(secure, { https_proxy: A, HTTPS_PROXY: B }), `${A}/`)
    })

    test('an https address is not sent through the proxy of http addresses', () => {
      assert.equal(proxyFor(secure, { http_proxy: A, HTTP_PROXY: B }), null)
      assert.equal(proxyOf(secure, { http_proxy: A, https_proxy: B }), `${B}/`)
    })

    test('an http address that is not this machine: http_proxy, or HTTP_PROXY when that is not set or is empty', () => {
      assert.equal(proxyOf(plain, { http_proxy: A }), `${A}/`)
      assert.equal(proxyOf(plain, { HTTP_PROXY: B }), `${B}/`)
      assert.equal(proxyOf(plain, { http_proxy: '', HTTP_PROXY: B }), `${B}/`)
      assert.equal(proxyOf(plain, { http_proxy: A, HTTP_PROXY: B }), `${A}/`)
    })

    test('an http address is not sent through the proxy of https addresses', () => {
      assert.equal(proxyFor(plain, { https_proxy: A, HTTPS_PROXY: B }), null)
      assert.equal(proxyOf(plain, { https_proxy: A, http_proxy: B }), `${B}/`)
    })

    test('this machine has no proxy, whatever is set', () => {
      const env = { https_proxy: A, HTTPS_PROXY: A, http_proxy: A, HTTP_PROXY: A }
      for (const url of [
        'http://localhost:8000/x',
        `http://${CANISTER}.localhost:8000${KEYLESS_PATH}`,
        'http://127.0.0.1:8000/x',
        'http://[::1]:8000/x',
        'https://localhost:8443/x',
        'https://127.0.0.1:8443/x',
      ]) {
        assert.equal(proxyFor(to(url), env), null, url)
      }
    })

    test('a host that no_proxy lists has no proxy', () => {
      assert.equal(proxyFor(secure, { https_proxy: A, no_proxy: 'chat.example.test' }), null)
      assert.equal(proxyFor(secure, { https_proxy: A, NO_PROXY: '.example.test' }), null)
      assert.equal(proxyFor(secure, { https_proxy: A, no_proxy: '*' }), null)
      assert.equal(proxyOf(secure, { https_proxy: A, no_proxy: 'another.example.test' }), `${A}/`)
    })

    test('an IPv6 host that no_proxy lists in brackets has no proxy; listed without them, it keeps the proxy that is set', () => {
      const six = to('https://[2001:db8::7]:8443/x')
      assert.equal(proxyFor(six, { https_proxy: A, no_proxy: '[2001:db8::7]' }), null)
      assert.equal(proxyFor(six, { HTTPS_PROXY: A, NO_PROXY: '[2001:DB8::7]:8443' }), null)
      assert.equal(proxyFor(six, { https_proxy: A, no_proxy: 'another.example.test, [2001:db8::7]:8443' }), null)
      assert.equal(proxyOf(six, { https_proxy: A, no_proxy: '2001:db8::7' }), `${A}/`)
      assert.equal(proxyOf(six, { https_proxy: A, no_proxy: '2001:db8::7:8443' }), `${A}/`)
      assert.equal(proxyOf(six, { https_proxy: A, no_proxy: '[2001:db8::7]:9443' }), `${A}/`)
      assert.equal(proxyOf(six, { HTTPS_PROXY: B, NO_PROXY: '2001:DB8::7' }), `${B}/`)
    })

    test('the proxy is given with its scheme, its host, its port and its credentials as they are written', () => {
      const proxy = proxyFor(secure, { https_proxy: 'http://ci%40build:p%40ss%3Aword@proxy.example.test:3128' })
      assert.ok(proxy instanceof URL)
      assert.deepEqual([proxy.protocol, proxy.hostname, proxy.port, proxy.username, proxy.password], ['http:', 'proxy.example.test', '3128', 'ci%40build', 'p%40ss%3Aword'])
      const overTls = proxyFor(secure, { https_proxy: 'https://proxy.example.test:3129' })
      assert.ok(overTls instanceof URL)
      assert.deepEqual([overTls.protocol, overTls.hostname, overTls.port], ['https:', 'proxy.example.test', '3129'])
    })

    test('an address and a port with no scheme are read as an http proxy', () => {
      assert.equal(proxyOf(secure, { https_proxy: '10.0.0.9:3128' }), 'http://10.0.0.9:3128/')
      assert.equal(proxyOf(plain, { http_proxy: '127.0.0.1:3128' }), 'http://127.0.0.1:3128/')
      const withCredentials = proxyFor(secure, { https_proxy: 'ci_bot:hunter2@10.0.0.9:3128' })
      assert.ok(withCredentials instanceof URL)
      assert.deepEqual([withCredentials.href, withCredentials.username, withCredentials.password], ['http://ci_bot:hunter2@10.0.0.9:3128/', 'ci_bot', 'hunter2'])
    })

    test('a proxy in a scheme that is neither http nor https is unusable: it is not read as no proxy', () => {
      for (const value of ['socks5://127.0.0.1:1080', 'socks5h://proxy.example.test:1080', 'socks4://10.0.0.9:1080', 'ftp://proxy.example.test:21']) {
        assert.equal(proxyFor(secure, { https_proxy: value }), 'unusable', value)
        assert.equal(proxyFor(plain, { http_proxy: value }), 'unusable', value)
      }
    })

    test('a name and a port with no scheme are read as an http proxy too: the request is not left to go direct', () => {
      for (const value of ['proxy.example.test:3128', 'localhost:3128', 'proxy:3128', 'proxy.example.test']) {
        assert.equal(proxyOf(secure, { https_proxy: value }), `http://${value}/`, value)
        assert.equal(proxyOf(plain, { HTTP_PROXY: value }), `http://${value}/`, value)
      }
    })

    test('a value that reads as no address at all is unusable too: a variable that is set is never read as no proxy', () => {
      for (const value of ['not an address', 'http://', 'http://:3128', '://proxy.example.test:3128']) {
        assert.equal(proxyFor(secure, { https_proxy: value }), 'unusable', value)
        assert.equal(proxyFor(plain, { HTTP_PROXY: value }), 'unusable', value)
      }
    })
  })

  // -------------------------------------------------------------------------
  describe("proxySecrets: a proxy's password, as it is written and as it is sent", () => {
    test('a percent-encoded password is given in both forms', () => {
      const secrets = proxySecrets({ https_proxy: 'http://ci:p%40ss%3Aword@proxy.example.test:3128' })
      assert.ok(secrets.includes('p%40ss%3Aword'), 'the password as it is written is missing')
      assert.ok(secrets.includes('p@ss:word'), 'the password as it is sent is missing')
    })

    test('each of the four variables is read', () => {
      for (const name of ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY']) {
        const secrets = proxySecrets({ [name]: 'http://ci:s3cret%2Fword@proxy.example.test:3128' })
        assert.ok(secrets.includes('s3cret%2Fword') && secrets.includes('s3cret/word'), name)
      }
      const all = proxySecrets({
        https_proxy: 'http://ci:first-word@proxy.example.test:3128',
        HTTPS_PROXY: 'http://ci:second-word@proxy.example.test:3128',
        http_proxy: 'http://ci:third-word@proxy.example.test:3128',
        HTTP_PROXY: 'http://ci:fourth-word@proxy.example.test:3128',
      })
      for (const word of ['first-word', 'second-word', 'third-word', 'fourth-word']) assert.ok(all.includes(word), word)
    })

    test('a password with nothing to decode is given', () => {
      assert.ok(proxySecrets({ https_proxy: 'http://ci:hunter2hunter2@proxy.example.test:3128' }).includes('hunter2hunter2'))
    })

    test('a password written with a character an address does not hold as such is given as it is written', () => {
      assert.ok(proxySecrets({ https_proxy: 'http://ci:p@ss^word@proxy.example.test:3128' }).includes('p@ss^word'))
    })

    test('a password whose percent sign starts no escape is given as it is written', () => {
      assert.ok(proxySecrets({ https_proxy: 'http://ci:100%sure@proxy.example.test:3128' }).includes('100%sure'))
      assert.ok(proxySecrets({ HTTP_PROXY: 'http://ci:half%2@proxy.example.test:3128' }).includes('half%2'))
    })

    test('the password of a proxy written with no scheme is given: it is sent like any other', () => {
      const env = { https_proxy: 'ci_bot:hunter2hunter2@10.0.0.9:3128' }
      const proxy = proxyFor(to('https://chat.example.test/x'), env)
      assert.ok(proxy instanceof URL && proxy.password === 'hunter2hunter2', 'the test relies on this value being read as a proxy with a password')
      assert.ok(proxySecrets(env).includes('hunter2hunter2'))
    })

    test('whatever password proxyFor reads, proxySecrets gives: as the address holds it and decoded', () => {
      const target = to('https://chat.example.test/x')
      for (const value of [
        'http://ci:plain-word@proxy.example.test:3128',
        'http://ci:p%40ss@proxy.example.test:3128',
        'https://ci:p%3Ass%2Fword@proxy.example.test:3129',
        'http://:only-a-password@proxy.example.test:3128',
        '10.0.0.9:3128',
        'ci:word-of-ten@10.0.0.9:3128',
        '9lives:another-word@10.0.0.9:3128',
      ]) {
        const proxy = proxyFor(target, { https_proxy: value })
        assert.ok(proxy instanceof URL, value)
        const secrets = proxySecrets({ https_proxy: value })
        if (proxy.password === '') {
          assert.deepEqual(secrets, [], value)
          continue
        }
        assert.ok(secrets.includes(proxy.password), value)
        assert.ok(secrets.includes(decodeURIComponent(proxy.password)), value)
      }
    })

    test('a password written partly percent-encoded is given as it is written too', () => {
      // The escape is kept and the caret is not an escape: the text of the variable holds this, and no other, form.
      const written = 'p%40ss^word'
      const secrets = proxySecrets({ https_proxy: `http://ci:${written}@proxy.example.test:3128` })
      assert.ok(secrets.includes('p@ss^word'), 'the password as it is sent is missing')
      assert.ok(secrets.includes(written), 'the password as it is written is missing')
    })

    test('a password is given as it is written where tabs or line breaks stand in the address', () => {
      // An address drops every tab and line break wherever it stands; the variable still holds them.
      const target = to('https://chat.example.test/x')
      for (const [value, written] of [
        ['http://\t/ci:p@ss%3Aw^rd@proxy.example.test:3128', 'p@ss%3Aw^rd'],
        ['http:///\n/ci:p@ss%3Aw^rd@proxy.example.test:3128', 'p@ss%3Aw^rd'],
        ['/\t/ci:p@ss%3Aw^rd@proxy.example.test:3128', 'p@ss%3Aw^rd'],
        ['http://ci:p@ss%3A\r\nw^rd@proxy.example.test:3128', 'p@ss%3A\r\nw^rd'],
      ]) {
        const proxy = proxyFor(target, { https_proxy: value })
        assert.ok(proxy instanceof URL && proxy.hostname === 'proxy.example.test' && proxy.password === 'p%40ss%3Aw%5Erd', `the test relies on ${JSON.stringify(value)} being read as a proxy with this password`)
        assert.deepEqual(proxySecrets({ https_proxy: value }), [written, 'p%40ss%3Aw%5Erd', 'p@ss:w^rd'], JSON.stringify(value))
      }
    })

    test('a password is given as it is written where the scheme has no slashes and a later part holds ://', () => {
      // An address reads a scheme at the start of the value alone, and needs no slash behind http.
      const target = to('https://chat.example.test/x')
      for (const value of ['http:ci:p@ss%3Aw^rd@proxy.example.test://x:yzw', 'http:/ci:p@ss%3Aw^rd@proxy.example.test://x']) {
        const proxy = proxyFor(target, { https_proxy: value })
        assert.ok(proxy instanceof URL && proxy.hostname === 'proxy.example.test' && proxy.password === 'p%40ss%3Aw%5Erd', `the test relies on ${value} being read as a proxy with this password`)
        assert.deepEqual(proxySecrets({ https_proxy: value }), ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd'], value)
      }
    })

    test('where there is no password there is nothing to hide', () => {
      assert.deepEqual(proxySecrets({}), [])
      assert.deepEqual(proxySecrets({ https_proxy: '', HTTP_PROXY: '' }), [])
      assert.deepEqual(proxySecrets({ https_proxy: 'http://proxy.example.test:3128' }), [])
      assert.deepEqual(proxySecrets({ https_proxy: 'http://ci@proxy.example.test:3128' }), [])
      assert.deepEqual(proxySecrets({ http_proxy: '10.0.0.9:3128' }), [])
    })

    test('a value that is no address is passed over, and nothing throws', () => {
      assert.deepEqual(proxySecrets({ https_proxy: 'not an address', HTTPS_PROXY: 'http://', http_proxy: '::', HTTP_PROXY: '%' }), [])
    })

    test('other variables are not read', () => {
      assert.deepEqual(proxySecrets({ INPUT_WEBHOOK: `https://someone:hunter2hunter2@chat.example.test${HOOK_PATH}`, no_proxy: 'http://ci:hunter2hunter2@proxy.example.test' }), [])
    })

    describe('the forms of one password: as the variable writes it, as the address holds it, as it is sent, each once', () => {
      /** @type {[string, string, string[]][]} What the password is written with, the value of the variable, and the whole list. */
      const written = [
        ['a raw @ and a raw ^', 'http://ci:p@ss^word@proxy.example.test:3128', ['p@ss^word', 'p%40ss%5Eword']],
        ['a raw @, a raw ^ and an escape: three forms, no two the same', 'http://ci:p@ss%3Aw^rd@proxy.example.test:3128', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['a raw @, in the user name too', 'http://c@i:p@ss-word@proxy.example.test:3128', ['p@ss-word', 'p%40ss-word']],
        ['a raw @ and a raw ^, with no scheme before the address', 'ci:p@ss^word@10.0.0.9:3128', ['p@ss^word', 'p%40ss%5Eword']],
        ['a raw ^ alone', 'http://ci:^@proxy.example.test:3128', ['^', '%5E']],
        ['an escaped ^, in either letter case', 'http://ci:x%5Ey%5ez@proxy.example.test:3128', ['x%5Ey%5ez', 'x^y^z']],
        ['colons', 'http://ci:pa:ss:word@proxy.example.test:3128', ['pa:ss:word', 'pa%3Ass%3Aword']],
        ['a tab inside', 'http://ci:pa\tss-word@proxy.example.test:3128', ['pa\tss-word', 'pass-word']],
        ['a line break inside', 'http://ci:pa\r\nss-word@proxy.example.test:3128', ['pa\r\nss-word', 'pass-word']],
        ['a blank inside', 'http://ci:pa ss word@proxy.example.test:3128', ['pa ss word', 'pa%20ss%20word']],
        ['a percent sign before a letter that is no hex digit', 'http://ci:100%sure@proxy.example.test:3128', ['100%sure']],
        ['a percent sign at the very end', 'http://ci:sure100%@proxy.example.test:3128', ['sure100%']],
        ['a percent sign before one hex digit', 'http://ci:half%2@proxy.example.test:3128', ['half%2']],
        ['a percent sign before two letters that are no hex digits', 'http://ci:a%zzb@proxy.example.test:3128', ['a%zzb']],
        ['a percent sign alone', 'http://ci:%@proxy.example.test:3128', ['%']],
        ['two percent signs and an escape', 'http://ci:%%41%@proxy.example.test:3128', ['%%41%', '%A%']],
        ['an escaped percent sign: it is read once, not twice', 'http://ci:p%2540ss@proxy.example.test:3128', ['p%2540ss', 'p%40ss']],
        ['an escape of a letter that is no ASCII', 'http://ci:caf%C3%A9@proxy.example.test:3128', ['caf%C3%A9', `caf${E_ACUTE}`]],
        ['a letter that is no ASCII, as it is', `http://ci:caf${E_ACUTE}@proxy.example.test:3128`, [`caf${E_ACUTE}`, 'caf%C3%A9']],
        ['a sign of four bytes, as it is', `http://ci:${KEY_SIGN}@proxy.example.test:3128`, [KEY_SIGN, '%F0%9F%94%91']],
        // A log is read as UTF-8: bytes that are none show there as the mark of what cannot be read.
        ['escapes of bytes that are no text by themselves', 'http://ci:%ffword%fe@proxy.example.test:3128', ['%ffword%fe', `${NOT_TEXT}word${NOT_TEXT}`]],
        ['blanks around the value of the variable', '  http://ci:hunter2hunter2@proxy.example.test:3128 \t', ['hunter2hunter2']],
        // The proxy is read from the value without the blanks around it, of whatever kind: its password is read from the same text.
        ['blanks around the value that an address does not drop by itself', `${NO_BREAK_SPACE}http://ci:hunter2hunter2@proxy.example.test:3128${NO_BREAK_SPACE}${NO_BREAK_SPACE}`, ['hunter2hunter2']],
        ['an @ and a colon after the host, in a path', 'http://ci:hunter2hunter2@proxy.example.test:3128/a:b@c', ['hunter2hunter2']],
        // The part of the host ends where an address ends it: at a slash, and at a backslash, a question mark or a hash as well.
        ['an @ and a colon after the host, behind a backslash', 'http://ci:p@ss%3Aw^rd@proxy.example.test:3128\\a:b@c', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['an @ and a colon after the host, behind a question mark', 'http://ci:p@ss%3Aw^rd@proxy.example.test:3128?a:b@c', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['an @ and a colon after the host, behind a hash', 'http://ci:p@ss%3Aw^rd@proxy.example.test:3128#a:b@c', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        // An address reads its host behind every slash and backslash that follows the scheme, or that begins a value with no scheme, and the
        // password is read from the text of the variable in the same place: the list holds it as it is written too, and holds no empty text.
        ['three slashes after the scheme', 'http:///ci:hunter2hunter2@proxy.example.test:3128', ['hunter2hunter2']],
        ['two slashes and no scheme before the address', '//ci:hunter2hunter2@proxy.example.test:3128', ['hunter2hunter2']],
        ['three slashes after the scheme, and a raw @, a raw ^ and an escape', 'http:///ci:p@ss%3Aw^rd@proxy.example.test:3128', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['a backslash after the two slashes of the scheme, and a raw @, a raw ^ and an escape', 'http://\\ci:p@ss%3Aw^rd@proxy.example.test:3128', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['backslashes and slashes, five in all, behind the two slashes of the scheme, and a raw @, a raw ^ and an escape', 'https://\\/\\/\\ci:p@ss%3Aw^rd@proxy.example.test:3129', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['two slashes and no scheme before the address, and a raw @, a raw ^ and an escape', '//ci:p@ss%3Aw^rd@proxy.example.test:3128', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        ['a backslash and two slashes and no scheme before the address, and a raw @, a raw ^ and an escape', '\\//ci:p@ss%3Aw^rd@proxy.example.test:3128', ['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']],
        // The text of the variable shows a host part behind its first `://`, and here an address has none there: nothing of that part is taken for a password.
        ['a scheme with no slashes behind it, and a colon with two slashes further on', 'http:ci:hunter2hunter2@proxy.example.test://x:yzw', ['hunter2hunter2']],
        ['a scheme with no slashes behind it, and a question mark, an @ and a colon behind two slashes further on', 'http:ci:p@ss-word@proxy.example.test://?u:q@z', ['p@ss-word', 'p%40ss-word']],
      ]
      for (const [what, value, forms] of written) {
        test(`a password written with ${what}`, () => {
          for (const name of PROXY_VARIABLES) {
            const secrets = proxySecrets({ [name]: value })
            assert.deepEqual(inOrder(secrets), inOrder(forms), name)
            assert.equal(secrets.includes(''), false, name)
          }
        })
      }

      test('every form is what it is said to be: the address holds the second, and the bytes that are sent spell the third', () => {
        const target = to('https://chat.example.test/x')
        for (const [what, value, forms] of written) {
          const proxy = proxyFor(target, { https_proxy: value })
          assert.ok(proxy instanceof URL, what)
          assert.ok(forms.includes(proxy.password), `${what}: the list of the test does not hold the password as the address holds it`)
          assert.ok(forms.includes(sentBytes(proxy.password).toString('utf8')), `${what}: the list of the test does not hold the password as it is sent`)
        }
      })

      test('a password that stands in several variables is given once, however each variable writes it', () => {
        const value = 'http://ci:p@ss%3Aw^rd@proxy.example.test:3128'
        const all = proxySecrets({ https_proxy: value, HTTPS_PROXY: value, http_proxy: value, HTTP_PROXY: value })
        assert.deepEqual(inOrder(all), inOrder(['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']))
        const twoWritings = proxySecrets({ https_proxy: 'http://ci:p@ss-word-1@proxy.example.test:3128', HTTP_PROXY: 'http://ci:p%40ss-word-1@proxy.example.test:3128' })
        assert.deepEqual(inOrder(twoWritings), inOrder(['p@ss-word-1', 'p%40ss-word-1']))
      })

      test('four variables with four passwords: every form of each, and nothing else', () => {
        const all = proxySecrets({
          https_proxy: 'http://ci:first@word@proxy.example.test:3128',
          HTTPS_PROXY: 'http://ci:second%5Eword@proxy.example.test:3128',
          http_proxy: 'http://ci:third%word@proxy.example.test:3128',
          HTTP_PROXY: 'ci:fourth\tword@10.0.0.9:3128',
        })
        assert.deepEqual(inOrder(all), inOrder(['first@word', 'first%40word', 'second%5Eword', 'second^word', 'third%word', 'fourth\tword', 'fourthword']))
      })

      test('the password of a proxy that is not gone through, in a scheme that is neither http nor https, is given like any other', () => {
        const target = to('https://chat.example.test/x')
        for (const scheme of ['socks5', 'socks5h', 'ftp']) {
          const value = `${scheme}://ci:p@ss%3Aw^rd@proxy.example.test:1080`
          // The request fails before anything is sent; the variable holds a password all the same.
          assert.equal(proxyFor(target, { https_proxy: value }), 'unusable', scheme)
          for (const name of PROXY_VARIABLES) {
            assert.deepEqual(inOrder(proxySecrets({ [name]: value })), inOrder(['p@ss%3Aw^rd', 'p%40ss%3Aw%5Erd', 'p@ss:w^rd']), `${scheme}, in ${name}`)
          }
        }
      })
    })

    describe('generated values: a seed makes them, the same every run', () => {
      const target = to('https://chat.example.test/x')
      /**
       * The address that the value of a proxy variable reads as, when it reads
       * as one: a value reads the same in whichever variable it stands.
       * @param {string | undefined} value
       * @returns {URL | null}
       */
      const addressOf = (value) => {
        const proxy = proxyFor(target, { https_proxy: value })
        return proxy instanceof URL ? proxy : null
      }

      test('400 passwords of raw and escaped signs (seed 4711): the list is the three forms, each once, and nothing else', () => {
        const seed = 4711
        const random = seeded(seed)
        const signs = ['@', '^', '%', '%4', '%40', '%5E', '%5e', '%25', '%zz', '%C3%A9', ':', '\t', '\n', ' ', E_ACUTE, KEY_SIGN, 'a', 'B', '7', '-', '_', '.', '~', '!', '$', '&', "'", '(', ')', '*', '+', ',', ';', '=', '[', ']', '|', '"', '<', '>', '`', '{', '}']
        let withPassword = 0
        let threeForms = 0
        for (let n = 0; n < 400; n += 1) {
          const password = pieces(random, signs, 8)
          const scheme = pick(random, ['http://', 'https://', 'HTTP://', ''])
          const user = pick(random, ['ci', 'ci_bot', 'c%40i', 'runner.7', ''])
          const host = pick(random, ['proxy.example.test:3128', '10.0.0.9:3128', '[2001:db8::9]:3128', 'proxy.example.test', 'localhost:8080'])
          const value = `${scheme}${user}:${password}@${host}${pick(random, ['', '/', '/a:b@c'])}`
          const name = pick(random, PROXY_VARIABLES)
          const where = `seed ${seed}, value ${n}, in ${name}: ${JSON.stringify(value)}`
          const address = addressOf(value)
          assert.ok(address !== null, `${where} reads as no address: the generator of the test is wrong`)
          // What the address holds decides whether there is a password; the variable writes it as the generator did.
          const forms = address.password === '' ? [] : [...new Set([password, address.password, sentBytes(address.password).toString('utf8')])]
          if (forms.length > 0) withPassword += 1
          if (forms.length === 3) threeForms += 1
          assert.deepEqual(inOrder(proxySecrets({ [name]: value })), inOrder(forms), where)
        }
        // The generator did its work: most values hold a password, and many of them one whose three forms differ.
        assert.ok(withPassword >= 300 && threeForms >= 100, `${withPassword} values held a password, ${threeForms} of them in three forms`)
      })

      test('300 passwords behind runs of up to twelve slashes and backslashes (seed 2718): the list is the three forms, each once, and nothing else', () => {
        const seed = 2718
        const random = seeded(seed)
        // Signs that an address holds in a password, raw and escaped; none of them ends the part of the host.
        const signs = ['@', '^', '%', '%3A', '%40', '%5e', '%zz', ':', ' ', '\t', E_ACUTE, 'a', 'B', '7', '-', '.', '~', '!', '*', '+', ';', '=', '|', '"', '<', '>', '{', '}']
        let threeForms = 0
        let longRuns = 0
        let noScheme = 0
        for (let n = 0; n < 300; n += 1) {
          const password = pieces(random, signs, 8)
          const scheme = pick(random, ['http://', 'https://', 'HTTP://', ''])
          // An address reads its host behind any number of these, whether a scheme stands before them or not.
          const run = pieces(random, ['/', '\\'], 12)
          const user = pick(random, ['ci', 'ci_bot', ''])
          const host = pick(random, ['proxy.example.test:3128', '10.0.0.9:3128', '[2001:db8::9]:3128', 'proxy.example.test'])
          const value = `${scheme}${run}${user}:${password}@${host}${pick(random, ['', '/', '\\a:b@c'])}`
          const name = pick(random, PROXY_VARIABLES)
          const where = `seed ${seed}, value ${n}, in ${name}: ${JSON.stringify(value)}`
          const address = addressOf(value)
          assert.ok(address !== null, `${where} reads as no address: the generator of the test is wrong`)
          // What the address holds decides whether there is a password; the variable writes it as the generator did.
          const forms = address.password === '' ? [] : [...new Set([password, address.password, sentBytes(address.password).toString('utf8')])]
          if (forms.length === 3) {
            threeForms += 1
            if (run.length >= 6) longRuns += 1
            if (scheme === '' && run !== '') noScheme += 1
          }
          assert.deepEqual(inOrder(proxySecrets({ [name]: value })), inOrder(forms), where)
        }
        // The generator did its work: many passwords in three forms, a good many of them behind six or more of these signs, and some in a value with no scheme.
        assert.ok(threeForms >= 100 && longRuns >= 50 && noScheme >= 20, `${threeForms} passwords in three forms, ${longRuns} of them behind six or more signs, ${noScheme} in a value with no scheme`)
      })

      test('600 environments of any text (seed 1729): nothing throws, the list holds no empty text and no text twice, and the password of every value that reads as a proxy is in it', () => {
        const seed = 1729
        const random = seeded(seed)
        const stuff = [
          ...['http://', 'https://', 'socks5://', '://', ':', '@', '/', '\\', '?', '#', '%', '%4', '%zz', '%ff', '%C3', '%00', '[', ']', '[::1]'],
          ...['proxy.example.test', '10.0.0.9', ':3128', ':99999', 'ci', 'hunter2hunter2', ' ', '\t', '\n', '\r', '.', '-', 'a', 'Z', '0'],
          ...[String.fromCharCode(0), E_ACUTE, KEY_SIGN, NOT_TEXT, String.fromCharCode(0xd800), String.fromCharCode(0xfeff)],
        ]
        let withPassword = 0
        for (let n = 0; n < 600; n += 1) {
          /** @type {Record<string, string>} */
          const env = {}
          for (const name of PROXY_VARIABLES) {
            if (random() < 0.2) continue
            // Half of the values are any pieces in any order; the other half has the pieces where an address has its parts.
            env[name] =
              random() < 0.5
                ? pieces(random, stuff, 12)
                : `${pick(random, ['http://', 'https://', 'socks5://', ''])}${pieces(random, stuff, 2)}:${pieces(random, stuff, 4)}@${pick(random, ['proxy.example.test:3128', '10.0.0.9', '[::1]:3128'])}${pieces(random, stuff, 2)}`
          }
          const where = `seed ${seed}, environment ${n}: ${JSON.stringify(env)}`
          /** @type {string[]} */
          let secrets = []
          assert.doesNotThrow(() => {
            secrets = proxySecrets(env)
          }, where)
          assert.ok(Array.isArray(secrets) && secrets.every((secret) => typeof secret === 'string' && secret !== ''), where)
          assert.equal(new Set(secrets).size, secrets.length, where)
          // At most three forms for each of the four variables.
          assert.ok(secrets.length <= 3 * Object.keys(env).length, where)
          for (const name of PROXY_VARIABLES) {
            /** @type {URL | null} */
            let address = null
            assert.doesNotThrow(() => {
              address = addressOf(env[name])
            }, where)
            const password = /** @type {URL | null} */ (address)?.password ?? ''
            if (password === '') continue
            withPassword += 1
            assert.ok(secrets.includes(password), `${where}: the password of ${name}, as the address holds it, is not in the list`)
            assert.ok(secrets.includes(sentBytes(password).toString('utf8')), `${where}: the password of ${name}, as it would be sent, is not in the list`)
          }
        }
        // The generator did its work: a good many of its values read as a proxy with a password.
        assert.ok(withPassword >= 120, `only ${withPassword} values read as a proxy with a password`)
      })
    })
  })

  // -------------------------------------------------------------------------
  describe('one request, as it is given', () => {
    test('a POST arrives as given: its method, its path, its headers with host, connection and content-length, and its bytes', async (t) => {
      const server = await startServer(t)
      const result = await httpRequest(post(urlOf(server)))
      assert.equal(answerOf(result).status, 200)
      assert.equal(server.requests.length, 1)
      const seen = server.requests[0]
      assert.equal(seen?.line, `POST ${HOOK_PATH} HTTP/1.1`)
      assert.deepEqual(
        sortedLines(seen?.headers ?? []),
        [
          'accept: application/json',
          'connection: close',
          `content-length: ${BODY.length}`,
          'content-type: application/json',
          `host: 127.0.0.1:${server.port}`,
          `idempotency-key: ${KEY}`,
          `user-agent: ${USER_AGENT}`,
        ].sort(),
      )
      assert.deepEqual(seen?.body, BODY)
      await closed(server)
      // Nothing came after the body.
      assert.deepEqual(Buffer.concat(server.wire).subarray(-BODY.length), BODY)
    })

    test('a keyless post carries its Authorization as it is given', async (t) => {
      const server = await startServer(t)
      const result = await httpRequest(post(urlOf(server, `${CANISTER}.localhost`, KEYLESS_PATH), { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
      assert.equal(answerOf(result).status, 200)
      const seen = server.requests[0]
      assert.equal(seen?.line, `POST ${KEYLESS_PATH} HTTP/1.1`)
      assert.deepEqual(header(seen, 'authorization'), [`Bearer ${TOKEN}`])
      assert.deepEqual(header(seen, 'host'), [`${CANISTER}.localhost:${server.port}`])
      assert.deepEqual(header(seen, 'idempotency-key'), [KEY])
      assert.equal(seen?.headers.length, 8)
      assert.deepEqual(seen?.body, BODY)
      await closed(server)
    })

    test('the bytes of a body arrive whatever they are, and as many as the largest body the action sends', async (t) => {
      const server = await startServer(t)
      const every = Buffer.from(Array.from({ length: 256 }, (_, i) => i))
      const full = pattern(16_384)
      for (const body of [every, full, Buffer.alloc(0), new Uint8Array([0x7b, 0x7d])]) {
        const result = await httpRequest(post(urlOf(server), { body }))
        assert.equal(answerOf(result).status, 200)
        const seen = server.requests.at(-1)
        assert.deepEqual(header(seen, 'content-length'), [String(body.length)])
        assert.deepEqual(header(seen, 'transfer-encoding'), [])
        assert.deepEqual(seen?.body, Buffer.from(body))
      }
      assert.equal(server.requests.length, 4)
      await closed(server)
    })

    test('a GET with no body arrives with its query as written, and with no length and no body', async (t) => {
      const server = await startServer(t, { respond: (socket) => socket.write(answer(200, { 'content-type': 'application/json' }, '{"value":"a.b.c"}')) })
      const pathname = '/token/7?api-version=2.0&audience=open-messaging%3Aryjl3-tyaaa-aaaaa-aaaba-cai%3ASN-0001%3A0a1b2c'
      const headers = { accept: 'application/json', authorization: `Bearer ${'r'.repeat(64)}`, 'user-agent': USER_AGENT }
      const result = await httpRequest({ method: 'GET', target: to(`http://127.0.0.1:${server.port}${pathname}`), headers, body: null, deadlineMs: 5000, env: {}, maxBytes: 32_768 })
      assert.equal(answerOf(result).text, '{"value":"a.b.c"}')
      const seen = server.requests[0]
      assert.equal(seen?.line, `GET ${pathname} HTTP/1.1`)
      assert.deepEqual(
        sortedLines(seen?.headers ?? []),
        ['accept: application/json', `authorization: Bearer ${'r'.repeat(64)}`, 'connection: close', `host: 127.0.0.1:${server.port}`, `user-agent: ${USER_AGENT}`].sort(),
      )
      await closed(server)
      assert.equal(Buffer.concat(server.wire).toString('latin1').endsWith('\r\n\r\n'), true, 'bytes came after the head of the GET')
    })

    /** @type {{ status: number, headers: Record<string, string>, body: string, retryAfter: string | undefined }[]} */
    const answers = [
      { status: 200, headers: { 'content-type': JSON_TYPE }, body: OK_JSON, retryAfter: undefined },
      { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' }, body: 'ok', retryAfter: undefined },
      { status: 404, headers: { 'content-type': JSON_TYPE }, body: '{"ok":false,"error":"no_service"}', retryAfter: undefined },
      { status: 410, headers: { 'content-type': JSON_TYPE }, body: '{"ok":false,"error":"channel_is_archived"}', retryAfter: undefined },
      { status: 429, headers: { 'content-type': JSON_TYPE, 'retry-after': '1' }, body: '{"ok":false,"error":"rate_limited"}', retryAfter: '1' },
      { status: 429, headers: { 'RETRY-AFTER': '660' }, body: 'rate_limited', retryAfter: '660' },
      { status: 503, headers: { 'content-type': JSON_TYPE, 'Retry-After': '30' }, body: '{"ok":false,"error":"try_again_later"}', retryAfter: '30' },
      { status: 503, headers: { 'retry-after': 'Thu, 31 Dec 2037 23:59:59 GMT' }, body: 'not now', retryAfter: 'Thu, 31 Dec 2037 23:59:59 GMT' },
      { status: 500, headers: {}, body: '', retryAfter: undefined },
    ]
    for (const expected of answers) {
      test(`an answer comes back: ${expected.status}${expected.retryAfter === undefined ? '' : `, Retry-After ${expected.retryAfter}`}, ${expected.body === '' ? 'no body' : expected.body}`, async (t) => {
        const server = await startServer(t, { respond: (socket) => socket.write(answer(expected.status, expected.headers, expected.body)) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.status, expected.status)
        assert.equal(got.retryAfter, expected.retryAfter)
        assert.equal(got.text, expected.body)
        assert.equal(got.truncated, false)
        await closed(server)
      })
    }

    test('the bytes of an answer come back whatever they are', async (t) => {
      const every = Buffer.from(Array.from({ length: 256 }, (_, i) => 255 - i))
      const server = await startServer(t, { respond: (socket) => socket.write(answer(200, { 'content-type': 'application/octet-stream' }, every)) })
      const got = answerOf(await httpRequest(post(urlOf(server))))
      assert.deepEqual(got.body, every)
      assert.equal(got.truncated, false)
      await closed(server)
    })

    test('an answer that may have no body has none: 204, and 304', async (t) => {
      for (const status of [204, 304]) {
        const server = await startServer(t, { respond: (socket) => socket.write(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\n\r\n`) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.deepEqual([got.status, got.body.length, got.truncated, got.retryAfter], [status, 0, false, undefined])
        await closed(server)
      }
    })

    test('a note before the answer (100, 103) is passed over: the answer is the one that follows', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </style>; rel=preload\r\n\r\n')
          setTimeout(() => socket.write(answer(200, { 'content-type': JSON_TYPE }, OK_JSON)), 20)
        },
      })
      const got = answerOf(await httpRequest(post(urlOf(server))))
      assert.deepEqual([got.status, got.text], [200, OK_JSON])
      await closed(server)
    })

    test('an answer that would switch protocols (101) is an answer like any other, with or without the headers of a switch', async (t) => {
      for (const head of ['HTTP/1.1 101 Switching Protocols\r\n\r\n', 'HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n']) {
        const server = await startServer(t, { respond: (socket) => socket.write(head) })
        const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 1500 }))
        assert.ok(ms < 1000, `the answer was not taken when it came: the call took ${Math.round(ms)} ms`)
        const got = answerOf(result)
        assert.deepEqual([got.status, got.body.length, got.truncated], [101, 0, false])
        await closed(server)
      }
    })

    test('a post reaches the mock door as the action writes it, the answer comes back as the door wrote it, and the same key again is the same message', async (t) => {
      const door = await startDoor()
      t.after(() => door.close())
      const hook = door.addWebhook()
      const first = answerOf(await httpRequest(post(hook.url)))
      const record = door.requests[0]
      assert.deepEqual([record?.method, record?.path, record?.route, record?.posted], ['POST', hook.path, 'webhook', true])
      assert.deepEqual(Buffer.from(record?.body), BODY)
      assert.deepEqual([first.status, first.retryAfter, first.truncated], [record?.answer?.status, undefined, false])
      assert.deepEqual(first.body, Buffer.from(record?.answer?.body))
      assert.deepEqual(JSON.parse(first.text), { ok: true, id: door.messages[0]?.id })
      const again = answerOf(await httpRequest(post(hook.url, { body: Buffer.from('{"text":"another text under the same key"}') })))
      assert.deepEqual([again.status, again.text], [200, first.text])
      assert.equal(door.messages.length, 1)
      assert.equal(door.messages[0]?.key, KEY)
    })
  })

  // -------------------------------------------------------------------------
  describe('the request travels on the one connection the transport made', () => {
    test('one connection is made, to the host and the port of the address, and the request is on it', async (t) => {
      const server = await startServer(t)
      const elsewhere = await startServer(t)
      const result = await httpRequest(post(urlOf(server)))
      assert.equal(answerOf(result).status, 200)
      assert.deepEqual([server.connections, server.requests.length], [1, 1])
      await closed(server)
      const second = await httpRequest(post(urlOf(elsewhere)))
      assert.equal(answerOf(second).status, 200)
      await closed(elsewhere)
      await sleep(40)
      assert.deepEqual([server.connections, server.requests.length], [1, 1])
      assert.deepEqual([elsewhere.connections, elsewhere.requests.length], [1, 1])
      assert.deepEqual(header(elsewhere.requests[0], 'host'), [`127.0.0.1:${elsewhere.port}`])
      // A request that brought no connection of its own would have one made for it, to `localhost` by name: that lookup would be written down here.
      assert.deepEqual(asked(), [])
    })

    test('nothing goes to port 80 of this machine, where a request that brought no connection of its own would go', async (t) => {
      const server = await startServer(t)
      /** @type {Server[]} */
      const decoys = []
      for (const host of ['127.0.0.1', '::1']) {
        try {
          decoys.push(await startServer(t, { host, port: 80 }))
        } catch {
          // The port is taken, or this user may not have it.
        }
      }
      if (decoys.length === 0) t.diagnostic('port 80 of this machine could not be had: the test ran with no listener there')
      for (const host of ['127.0.0.1', 'localhost', 'gateway.localhost']) {
        const result = await httpRequest(post(urlOf(server, host)))
        assert.equal(answerOf(result).status, 200, host)
      }
      await closed(server)
      await sleep(60)
      assert.deepEqual([server.connections, server.requests.length], [3, 3])
      assert.deepEqual(asked(), [])
      for (const decoy of decoys) {
        const ours = decoy.requests.filter((seen) => seen.path === HOOK_PATH || header(seen, 'idempotency-key').includes(KEY))
        assert.equal(ours.length, 0, 'the request went to port 80 of this machine')
        assert.equal(Buffer.concat(decoy.wire).includes(SECRET), false, 'the address went to port 80 of this machine')
      }
    })

    test('eight calls at once make eight connections, with one request on each', async (t) => {
      const server = await startServer(t)
      const results = await Promise.all(Array.from({ length: 8 }, (_, i) => httpRequest(post(urlOf(server), { headers: { ...HEADERS, 'idempotency-key': `${KEY.slice(0, -1)}${i}` } }))))
      for (const result of results) assert.equal(answerOf(result).status, 200)
      assert.deepEqual([server.connections, server.requests.length], [8, 8])
      assert.deepEqual(server.requests.map((seen) => header(seen, 'idempotency-key')[0]).sort(), Array.from({ length: 8 }, (_, i) => `${KEY.slice(0, -1)}${i}`))
      await closed(server)
    })

    test('the address ::1 is connected to as written, and named in brackets in the Host header', async (t) => {
      /** @type {Server} */
      let server
      try {
        server = await startServer(t, { host: '::1' })
      } catch {
        t.skip('this machine has no ::1 to listen on: nothing was tested')
        return
      }
      const result = await httpRequest(post(`http://[::1]:${server.port}${HOOK_PATH}`))
      assert.equal(answerOf(result).status, 200)
      assert.deepEqual(header(server.requests[0], 'host'), [`[::1]:${server.port}`])
      assert.equal(server.connections, 1)
      await closed(server)
    })
  })

  // -------------------------------------------------------------------------
  describe('a redirect is an answer, and it is never followed', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      test(`${status} with a Location on another server: the answer is given back and the other server sees nothing`, async (t) => {
        const other = await startServer(t)
        const server = await startServer(t, { respond: (socket) => socket.write(answer(status, { location: urlOf(other), 'retry-after': '2' }, 'moved')) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.deepEqual([got.status, got.text, got.truncated, got.retryAfter], [status, 'moved', false, '2'])
        await closed(server)
        await sleep(60)
        assert.deepEqual([other.connections, other.requests.length], [0, 0])
        assert.deepEqual([server.connections, server.requests.length], [1, 1])
      })
    }

    test('a Location on the same server is not asked for either', async (t) => {
      for (const location of ['/api/hooks/WH-0008/elsewhere', '', 'http://localhost/']) {
        const server = await startServer(t, { respond: (socket) => socket.write(answer(307, location === '' ? {} : { location }, '')) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.status, 307)
        await closed(server)
        await sleep(40)
        assert.deepEqual([server.connections, server.requests.length], [1, 1], location)
      }
      assert.deepEqual(asked(), [])
    })
  })

  // -------------------------------------------------------------------------
  describe('how much of an answer is read', () => {
    test('an answer of 4 096 bytes, and a shorter one, is read whole', async (t) => {
      for (const length of [1, 4095, 4096]) {
        const bytes = pattern(length)
        const server = await startServer(t, { respond: (socket) => socket.write(answer(200, {}, bytes)) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.truncated, false, `${length} bytes`)
        assert.deepEqual(got.body, bytes, `${length} bytes`)
        await closed(server)
      }
    })

    test('of a longer answer the first 4 096 bytes are read, and the answer says that it was cut', async (t) => {
      for (const length of [4097, 5000, 65_536, 1_000_000]) {
        const bytes = pattern(length)
        const server = await startServer(t, { respond: (socket) => socket.write(answer(200, {}, bytes)) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.truncated, true, `${length} bytes`)
        assert.equal(got.body.length, 4096, `${length} bytes`)
        assert.deepEqual(got.body, bytes.subarray(0, 4096), `${length} bytes`)
        assert.equal(got.status, 200)
        await closed(server)
      }
    })

    test('the cut does not wait for the rest: an answer that stops after 6 000 of a million bytes is given at once', async (t) => {
      const bytes = pattern(6000)
      const server = await startServer(t, { respond: (socket) => socket.write(Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\n'), bytes])) })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 3000 }))
      const got = answerOf(result)
      assert.equal(got.truncated, true)
      assert.deepEqual(got.body, bytes.subarray(0, 4096))
      assert.ok(ms < 2000, `the call took ${Math.round(ms)} ms`)
      await closed(server)
    })

    test('an answer that comes in small pieces is cut at the same place, also when a piece ends there', async (t) => {
      const bytes = pattern(6000)
      for (const size of [500, 1024]) {
        const server = await startServer(t, {
          respond: (socket) => {
            socket.write('HTTP/1.1 200 OK\r\ncontent-length: 6000\r\n\r\n')
            for (let from = 0; from < bytes.length; from += size) setTimeout(() => socket.write(bytes.subarray(from, from + size)), 4 * (from / size + 1))
          },
        })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.truncated, true, `pieces of ${size} bytes`)
        assert.deepEqual(got.body, bytes.subarray(0, 4096), `pieces of ${size} bytes`)
        await closed(server)
      }
    })

    test('a chunked answer is cut at the same place, and one of 4 096 bytes is not cut', async (t) => {
      /** @param {Buffer} bytes */
      const chunked = (bytes) => {
        /** @type {Buffer[]} */
        const parts = [Buffer.from('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n')]
        for (let from = 0; from < bytes.length; from += 1000) {
          const part = bytes.subarray(from, from + 1000)
          parts.push(Buffer.from(`${part.length.toString(16)}\r\n`), part, Buffer.from('\r\n'))
        }
        parts.push(Buffer.from('0\r\n\r\n'))
        return Buffer.concat(parts)
      }
      for (const [length, cut] of /** @type {[number, boolean][]} */ ([[4096, false], [4097, true], [9000, true]])) {
        const bytes = pattern(length)
        const server = await startServer(t, { respond: (socket) => socket.write(chunked(bytes)) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.equal(got.truncated, cut, `${length} bytes`)
        assert.deepEqual(got.body, bytes.subarray(0, 4096), `${length} bytes`)
        await closed(server)
      }
    })

    test('maxBytes says how much is read in place of 4 096: less, or more', async (t) => {
      const bytes = pattern(20_000)
      const server = await startServer(t, { respond: (socket) => socket.write(answer(200, {}, bytes)) })
      /** @type {[number, number, boolean][]} */
      const cases = [
        [16, 16, true],
        [4096, 4096, true],
        [19_999, 19_999, true],
        [20_000, 20_000, false],
        [32_768, 20_000, false],
      ]
      for (const [maxBytes, length, cut] of cases) {
        const got = answerOf(await httpRequest(post(urlOf(server), { maxBytes })))
        assert.equal(got.truncated, cut, `maxBytes ${maxBytes}`)
        assert.equal(got.body.length, length, `maxBytes ${maxBytes}`)
        assert.deepEqual(got.body, bytes.subarray(0, length), `maxBytes ${maxBytes}`)
      }
      await closed(server)
    })
  })

  // -------------------------------------------------------------------------
  describe('how an answer is framed', () => {
    test('an answer sent in chunks is put together', async (t) => {
      const parts = ['{"ok":true,', '"id":"MSG-', '000312"}']
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write(`HTTP/1.1 200 OK\r\ncontent-type: ${JSON_TYPE}\r\ntransfer-encoding: chunked\r\n\r\n`)
          parts.forEach((part, i) => setTimeout(() => socket.write(`${part.length.toString(16)}\r\n${part}\r\n${i === parts.length - 1 ? '0\r\n\r\n' : ''}`), 15 * (i + 1)))
        },
      })
      const got = answerOf(await httpRequest(post(urlOf(server))))
      assert.deepEqual([got.status, got.text, got.truncated], [200, OK_JSON, false])
      await closed(server)
    })

    test('an answer whose length is stated is read to that length, also when it comes in parts', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write(`HTTP/1.1 200 OK\r\ncontent-type: ${JSON_TYPE}\r\ncontent-length: ${OK_JSON.length}\r\n\r\n${OK_JSON.slice(0, 9)}`)
          setTimeout(() => socket.write(OK_JSON.slice(9, 20)), 20)
          setTimeout(() => socket.write(OK_JSON.slice(20)), 40)
        },
      })
      const got = answerOf(await httpRequest(post(urlOf(server))))
      assert.deepEqual([got.status, got.text, got.truncated], [200, OK_JSON, false])
      await closed(server)
    })

    test('a head that comes byte by byte is read', async (t) => {
      const bytes = answer(429, { 'content-type': JSON_TYPE, 'retry-after': '1' }, '{"ok":false,"error":"rate_limited"}')
      const server = await startServer(t, {
        respond: (socket) => {
          for (let i = 0; i < bytes.length; i += 1) setTimeout(() => socket.write(bytes.subarray(i, i + 1)), i)
        },
      })
      const got = answerOf(await httpRequest(post(urlOf(server))))
      assert.deepEqual([got.status, got.retryAfter, got.text], [429, '1', '{"ok":false,"error":"rate_limited"}'])
      await closed(server)
    })

    test('an answer that states no length ends where its server ends the connection', async (t) => {
      for (const version of ['HTTP/1.1', 'HTTP/1.0']) {
        const server = await startServer(t, { respond: (socket) => socket.end(`${version} 200 OK\r\ncontent-type: text/plain\r\n\r\nok`) })
        const got = answerOf(await httpRequest(post(urlOf(server))))
        assert.deepEqual([got.status, got.text, got.truncated], [200, 'ok', false], version)
        await closed(server)
      }
    })
  })

  // -------------------------------------------------------------------------
  describe('one deadline for the connection, the handshake and the answer', () => {
    test('a listener that takes no connection: the attempt ends at the deadline, and nothing has left', async (t) => {
      const deaf = await startDeafListener(t)
      if (!deaf.stalls) {
        t.skip(`this system answers a connection attempt that nobody takes (${deaf.why}): nothing was tested here; the tests that follow hold a call before its request leaves in other ways`)
        return
      }
      const { result, ms } = await timed(post(`http://127.0.0.1:${deaf.port}${HOOK_PATH}`, { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', false))
      about(ms, 300)
    })

    test('a lookup of the host that gets no answer: the call ends at the deadline, and nothing has left', async () => {
      unanswered.add('slow.test')
      const { result, ms } = await timed(post(`https://slow.test${HOOK_PATH}`, { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', false))
      about(ms, 300)
      assert.deepEqual(asked(), ['slow.test'])
    })

    test('a server that takes the connection and never answers the TLS handshake: timeout, and nothing has left, in TLS or in clear', async (t) => {
      const listener = await startServer(t, { mute: true })
      const { result, ms } = await timed(post(`https://localhost:${listener.port}${HOOK_PATH}`, { deadlineMs: 300, headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
      assert.deepEqual(result, failure('timeout', false))
      about(ms, 300)
      const wire = Buffer.concat(listener.wire)
      assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
      for (const clear of ['POST ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
      assert.equal(listener.connections, 1)
      await closed(listener)
    })

    test('a proxy that takes the connection and never answers CONNECT: timeout, and nothing has left', async (t) => {
      const silent = await startServer(t, { respond: () => {} })
      const { result, ms } = await timed(post(`https://chat.test${HOOK_PATH}`, { deadlineMs: 300, env: { https_proxy: `http://127.0.0.1:${silent.port}` } }))
      assert.deepEqual(result, failure('timeout', false))
      about(ms, 300)
      assert.deepEqual(silent.requests.map((seen) => seen.line), ['CONNECT chat.test:443 HTTP/1.1'])
      assert.equal(Buffer.concat(silent.wire).includes(SECRET), false)
      await closed(silent)
      assert.deepEqual(asked(), [])
    })

    test('a server that takes the request and never answers: timeout, and the request had left', async (t) => {
      const server = await startServer(t, { respond: () => {} })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', true))
      about(ms, 300)
      assert.equal(server.requests.length, 1)
      assert.deepEqual(server.requests[0]?.body, BODY)
      await closed(server)
    })

    test('a server that sends half a head and stalls: timeout, and the request had left', async (t) => {
      const server = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 200 OK\r\ncontent-type: applic') })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', true))
      about(ms, 300)
      await closed(server)
    })

    test('a server that sends the head and half the body and stalls: timeout, and the request had left', async (t) => {
      const server = await startServer(t, { respond: (socket) => socket.write(`HTTP/1.1 200 OK\r\ncontent-type: ${JSON_TYPE}\r\ncontent-length: ${OK_JSON.length}\r\n\r\n${OK_JSON.slice(0, 14)}`) })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', true))
      about(ms, 300)
      await closed(server)
    })

    test('a chunked answer that stalls before its last chunk: timeout', async (t) => {
      const server = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n') })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 300 }))
      assert.deepEqual(result, failure('timeout', true))
      about(ms, 300)
      await closed(server)
    })

    test('the deadline is for the whole answer, not for the gap between two pieces: an answer that trickles on ends at the deadline', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n')
          const timer = setInterval(() => socket.write('1\r\n.\r\n'), 30)
          socket.on('close', () => clearInterval(timer))
        },
      })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 400 }))
      assert.deepEqual(result, failure('timeout', true))
      about(ms, 400)
      await closed(server)
    })

    test('an answer that comes before the deadline is taken when it comes', async (t) => {
      const server = await startServer(t, { respond: (socket) => setTimeout(() => socket.write(answer(200, { 'content-type': JSON_TYPE }, OK_JSON)), 120) })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 5000 }))
      assert.equal(answerOf(result).text, OK_JSON)
      assert.ok(ms >= 100 && ms < 3000, `the call took ${Math.round(ms)} ms`)
      await closed(server)
    })

    test('a deadline that is already over ends the call at once, as a timeout', async (t) => {
      const server = await startServer(t, { respond: () => {} })
      for (const deadlineMs of [0, -5]) {
        const { result, ms } = await timed(post(urlOf(server), { deadlineMs }))
        assert.equal(result.kind, 'failure')
        assert.equal(result.kind === 'failure' && result.code, 'timeout')
        assert.ok(ms < 1500, `the call took ${Math.round(ms)} ms`)
      }
      await closed(server)
    })
  })

  // -------------------------------------------------------------------------
  describe('a connection that fails', () => {
    test('nothing listens at the address: network_error, and nothing has left', async () => {
      const port = await unusedPort()
      const result = await httpRequest(post(`http://127.0.0.1:${port}${HOOK_PATH}`, { deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', false))
    })

    test('nothing listens at an https address: network_error, and nothing has left', async () => {
      const port = await unusedPort()
      const result = await httpRequest(post(`https://127.0.0.1:${port}${HOOK_PATH}`, { deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', false))
    })

    const endings = /** @type {[string, (socket: net.Socket) => void][]} */ ([
      ['ended', (socket) => socket.end()],
      ['dropped', (socket) => socket.destroy()],
      ['reset', (socket) => socket.resetAndDestroy()],
    ])
    for (const [how, end] of endings) {
      test(`a connection that is ${how} when the request has arrived, before any answer: network_error, and the request had left`, async (t) => {
        const server = await startServer(t, { respond: end })
        const result = await httpRequest(post(urlOf(server)))
        assert.deepEqual(result, failure('network_error', true))
        assert.equal(server.requests.length, 1)
        await closed(server)
      })
    }

    test('a connection that is ended in the middle of the head: network_error, and the request had left', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 200 OK\r\ncontent-type: applic')
          setTimeout(() => socket.destroy(), 30)
        },
      })
      assert.deepEqual(await httpRequest(post(urlOf(server))), failure('network_error', true))
      await closed(server)
    })

    for (const [how, end] of endings) {
      test(`a connection that is ${how} in the middle of the body: network_error, and the request had left`, async (t) => {
        const server = await startServer(t, {
          respond: (socket) => {
            socket.write(`HTTP/1.1 200 OK\r\ncontent-type: ${JSON_TYPE}\r\ncontent-length: ${OK_JSON.length}\r\n\r\n${OK_JSON.slice(0, 14)}`)
            setTimeout(() => end(socket), 30)
          },
        })
        assert.deepEqual(await httpRequest(post(urlOf(server))), failure('network_error', true))
        await closed(server)
      })
    }

    test('a connection that is ended in the middle of a chunked body: network_error, and the request had left', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n')
          setTimeout(() => socket.end(), 30)
        },
      })
      assert.deepEqual(await httpRequest(post(urlOf(server))), failure('network_error', true))
      await closed(server)
    })

    test('half an answer is no answer: what had come of the body is not given back', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write(`HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n${OK_JSON}`)
          setTimeout(() => socket.end(), 30)
        },
      })
      const result = await httpRequest(post(urlOf(server)))
      assert.equal(result.kind, 'failure')
      assert.equal('body' in result, false)
      await closed(server)
    })

    test('a server that drops each connection as it takes it: network_error', async (t) => {
      const server = await startServer(t, { greet: (socket) => socket.destroy() })
      const result = await httpRequest(post(urlOf(server)))
      assert.equal(result.kind, 'failure')
      assert.equal(result.kind === 'failure' && result.code, 'network_error')
      await closed(server)
    })

    test('an answer that is no HTTP: network_error, and the request had left', async (t) => {
      for (const bytes of ['this server speaks something else\r\n\r\n', 'HTTP/9.9 200 OK\r\n\r\n', 'HTTP/1.1 abc OK\r\ncontent-length: 0\r\n\r\n', String.fromCharCode(0, 1, 2, 3)]) {
        const server = await startServer(t, { respond: (socket) => socket.write(bytes) })
        assert.deepEqual(await httpRequest(post(urlOf(server), { deadlineMs: 2000 })), failure('network_error', true), JSON.stringify(bytes))
        await closed(server)
      }
    })

    test('a head that never ends is not read without end: the call fails long before the deadline', async (t) => {
      const server = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 200 OK\r\n')
          const timer = setInterval(() => socket.write(`x-fill: ${'a'.repeat(4000)}\r\n`), 2)
          socket.on('close', () => clearInterval(timer))
        },
      })
      const { result, ms } = await timed(post(urlOf(server), { deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', true))
      assert.ok(ms < 4000, `the call took ${Math.round(ms)} ms`)
      await closed(server)
    })
  })

  // -------------------------------------------------------------------------
  describe('a name under .localhost is this machine', () => {
    for (const host of ['localhost', 'gateway.localhost', `${CANISTER}.localhost`, 'a.b.c.localhost']) {
      test(`${host} is connected to on loopback, and no resolver is asked`, async (t) => {
        const server = await startServer(t)
        const result = await httpRequest(post(urlOf(server, host)))
        assert.equal(answerOf(result).status, 200)
        assert.deepEqual(header(server.requests[0], 'host'), [`${host}:${server.port}`])
        assert.equal(server.connections, 1)
        assert.deepEqual(asked(), [])
        await closed(server)
      })
    }

    test('the test would have seen a lookup: a connection of its own to such a name asks for one', async (t) => {
      const server = await startServer(t)
      const outcome = await new Promise((resolve) => {
        const socket = net.connect({ host: 'gateway.localhost', port: server.port })
        socket.once('error', (/** @type {{ code?: string }} */ error) => resolve(error.code))
        socket.once('connect', () => {
          socket.destroy()
          resolve('connected')
        })
      })
      assert.equal(outcome, 'ENOTFOUND')
      assert.deepEqual(asked(), ['gateway.localhost'])
    })

    test('such a name reaches a server that listens on ::1 alone', async (t) => {
      /** @type {Server} */
      let server
      try {
        server = await startServer(t, { host: '::1' })
      } catch {
        t.skip('this machine has no ::1 to listen on: nothing was tested')
        return
      }
      for (const host of ['localhost', `${CANISTER}.localhost`]) {
        const result = await httpRequest(post(urlOf(server, host, KEYLESS_PATH)))
        assert.equal(answerOf(result).status, 200, host)
      }
      assert.deepEqual(server.requests.map((seen) => header(seen, 'host')[0]), [`localhost:${server.port}`, `${CANISTER}.localhost:${server.port}`])
      assert.deepEqual(asked(), [])
      await closed(server)
    })

    test('a process held up just after it starts to connect keeps the connection 127.0.0.1 took: the post is answered', async (t) => {
      const server = await startServer(t)
      for (const host of ['localhost', `${CANISTER}.localhost`]) {
        const result = await new Promise((resolve, reject) => {
          // Called from the check phase, the loop runs its timers before it polls again: held up past the
          // 250 ms Node gives one address, the call would give up 127.0.0.1 before its connection is seen.
          setImmediate(() => {
            const call = httpRequest(post(urlOf(server, host, KEYLESS_PATH)))
            const until = performance.now() + 400
            while (performance.now() < until) {
              // held up, as a busy runner holds up a process
            }
            call.then(resolve, reject)
          })
        })
        assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (result)).status, 200, host)
      }
      assert.deepEqual([server.connections, server.requests.length], [2, 2])
      await closed(server)
    })

    test('nothing listens under such a name: network_error, nothing has left, and no resolver is asked', async () => {
      const port = await unusedPort()
      const result = await httpRequest(post(`http://gateway.localhost:${port}${HOOK_PATH}`, { deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', false))
      assert.deepEqual(asked(), [])
    })

    test("a sender's keyless address at the mock door, under the gateway's canister id, is reached", async (t) => {
      const door = await startDoor()
      t.after(() => door.close())
      const sender = door.addSender()
      assert.equal(sender.keylessUrl, `http://${door.gatewayId}.localhost:${door.port}${sender.keylessPath}`)
      const got = answerOf(await httpRequest(post(sender.keylessUrl, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } })))
      const record = door.requests[0]
      assert.deepEqual([record?.route, record?.path, record?.headers['host']], ['keyless', sender.keylessPath, `${door.gatewayId}.localhost:${door.port}`])
      assert.equal(record?.headers['authorization'], `Bearer ${TOKEN}`)
      assert.deepEqual(Buffer.from(record?.body), BODY)
      // The door posts nothing here: this sender has no trust rule, and the token of this file is no identity token. What the door answers is what comes back.
      assert.equal(record?.posted, false)
      assert.deepEqual([got.status, got.body, got.truncated], [record?.answer?.status, Buffer.from(record?.answer?.body), false])
      assert.deepEqual(asked(), [])
    })
  })

  // -------------------------------------------------------------------------
  describe('certificates: checked, whatever the environment says', () => {
    test('a certificate nobody signed is refused, by name and by address: tls_error, and nothing has left', async (t) => {
      const server = await startServer(t, { tls: CERT })
      for (const host of ['localhost', 'gateway.localhost', '127.0.0.1']) {
        const result = await httpRequest(post(`https://${host}:${server.port}${HOOK_PATH}`))
        assert.deepEqual(result, failure('tls_error', false), host)
      }
      await closed(server)
      assert.equal(server.connections, 3)
      assert.equal(server.requests.length, 0)
      assert.equal(Buffer.concat(server.wire).length, 0, 'bytes of a request arrived at a server whose certificate was refused')
      assert.deepEqual(asked(), [])
    })

    test('NODE_TLS_REJECT_UNAUTHORIZED=0, in the environment of the process and in the one the request is given, changes nothing', async (t) => {
      const server = await startServer(t, { tls: CERT })
      const url = `https://localhost:${server.port}${HOOK_PATH}`
      const before = process.env['NODE_TLS_REJECT_UNAUTHORIZED']
      const { results, control } = await underTheSwitch(async () => {
        assert.equal(process.env['NODE_TLS_REJECT_UNAUTHORIZED'], '0')
        return {
          results: [
            await httpRequest(post(url, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } })),
            await httpRequest(post(url, { env: {} })),
            await httpRequest(post(`https://127.0.0.1:${server.port}${HOOK_PATH}`, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } })),
          ],
          // The variable is in force: a client that states no check of its own takes the certificate.
          control: await probe(server.port, 'localhost'),
        }
      })
      assert.deepEqual(control, { connected: true, authorized: false, code: '' })
      for (const result of results) assert.deepEqual(result, failure('tls_error', false))
      assert.equal(process.env['NODE_TLS_REJECT_UNAUTHORIZED'], before, 'the test left the variable changed')
      await closed(server)
      assert.equal(server.requests.length, 0)
      assert.equal(Buffer.concat(server.wire).length, 0)
    })

    test('the variable in the environment given to the request alone changes nothing either', async (t) => {
      const server = await startServer(t, { tls: CERT })
      const result = await httpRequest(post(`https://localhost:${server.port}${HOOK_PATH}`, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0', NODE_EXTRA_CA_CERTS: 'nowhere.pem' } }))
      assert.deepEqual(result, failure('tls_error', false))
      await closed(server)
      assert.equal(server.requests.length, 0)
    })

    test('a certificate that is out of date is refused: tls_error', async (t) => {
      const expired = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], validFrom: new Date(Date.now() - 10 * DAY), validTo: new Date(Date.now() - DAY) })
      const early = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], validFrom: new Date(Date.now() + DAY), validTo: new Date(Date.now() + 10 * DAY) })
      for (const certificate of [expired, early]) {
        const server = await startServer(t, { tls: certificate })
        assert.deepEqual(await httpRequest(post(`https://localhost:${server.port}${HOOK_PATH}`)), failure('tls_error', false))
        await closed(server)
        assert.equal(server.requests.length, 0)
      }
    })

    test('a certificate signed by an authority nobody knows is refused, shown alone or with the certificate of its authority: tls_error, and nothing has left', async (t) => {
      const authority = makeAuthority(AUTHORITY_NAMES[0])
      const issued = issuedBy(authority, { names: ['localhost', 'chat.test'], ips: ['127.0.0.1'] })
      // The certificate is what the test says it is: another name issued it, and the key of that name signed it.
      const read = new X509Certificate(issued.cert)
      const issuer = new X509Certificate(authority.cert)
      assert.deepEqual([read.subject, read.issuer, read.checkIssued(issuer), read.verify(issuer.publicKey)], [`CN=${ISSUED_NAME}`, `CN=${authority.name}`, true, true])
      const alone = await startServer(t, { tls: issued })
      const withAuthority = await startServer(t, { tls: { key: issued.key, cert: `${issued.cert}${authority.cert}` } })
      for (const server of [alone, withAuthority]) {
        for (const host of ['localhost', '127.0.0.1']) {
          const result = await httpRequest(post(`https://${host}:${server.port}${HOOK_PATH}`))
          assert.deepEqual(result, failure('tls_error', false), host)
        }
      }
      // The same of a proxy that is reached over TLS: no CONNECT is sent to it.
      const viaProxy = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `https://localhost:${alone.port}` } }))
      assert.deepEqual(viaProxy, failure('tls_error', false))
      await closed(alone, withAuthority)
      assert.deepEqual([alone.connections, withAuthority.connections], [3, 2])
      assert.deepEqual([alone.requests.length, withAuthority.requests.length], [0, 0])
      assert.equal(Buffer.concat([...alone.wire, ...withAuthority.wire]).length, 0, 'bytes of a request arrived at a server whose certificate was refused')
      assert.deepEqual(asked(), [])
    })

    test('a server that speaks no TLS at an https address: network_error, nothing has left, and nothing was said in clear', async (t) => {
      const server = await startServer(t, { mute: true, greet: (socket) => socket.once('data', () => socket.write(answer(400, { 'content-type': 'text/plain' }, 'this port speaks no TLS'))) })
      const result = await httpRequest(post(`https://localhost:${server.port}${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
      assert.deepEqual(result, failure('network_error', false))
      await closed(server)
      const wire = Buffer.concat(server.wire)
      assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
      for (const clear of ['POST ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
    })

    test('a connection that is dropped in the middle of the handshake: network_error, and nothing has left', async (t) => {
      const server = await startServer(t, { mute: true, greet: (socket) => socket.once('data', () => socket.destroy()) })
      const result = await httpRequest(post(`https://localhost:${server.port}${HOOK_PATH}`))
      assert.deepEqual(result, failure('network_error', false))
      await closed(server)
    })
  })

  // -------------------------------------------------------------------------
  describe('a handshake that fails with no certificate judged: network_error, never tls_error', () => {
    /**
     * What a server of these tests saw of one call: a ClientHello, and nothing
     * of the request in clear.
     * @param {Server} peer
     */
    const nothingInClear = (peer) => {
      for (const wire of peer.wire) {
        assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
        for (const clear of ['POST ', 'CONNECT ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
      }
    }

    for (const [description, name] of ALERTS) {
      test(`the server answers the ClientHello with the fatal alert ${name} (${description}): network_error, nothing has left, and the connection is closed`, async (t) => {
        const peer = await startPeer(t, (socket) => socket.write(alertRecord(description)))
        // By name the handshake asks for the name, by address it asks for none: the alert reads the same.
        for (const host of ['localhost', '127.0.0.1']) {
          const result = await httpRequest(post(`https://${host}:${peer.port}${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
          assert.deepEqual(result, failure('network_error', false), host)
        }
        await closed(peer)
        assert.equal(peer.connections, 2)
        nothingInClear(peer)
        assert.deepEqual(asked(), [])
      })
    }

    test('an alert that speaks of a certificate is the word of the server about one it was not shown: no certificate of the server was judged, and the call ends as network_error', async (t) => {
      const speakOfOne = /** @type {[number, string][]} */ ([
        [42, 'bad_certificate'],
        [43, 'unsupported_certificate'],
        [44, 'certificate_revoked'],
        [45, 'certificate_expired'],
        [46, 'certificate_unknown'],
        [48, 'unknown_ca'],
        [116, 'certificate_required'],
      ])
      let call = 0
      const peer = await startPeer(t, (socket) => socket.write(alertRecord(speakOfOne[call]?.[0] ?? 0)))
      for (const [, name] of speakOfOne) {
        assert.deepEqual(await httpRequest(post(`https://localhost:${peer.port}${HOOK_PATH}`)), failure('network_error', false), name)
        call += 1
      }
      await closed(peer)
      assert.equal(peer.connections, speakOfOne.length)
      nothingInClear(peer)
    })

    test('any other fatal alert in answer to the ClientHello: network_error, and nothing has left', async (t) => {
      const others = /** @type {[number, string][]} */ ([
        [10, 'unexpected_message'],
        [20, 'bad_record_mac'],
        [47, 'illegal_parameter'],
        [49, 'access_denied'],
        [50, 'decode_error'],
        [51, 'decrypt_error'],
        [71, 'insufficient_security'],
        [86, 'inappropriate_fallback'],
        // What a server says that speaks none of the protocols it was offered: the transport offers http/1.1 alone.
        [120, 'no_application_protocol'],
      ])
      let call = 0
      const peer = await startPeer(t, (socket) => socket.write(alertRecord(others[call]?.[0] ?? 0)))
      for (const [, name] of others) {
        assert.deepEqual(await httpRequest(post(`https://localhost:${peer.port}${HOOK_PATH}`)), failure('network_error', false), name)
        call += 1
      }
      await closed(peer)
      assert.equal(peer.connections, others.length)
      nothingInClear(peer)
    })

    test('a fatal alert in a record of an older version of the protocol: network_error, and nothing has left', async (t) => {
      for (const minor of [0, 1, 2]) {
        const peer = await startPeer(t, (socket) => socket.write(Buffer.from([21, 3, minor, 0, 2, 2, 40])))
        assert.deepEqual(await httpRequest(post(`https://localhost:${peer.port}${HOOK_PATH}`)), failure('network_error', false), `version 3.${minor}`)
        await closed(peer)
        assert.equal(peer.connections, 1)
        nothingInClear(peer)
      }
    })

    const endings = /** @type {[string, (socket: net.Socket) => void][]} */ ([
      ['ended', (socket) => socket.end()],
      ['reset', (socket) => socket.resetAndDestroy()],
      ['ended with the alert that closes a connection (close_notify)', (socket) => socket.end(alertRecord(0, 1))],
      ['ended in the middle of a record', (socket) => socket.end(serverHello(3).subarray(0, 11))],
      ['reset after a fatal alert', (socket) => {
        socket.write(alertRecord(80))
        socket.resetAndDestroy()
      }],
    ])
    for (const [how, end] of endings) {
      test(`a connection that is ${how} once the ClientHello is there: network_error, and nothing has left`, async (t) => {
        const peer = await startPeer(t, end)
        for (const host of ['localhost', '127.0.0.1']) {
          assert.deepEqual(await httpRequest(post(`https://${host}:${peer.port}${HOOK_PATH}`)), failure('network_error', false), host)
        }
        await closed(peer)
        assert.equal(peer.connections, 2)
        nothingInClear(peer)
      })
    }

    const atOnce = /** @type {[string, (socket: net.Socket) => void][]} */ ([
      ['ended', (socket) => socket.end()],
      ['dropped', (socket) => socket.destroy()],
      ['reset', (socket) => socket.resetAndDestroy()],
    ])
    for (const [how, end] of atOnce) {
      test(`a connection that is ${how} as the server takes it, before any byte of the handshake: network_error, and nothing has left`, async (t) => {
        const server = await startServer(t, { mute: true, greet: end })
        const result = await httpRequest(post(`https://localhost:${server.port}${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
        assert.deepEqual(result, failure('network_error', false))
        await closed(server)
        assert.equal(server.connections, 1)
        // What arrived before the connection was gone, if anything did, is the start of a handshake.
        const wire = Buffer.concat(server.wire)
        if (wire.length > 0) assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
        for (const clear of ['POST ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
      })
    }

    const noTls = /** @type {[string, Buffer][]} */ ([
      ['the greeting of another protocol', Buffer.from('SSH-2.0-OpenSSH_9.6\r\n', 'latin1')],
      ['sixteen zero bytes', Buffer.alloc(16)],
      ['bytes that follow no rule', pattern(64)],
      ['a record of application data before any handshake', Buffer.from([23, 3, 3, 0, 4, 1, 2, 3, 4])],
      ['a handshake record that does not open with a ServerHello', Buffer.from([22, 3, 3, 0, 4, 14, 0, 0, 0])],
      ['a record that says it is longer than a record may be', Buffer.from([22, 3, 3, 0xff, 0xff, 2, 0, 0, 70])],
      ['a record of a kind the protocol does not have', Buffer.from([99, 3, 3, 0, 2, 2, 40])],
    ])
    for (const [what, bytes] of noTls) {
      test(`the server answers the ClientHello with ${what}: network_error, nothing has left, and the connection is closed`, async (t) => {
        const peer = await startPeer(t, (socket) => socket.write(bytes))
        const result = await httpRequest(post(`https://localhost:${peer.port}${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
        assert.deepEqual(result, failure('network_error', false))
        await closed(peer)
        assert.equal(peer.connections, 1)
        nothingInClear(peer)
      })
    }

    const oldVersions = /** @type {[number, string][]} */ ([
      [2, 'TLS 1.1'],
      [1, 'TLS 1.0'],
      [0, 'SSL 3.0'],
    ])
    for (const [minor, version] of oldVersions) {
      test(`the server settles on ${version} in its ServerHello: the handshake is given up with the alert protocol_version, network_error, and nothing has left`, async (t) => {
        const peer = await startPeer(t, (socket) => socket.write(serverHello(minor)))
        const result = await httpRequest(post(`https://localhost:${peer.port}${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` } }))
        assert.deepEqual(result, failure('network_error', false))
        await closed(peer)
        assert.equal(peer.connections, 1)
        nothingInClear(peer)
        // The last word on the connection is the transport's: a fatal alert (2) that names the version (70).
        const last = recordsOf(peer.wire[0] ?? Buffer.alloc(0)).at(-1)
        assert.deepEqual([last?.type, [...(last?.payload ?? [])]], [21, [2, 70]])
      })
    }

    // Real servers of TLS, which give up the handshake by themselves: each asks for what the transport does not offer.
    const oneCipher = 'ECDHE-ECDSA-CAMELLIA256-SHA384'
    const exacting = /** @type {[string, Parameters<typeof startExactingServer>[1], { version?: string, protocol?: string, cipher?: string }][]} */ ([
      ['speaks no version above TLS 1.1', OLD_VERSIONS, { version: 'TLSv1.1' }],
      ['speaks no protocol but h2 (the transport offers http/1.1 alone)', { ALPNProtocols: ['h2'] }, { protocol: 'h2' }],
      ['takes no cipher but one that the transport does not offer', { maxVersion: 'TLSv1.2', ciphers: oneCipher }, { version: 'TLSv1.2', cipher: oneCipher }],
    ])
    for (const [what, terms, settled] of exacting) {
      test(`a server that ${what} gets no handshake: network_error, and nothing has left`, async (t) => {
        const real = await startExactingServer(t, terms)
        if (real.server === null) {
          t.skip(`this Node gives the test no server that ${what} (${real.why}): nothing was tested here`)
          return
        }
        // The server is what the test says: the client that states its terms settled on them.
        assert.deepEqual(real.met, { ...real.met, ...settled })
        for (const host of ['localhost', '127.0.0.1']) {
          const result = await httpRequest(post(`https://${host}:${real.server.port}${HOOK_PATH}`))
          // Nobody signed the certificate of this server either: the call ended before one was judged.
          assert.deepEqual(result, failure('network_error', false), host)
        }
        await closed(real.server)
        // Three connections, and the one handshake is that of the test's own client.
        assert.deepEqual([real.server.connections, real.handshakes()], [3, 1])
        assert.deepEqual(asked(), [])
      })
    }

    test('a step repeats a post whose handshake failed, as often as retries allows, and does not repeat one whose certificate was refused', async (t) => {
      /**
       * The whole step over the transport itself. Its clock is moved by its
       * waits: none is waited for.
       * @param {number} port
       */
      const step = async (port) => {
        const clock = { t: 0 }
        /** @type {string[]} */
        const written = []
        /** @type {number[]} */
        const waits = []
        const ended = await run({
          env: inputEnv({ webhook: `https://localhost:${port}${HOOK_PATH}`, message: 'the nightly build is green', retries: 2 }),
          write: (text) => {
            written.push(text)
          },
          now: () => clock.t,
          sleep: async (ms) => {
            waits.push(ms)
            clock.t += ms
          },
          random: () => 0.5,
          uuid: () => KEY,
        })
        const lines = written.join('').split(/\r?\n/).filter((line) => line !== '')
        return { exitCode: ended.exitCode, result: ended.result, waits: waits.length, last: lines.at(-1) }
      }

      const alerting = await startPeer(t, (socket) => socket.write(alertRecord(80)))
      assert.deepEqual(await step(alerting.port), {
        exitCode: 1,
        result: { ok: false, code: 'network_error', status: null, attempts: 3, messageId: '' },
        waits: 2,
        last: '::error title=Open Messaging::webhook WH-0007: not posted (network_error): the request could not be delivered',
      })
      await closed(alerting)
      assert.equal(alerting.connections, 3)

      const unsigned = await startServer(t, { tls: CERT })
      assert.deepEqual(await step(unsigned.port), {
        exitCode: 1,
        result: { ok: false, code: 'tls_error', status: null, attempts: 1, messageId: '' },
        waits: 0,
        last: "::error title=Open Messaging::webhook WH-0007: not posted (tls_error): the server's certificate was not accepted",
      })
      await closed(unsigned)
      assert.deepEqual([unsigned.connections, unsigned.requests.length], [1, 0])
      assert.deepEqual(asked(), [])
    })
  })

  // -------------------------------------------------------------------------
  describe('certificates the process trusts (a child process, started with NODE_EXTRA_CA_CERTS)', () => {
    test('a trusted certificate: the post arrives over TLS and its answer comes back, by name, under .localhost and by address', async (t) => {
      const server = await startServer(t, { tls: CERT })
      const hosts = ['localhost', '127.0.0.1', 'gateway.localhost', `${CANISTER}.localhost`]
      const child = await inChild({ trust: CERT.cert, calls: hosts.map((host) => post(`https://${host}:${server.port}${HOOK_PATH}`)) })
      for (const { result } of child.results) {
        const got = answerOf(result)
        assert.deepEqual([got.status, got.text, got.truncated], [200, OK_JSON, false])
      }
      assert.equal(child.results.length, hosts.length)
      assert.deepEqual(
        server.requests.map((seen) => [seen.line, header(seen, 'host')[0], seen.body.toString('utf8')]),
        hosts.map((host) => [`POST ${HOOK_PATH} HTTP/1.1`, `${host}:${server.port}`, BODY.toString('utf8')]),
      )
      // The name is asked for in the handshake; an address is not a name and is not asked for.
      assert.deepEqual(
        server.requests.map((seen) => seen.servername),
        hosts.map((host) => (net.isIP(host) === 0 ? host : false)),
      )
      assert.deepEqual(sortedLines(server.requests[0]?.headers ?? []), sortedLines([...Object.entries(HEADERS), ['host', `localhost:${server.port}`], ['connection', 'close'], ['content-length', String(BODY.length)]]))
      assert.equal(server.connections, hosts.length)
      assert.deepEqual(child.lookups, [])
      await closed(server)
    })

    test('a trusted certificate for another name is refused: tls_error, and nothing has left', async (t) => {
      const certificate = makeCertificate({ names: ['door.localhost'], ips: [] })
      const server = await startServer(t, { tls: certificate })
      const child = await inChild({
        trust: certificate.cert,
        calls: ['other.localhost', 'localhost', 'door.localhost.localhost', '127.0.0.1', 'door.localhost'].map((host) => post(`https://${host}:${server.port}${HOOK_PATH}`)),
      })
      assert.deepEqual(
        child.results.slice(0, 4).map(({ result }) => result),
        [failure('tls_error', false), failure('tls_error', false), failure('tls_error', false), failure('tls_error', false)],
      )
      // The certificate itself is trusted: under its own name the post arrives.
      assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[4]?.result)).status, 200)
      assert.deepEqual(server.requests.map((seen) => header(seen, 'host')[0]), [`door.localhost:${server.port}`])
      assert.deepEqual(child.lookups, [])
      await closed(server)
    })

    test('a host that is asked for by its address is judged by that address: a trusted certificate for the name of this machine, and for no address, is refused: tls_error, and nothing has left', async (t) => {
      const byName = makeCertificate({ names: ['localhost'], ips: [], commonName: 'this machine by its name' })
      const server = await startServer(t, { tls: byName })
      const child = await inChild({
        trust: byName.cert,
        calls: ['127.0.0.1', 'localhost'].map((host) => post(`https://${host}:${server.port}${HOOK_PATH}`)),
      })
      assert.deepEqual(child.results[0]?.result, failure('tls_error', false))
      // The certificate itself is trusted: under the name it is good for, the post arrives.
      assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[1]?.result)).status, 200)
      assert.deepEqual(server.requests.map((seen) => [header(seen, 'host')[0], seen.servername]), [[`localhost:${server.port}`, 'localhost']])
      assert.equal(server.connections, 2)
      assert.deepEqual(child.lookups, [])
      await closed(server)
    })

    test('a trusted certificate that has run out, or is not yet good, is refused: tls_error', async (t) => {
      const expired = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], validFrom: new Date(Date.now() - 10 * DAY), validTo: new Date(Date.now() - DAY) })
      const early = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], validFrom: new Date(Date.now() + DAY), validTo: new Date(Date.now() + 10 * DAY) })
      const past = await startServer(t, { tls: expired })
      const future = await startServer(t, { tls: early })
      const now = await startServer(t, { tls: CERT })
      const child = await inChild({
        trust: `${expired.cert}${early.cert}${CERT.cert}`,
        calls: [past, future, now].map((server) => post(`https://localhost:${server.port}${HOOK_PATH}`)),
      })
      assert.deepEqual(child.results[0]?.result, failure('tls_error', false))
      assert.deepEqual(child.results[1]?.result, failure('tls_error', false))
      // The file of certificates was read: the one that is in date is taken.
      assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[2]?.result)).status, 200)
      assert.deepEqual([past.requests.length, future.requests.length, now.requests.length], [0, 0, 1])
      await closed(past, future, now)
    })

    test('a trusted certificate that marks critical an extension nobody knows is refused as a certificate: tls_error', async (t) => {
      const sound = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], commonName: 'a sound certificate' })
      const made = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], commonName: 'a marked certificate' })
      // The extension basicConstraints (2.5.29.19), which the helper marks critical, gets a number that stands for nothing (2.5.29.99).
      const at = made.der.indexOf(Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x13]))
      assert.notEqual(at, -1, 'the certificate of the helper holds no basicConstraints to rename')
      const der = Buffer.from(made.der)
      der[at + 4] = 0x63
      const marked = pemOf(der)
      const plain = await startServer(t, { tls: sound })
      const odd = await startServer(t, { tls: { key: made.key, cert: marked } })
      const child = await inChild({
        trust: `${sound.cert}${marked}`,
        calls: [plain, odd].map((server) => post(`https://localhost:${server.port}${HOOK_PATH}`)),
        probes: [{ port: odd.port, servername: 'localhost' }],
      })
      // The file of certificates was read: the sound one is taken.
      assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[0]?.result)).status, 200)
      assert.deepEqual(child.results[1]?.result, failure('tls_error', false))
      // It is the certificate that is refused: a client of the child that states nothing of its own refuses it too.
      assert.equal(child.probes[0]?.connected, false)
      assert.deepEqual([plain.requests.length, odd.requests.length], [1, 0])
      await closed(plain, odd)
    })

    test('a certificate that an authority of the process signed is taken; one that another authority signed is refused, shown alone or with the certificate of that authority: tls_error, and nothing has left', async (t) => {
      const known = makeAuthority(AUTHORITY_NAMES[0])
      const unknown = makeAuthority(AUTHORITY_NAMES[1])
      const good = issuedBy(known, { names: ['localhost'], ips: ['127.0.0.1'] })
      const foreign = issuedBy(unknown, { names: ['localhost'], ips: ['127.0.0.1'] })
      const taken = await startServer(t, { tls: good })
      const alone = await startServer(t, { tls: foreign })
      const withAuthority = await startServer(t, { tls: { key: foreign.key, cert: `${foreign.cert}${unknown.cert}` } })
      const child = await inChild({
        trust: known.cert,
        calls: [taken, alone, withAuthority].flatMap((server) => ['localhost', '127.0.0.1'].map((host) => post(`https://${host}:${server.port}${HOOK_PATH}`))),
      })
      // The file of certificates was read, and a certificate made as these are is a sound one: what the authority of the process signed is taken.
      for (const { result } of child.results.slice(0, 2)) assert.equal(answerOf(result).status, 200)
      assert.deepEqual(
        child.results.slice(2).map(({ result }) => result),
        [failure('tls_error', false), failure('tls_error', false), failure('tls_error', false), failure('tls_error', false)],
      )
      assert.deepEqual([taken.connections, alone.connections, withAuthority.connections], [2, 2, 2])
      assert.deepEqual([taken.requests.length, alone.requests.length, withAuthority.requests.length], [2, 0, 0])
      assert.equal(Buffer.concat([...alone.wire, ...withAuthority.wire]).length, 0, 'bytes of a request arrived at a server whose certificate was refused')
      assert.deepEqual(child.lookups, [])
      await closed(taken, alone, withAuthority)
    })

    test('NODE_TLS_REJECT_UNAUTHORIZED=0 at the start of the process: a certificate nobody signed is refused all the same', async (t) => {
      const server = await startServer(t, { tls: CERT })
      const url = `https://localhost:${server.port}${HOOK_PATH}`
      const child = await inChild({
        env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' },
        calls: [post(url, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }), post(url), post(`https://127.0.0.1:${server.port}${HOOK_PATH}`, { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } })],
        probes: [{ port: server.port, servername: 'localhost' }],
      })
      for (const { result } of child.results) assert.deepEqual(result, failure('tls_error', false))
      // The variable was in force in that process: its own client, which states no check, took the certificate.
      assert.deepEqual(child.probes, [{ connected: true, authorized: false, code: '' }])
      await closed(server)
      assert.equal(server.requests.length, 0)
      assert.equal(Buffer.concat(server.wire).length, 0)
    })

    test('a process that is started with a lower floor for the version of TLS: the transport still gets no handshake below TLS 1.2, network_error, and nothing has left', async (t) => {
      const old = await startExactingServer(t, OLD_VERSIONS)
      if (old.server === null) {
        t.skip(`this Node gives the test no server that speaks no version above TLS 1.1 (${old.why}): nothing was tested here`)
        return
      }
      assert.equal(old.met.version, 'TLSv1.1')
      const child = await inChild({
        trust: CERT.cert,
        // What Node itself offers to go below TLS 1.2: a lower floor, and the ciphers of the old versions.
        env: { NODE_OPTIONS: '--tls-min-v1.0 --tls-cipher-list=DEFAULT@SECLEVEL=0' },
        calls: ['localhost', '127.0.0.1'].map((host) => post(`https://${host}:${old.server.port}${HOOK_PATH}`, { deadlineMs: 2000 })),
        probes: [{ port: old.server.port, servername: 'localhost' }],
      })
      assert.deepEqual(child.results.map(({ result }) => result), [failure('network_error', false), failure('network_error', false)])
      assert.deepEqual(child.lookups, [])
      await closed(old.server)
      if (child.probes[0]?.connected !== true) {
        t.diagnostic(`a Node that is started with a lower floor gets no handshake at TLS 1.1 here either (${child.probes[0]?.code}): the floor was not shown to be the transport's own`)
        assert.deepEqual([old.server.connections, old.handshakes()], [4, 1])
        return
      }
      // The floor of that process was lowered: its own client, which states no version, got its handshake and took the certificate.
      // The process trusts this certificate, so what the transport refused is the version.
      assert.deepEqual(child.probes, [{ connected: true, authorized: true, code: '' }])
      // Four connections, and two handshakes: that of the test's own client and that of the child's. The transport has none.
      assert.deepEqual([old.server.connections, old.handshakes()], [4, 2])
    })

    test('after a handshake with a trusted certificate, a request that gets no answer has left: timeout, sent', async (t) => {
      const server = await startServer(t, { tls: CERT, respond: () => {} })
      // The deadline holds the first TLS handshake of a new process, which a busy runner can make last longer than 300 ms.
      const child = await inChild({ trust: CERT.cert, calls: [post(`https://localhost:${server.port}${HOOK_PATH}`, { deadlineMs: 2_000 })] })
      assert.deepEqual(child.results[0]?.result, failure('timeout', true))
      about(child.results[0]?.ms ?? 0, 2_000)
      assert.equal(server.requests.length, 1)
      await closed(server)
    })

    test('after an answer, timeouts at every stage and a failure nothing of the transport keeps the process alive: the child ends by itself', async (t) => {
      const answers = await startServer(t)
      const silent = await startServer(t, { respond: () => {} })
      const overTls = await startServer(t, { tls: CERT, respond: () => {} })
      const mute = await startServer(t, { mute: true })
      const half = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\nhalf') })
      const long = await startServer(t, { respond: (socket) => socket.write(answer(200, {}, pattern(50_000))) })
      const gone = await unusedPort()
      const child = await inChild({
        trust: CERT.cert,
        calls: [
          post(urlOf(answers)),
          post(urlOf(silent), { deadlineMs: 250 }),
          // The first TLS handshake of the process: given time, as in the test before.
          post(`https://localhost:${overTls.port}${HOOK_PATH}`, { deadlineMs: 2_000 }),
          post(`https://localhost:${mute.port}${HOOK_PATH}`, { deadlineMs: 250 }),
          post(`https://chat.test${HOOK_PATH}`, { deadlineMs: 250, env: { https_proxy: `http://127.0.0.1:${silent.port}` } }),
          post(urlOf(half), { deadlineMs: 250 }),
          post(urlOf(long)),
          post(`http://127.0.0.1:${gone}${HOOK_PATH}`, { deadlineMs: 8000 }),
        ],
      })
      assert.deepEqual(
        child.results.map(({ result }) => (result.kind === 'answer' ? `${result.status}${result.truncated ? ', cut' : ''}` : `${result.code}, ${result.sent ? 'sent' : 'not sent'}`)),
        ['200', 'timeout, sent', 'timeout, sent', 'timeout, not sent', 'timeout, not sent', 'timeout, sent', '200, cut', 'network_error, not sent'],
      )
      // The servers that never answer still hold their end open; inChild() has seen the child end by itself.
      await closed(answers, silent, overTls, mute, half, long)
    })

    test('after certificates that were refused and handshakes that failed, nothing of the transport keeps the process alive: the child ends by itself, long before the deadline of its calls', async (t) => {
      const known = makeAuthority(AUTHORITY_NAMES[0])
      const unsigned = await startServer(t, { tls: CERT })
      const foreign = await startServer(t, { tls: issuedBy(makeAuthority(AUTHORITY_NAMES[1]), { names: ['localhost'], ips: ['127.0.0.1'] }) })
      const otherName = await startServer(t, { tls: issuedBy(known, { names: ['door.localhost'], ips: [] }) })
      // None of the servers that follow ends a connection: each holds its end open until the child lets go of it.
      let alerts = 0
      const alerting = await startPeer(t, (socket) => {
        socket.write(alertRecord(ALERTS[alerts]?.[0] ?? 0))
        alerts += 1
      })
      const inClear = await startPeer(t, (socket) => socket.write(answer(400, { 'content-type': 'text/plain' }, 'this port speaks no TLS')))
      const oldVersion = await startPeer(t, (socket) => socket.write(serverHello(2)))
      const alertingProxy = await startPeer(t, (socket) => socket.write(alertRecord(40)))
      const behind = await startPeer(t, (socket) => socket.write(alertRecord(80)))
      const proxy = await openProxy(t, { routes: { 'alert.test:443': behind.port, 'chat.test:443': unsigned.port } })
      // A minute for each call: a timer or a connection that one of them left behind would hold the child long past the time it is given.
      const patient = { deadlineMs: 60_000 }
      const direct = (/** @type {Server} */ server) => post(`https://localhost:${server.port}${HOOK_PATH}`, patient)
      const child = await inChild({
        trust: known.cert,
        calls: [
          direct(unsigned),
          direct(foreign),
          direct(otherName),
          ...ALERTS.map(() => direct(alerting)),
          direct(inClear),
          direct(oldVersion),
          post(`https://chat.test${HOOK_PATH}`, { ...patient, env: { https_proxy: `https://localhost:${alertingProxy.port}` } }),
          post(`https://chat.test${HOOK_PATH}`, { ...patient, env: { https_proxy: `https://localhost:${unsigned.port}` } }),
          post(`https://alert.test${HOOK_PATH}`, { ...patient, env: { https_proxy: proxy.url } }),
          post(`https://chat.test${HOOK_PATH}`, { ...patient, env: { https_proxy: proxy.url } }),
        ],
      })
      assert.deepEqual(
        child.results.map(({ result }) => (result.kind === 'answer' ? `${result.status}` : `${result.code}, ${result.sent ? 'sent' : 'not sent'}`)),
        [
          'tls_error, not sent',
          'tls_error, not sent',
          'tls_error, not sent',
          ...ALERTS.map(() => 'network_error, not sent'),
          'network_error, not sent',
          'network_error, not sent',
          'network_error, not sent',
          'tls_error, not sent',
          'network_error, not sent',
          'tls_error, not sent',
        ],
      )
      // Every call was made, and each made one connection: straight to its server, to the proxy, or through the tunnel.
      assert.equal(alerts, ALERTS.length)
      assert.deepEqual(
        [unsigned, foreign, otherName, alerting, inClear, oldVersion, alertingProxy, behind].map((server) => server.connections),
        [3, 1, 1, ALERTS.length, 1, 1, 1, 1],
      )
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['alert.test:443', 'tunnelled'], ['chat.test:443', 'tunnelled']])
      assert.deepEqual([unsigned.requests.length, foreign.requests.length, otherName.requests.length], [0, 0, 0])
      assert.deepEqual(child.lookups, [])
      await closed(unsigned, foreign, otherName, alerting, inClear, oldVersion, alertingProxy, behind)
    })
  })

  // -------------------------------------------------------------------------
  describe('the proxy variables', () => {
    for (const name of ['https_proxy', 'HTTPS_PROXY']) {
      test(`${name}: an https address that is not this machine is asked for at the proxy by CONNECT, and the handshake goes through the tunnel`, async (t) => {
        const door = await startServer(t, { tls: CERT })
        const proxy = await openProxy(t, { routes: { 'chat.test:443': door.port } })
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { [name]: proxy.url } }))
        assert.deepEqual(
          proxy.connects.map((connect) => [connect.authority, connect.headers['host'], connect.outcome]),
          [['chat.test:443', 'chat.test:443', 'tunnelled']],
        )
        assert.deepEqual(proxy.requests, [])
        // Nobody signed the certificate behind the tunnel: the handshake got there, the request did not.
        assert.deepEqual(result, failure('tls_error', false))
        await closed(door)
        assert.deepEqual([door.connections, door.requests.length], [1, 0])
        assert.deepEqual(asked(), [])
      })
    }

    test('an address with a port of its own is asked for with that port', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t, { routes: { 'door.chat.test:8443': door.port } })
      const result = await httpRequest(post(`https://door.chat.test:8443${KEYLESS_PATH}`, { env: { https_proxy: proxy.url } }))
      assert.deepEqual(result, failure('tls_error', false))
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['door.chat.test:8443', 'tunnelled']])
      await closed(door)
      assert.deepEqual(asked(), [])
    })

    test('with https_proxy and HTTPS_PROXY both set, the one in lower case is asked', async (t) => {
      const lower = await openProxy(t)
      const upper = await openProxy(t)
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: lower.url, HTTPS_PROXY: upper.url } }))
      assert.deepEqual(result, failure('network_error', false))
      assert.deepEqual([lower.connects.length, upper.connects.length], [1, 0])
      assert.deepEqual(asked(), [])
    })

    test('an https address is not sent through http_proxy: the transport goes to the host itself', async (t) => {
      const proxy = await openProxy(t)
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { http_proxy: proxy.url, HTTP_PROXY: proxy.url } }))
      // The test refuses the lookup of the name, which is how far a direct connection gets here.
      assert.deepEqual(asked(), ['chat.test'])
      assert.deepEqual(result, failure('network_error', false))
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
    })

    test('http_proxy, or HTTP_PROXY, for an http address that is not this machine: the request goes through a tunnel and its answer comes back', async (t) => {
      for (const name of ['http_proxy', 'HTTP_PROXY']) {
        const server = await startServer(t)
        const proxy = await openProxy(t, { routes: { 'chat.test:8080': server.port } })
        const result = await httpRequest(post(`http://chat.test:8080${HOOK_PATH}`, { env: { [name]: proxy.url }, deadlineMs: 1500 }))
        assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['chat.test:8080', 'tunnelled']], name)
        assert.deepEqual(asked(), [], name)
        assert.equal(server.requests.length, 1, name)
        assert.equal(server.requests[0]?.line, `POST ${HOOK_PATH} HTTP/1.1`)
        assert.deepEqual(header(server.requests[0], 'host'), ['chat.test:8080'])
        assert.deepEqual(header(server.requests[0], 'proxy-authorization'), [])
        assert.deepEqual(server.requests[0]?.body, BODY)
        const got = answerOf(result)
        assert.deepEqual([got.status, got.text, got.truncated], [200, OK_JSON, false], name)
        await closed(server)
      }
    })

    test('an http address is not sent through https_proxy: the transport goes to the host itself', async (t) => {
      const proxy = await openProxy(t)
      const result = await httpRequest(post(`http://chat.test:8080${HOOK_PATH}`, { env: { https_proxy: proxy.url, HTTPS_PROXY: proxy.url } }))
      assert.deepEqual(asked(), ['chat.test'])
      assert.deepEqual(result, failure('network_error', false))
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
    })

    const lists = /** @type {[string, Record<string, string>][]} */ ([
      ['the host itself', { no_proxy: 'door.chat.test' }],
      ['the host in another letter case', { no_proxy: 'Door.Chat.TEST' }],
      ['a domain the host is under', { no_proxy: 'chat.test' }],
      ['that domain with a dot before it', { no_proxy: '.chat.test' }],
      ['the star', { no_proxy: '*' }],
      ['the host with its port', { no_proxy: 'door.chat.test:8443' }],
      ['the host among others', { no_proxy: 'other.test, door.chat.test ,third.test:8080' }],
      ['NO_PROXY in capitals', { NO_PROXY: 'door.chat.test' }],
    ])
    for (const [label, list] of lists) {
      test(`no_proxy lists ${label}: the proxy is not asked, and the transport goes to the host itself`, async (t) => {
        const proxy = await openProxy(t)
        const result = await httpRequest(post(`https://door.chat.test:8443${HOOK_PATH}`, { env: { https_proxy: proxy.url, HTTPS_PROXY: proxy.url, ...list } }))
        assert.deepEqual(asked(), ['door.chat.test'])
        assert.deepEqual(result, failure('network_error', false))
        assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
      })
    }

    const others = /** @type {[string, Record<string, string>][]} */ ([
      ['another host', { no_proxy: 'other.test' }],
      ['the host at another port', { no_proxy: 'door.chat.test:9443' }],
      ['a name the host merely ends with', { no_proxy: 'at.test' }],
      ['a name the host merely begins with', { no_proxy: 'door.chat' }],
      ['a longer name', { no_proxy: 'door.chat.test.elsewhere.test' }],
      ['nothing at all', { no_proxy: ' , ' }],
    ])
    for (const [label, list] of others) {
      test(`no_proxy lists ${label}: the proxy is asked`, async (t) => {
        const proxy = await openProxy(t)
        const result = await httpRequest(post(`https://door.chat.test:8443${HOOK_PATH}`, { env: { https_proxy: proxy.url, ...list } }))
        assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['door.chat.test:8443', 'no_route']])
        assert.deepEqual(result, failure('network_error', false))
        assert.deepEqual(asked(), [])
      })
    }

    test('this machine is never asked for at a proxy, whichever variables are set', async (t) => {
      const server = await startServer(t)
      const secure = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t)
      const env = { https_proxy: proxy.url, HTTPS_PROXY: proxy.url, http_proxy: proxy.url, HTTP_PROXY: proxy.url }
      const hosts = ['127.0.0.1', 'localhost', 'gateway.localhost', `${CANISTER}.localhost`]
      for (const host of hosts) {
        const result = await httpRequest(post(urlOf(server, host), { env }))
        assert.equal(answerOf(result).status, 200, host)
      }
      for (const host of ['127.0.0.1', 'localhost']) {
        assert.deepEqual(await httpRequest(post(`https://${host}:${secure.port}${HOOK_PATH}`, { env })), failure('tls_error', false), host)
      }
      await closed(server, secure)
      assert.deepEqual([server.connections, server.requests.length, secure.connections], [hosts.length, hosts.length, 2])
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
      assert.deepEqual(asked(), [])
    })

    test('::1 is this machine too', async (t) => {
      /** @type {Server} */
      let server
      try {
        server = await startServer(t, { host: '::1' })
      } catch {
        t.skip('this machine has no ::1 to listen on: nothing was tested')
        return
      }
      const proxy = await openProxy(t)
      const result = await httpRequest(post(`http://[::1]:${server.port}${HOOK_PATH}`, { env: { http_proxy: proxy.url, HTTP_PROXY: proxy.url, https_proxy: proxy.url } }))
      assert.equal(answerOf(result).status, 200)
      assert.deepEqual([proxy.connects.length, proxy.requests.length], [0, 0])
      await closed(server)
    })

    test('the credentials in the address of the proxy are sent as Basic, percent-decoded', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const credentials = { username: 'ci runner@build', password: `p@ss:w/rd %7 ${String.fromCharCode(0xe9)}` }
      const proxy = await openProxy(t, { credentials, routes: { 'chat.test:443': door.port } })
      assert.match(proxy.authUrl, /ci%20runner%40build:p%40ss%3Aw%2Frd%20%257%20%C3%A9@/)
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: proxy.authUrl } }))
      const expected = `Basic ${Buffer.from(`${credentials.username}:${credentials.password}`, 'utf8').toString('base64')}`
      assert.deepEqual(proxy.connects.map((connect) => [connect.proxyAuthorization, connect.status, connect.outcome]), [[expected, 200, 'tunnelled']])
      assert.deepEqual(result, failure('tls_error', false))
      await closed(door)
      assert.equal(door.connections, 1)
    })

    test('a user name alone is sent with an empty password, and an address with no credentials sends none', async (t) => {
      const named = await openProxy(t, { credentials: { username: 'ci', password: '' } })
      await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://ci@127.0.0.1:${named.port}` } }))
      assert.deepEqual(named.connects.map((connect) => [connect.proxyAuthorization, connect.outcome]), [[`Basic ${Buffer.from('ci:').toString('base64')}`, 'no_route']])
      const open = await openProxy(t)
      await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: open.url } }))
      assert.deepEqual(open.connects.map((connect) => [connect.proxyAuthorization, connect.outcome]), [[null, 'no_route']])
      assert.deepEqual(asked(), [])
    })

    test('a percent sign that starts no escape is sent as it is written, in the password and in the user name', async (t) => {
      const there = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n') })
      const written = ['ci:100%sure', 'ci:half%2', '50%off:hunter2hunter2']
      /** @type {(string | null)[]} */
      const sent = []
      for (const credentials of written) {
        const before = there.requests.length
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://${credentials}@127.0.0.1:${there.port}` } }))
        assert.deepEqual(result, failure('network_error', false), credentials)
        const basic = header(there.requests[before], 'proxy-authorization')[0]
        sent.push(basic === undefined ? null : Buffer.from(basic.replace(/^Basic /, ''), 'base64').toString('utf8'))
      }
      await closed(there)
      // Null: the proxy was sent no CONNECT, or one with no credentials.
      assert.deepEqual(sent, written)
      assert.deepEqual(asked(), [])
    })

    test('the credentials of a proxy are sent byte for byte as they read: an escape as its byte, whatever byte that is, and a percent sign that starts no escape as it is written', async (t) => {
      const there = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n') })
      /** @type {[string, (string | number)[]][]} The credentials as the variable writes them, and the bytes that are sent. */
      const rows = [
        // A percent sign that starts no escape.
        ['ci:sure100%', ['ci:sure100%']],
        ['ci:%', ['ci:%']],
        ['%:%', ['%:%']],
        ['ci:half%2', ['ci:half%2']],
        ['ci:%2', ['ci:%2']],
        ['ci:a%zzb', ['ci:a%zzb']],
        ['ci:%4g', ['ci:%4g']],
        ['ci:%g4', ['ci:%g4']],
        ['ci:100%%', ['ci:100%%']],
        ['sure100%:hunter2hunter2', ['sure100%:hunter2hunter2']],
        // An escape beside one: each is read once, from left to right.
        ['ci:%%41', ['ci:%A']],
        ['ci:%2541', ['ci:%41']],
        ['ci:%25%4', ['ci:%%4']],
        // Escapes of bytes that spell a character together.
        ['ci:caf%C3%A9', ['ci:caf', 0xc3, 0xa9]],
        ['ci:caf%c3%a9', ['ci:caf', 0xc3, 0xa9]],
        ['ci:%F0%9F%94%91', ['ci:', 0xf0, 0x9f, 0x94, 0x91]],
        // The same characters as they are: an address holds them as those escapes.
        [`ci:caf${E_ACUTE}`, ['ci:caf', 0xc3, 0xa9]],
        [`ci:${KEY_SIGN}`, ['ci:', 0xf0, 0x9f, 0x94, 0x91]],
        // Escapes of bytes that spell nothing by themselves.
        ['ci:%ff', ['ci:', 0xff]],
        ['ci:%e9', ['ci:', 0xe9]],
        ['ci:%C3', ['ci:', 0xc3]],
        ['ci:%C3%', ['ci:', 0xc3, '%']],
        ['ci:%00', ['ci:', 0x00]],
        ['%ff%:x%fe', [0xff, '%:x', 0xfe]],
        // What an address holds as an escape is sent as the character itself.
        ['ci:p@ss^word', ['ci:p@ss^word']],
        ['c%3Ai:w%3Ard', ['c:i:w:rd']],
        // A tab is no part of an address: the password goes without it.
        ['ci:pa\tss-word', ['ci:pass-word']],
      ]
      for (const [written, sent] of rows) {
        const before = there.requests.length
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://${written}@127.0.0.1:${there.port}` } }))
        const where = JSON.stringify(written)
        assert.deepEqual(result, failure('network_error', false), where)
        assert.equal(there.requests.length, before + 1, `${where}: the proxy was sent no CONNECT`)
        const basic = header(there.requests[before], 'proxy-authorization')
        assert.equal(basic.length, 1, where)
        assert.match(basic[0] ?? '', /^Basic [A-Za-z0-9+/]+=*$/, where)
        assert.deepEqual(Buffer.from((basic[0] ?? '').slice('Basic '.length), 'base64'), bytesOf(sent), where)
      }
      await closed(there)
      assert.equal(there.connections, rows.length)
      assert.deepEqual(asked(), [])
    })

    test('the proxy is told the host and the port, and nothing else of the request', async (t) => {
      const listening = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n') })
      const result = await httpRequest(
        post(`https://door.chat.test:8443${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` }, env: { https_proxy: `http://ci:hunter2hunter2@127.0.0.1:${listening.port}` } }),
      )
      assert.deepEqual(result, failure('network_error', false))
      await closed(listening)
      const seen = listening.requests[0]
      assert.equal(seen?.line, 'CONNECT door.chat.test:8443 HTTP/1.1')
      assert.deepEqual(header(seen, 'host'), ['door.chat.test:8443'])
      assert.deepEqual(header(seen, 'proxy-authorization'), [`Basic ${Buffer.from('ci:hunter2hunter2').toString('base64')}`])
      for (const name of ['authorization', 'idempotency-key', 'content-type', 'content-length', 'accept']) assert.deepEqual(header(seen, name), [], name)
      const wire = Buffer.concat(listening.wire)
      for (const kept of [SECRET, HOOK_PATH, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(kept), false)
      assert.equal(wire.toString('latin1').endsWith('\r\n\r\n'), true, 'bytes followed the CONNECT')
    })

    for (const status of [301, 403, 407, 500, 502, 503]) {
      test(`a proxy that answers CONNECT with ${status}: network_error, and nothing has left`, async (t) => {
        const door = await startServer(t, { tls: CERT })
        const proxy = await openProxy(t, { routes: { 'chat.test:443': door.port } })
        proxy.refuseWith(status)
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: proxy.url } }))
        assert.deepEqual(result, failure('network_error', false))
        assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.status]), [['chat.test:443', status]])
        await sleep(40)
        assert.equal(door.connections, 0)
        assert.deepEqual(asked(), [])
      })
    }

    test('a proxy that wants credentials and gets none, or wrong ones, answers 407: network_error, and nothing has left', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t, { credentials: { username: 'ci', password: 'hunter2hunter2' }, routes: { 'chat.test:443': door.port } })
      for (const url of [proxy.url, proxy.urlWith('ci', 'another-word'), proxy.urlWith('someone', 'hunter2hunter2')]) {
        assert.deepEqual(await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: url } })), failure('network_error', false))
      }
      assert.deepEqual(proxy.connects.map((connect) => [connect.status, connect.outcome]), [[407, 'no_credentials'], [407, 'no_credentials'], [407, 'no_credentials']])
      await sleep(40)
      assert.equal(door.connections, 0)
    })

    test('a 200 to CONNECT opens the tunnel also when it comes in pieces, with headers of its own, or as HTTP/1.0', async (t) => {
      const heads = [
        ['HTTP/1.1 200 Conn', 'ection Established\r\nvia: 1.1 a-proxy\r\n', '\r\n'],
        ['HTTP/1.0 200 OK\r\n\r\n'],
      ]
      for (const head of heads) {
        const door = await startServer(t, { tls: CERT })
        const proxy = await startServer(t, { respond: tunnelTo(door.port, head) })
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${proxy.port}` } }))
        // Nobody signed the certificate behind the tunnel: the handshake got there, the request did not.
        assert.deepEqual(result, failure('tls_error', false), JSON.stringify(head))
        await closed(door, proxy)
        assert.deepEqual([door.connections, door.requests.length], [1, 0], JSON.stringify(head))
      }
      assert.deepEqual(asked(), [])
    })

    test('the answer to CONNECT is held to 8 192 bytes however it is cut: a longer 200 opens no tunnel, whole or in pieces, and one of 8 192 bytes opens it either way', async (t) => {
      /** @param {number} total The length of the whole answer, in bytes. */
      const headOf = (total) => {
        const start = 'HTTP/1.1 200 Connection Established\r\nx-fill: '
        const end = '\r\n\r\n'
        return start + 'a'.repeat(total - start.length - end.length) + end
      }
      /** @param {string} text */
      const inPieces = (text) => [text.slice(0, 4000), text.slice(4000, 8000), text.slice(8000)]
      for (const [total, expected] of /** @type {[number, ReturnType<typeof failure>][]} */ ([
        [9216, failure('network_error', false)],
        [8193, failure('network_error', false)],
        // The tunnel opened: the handshake reached the door behind it, whose certificate nobody signed.
        [8192, failure('tls_error', false)],
      ])) {
        const head = headOf(total)
        assert.equal(head.length, total)
        for (const pieces of [[head], inPieces(head)]) {
          const door = await startServer(t, { tls: CERT })
          const proxy = await startServer(t, { respond: tunnelTo(door.port, pieces) })
          const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${proxy.port}` }, deadlineMs: 4000 }))
          assert.deepEqual(result, expected, `${total} bytes in ${pieces.length} piece(s)`)
          await closed(door, proxy)
        }
      }
      assert.deepEqual(asked(), [])
    })

    test('a proxy that sends bytes after its 200 is refused: network_error, nothing has left, and its bytes are not read as an answer', async (t) => {
      const forged = answer(200, { 'content-type': JSON_TYPE }, OK_JSON)
      for (const extra of [forged, Buffer.from('\n'), Buffer.from([0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])]) {
        const meddling = await startServer(t, { respond: (socket) => socket.write(Buffer.concat([Buffer.from('HTTP/1.1 200 Connection Established\r\n\r\n'), extra])) })
        for (const [url, name] of [[`http://chat.test:8080${HOOK_PATH}`, 'http_proxy'], [`https://chat.test${HOOK_PATH}`, 'https_proxy']]) {
          const result = await httpRequest(post(String(url), { env: { [String(name)]: `http://127.0.0.1:${meddling.port}` }, deadlineMs: 2000 }))
          assert.deepEqual(result, failure('network_error', false), `${name}, ${extra.length} more bytes`)
        }
        await closed(meddling)
        assert.deepEqual(meddling.requests.map((seen) => seen.method), ['CONNECT', 'CONNECT'])
        // Each connection carried the CONNECT and nothing after it.
        for (const wire of meddling.wire) assert.equal(wire.toString('latin1').endsWith('\r\n\r\n'), true)
      }
      assert.deepEqual(asked(), [])
    })

    test('a proxy whose answer to CONNECT is no 200, or no HTTP, opens no tunnel', async (t) => {
      for (const head of ['HTTP/1.1 2000 OK\r\n\r\n', 'HTTP/1.1 20 OK\r\n\r\n', 'HTTP/2 200\r\n\r\n', 'OK 200\r\n\r\n', '200 Connection Established\r\n\r\n']) {
        const odd = await startServer(t, { respond: (socket) => socket.write(head) })
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${odd.port}` }, deadlineMs: 2000 }))
        assert.deepEqual(result, failure('network_error', false), JSON.stringify(head))
        await closed(odd)
      }
    })

    test('a proxy that ends the connection without an answer, or as it takes it: network_error, and nothing has left', async (t) => {
      const ending = await startServer(t, { respond: (socket) => socket.end() })
      const dropping = await startServer(t, { greet: (socket) => socket.destroy() })
      for (const server of [ending, dropping]) {
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${server.port}` } }))
        assert.deepEqual(result, failure('network_error', false))
      }
      await closed(ending, dropping)
      assert.deepEqual(asked(), [])
    })

    test('a proxy that is not there is not gone around: network_error, nothing has left, and the host is not looked for', async () => {
      const port = await unusedPort()
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${port}` }, deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', false))
      assert.deepEqual(asked(), [])
    })

    test('a proxy in a scheme that is neither http nor https is not gone through and not gone past: the call fails before anything is sent', async (t) => {
      const there = await startServer(t, { mute: true })
      for (const scheme of ['socks5', 'socks5h', 'socks4', 'ftp']) {
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `${scheme}://127.0.0.1:${there.port}` } }))
        assert.deepEqual(result, failure('proxy_error', false), scheme)
      }
      const plain = await httpRequest(post(`http://chat.test:8080${HOOK_PATH}`, { env: { http_proxy: `socks5://127.0.0.1:${there.port}` } }))
      assert.deepEqual(plain, failure('proxy_error', false))
      await sleep(40)
      assert.equal(there.connections, 0)
      assert.deepEqual(asked(), [])
    })

    test('a proxy variable whose value reads as no address is not gone past either: the call fails at once, before anything is sent', async () => {
      for (const value of ['not an address', 'http://', 'http://:3128']) {
        const { result, ms } = await timed(post(`https://chat.test${HOOK_PATH}`, { env: { HTTPS_PROXY: value } }))
        assert.deepEqual(result, failure('proxy_error', false), value)
        assert.ok(ms < 1000, `${value}: the call took ${Math.round(ms)} ms`)
      }
      assert.deepEqual(asked(), [])
    })

    test('a proxy written as a host and a port, with no scheme, is asked as an http proxy: it is not gone past', async (t) => {
      const there = await startServer(t, { respond: (socket) => socket.write('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n') })
      const values = [`localhost:${there.port}`, `proxy.localhost:${there.port}`, `127.0.0.1:${there.port}`, `ci:hunter2hunter2@localhost:${there.port}`]
      for (const value of values) {
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: value } }))
        assert.deepEqual(asked(), [], `${value}: the transport went to the host itself, past the proxy`)
        assert.deepEqual(result, failure('network_error', false), value)
      }
      await closed(there)
      assert.deepEqual(there.requests.map((seen) => seen.line), values.map(() => 'CONNECT chat.test:443 HTTP/1.1'))
      assert.deepEqual(there.requests.map((seen) => header(seen, 'proxy-authorization')), [[], [], [], [`Basic ${Buffer.from('ci:hunter2hunter2').toString('base64')}`]])
    })

    test('a proxy whose answer to CONNECT never ends is not read without end: the call fails long before the deadline, and nothing has left', async (t) => {
      const endless = await startServer(t, {
        respond: (socket) => {
          socket.write('HTTP/1.1 200 Connection Established\r\n')
          const timer = setInterval(() => socket.write(`x-fill: ${'a'.repeat(4000)}\r\n`), 2)
          socket.on('close', () => clearInterval(timer))
        },
      })
      const { result, ms } = await timed(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://127.0.0.1:${endless.port}` }, deadlineMs: 8000 }))
      assert.deepEqual(result, failure('network_error', false))
      assert.ok(ms < 4000, `the call took ${Math.round(ms)} ms`)
      await closed(endless)
      assert.deepEqual(asked(), [])
    })

    test('a proxy that is named under .localhost is connected to on loopback, and no resolver is asked', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t, { routes: { 'chat.test:443': door.port } })
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://proxy.localhost:${proxy.port}` } }))
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['chat.test:443', 'tunnelled']])
      assert.deepEqual(result, failure('tls_error', false))
      assert.deepEqual(asked(), [])
      await closed(door)
    })

    test('a proxy at ::1, written in brackets, is asked there', async (t) => {
      /** @type {Server} */
      let there
      try {
        there = await startServer(t, { host: '::1', respond: (socket) => socket.write('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n') })
      } catch {
        t.skip('this machine has no ::1 to listen on: nothing was tested')
        return
      }
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `http://[::1]:${there.port}` } }))
      assert.deepEqual(result, failure('network_error', false))
      await closed(there)
      assert.deepEqual(there.requests.map((seen) => seen.line), ['CONNECT chat.test:443 HTTP/1.1'])
      assert.deepEqual(asked(), [])
    })

    test('an IPv6 host is named to the proxy in brackets', async (t) => {
      const proxy = await openProxy(t)
      const result = await httpRequest(post(to('https://[2001:db8::7]:8443/x'), { env: { https_proxy: proxy.url } }))
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.headers['host'], connect.outcome]), [['[2001:db8::7]:8443', '[2001:db8::7]:8443', 'no_route']])
      assert.deepEqual(result, failure('network_error', false))
    })

    test('a proxy that is reached over TLS has its certificate checked like any other: tls_error, and no CONNECT is sent', async (t) => {
      const secureProxy = await startServer(t, { tls: CERT })
      const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `https://localhost:${secureProxy.port}` } }))
      assert.deepEqual(result, failure('tls_error', false))
      await closed(secureProxy)
      assert.equal(secureProxy.requests.length, 0)
      assert.equal(Buffer.concat(secureProxy.wire).length, 0)
      assert.deepEqual(asked(), [])
    })

    /**
     * What a proxy that is named with https saw of a call whose handshake with
     * it failed: a ClientHello, and nothing in clear of the CONNECT, of its
     * own credentials or of the request.
     * @param {Server} proxy
     * @param {string} credentials
     */
    const noConnectInClear = (proxy, credentials) => {
      for (const wire of proxy.wire) {
        assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
        for (const clear of ['CONNECT', 'chat.test', Buffer.from(credentials).toString('base64'), credentials.slice(credentials.indexOf(':') + 1), SECRET, KEY, TOKEN, BODY.toString('utf8')]) {
          assert.equal(wire.includes(clear), false, clear)
        }
      }
    }

    for (const [description, name] of ALERTS) {
      test(`a proxy that is reached over TLS and answers the ClientHello with the fatal alert ${name} (${description}): network_error, never tls_error, and no CONNECT is sent`, async (t) => {
        const proxy = await startPeer(t, (socket) => socket.write(alertRecord(description)))
        const credentials = 'ci:hunter2hunter2'
        for (const host of ['localhost', '127.0.0.1']) {
          const result = await httpRequest(
            post(`https://chat.test${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` }, env: { https_proxy: `https://${credentials}@${host}:${proxy.port}` } }),
          )
          assert.deepEqual(result, failure('network_error', false), host)
        }
        await closed(proxy)
        assert.equal(proxy.connections, 2)
        noConnectInClear(proxy, credentials)
        assert.deepEqual(asked(), [])
      })
    }

    test('a proxy that speaks no TLS and is named with https is not spoken to in clear: network_error, and no CONNECT reaches it', async (t) => {
      const credentials = 'ci:hunter2hunter2'
      // The mock proxy speaks HTTP alone, and drops a connection whose first bytes are none.
      const dropping = await openProxy(t)
      // This one answers them in clear, as a server of HTTP does.
      const answering = await startPeer(t, (socket) => socket.write(answer(400, { 'content-type': 'text/plain' }, 'this port speaks no TLS')))
      for (const port of [dropping.port, answering.port]) {
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` }, env: { HTTPS_PROXY: `https://${credentials}@127.0.0.1:${port}` } }))
        assert.deepEqual(result, failure('network_error', false))
      }
      assert.deepEqual([dropping.connects.length, dropping.requests.length], [0, 0])
      await closed(answering)
      assert.equal(answering.connections, 1)
      noConnectInClear(answering, credentials)
      assert.deepEqual(asked(), [])
    })

    for (const [description, name] of ALERTS) {
      test(`behind a proxy, a host that answers the ClientHello with the fatal alert ${name} (${description}): network_error, nothing has left, and the tunnel is closed`, async (t) => {
        const door = await startPeer(t, (socket) => socket.write(alertRecord(description)))
        const proxy = await openProxy(t, { routes: { 'chat.test:443': door.port } })
        const result = await httpRequest(post(`https://chat.test${HOOK_PATH}`, { headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` }, env: { https_proxy: proxy.url } }))
        assert.deepEqual(result, failure('network_error', false))
        assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['chat.test:443', 'tunnelled']])
        assert.deepEqual(proxy.requests, [])
        await closed(door)
        assert.equal(door.connections, 1)
        const wire = Buffer.concat(door.wire)
        assert.equal(wire[0], 0x16, 'the first byte is not that of a TLS handshake')
        for (const clear of ['POST ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
        assert.deepEqual(asked(), [])
      })
    }
  })

  // -------------------------------------------------------------------------
  describe('through a proxy, with certificates the process trusts (a child process)', () => {
    for (const name of ['https_proxy', 'HTTPS_PROXY']) {
      test(`${name}: the CONNECT is seen at the proxy, the post arrives through the tunnel over TLS, and its answer comes back`, async (t) => {
        const door = await startServer(t, { tls: CERT })
        const credentials = { username: 'ci', password: 'p@ss:word/9 %' }
        const proxy = await openProxy(t, { credentials, routes: { 'chat.test:443': door.port } })
        const child = await inChild({ trust: CERT.cert, calls: [post(`https://chat.test${HOOK_PATH}`, { env: { [name]: proxy.authUrl } })] })
        const got = answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[0]?.result))
        assert.deepEqual([got.status, got.text, got.truncated], [200, OK_JSON, false])
        assert.deepEqual(
          proxy.connects.map((connect) => [connect.authority, connect.proxyAuthorization, connect.outcome]),
          [['chat.test:443', `Basic ${Buffer.from('ci:p@ss:word/9 %').toString('base64')}`, 'tunnelled']],
        )
        // The name is one only the proxy knows: the request can have come no other way.
        assert.deepEqual(child.lookups, [])
        assert.deepEqual([door.connections, door.requests.length], [1, 1])
        const seen = door.requests[0]
        assert.equal(seen?.line, `POST ${HOOK_PATH} HTTP/1.1`)
        assert.equal(seen?.servername, 'chat.test')
        assert.deepEqual(sortedLines(seen?.headers ?? []), sortedLines([...Object.entries(HEADERS), ['host', 'chat.test'], ['connection', 'close'], ['content-length', String(BODY.length)]]))
        assert.deepEqual(seen?.body, BODY)
        await closed(door)
      })
    }

    test('behind a proxy a certificate for another name is refused as it is without one', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t, { routes: { 'elsewhere.test:443': door.port, 'chat.test:443': door.port } })
      const child = await inChild({
        trust: CERT.cert,
        calls: [post(`https://elsewhere.test${HOOK_PATH}`, { env: { https_proxy: proxy.url } }), post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: proxy.url } })],
      })
      assert.deepEqual(child.results[0]?.result, failure('tls_error', false))
      assert.equal(answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[1]?.result)).status, 200)
      assert.deepEqual(proxy.connects.map((connect) => [connect.authority, connect.outcome]), [['elsewhere.test:443', 'tunnelled'], ['chat.test:443', 'tunnelled']])
      assert.deepEqual(door.requests.map((seen) => header(seen, 'host')[0]), ['chat.test'])
      assert.deepEqual(child.lookups, [])
      await closed(door)
    })

    test('a proxy that is itself reached over TLS, with a trusted certificate: the post arrives through it', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const secureProxy = await startServer(t, { tls: CERT, respond: tunnelTo(door.port) })
      const child = await inChild({ trust: CERT.cert, calls: [post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `https://ci:hunter2hunter2@localhost:${secureProxy.port}` } })] })
      const got = answerOf(/** @type {HttpAnswer | HttpFailure} */ (child.results[0]?.result))
      assert.deepEqual([got.status, got.text], [200, OK_JSON])
      assert.deepEqual(secureProxy.requests.map((seen) => [seen.line, seen.servername, header(seen, 'proxy-authorization')[0]]), [
        ['CONNECT chat.test:443 HTTP/1.1', 'localhost', `Basic ${Buffer.from('ci:hunter2hunter2').toString('base64')}`],
      ])
      assert.deepEqual(door.requests.map((seen) => [seen.line, seen.servername, header(seen, 'host')[0]]), [[`POST ${HOOK_PATH} HTTP/1.1`, 'chat.test', 'chat.test']])
      assert.deepEqual(header(door.requests[0], 'proxy-authorization'), [])
      assert.deepEqual(child.lookups, [])
      await closed(door, secureProxy)
    })

    test('a proxy that is reached over TLS is judged by its own name: a trusted certificate for the host that is asked for, and not for the proxy, is refused: tls_error, and no CONNECT is sent', async (t) => {
      const ofTheHost = makeCertificate({ names: ['chat.test'], ips: [], commonName: 'a host of the tests' })
      const secureProxy = await startServer(t, { tls: ofTheHost })
      const child = await inChild({
        trust: ofTheHost.cert,
        calls: ['localhost', '127.0.0.1'].map((host) => post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: `https://ci:hunter2hunter2@${host}:${secureProxy.port}` } })),
        probes: [{ port: secureProxy.port, servername: 'chat.test' }],
      })
      assert.deepEqual(child.results.map(({ result }) => result), [failure('tls_error', false), failure('tls_error', false)])
      // The process trusts this certificate: under the name it is good for, a client of the child takes it.
      assert.deepEqual(child.probes, [{ connected: true, authorized: true, code: '' }])
      assert.deepEqual([secureProxy.connections, secureProxy.requests.length], [3, 0])
      assert.equal(Buffer.concat(secureProxy.wire).length, 0, 'bytes arrived at a proxy whose certificate was refused')
      assert.deepEqual(child.lookups, [])
      await closed(secureProxy)
    })

    test('behind a proxy that is itself reached over TLS the split is the same: an alert of the host is network_error, its certificate that nobody signed is tls_error, nothing has left, and the child ends by itself', async (t) => {
      // The process trusts the certificate of the proxies, and no certificate of a host.
      const ofTheProxy = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'], commonName: 'a proxy of the tests' })
      const alerting = await startPeer(t, (socket) => socket.write(alertRecord(40)))
      const unsigned = await startServer(t, { tls: CERT })
      const toAlerting = await startServer(t, { tls: ofTheProxy, respond: tunnelTo(alerting.port) })
      const toUnsigned = await startServer(t, { tls: ofTheProxy, respond: tunnelTo(unsigned.port) })
      const child = await inChild({
        trust: ofTheProxy.cert,
        // A minute for each call: what one of them left behind would hold the child long past the time it is given.
        calls: [toAlerting, toUnsigned].map((proxy) =>
          post(`https://chat.test${HOOK_PATH}`, { deadlineMs: 60_000, headers: { ...HEADERS, authorization: `Bearer ${TOKEN}` }, env: { https_proxy: `https://ci:hunter2hunter2@localhost:${proxy.port}` } }),
        ),
      })
      assert.deepEqual(child.results.map(({ result }) => result), [failure('network_error', false), failure('tls_error', false)])
      // Each proxy was spoken to over TLS and asked for the host: the handshake that failed is the one behind it.
      for (const proxy of [toAlerting, toUnsigned]) {
        assert.deepEqual(proxy.requests.map((seen) => [seen.line, seen.servername]), [['CONNECT chat.test:443 HTTP/1.1', 'localhost']])
        const wire = Buffer.concat(proxy.wire)
        for (const clear of ['POST ', SECRET, KEY, TOKEN, BODY.toString('utf8')]) assert.equal(wire.includes(clear), false)
      }
      assert.deepEqual([alerting.connections, unsigned.connections, unsigned.requests.length], [1, 1, 0])
      assert.equal(alerting.wire[0]?.[0], 0x16, 'the first byte behind the proxy is not that of a TLS handshake')
      assert.equal(Buffer.concat(alerting.wire).includes('POST '), false)
      assert.equal(Buffer.concat(unsigned.wire).length, 0, 'bytes of a request arrived at a server whose certificate was refused')
      assert.deepEqual(child.lookups, [])
      await closed(alerting, unsigned, toAlerting, toUnsigned)
    })
  })

  // -------------------------------------------------------------------------
  describe('what cannot be sent is not sent', () => {
    const unsendable = /** @type {[string, Partial<HttpRequest> | ((target: Target) => Partial<HttpRequest>)][]} */ ([
      ['a header value with a line break in it (CR LF)', { headers: { ...HEADERS, 'x-run': 'one\r\nx-injected: two' } }],
      ['a header value with a line feed in it', { headers: { ...HEADERS, 'idempotency-key': `${KEY}\nx-injected: two` } }],
      ['a header value with a carriage return in it', { headers: { ...HEADERS, 'x-run': 'one\rtwo' } }],
      ['a header value with a character no header can hold', { headers: { ...HEADERS, 'x-run': `one${String.fromCharCode(0x2028)}two` } }],
      ['a header name with a blank in it', { headers: { ...HEADERS, 'x run': 'one' } }],
      ['a header name with a line break in it', { headers: { ...HEADERS, 'x-run\r\nx-injected': 'one' } }],
      ['an empty header name', { headers: { ...HEADERS, '': 'one' } }],
      ['a path with a blank in it', (target) => ({ target: { ...target, path: '/api/hooks/WH-0007 /x' } })],
      ['a path with a line break in it', (target) => ({ target: { ...target, path: `${HOOK_PATH}\r\nx-injected: two` } })],
    ])
    for (const [what, change] of unsendable) {
      test(`${what}: network_error, nothing has left, and nothing throws`, async (t) => {
        const server = await startServer(t)
        const target = to(urlOf(server))
        const request = post(target, typeof change === 'function' ? change(target) : change)
        /** @type {HttpAnswer | HttpFailure | undefined} */
        let result
        await assert.doesNotReject(async () => {
          result = await httpRequest(request)
        })
        assert.deepEqual(result, failure('network_error', false))
        await closed(server)
        assert.equal(server.requests.length, 0)
        assert.equal(Buffer.concat(server.wire).length, 0, 'bytes of the request arrived')
      })
    }

    test('the same over TLS behind a proxy: the tunnel is closed and nothing has left', async (t) => {
      const door = await startServer(t, { tls: CERT })
      const proxy = await openProxy(t, { routes: { 'chat.test:443': door.port } })
      const child = await inChild({ trust: CERT.cert, calls: [post(`https://chat.test${HOOK_PATH}`, { env: { https_proxy: proxy.url }, headers: { ...HEADERS, 'x-run': 'one\r\nx-injected: two' } })] })
      assert.deepEqual(child.results[0]?.result, failure('network_error', false))
      await closed(door)
      assert.equal(door.requests.length, 0)
      assert.equal(Buffer.concat(door.wire).length, 0)
    })
  })
})
