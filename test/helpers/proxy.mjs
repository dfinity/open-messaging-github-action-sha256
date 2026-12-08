// A mock HTTP proxy on 127.0.0.1: it takes CONNECT, records it, and tunnels
// to the target. It connects to this machine only: a name that is not this
// machine's needs a route to a local port, and has no tunnel without one.
//
//   import { startProxy } from './helpers/proxy.mjs'
//
//   const proxy = await startProxy({ routes: { 'chat.test:443': door.port } })
//   const result = await runAction({
//     inputs: { webhook: `https://chat.test${hook.path}`, message: 'through the proxy' },
//     env: { https_proxy: proxy.url },
//     extraCaCerts: certificate.cert,
//   })
//   // proxy.connects[0].authority === 'chat.test:443'
//   await proxy.close()
//
// startProxy({ credentials, routes })
//   credentials   { username, password }: a CONNECT without them, as `Proxy-Authorization: Basic`,
//                 is answered 407 and gets no tunnel
//   routes        authority -> where the tunnel really goes: a port of 127.0.0.1, a 'host:port' of
//                 this machine, or anything with a `port` (a door)
//   proxy.port, proxy.url           'http://127.0.0.1:<port>'
//   proxy.authUrl                   the same with the required credentials in it
//   proxy.urlWith(username, password)
//   proxy.route(authority, target)  add a route later
//   proxy.refuseWith(status)        answer every CONNECT with this status and no tunnel; null: tunnel again
//   proxy.connects                  every CONNECT: { n, real, authority, proxyAuthorization (the header,
//                                   or null), headers, status, outcome ('tunnelled', 'no_credentials',
//                                   'no_route', 'unreachable', 'refused'), target }
//   proxy.requests                  every request that was no CONNECT ({ method, url, headers }); each
//                                   is answered 405
//   proxy.close()                   closes the proxy and every tunnel
//
// Without a route, an authority of 127.0.0.1, [::1], localhost or a name under .localhost is
// tunnelled to that port of this machine; any other is answered 502.
//
// openTunnel(proxyUrl, authority, { headers, timeoutMs }) -> { status, socket, error }
//   a client for the tests: asks the proxy for a tunnel and gives the connected socket when the
//   answer is 200 (hand it to `send(url, { socket })` of door.mjs); credentials in `proxyUrl` are
//   sent as `Proxy-Authorization: Basic`

import http from 'node:http'
import net from 'node:net'

/**
 * @param {string[]} raw Names and values in turn.
 * @returns {Record<string, string>}
 */
function firstHeaders(raw) {
  /** @type {Record<string, string>} */
  const out = {}
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = (raw[i] ?? '').toLowerCase()
    if (!Object.hasOwn(out, name)) out[name] = raw[i + 1] ?? ''
  }
  return out
}

/**
 * Where an authority of this machine is: null for any other.
 * @param {string} authority `host:port`.
 * @returns {{ host: string, port: number } | null}
 */
function localTarget(authority) {
  const parsed = /^(\[[^\]]+\]|[^:]+):([0-9]{1,5})$/.exec(authority)
  if (parsed === null) return null
  const host = (parsed[1] ?? '').replace(/^\[|\]$/g, '').toLowerCase()
  const port = Number(parsed[2])
  if (port < 1 || port > 65_535) return null
  if (host === '127.0.0.1' || host === 'localhost' || host.endsWith('.localhost')) return { host: '127.0.0.1', port }
  if (host === '::1') return { host: '::1', port }
  return null
}

/** The mock proxy. `startProxy()` makes one and starts it; the header of this file lists what it holds and does. */
export class MockProxy {
  /** @type {http.Server} */
  #server
  /** @type {Set<net.Socket>} */
  #sockets = new Set()
  /** @type {Map<string, { host: string, port: number }>} */
  #routes = new Map()
  /** @type {number | null} */
  #refusal = null
  #closed = false

  /**
   * @param {object} [options]
   * @param {{ username: string, password: string }} [options.credentials]
   * @param {Record<string, number | string | { port: number }>} [options.routes]
   */
  constructor(options = {}) {
    this.credentials = options.credentials ?? null
    /** @type {Record<string, any>[]} Every CONNECT, in order. */
    this.connects = []
    /** @type {Record<string, any>[]} Every request that was no CONNECT. */
    this.requests = []
    this.port = 0
    this.url = ''
    for (const [authority, target] of Object.entries(options.routes ?? {})) this.route(authority, target)
    this.#server = http.createServer((req, res) => {
      req.resume()
      this.requests.push({ method: req.method ?? '', url: req.url ?? '', headers: firstHeaders(req.rawHeaders) })
      const body = 'this mock proxy takes CONNECT only'
      res.writeHead(405, { 'content-type': 'text/plain; charset=utf-8', 'content-length': String(body.length), connection: 'close' })
      res.end(body)
    })
    this.#server.on('connection', (socket) => this.#track(socket))
    this.#server.on('connect', (req, client, head) => this.#onConnect(req, /** @type {net.Socket} */ (client), head))
    this.#server.on('clientError', (_error, socket) => socket.destroy())
  }

  /** @param {net.Socket} socket */
  #track(socket) {
    this.#sockets.add(socket)
    socket.on('close', () => this.#sockets.delete(socket))
    socket.on('error', () => {})
  }

  /** The proxy's address with the required credentials in it. */
  get authUrl() {
    return this.credentials === null ? this.url : this.urlWith(this.credentials.username, this.credentials.password)
  }

  /**
   * The proxy's address with credentials in it.
   * @param {string} username
   * @param {string} password
   * @returns {string}
   */
  urlWith(username, password) {
    return `http://${encodeURIComponent(username)}:${encodeURIComponent(password)}@127.0.0.1:${this.port}`
  }

  /**
   * Say where the tunnel of an authority really goes.
   * @param {string} authority `host:port`, as the client names it.
   * @param {number | string | { port: number }} target A port of 127.0.0.1, a `host:port` of this machine, or anything with a `port`.
   */
  route(authority, target) {
    const to = typeof target === 'number' ? { host: '127.0.0.1', port: target } : typeof target === 'string' ? localTarget(target) : { host: '127.0.0.1', port: target.port }
    if (to === null || !Number.isInteger(to.port) || to.port < 1 || to.port > 65_535) {
      throw new TypeError('a route leads to this machine: a port, or a host:port of 127.0.0.1, [::1] or localhost')
    }
    this.#routes.set(authority.toLowerCase(), to)
  }

  /**
   * Answer every CONNECT with a status and no tunnel; null lets tunnels
   * through again.
   * @param {number | null} status
   */
  refuseWith(status) {
    this.#refusal = status
  }

  /**
   * @returns {Promise<void>}
   */
  listen() {
    return new Promise((resolve, reject) => {
      this.#server.once('error', reject)
      this.#server.listen(0, '127.0.0.1', () => {
        this.#server.removeListener('error', reject)
        this.port = /** @type {net.AddressInfo} */ (this.#server.address()).port
        this.url = `http://127.0.0.1:${this.port}`
        resolve()
      })
    })
  }

  /**
   * Close the proxy and every tunnel.
   * @returns {Promise<void>}
   */
  close() {
    if (this.#closed) return Promise.resolve()
    this.#closed = true
    return new Promise((resolve) => {
      this.#server.close(() => resolve())
      for (const socket of this.#sockets) socket.destroy()
    })
  }

  /**
   * @param {http.IncomingMessage} req
   * @param {net.Socket} client
   * @param {Buffer} head
   */
  #onConnect(req, client, head) {
    const headers = firstHeaders(req.rawHeaders)
    const record = {
      n: this.connects.length + 1,
      real: performance.now(),
      authority: req.url ?? '',
      proxyAuthorization: headers['proxy-authorization'] ?? null,
      headers,
      /** @type {number | null} */
      status: null,
      /** @type {string | null} */
      outcome: null,
      /** @type {string | null} */
      target: null,
    }
    this.connects.push(record)
    client.on('error', () => {})

    /**
     * @param {number} status
     * @param {string} outcome
     * @param {string} [more] Header lines of the answer.
     */
    const refuse = (status, outcome, more = '') => {
      record.status = status
      record.outcome = outcome
      client.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? 'Refused'}\r\n${more}content-length: 0\r\nconnection: close\r\n\r\n`)
    }

    if (this.#refusal !== null) return refuse(this.#refusal, 'refused')
    if (this.credentials !== null) {
      const wanted = `Basic ${Buffer.from(`${this.credentials.username}:${this.credentials.password}`, 'utf8').toString('base64')}`
      if (record.proxyAuthorization !== wanted) return refuse(407, 'no_credentials', 'proxy-authenticate: Basic realm="mock proxy"\r\n')
    }
    const target = this.#routes.get(record.authority.toLowerCase()) ?? localTarget(record.authority)
    if (target === null) return refuse(502, 'no_route')
    record.target = `${target.host}:${target.port}`

    let joined = false
    const upstream = net.connect({ host: target.host, port: target.port })
    this.#track(upstream)
    upstream.once('connect', () => {
      joined = true
      record.status = 200
      record.outcome = 'tunnelled'
      // Nothing follows the head: the client speaks first in the tunnel.
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      client.pipe(upstream)
      upstream.pipe(client)
    })
    upstream.once('error', () => {
      if (!joined) refuse(502, 'unreachable')
      else client.destroy()
    })
    upstream.once('close', () => {
      if (joined) client.destroy()
    })
    client.once('close', () => upstream.destroy())
  }
}

/**
 * Start a mock proxy on 127.0.0.1. The header of this file lists what it
 * takes and what the proxy it returns can do.
 * @param {ConstructorParameters<typeof MockProxy>[0]} [options]
 * @returns {Promise<MockProxy>}
 */
export async function startProxy(options = {}) {
  const proxy = new MockProxy(options)
  await proxy.listen()
  return proxy
}

/**
 * Ask a proxy on this machine for a tunnel. It never rejects.
 * @param {string} proxyUrl The proxy's address; credentials in it are sent as `Proxy-Authorization: Basic`.
 * @param {string} authority `host:port` of the target.
 * @param {{ headers?: Record<string, string>, timeoutMs?: number }} [options]
 * @returns {Promise<{ status: number, socket: net.Socket | null, error?: string }>} The connected socket when the status is 200.
 */
export function openTunnel(proxyUrl, authority, options = {}) {
  const proxy = new URL(proxyUrl)
  return new Promise((resolve) => {
    let settled = false
    let seen = Buffer.alloc(0)
    const socket = net.connect({ host: '127.0.0.1', port: Number(proxy.port) })
    /** @param {{ status: number, socket: net.Socket | null, error?: string }} result */
    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.removeListener('data', onData)
      if (result.socket === null) socket.destroy()
      resolve(result)
    }
    const timer = setTimeout(() => finish({ status: 0, socket: null, error: 'timeout' }), options.timeoutMs ?? 5000)
    /** @param {Buffer} chunk */
    const onData = (chunk) => {
      seen = Buffer.concat([seen, chunk])
      const end = seen.indexOf('\r\n\r\n')
      if (end === -1) return
      const status = Number(/^HTTP\/1\.[01] ([0-9]{3})/.exec(seen.toString('latin1'))?.[1] ?? 0)
      const rest = seen.subarray(end + 4)
      if (status !== 200) return finish({ status, socket: null })
      socket.pause()
      if (rest.length > 0) socket.unshift(rest)
      finish({ status, socket })
    }
    socket.on('data', onData)
    socket.on('error', () => {})
    socket.once('error', (/** @type {any} */ error) => finish({ status: 0, socket: null, error: typeof error?.code === 'string' ? error.code : 'error' }))
    socket.once('close', () => finish({ status: 0, socket: null, error: 'closed' }))
    socket.once('connect', () => {
      let lines = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`
      if (proxy.username !== '' || proxy.password !== '') {
        const credentials = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`
        lines += `Proxy-Authorization: Basic ${Buffer.from(credentials, 'utf8').toString('base64')}\r\n`
      }
      for (const [name, value] of Object.entries(options.headers ?? {})) lines += `${name}: ${value}\r\n`
      socket.write(`${lines}\r\n`)
    })
  })
}
