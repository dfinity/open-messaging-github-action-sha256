// A stand-in for the runner's ID-token service: the HTTP address a job asks
// for its identity token. It listens on 127.0.0.1, checks the request token,
// reads the `audience` parameter and answers `{"value":"<token>"}` with an
// RS256 token signed by a key of its own.
//
//   import { startIssuer } from './helpers/issuer.mjs'
//
//   const issuer = await startIssuer({ now: door.now })    // share the door's clock
//   door.addKey(issuer.kid, issuer.publicKey)              // the door verifies with this key
//   door.addRule(sender, issuer.facts())                   // and trusts the run the tokens state
//   const result = await runAction({ inputs, env: { ...issuer.env } })
//   // issuer.requests[0].audience, issuer.tokens[0], issuer.requests[0].claims
//   await issuer.close()
//
// STARTING
//   startIssuer({ now, claims, header, requestToken, modulusLength })
//     now            the clock, a function that gives milliseconds (Date.now)
//     claims         claims every token carries in place of the usual ones
//     header         the same for the token's header
//     requestToken   the bearer the service asks for (random when not given)
//     modulusLength  a key of its own of this size; without it every stand-in of one process
//                    signs with one shared 2048-bit key
//   issuer.url           ACTIONS_ID_TOKEN_REQUEST_URL: http://127.0.0.1:<port>/<path>?api-version=2.0
//   issuer.requestToken  ACTIONS_ID_TOKEN_REQUEST_TOKEN
//   issuer.env           both, for a child's environment
//   issuer.kid, issuer.publicKey (a KeyObject), issuer.publicKeyPem, issuer.jwk, issuer.privateKey
//   issuer.close()
//
// WHAT IT ANSWERS
//   GET <url>&audience=<audience> with `Authorization: Bearer <requestToken>`:
//     200 `{"value":"<token>"}`
//   another path 404, another method 405, a wrong or missing bearer 401, the address's own query
//   changed or no audience 400: each with a JSON body, and no token.
//
// THE TOKEN
//   header   { typ: 'JWT', alg: 'RS256', x5t, kid }
//   claims   jti, sub, aud (the audience asked for), ref, sha, repository, repository_owner,
//            repository_owner_id, run_id, run_number, run_attempt, repository_visibility,
//            repository_id, actor_id, actor, workflow, head_ref, base_ref, event_name,
//            ref_protected, ref_type, workflow_ref, workflow_sha, job_workflow_ref,
//            job_workflow_sha, runner_environment, iss, nbf (ten minutes before iat),
//            exp (five minutes after iat), iat (the clock's second); `environment` only when set
//   issuer.claims, issuer.header   what every later token carries in place of the usual value;
//                                  a value of undefined takes the claim out:
//                                  issuer.claims.environment = 'production'
//   issuer.facts()                 what a trust rule names of these tokens:
//                                  { ownerId, repositoryId, workflow, event, environment }
//   issuer.mint(audience, { claims, header, lifeS, key })   a token without a request
//   issuer.mintText(headerText, claimsText, key)            a token of two texts as they are given,
//                                  for what JSON.stringify cannot write (a key stated twice,
//                                  a number with a fraction)
//   issuer.rotateKey(modulusLength)   sign with a new key under a new key id from now on
//
// A SCRIPT OF MISBEHAVIOURS FOR THE NEXT REQUESTS
//   issuer.script(entry, ...)   each entry takes the next request that would get a token; issuer.clearScript()
//   an entry is one of these names
//     'other_audience'     the token is signed for another audience
//     'same_token'         the token handed out last is handed out again
//     'unknown_kid'        the header names a key id nobody holds
//     'other_issuer'       `iss` is another address
//     'enterprise_issuer'  `iss` is the usual one with an enterprise's name after it
//     'long_life'          the token lives 900 s
//     'error_status'       the answer is a 500
//     'slow'               the answer comes after 300 ms
//     'not_json'           the body is no JSON
//     'too_large'          the body is 40 000 bytes of JSON that holds a good token
//   or an object of
//     times (1; Infinity: until clearScript), delayMs, status, headers, body (sent as it is),
//     claims, header, audience (a text, or a function of the audience asked for), lifeS,
//     key (a private key to sign with), sameToken, padTo (bytes), hang (never answer),
//     close (close the connection without an answer)
//
// RECORDS
//   issuer.requests   every request: { n, time, real, method, url (as sent), headers (lower-case
//                     names, the first of each), audience, authorized, status, token, claims,
//                     header, scripted }
//   issuer.tokens     every token handed out to a request, in order (not those of `mint`)
//
// ALSO EXPORTED
//   signToken(header, claims, privateKey), signText(headerText, claimsText, privateKey),
//   decodeToken(token) -> { header, claims, signature }, ISSUER

import { createHash, generateKeyPair, randomBytes, randomUUID, sign } from 'node:crypto'
import http from 'node:http'

/** The issuer the runner's real service names in its tokens. */
export const ISSUER = 'https://token.actions.githubusercontent.com'

const NAMED = Object.freeze({
  other_audience: { audience: 'another-audience' },
  same_token: { sameToken: true },
  unknown_kid: { header: { kid: 'a-key-id-nobody-holds' } },
  other_issuer: { claims: { iss: 'https://issuer.invalid' } },
  enterprise_issuer: { claims: { iss: `${ISSUER}/sample-enterprise` } },
  long_life: { lifeS: 900 },
  error_status: { status: 500 },
  slow: { delayMs: 300 },
  not_json: { body: 'this is no JSON' },
  too_large: { padTo: 40_000 },
})

const ENTRY_KEYS = new Set([
  'times',
  'delayMs',
  'status',
  'headers',
  'body',
  'claims',
  'header',
  'audience',
  'lifeS',
  'key',
  'sameToken',
  'padTo',
  'hang',
  'close',
])

/**
 * @param {number} modulusLength
 * @returns {Promise<{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }>}
 */
function makeKeyPair(modulusLength) {
  return new Promise((resolve, reject) => {
    generateKeyPair('rsa', { modulusLength }, (error, publicKey, privateKey) => (error ? reject(error) : resolve({ publicKey, privateKey })))
  })
}

/** @type {ReturnType<typeof makeKeyPair> | null} */
let shared = null

/**
 * @param {Record<string, unknown>} object
 * @returns {Record<string, unknown>} The object without its undefined values.
 */
function defined(object) {
  return Object.fromEntries(Object.entries(object).filter(([, value]) => value !== undefined))
}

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
 * Sign two texts as the header and the claims of a token, exactly as they
 * are given.
 * @param {string} headerText
 * @param {string} claimsText
 * @param {import('node:crypto').KeyObject | string} privateKey
 * @returns {string}
 */
export function signText(headerText, claimsText, privateKey) {
  const first = Buffer.from(headerText, 'utf8').toString('base64url')
  const second = Buffer.from(claimsText, 'utf8').toString('base64url')
  const signature = sign('RSA-SHA256', Buffer.from(`${first}.${second}`, 'latin1'), privateKey)
  return `${first}.${second}.${signature.toString('base64url')}`
}

/**
 * Make an RS256 token of a header and claims.
 * @param {Record<string, unknown>} header
 * @param {Record<string, unknown>} claims
 * @param {import('node:crypto').KeyObject | string} privateKey
 * @returns {string}
 */
export function signToken(header, claims, privateKey) {
  return signText(JSON.stringify(header), JSON.stringify(claims), privateKey)
}

/**
 * Read a token's three parts. Nothing is verified.
 * @param {string} token
 * @returns {{ header: any, claims: any, signature: Buffer }}
 */
export function decodeToken(token) {
  const parts = token.split('.')
  return {
    header: JSON.parse(Buffer.from(parts[0] ?? '', 'base64url').toString('utf8')),
    claims: JSON.parse(Buffer.from(parts[1] ?? '', 'base64url').toString('utf8')),
    signature: Buffer.from(parts[2] ?? '', 'base64url'),
  }
}

/** The stand-in for the runner's ID-token service. `startIssuer()` makes one and starts it; the header of this file lists what it holds and does. */
export class Issuer {
  /** @type {http.Server} */
  #server
  /** @type {Set<import('node:net').Socket>} */
  #sockets = new Set()
  /** @type {Set<NodeJS.Timeout>} */
  #timers = new Set()
  /** @type {Record<string, any>[]} */
  #script = []
  /** @type {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }} */
  #pair
  #digest = Buffer.alloc(0)
  #path
  #closed = false

  /**
   * @param {object} options
   * @param {() => number} [options.now]
   * @param {Record<string, unknown>} [options.claims]
   * @param {Record<string, unknown>} [options.header]
   * @param {string} [options.requestToken]
   * @param {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }} pair
   */
  constructor(options, pair) {
    this.now = options.now ?? Date.now
    /** @type {Record<string, unknown>} What every token carries in place of the usual claim. */
    this.claims = { ...options.claims }
    /** @type {Record<string, unknown>} The same for the header. */
    this.header = { ...options.header }
    /** The bearer the service asks for. */
    this.requestToken = options.requestToken ?? randomBytes(32).toString('base64url')
    /** @type {Record<string, any>[]} Every request, in order. */
    this.requests = []
    /** @type {string[]} Every token handed out, in order. */
    this.tokens = []
    this.port = 0
    this.url = ''
    this.#pair = pair
    this.#useKey(pair)
    this.#path = `/id-token/${randomBytes(8).toString('hex')}/${randomBytes(8).toString('hex')}`
    this.#server = http.createServer((req, res) => this.#onRequest(req, res))
    this.#server.on('connection', (socket) => {
      this.#sockets.add(socket)
      socket.on('close', () => this.#sockets.delete(socket))
      socket.on('error', () => {})
    })
    this.#server.on('clientError', (_error, socket) => socket.destroy())
  }

  /** @param {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }} pair */
  #useKey(pair) {
    this.#pair = pair
    this.#digest = createHash('sha256')
      .update(/** @type {Buffer} */ (pair.publicKey.export({ type: 'spki', format: 'der' })))
      .digest()
      .subarray(0, 20)
  }

  /** The key id the tokens name. */
  get kid() {
    return this.#digest.toString('hex').toUpperCase()
  }

  /** The key the tokens are verified with. */
  get publicKey() {
    return this.#pair.publicKey
  }

  get privateKey() {
    return this.#pair.privateKey
  }

  get publicKeyPem() {
    return /** @type {string} */ (this.#pair.publicKey.export({ type: 'spki', format: 'pem' }))
  }

  /** The public key as a JWK, with its key id. */
  get jwk() {
    return { ...this.#pair.publicKey.export({ format: 'jwk' }), kid: this.kid, alg: 'RS256', use: 'sig' }
  }

  /** The two variables a job reads to ask for its token. */
  get env() {
    return { ACTIONS_ID_TOKEN_REQUEST_URL: this.url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: this.requestToken }
  }

  /**
   * @returns {Promise<void>}
   */
  listen() {
    return new Promise((resolve, reject) => {
      this.#server.once('error', reject)
      this.#server.listen(0, '127.0.0.1', () => {
        this.#server.removeListener('error', reject)
        this.port = /** @type {import('node:net').AddressInfo} */ (this.#server.address()).port
        this.url = `http://127.0.0.1:${this.port}${this.#path}?api-version=2.0`
        resolve()
      })
    })
  }

  /**
   * Close the server, every connection and every timer.
   * @returns {Promise<void>}
   */
  close() {
    if (this.#closed) return Promise.resolve()
    this.#closed = true
    for (const timer of this.#timers) clearTimeout(timer)
    this.#timers.clear()
    return new Promise((resolve) => {
      this.#server.close(() => resolve())
      for (const socket of this.#sockets) socket.destroy()
    })
  }

  /**
   * Sign with a new key, under a new key id, from now on.
   * @param {number} [modulusLength]
   * @returns {Promise<{ kid: string, publicKey: import('node:crypto').KeyObject }>}
   */
  async rotateKey(modulusLength = 2048) {
    this.#useKey(await makeKeyPair(modulusLength))
    return { kid: this.kid, publicKey: this.publicKey }
  }

  /**
   * The claims of a token for one audience, as the stand-in states them now.
   * @param {string} audience
   * @param {Record<string, unknown>} [overrides] Claims in place of the usual ones; undefined takes one out.
   * @param {number} [lifeS] How long the token lives (300).
   * @returns {Record<string, unknown>}
   */
  claimsFor(audience, overrides = {}, lifeS = 300) {
    const given = { ...this.claims, ...overrides }
    const issued = typeof given['iat'] === 'number' ? given['iat'] : Math.floor(this.now() / 1000)
    const repository = 'sample-owner/sample-repository'
    const workflow = `${repository}/.github/workflows/notify.yml@refs/heads/main`
    /** @type {Record<string, unknown>} */
    const claims = {
      jti: randomUUID(),
      sub: '',
      aud: audience,
      ref: 'refs/heads/main',
      sha: '5e1f'.repeat(10),
      repository,
      repository_owner: 'sample-owner',
      repository_owner_id: '4801',
      run_id: '9100200300',
      run_number: '412',
      run_attempt: '1',
      repository_visibility: 'private',
      repository_id: '59217',
      actor_id: '7301',
      actor: 'sample-actor',
      workflow: 'Notify',
      head_ref: '',
      base_ref: '',
      event_name: 'workflow_dispatch',
      ref_protected: 'true',
      ref_type: 'branch',
      workflow_ref: workflow,
      workflow_sha: '0b7c'.repeat(10),
      job_workflow_ref: workflow,
      job_workflow_sha: '0b7c'.repeat(10),
      runner_environment: 'github-hosted',
      iss: ISSUER,
      nbf: issued - 600,
      exp: issued + lifeS,
      iat: issued,
      ...given,
    }
    if (!Object.hasOwn(given, 'sub')) {
      const environment = claims['environment']
      claims['sub'] =
        typeof environment === 'string' && environment !== ''
          ? `repo:${String(claims['repository'])}:environment:${environment}`
          : `repo:${String(claims['repository'])}:ref:${String(claims['ref'])}`
    }
    return defined(claims)
  }

  /**
   * What a trust rule names of the tokens the stand-in signs now.
   * @returns {{ ownerId: string, repositoryId: string, workflow: string, event: string, environment: string }}
   */
  facts() {
    const claims = this.claimsFor('')
    const ref = String(claims['workflow_ref'] ?? '')
    const second = ref.indexOf('/', ref.indexOf('/') + 1)
    const at = ref.lastIndexOf('@')
    return {
      ownerId: String(claims['repository_owner_id'] ?? ''),
      repositoryId: String(claims['repository_id'] ?? ''),
      workflow: second === -1 || at <= second ? '' : ref.slice(second + 1, at),
      event: String(claims['event_name'] ?? ''),
      environment: String(claims['environment'] ?? ''),
    }
  }

  /**
   * Make a token without a request.
   * @param {string} audience
   * @param {object} [options]
   * @param {Record<string, unknown>} [options.claims] Claims in place of the usual ones; undefined takes one out.
   * @param {Record<string, unknown>} [options.header] The same for the header.
   * @param {number} [options.lifeS] How long the token lives (300).
   * @param {import('node:crypto').KeyObject | string} [options.key] Another private key to sign with.
   * @returns {string}
   */
  mint(audience, options = {}) {
    const header = defined({ typ: 'JWT', alg: 'RS256', x5t: this.#digest.toString('base64url'), kid: this.kid, ...this.header, ...options.header })
    return signToken(header, this.claimsFor(audience, options.claims, options.lifeS), options.key ?? this.#pair.privateKey)
  }

  /**
   * Make a token of two texts exactly as they are given: for a header or
   * claims that JSON.stringify cannot write.
   * @param {string} headerText
   * @param {string} claimsText
   * @param {import('node:crypto').KeyObject | string} [key]
   * @returns {string}
   */
  mintText(headerText, claimsText, key) {
    return signText(headerText, claimsText, key ?? this.#pair.privateKey)
  }

  /**
   * Say how the next requests are answered, one entry each (or `times` of
   * them). An entry is a name or an object: the header of this file lists
   * both.
   * @param {...(keyof typeof NAMED | Record<string, any>)} entries
   */
  script(...entries) {
    for (const entry of entries) {
      /** @type {Record<string, any>} */
      let resolved
      if (typeof entry === 'string') {
        if (!Object.hasOwn(NAMED, entry)) throw new TypeError(`the stand-in knows no misbehaviour \`${entry}\``)
        resolved = { ...NAMED[entry] }
      } else {
        for (const key of Object.keys(entry)) if (!ENTRY_KEYS.has(key)) throw new TypeError(`a scripted answer has no \`${key}\``)
        resolved = { ...entry }
      }
      this.#script.push({ ...resolved, times: resolved['times'] ?? 1 })
    }
  }

  /** Forget the scripted entries that no request has taken yet. */
  clearScript() {
    this.#script.length = 0
  }

  /**
   * @param {http.IncomingMessage} req
   * @param {http.ServerResponse} res
   */
  #onRequest(req, res) {
    req.resume()
    const record = {
      n: this.requests.length + 1,
      time: this.now(),
      real: performance.now(),
      method: req.method ?? '',
      url: req.url ?? '',
      headers: firstHeaders(req.rawHeaders),
      /** @type {string | null} */
      audience: null,
      authorized: false,
      /** @type {number | null} */
      status: null,
      /** @type {string | null} */
      token: null,
      /** @type {Record<string, unknown> | null} */
      claims: null,
      /** @type {Record<string, unknown> | null} */
      header: null,
      /** @type {Record<string, any> | null} */
      scripted: null,
    }
    this.requests.push(record)

    /**
     * @param {number} status
     * @param {string | Buffer} body
     * @param {Record<string, string>} [headers]
     */
    const answer = (status, body, headers = {}) => {
      record.status = status
      if (this.#closed || res.socket === null || res.socket.destroyed) return
      const bytes = typeof body === 'string' ? Buffer.from(body, 'utf8') : body
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': String(bytes.length), ...headers })
      res.end(bytes)
    }
    /** @param {string} message */
    const refuse = (message) => JSON.stringify({ message })

    const url = new URL(record.url, 'http://127.0.0.1')
    if (url.pathname !== this.#path) return answer(404, refuse('the stand-in serves one address, and this is another'))
    if (record.method !== 'GET') return answer(405, refuse('a token is asked for with GET'))
    const bearer = /^Bearer (.+)$/.exec(record.headers['authorization'] ?? '')
    record.authorized = bearer !== null && bearer[1] === this.requestToken
    if (!record.authorized) return answer(401, refuse('the request token is missing or not the one of this run'))
    if (!record.url.startsWith(`${this.#path}?api-version=2.0&`)) return answer(400, refuse("the address's own query did not arrive as it was given"))
    const audience = url.searchParams.get('audience')
    if (audience === null || audience === '') return answer(400, refuse('no audience was asked for'))
    record.audience = audience

    const entry = this.#script[0] ?? null
    if (entry !== null) {
      entry['times'] -= 1
      if (entry['times'] <= 0) this.#script.shift()
      record.scripted = entry
    }
    const act = () => {
      if (entry?.['hang'] === true) return
      if (entry?.['close'] === true) {
        res.socket?.destroy()
        return
      }
      /** @type {Record<string, string>} */
      const headers = entry?.['headers'] ?? {}
      if (entry?.['status'] !== undefined && entry['status'] !== 200) {
        return answer(entry['status'], entry['body'] ?? refuse('the stand-in was told to fail'), headers)
      }
      if (entry?.['body'] !== undefined) return answer(200, entry['body'], headers)

      /** @type {string} */
      let token
      const again = entry?.['sameToken'] === true ? this.tokens.at(-1) : undefined
      if (again !== undefined) token = again
      else {
        const asked = entry?.['audience']
        token = this.mint(typeof asked === 'function' ? asked(audience) : (asked ?? audience), {
          claims: entry?.['claims'],
          header: entry?.['header'],
          lifeS: entry?.['lifeS'],
          key: entry?.['key'],
        })
      }
      const decoded = decodeToken(token)
      record.token = token
      record.claims = decoded.claims
      record.header = decoded.header
      this.tokens.push(token)
      let body = JSON.stringify({ value: token })
      if (typeof entry?.['padTo'] === 'number') {
        const empty = JSON.stringify({ value: token, padding: '' })
        body = JSON.stringify({ value: token, padding: 'x'.repeat(Math.max(0, entry['padTo'] - Buffer.byteLength(empty))) })
      }
      return answer(200, body, headers)
    }
    if (typeof entry?.['delayMs'] === 'number' && entry['delayMs'] > 0) {
      const timer = setTimeout(() => {
        this.#timers.delete(timer)
        act()
      }, entry['delayMs'])
      this.#timers.add(timer)
    } else act()
  }
}

/**
 * Start a stand-in for the runner's ID-token service on 127.0.0.1. The
 * header of this file lists what it takes and what the stand-in can do.
 * @param {object} [options]
 * @param {() => number} [options.now]
 * @param {Record<string, unknown>} [options.claims]
 * @param {Record<string, unknown>} [options.header]
 * @param {string} [options.requestToken]
 * @param {number} [options.modulusLength]
 * @returns {Promise<Issuer>}
 */
export async function startIssuer(options = {}) {
  /** @type {{ publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }} */
  let pair
  if (options.modulusLength !== undefined) pair = await makeKeyPair(options.modulusLength)
  else {
    shared ??= makeKeyPair(2048)
    pair = await shared
  }
  const issuer = new Issuer(options, pair)
  await issuer.listen()
  return issuer
}
