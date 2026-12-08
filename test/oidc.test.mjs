// Tests of src/oidc.mjs: the run's identity token.
//
// - the audience, to the letter;
// - the checks a token passes before it is sent, each failing alone;
// - the request to the runner's ID-token service, through a transport written
//   here that records the request and answers as scripted;
// - the workflow file a token states, and the five facts of a run.
//
// The tokens are signed in this file, with a key made for it once, so that
// they are built as real ones are. The module itself judges no signature.
// No test opens a connection, except the last two groups. They go through
// the action's own transport: the first to a stand-in on 127.0.0.1, the
// second with every connection refused before it is opened, so that what
// the action would open is seen and nothing is opened.

import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign as signBytes, verify as verifyBytes } from 'node:crypto'
import http from 'node:http'
import https from 'node:https'
import { syncBuiltinESMExports } from 'node:module'
import net from 'node:net'
import { describe, test } from 'node:test'
import tls from 'node:tls'

import {
  FACT_MAX_CHARS,
  ISSUER,
  LIFE_MAX_S,
  RULES_PLACE,
  TOKEN_ANSWER_MAX_BYTES,
  TOKEN_MAX_CHARS,
  audienceFor,
  checkToken,
  explainCheck,
  requestToken,
  runFacts,
  workflowFileOf,
} from '../src/oidc.mjs'
import { USER_AGENT, httpRequest } from '../src/transport.mjs'

import { makeCertificate } from './helpers/tls.mjs'

// ---------------------------------------------------------------------------
// Made-up values
// ---------------------------------------------------------------------------

// Not made up, these two: they are the ids of two well-known system canisters, standing in for a gateway's. Any canister id will do.
const GATEWAY = 'ryjl3-tyaaa-aaaaa-aaaba-cai'
const OTHER_GATEWAY = 'rrkah-fqaaa-aaaaa-aaaaq-cai'
const SENDER = 'SN-0001'
/** Not made up: the one issuer the README names. */
const PLAIN_ISSUER = 'https://token.actions.githubusercontent.com'
/** The second every token of this file is issued at, unless a test says otherwise. */
const ISSUED = 1_795_000_000
const BODY_TEXT = '{"channel":"CH-000012","text":"The nightly run is green."}'
const BODY = Buffer.from(BODY_TEXT, 'utf8')
/** The SHA-256 of BODY, worked out outside this file. */
const BODY_DIGEST = '0d9b8bc38bf487e356bcc9325baa413eda5d0bfca55bb22a91969b3c89badc27'
const AUDIENCE = `open-messaging:${GATEWAY}:${SENDER}:${BODY_DIGEST}`
/** One character outside the basic plane: two UTF-16 units. */
const ASTRAL = String.fromCodePoint(0x1f680)
/** Every check a token can fail. */
const CHECKS = ['format', 'signing', 'audience', 'issuer', 'enterprise_issuer', 'lifetime', 'jti', 'ids']

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

/**
 * What a failed check answers.
 * @param {string} check
 */
const refused = (check) => ({ ok: false, check })

/**
 * A value as a test's name shows it.
 * @param {unknown} value
 * @returns {string}
 */
const show = (value) => (value === undefined ? 'absent' : JSON.stringify(value))

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })

/**
 * One part of a token: the base64url of a text as it stands, or of a value's JSON.
 * @param {unknown} value
 * @returns {string}
 */
function part(value) {
  return Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8').toString('base64url')
}

/**
 * @param {string} signingInput The first two parts and their dot.
 * @returns {string}
 */
function signature(signingInput) {
  return signBytes('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privateKey).toString('base64url')
}

/**
 * Two parts as they stand, and their signature.
 * @param {string} headerPart
 * @param {string} claimsPart
 * @returns {string}
 */
function signedParts(headerPart, claimsPart) {
  return `${headerPart}.${claimsPart}.${signature(`${headerPart}.${claimsPart}`)}`
}

/**
 * @param {unknown} header
 * @param {unknown} claims
 * @returns {string}
 */
function signed(header, claims) {
  return signedParts(part(header), part(claims))
}

/** The header of a good token. */
function goodHeader() {
  return { typ: 'JWT', alg: 'RS256', kid: 'key-2026-a' }
}

/**
 * The claims of a good token. A change set to `undefined` leaves the claim
 * out of the token: JSON writes no such member.
 * @param {Record<string, unknown>} [changes]
 * @returns {Record<string, unknown>}
 */
function goodClaims(changes = {}) {
  return {
    jti: '6f1f2a9c-52b1-4f0e-9d57-3c8a1e4b7d20',
    sub: 'repo:the-owner/the-repo:ref:refs/heads/main',
    aud: AUDIENCE,
    ref: 'refs/heads/main',
    sha: '5e'.repeat(20),
    repository: 'the-owner/the-repo',
    repository_owner: 'the-owner',
    repository_owner_id: '7700001',
    run_id: '4410',
    run_number: '17',
    run_attempt: '1',
    repository_id: '8800002',
    actor: 'the-actor',
    workflow: 'Nightly',
    event_name: 'push',
    ref_type: 'branch',
    workflow_ref: 'the-owner/the-repo/.github/workflows/notify.yml@refs/heads/main',
    job_workflow_ref: 'the-owner/the-repo/.github/workflows/notify.yml@refs/heads/main',
    runner_environment: 'github-hosted',
    iss: PLAIN_ISSUER,
    nbf: ISSUED - 600,
    exp: ISSUED + 300,
    iat: ISSUED,
    ...changes,
  }
}

/** A good token for AUDIENCE. */
const GOOD_TOKEN = signed(goodHeader(), goodClaims())
/** How long a signature of this file's key is. */
const SIGNATURE_CHARS = signature('x.y').length

/**
 * A good token of exactly `length` characters: a claim the checks do not read
 * fills it up.
 * @param {number} length
 * @returns {string}
 */
function goodTokenOfLength(length) {
  for (let more = 0; more < 4; more += 1) {
    const header = { ...goodHeader(), kid: `key-2026-a${'k'.repeat(more)}` }
    const wanted = length - part(header).length - 2 - SIGNATURE_CHARS
    if (wanted % 4 === 1) continue // no bytes are written as that many characters
    const bytes = Math.floor((wanted * 3) / 4)
    const fill = bytes - JSON.stringify(goodClaims({ fill: '' })).length
    if (fill < 0) continue
    const token = signed(header, goodClaims({ fill: 'f'.repeat(fill) }))
    if (token.length === length) return token
  }
  throw new Error(`no token of ${length} characters could be made`)
}

/**
 * A part whose length is whole groups of four characters.
 * @param {(fill: string) => unknown} make
 * @returns {string}
 */
function partOfWholeGroups(make) {
  for (let n = 0; n < 3; n += 1) {
    const encoded = part(make('x'.repeat(n)))
    if (encoded.length % 4 === 0) return encoded
  }
  throw new Error('no part of whole groups could be made')
}

/**
 * Run `use` while `Date` reads `ms`, whatever the time is.
 * @template T
 * @param {number} ms
 * @param {() => T} use Synchronous.
 * @returns {T}
 */
function withClockAt(ms, use) {
  const RealDate = Date
  class FixedDate extends RealDate {
    /** @param {unknown[]} args */
    constructor(...args) {
      if (args.length === 0) super(ms)
      // @ts-ignore the arguments of Date, as they came
      else super(...args)
    }

    /** @override */
    static now() {
      return ms
    }
  }
  globalThis.Date = /** @type {DateConstructor} */ (/** @type {unknown} */ (FixedDate))
  try {
    return use()
  } finally {
    globalThis.Date = RealDate
  }
}

// ---------------------------------------------------------------------------
// The ID-token service, scripted
// ---------------------------------------------------------------------------

const SERVICE = 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'
const BEARER = 'runner-request-token-5c0d9a7e41b2'

/**
 * The two variables a runner gives a job that may ask for a token.
 * @param {Record<string, string | undefined>} [changes]
 * @returns {Record<string, string | undefined>}
 */
function serviceEnv(changes = {}) {
  return { ACTIONS_ID_TOKEN_REQUEST_URL: SERVICE, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER, ...changes }
}

/**
 * An answer of the service, as a transport hands it on.
 * @param {unknown} body A text as it stands, or a value written as JSON.
 * @param {number} [status]
 */
function answerOf(body, status = 200) {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return { kind: 'answer', status, retryAfter: undefined, body: new TextEncoder().encode(text), truncated: false }
}

/**
 * Ask for a token through a transport that records each request and answers
 * as scripted.
 * @param {object} [options]
 * @param {Record<string, string | undefined>} [options.env]
 * @param {unknown} [options.answer] What the transport answers; a good token when not given.
 * @param {string} [options.audience]
 * @param {number} [options.deadlineMs]
 */
async function ask({ env = serviceEnv(), answer = answerOf({ count: 1, value: GOOD_TOKEN }), audience = AUDIENCE, deadlineMs = 4321 } = {}) {
  /** @type {any[]} */
  const requests = []
  /** @type {string[]} */
  const tokens = []
  const result = await requestToken({
    env,
    transport: async (request) => {
      requests.push(request)
      return /** @type {any} */ (answer)
    },
    audience,
    deadlineMs,
    onToken: (token) => {
      tokens.push(token)
    },
  })
  return { result, requests, tokens }
}

/**
 * The one header of that name in a request, whatever the case of its name.
 * @param {{ headers: Record<string, string> }} request
 * @param {string} name Lower case.
 * @returns {string}
 */
function headerOf(request, name) {
  const found = Object.entries(request.headers).filter(([key]) => key.toLowerCase() === name)
  assert.equal(found.length, 1, `the request has one ${name} header`)
  return String(found[0]?.[1])
}

/**
 * Run `use` against a stand-in for the ID-token service on 127.0.0.1, on a
 * port the system picks.
 * @template T
 * @param {(request: http.IncomingMessage, response: http.ServerResponse) => void} handler
 * @param {(origin: string) => Promise<T>} use
 * @returns {Promise<T>}
 */
async function withStandIn(handler, use) {
  const server = http.createServer((request, response) => {
    request.socket.on('error', () => {})
    response.on('error', () => {})
    handler(request, response)
  })
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve(undefined))
  })
  const address = server.address()
  const port = address !== null && typeof address === 'object' ? address.port : 0
  try {
    return await use(`http://127.0.0.1:${port}`)
  } finally {
    server.closeAllConnections()
    await new Promise((resolve) => server.close(() => resolve(undefined)))
  }
}

// ---------------------------------------------------------------------------
// The constants
// ---------------------------------------------------------------------------

describe('the constants', () => {
  test('the one issuer is the plain one', () => {
    assert.equal(ISSUER, PLAIN_ISSUER)
  })

  test('a token is at most 8 192 characters', () => {
    assert.equal(TOKEN_MAX_CHARS, 8192)
  })

  test('a token lives at most 600 seconds', () => {
    assert.equal(LIFE_MAX_S, 600)
  })

  test('32 KB of the answer of the ID-token service are read', () => {
    assert.equal(TOKEN_ANSWER_MAX_BYTES, 32 * 1024)
  })

  test('200 characters of a claim are printed', () => {
    assert.equal(FACT_MAX_CHARS, 200)
  })

  test('the place of a trust rule is named step by step', () => {
    assert.equal(RULES_PLACE, "Settings, Enterprise-wide, Governance, Senders, the sender's GitHub Actions line")
    assert.match(RULES_PLACE, /Settings.+Enterprise-wide.+Governance.+Senders.+GitHub Actions/)
  })
})

// ---------------------------------------------------------------------------
// audienceFor
// ---------------------------------------------------------------------------

describe('audienceFor', () => {
  test('is open-messaging:<gateway id>:<sender id>:<SHA-256 of the body>', () => {
    assert.equal(
      audienceFor(GATEWAY, SENDER, BODY),
      'open-messaging:ryjl3-tyaaa-aaaaa-aaaba-cai:SN-0001:0d9b8bc38bf487e356bcc9325baa413eda5d0bfca55bb22a91969b3c89badc27',
    )
  })

  test('the digest written into this file is that of the body used here', () => {
    assert.equal(sha256(BODY), BODY_DIGEST)
  })

  test('the body "abc" has the digest every SHA-256 gives it', () => {
    assert.equal(
      audienceFor(GATEWAY, SENDER, Buffer.from('abc', 'utf8')),
      `open-messaging:${GATEWAY}:${SENDER}:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad`,
    )
  })

  test('an empty body has the digest of no bytes', () => {
    assert.equal(
      audienceFor(GATEWAY, SENDER, new Uint8Array(0)),
      `open-messaging:${GATEWAY}:${SENDER}:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
    )
  })

  test('the digest is 64 lower-case hex digits, and the audience has four parts', () => {
    const audience = audienceFor(GATEWAY, SENDER, BODY)
    assert.equal(audience.split(':').length, 4)
    assert.match(audience, /^open-messaging:[a-z0-9-]+:SN-[0-9]+:[0-9a-f]{64}$/)
  })

  test('the gateway id and the sender id stand as they were given', () => {
    assert.equal(audienceFor(OTHER_GATEWAY, 'SN-000123456', BODY), `open-messaging:${OTHER_GATEWAY}:SN-000123456:${BODY_DIGEST}`)
  })

  test('another gateway, or another sender, is another audience for the same body', () => {
    const audience = audienceFor(GATEWAY, SENDER, BODY)
    assert.notEqual(audienceFor(OTHER_GATEWAY, SENDER, BODY), audience)
    assert.notEqual(audienceFor(GATEWAY, 'SN-0002', BODY), audience)
  })

  test('a Buffer, a Uint8Array and a view into a larger buffer give one audience', () => {
    const plain = Uint8Array.from(BODY)
    const larger = Buffer.concat([Buffer.from('before', 'utf8'), BODY, Buffer.from('after', 'utf8')])
    const view = larger.subarray(6, 6 + BODY.length)
    assert.equal(audienceFor(GATEWAY, SENDER, plain), AUDIENCE)
    assert.equal(audienceFor(GATEWAY, SENDER, view), AUDIENCE)
    assert.equal(audienceFor(GATEWAY, SENDER, new Uint8Array(larger.buffer, larger.byteOffset + 6, BODY.length)), AUDIENCE)
  })

  test('a body with characters outside ASCII is digested byte for byte', () => {
    // {"text":"caf<U+00E9> <U+2713>"} in UTF-8, and its SHA-256 worked out outside this file.
    const bytes = Uint8Array.from([
      0x7b, 0x22, 0x74, 0x65, 0x78, 0x74, 0x22, 0x3a, 0x22, 0x63, 0x61, 0x66, 0xc3, 0xa9, 0x20, 0xe2, 0x9c, 0x93, 0x22, 0x7d,
    ])
    const text = `{"text":"caf${String.fromCodePoint(0xe9)} ${String.fromCodePoint(0x2713)}"}`
    assert.deepEqual(Uint8Array.from(Buffer.from(text, 'utf8')), bytes)
    assert.equal(
      audienceFor(GATEWAY, SENDER, Buffer.from(text, 'utf8')),
      `open-messaging:${GATEWAY}:${SENDER}:940f6d1a63e5db7f9227c55be493010c3b94b827114b0d231338808970fba3b5`,
    )
    assert.equal(audienceFor(GATEWAY, SENDER, bytes), `open-messaging:${GATEWAY}:${SENDER}:${sha256(bytes)}`)
  })

  test('the same text in other bytes is another audience', () => {
    const text = `{"text":"caf${String.fromCodePoint(0xe9)}"}`
    assert.notEqual(audienceFor(GATEWAY, SENDER, Buffer.from(text, 'utf8')), audienceFor(GATEWAY, SENDER, Buffer.from(text, 'latin1')))
  })

  test('a character and its JSON escape are different bytes, and different audiences', () => {
    const raw = Buffer.from('{"text":"build/test"}', 'utf8')
    const escaped = Buffer.from('{"text":"build\\/test"}', 'utf8')
    assert.equal(escaped.length, raw.length + 1)
    assert.deepEqual(JSON.parse(raw.toString('utf8')), JSON.parse(escaped.toString('utf8')))
    assert.notEqual(audienceFor(GATEWAY, SENDER, raw), audienceFor(GATEWAY, SENDER, escaped))
  })

  test('one blank more in the body is another audience', () => {
    assert.notEqual(audienceFor(GATEWAY, SENDER, Buffer.from(`${BODY_TEXT} `, 'utf8')), AUDIENCE)
  })

  test('the same body gives the same audience, and the body is left as it was', () => {
    const body = Buffer.from(BODY)
    assert.equal(audienceFor(GATEWAY, SENDER, body), audienceFor(GATEWAY, SENDER, body))
    assert.deepEqual(body, BODY)
  })
})

// ---------------------------------------------------------------------------
// checkToken
// ---------------------------------------------------------------------------

describe('the tokens of this file', () => {
  test('are signed with RS256 by the key of this file', () => {
    const [headerPart, claimsPart, signaturePart] = GOOD_TOKEN.split('.')
    const verified = verifyBytes(
      'RSA-SHA256',
      Buffer.from(`${headerPart}.${claimsPart}`, 'utf8'),
      publicKey,
      Buffer.from(String(signaturePart), 'base64url'),
    )
    assert.equal(verified, true)
  })

  test('are three parts of base64url, and far under 8 192 characters', () => {
    assert.match(GOOD_TOKEN, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)
    assert.ok(GOOD_TOKEN.length < 2000)
  })
})

describe('checkToken: a good token', () => {
  test('passes, and its claims come back', () => {
    assert.deepEqual(checkToken(GOOD_TOKEN, AUDIENCE), { ok: true, claims: goodClaims() })
  })

  test('passes with the two ids as numbers', () => {
    const claims = goodClaims({ repository_owner_id: 7700001, repository_id: 8800002 })
    assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
  })

  test('passes with only the claims that are asked for', () => {
    const claims = {
      iss: PLAIN_ISSUER,
      aud: AUDIENCE,
      iat: ISSUED,
      exp: ISSUED + 300,
      jti: '6f1f2a9c-52b1-4f0e-9d57-3c8a1e4b7d20',
      repository_owner_id: '7700001',
      repository_id: '8800002',
    }
    assert.deepEqual(checkToken(signed({ alg: 'RS256', kid: 'key-2026-a' }, claims), AUDIENCE), { ok: true, claims })
  })

  test('passes with more members in its header', () => {
    const header = { ...goodHeader(), x5t: 'c2hhMSBvZiBhIGNlcnQ' }
    assert.equal(checkToken(signed(header, goodClaims()), AUDIENCE).ok, true)
  })

  test('passes whatever its signature is: nothing here judges it', () => {
    const [headerPart, claimsPart] = GOOD_TOKEN.split('.')
    const other = signature('the signature of another text')
    assert.deepEqual(checkToken(`${headerPart}.${claimsPart}.${other}`, AUDIENCE), { ok: true, claims: goodClaims() })
  })

  test('is checked against the audience given, not against one of its own', () => {
    const audience = `open-messaging:${OTHER_GATEWAY}:SN-0002:${sha256(Buffer.from('{"text":"another"}', 'utf8'))}`
    const claims = goodClaims({ aud: audience })
    assert.deepEqual(checkToken(signed(goodHeader(), claims), audience), { ok: true, claims })
  })
})

describe('checkToken: format', () => {
  const headerPart = part(goodHeader())
  const claimsPart = part(goodClaims())
  const signaturePart = signature(`${headerPart}.${claimsPart}`)

  /** @param {string} token */
  const failsFormat = (token) => {
    assert.deepEqual(checkToken(token, AUDIENCE), refused('format'))
  }

  test('the three parts used below make a good token', () => {
    assert.equal(checkToken(`${headerPart}.${claimsPart}.${signaturePart}`, AUDIENCE).ok, true)
  })

  test('an empty token fails', () => {
    failsFormat('')
  })

  test('a token of 8 192 characters passes', () => {
    const token = goodTokenOfLength(8192)
    assert.equal(token.length, 8192)
    assert.equal(checkToken(token, AUDIENCE).ok, true)
  })

  test('a token of 8 193 characters fails', () => {
    const token = goodTokenOfLength(8193)
    assert.equal(token.length, 8193)
    failsFormat(token)
  })

  test('a token of 20 000 characters fails', () => {
    const token = goodTokenOfLength(20_000)
    assert.equal(token.length, 20_000)
    failsFormat(token)
  })

  test('one part fails', () => {
    failsFormat(headerPart)
  })

  test('two parts fail', () => {
    failsFormat(`${headerPart}.${claimsPart}`)
  })

  test('four parts fail', () => {
    failsFormat(`${headerPart}.${claimsPart}.${signaturePart}.${signaturePart}`)
  })

  test('five parts fail', () => {
    failsFormat(`${headerPart}.${claimsPart}.${claimsPart}.${claimsPart}.${signaturePart}`)
  })

  test('a good token with a dot after it fails', () => {
    failsFormat(`${GOOD_TOKEN}.`)
  })

  test('a good token with a dot before it fails', () => {
    failsFormat(`.${GOOD_TOKEN}`)
  })

  test('an empty header part fails', () => {
    failsFormat(`.${claimsPart}.${signaturePart}`)
  })

  test('an empty payload part fails', () => {
    failsFormat(`${headerPart}..${signaturePart}`)
  })

  test('an empty signature part is refused', () => {
    const result = checkToken(`${headerPart}.${claimsPart}.`, AUDIENCE)
    assert.equal(result.ok, false)
    assert.ok(!result.ok && (result.check === 'format' || result.check === 'signing'))
  })

  const STRANGERS = [
    ['a "="', '='],
    ['a "+"', '+'],
    ['a "/"', '/'],
    ['a "%"', '%'],
    ['a "~"', '~'],
    ['a blank', ' '],
    ['a tab', '\t'],
    ['a line break', '\n'],
    ['a character outside ASCII', String.fromCodePoint(0xe9)],
  ]
  for (const [index, where] of ['header', 'payload', 'signature'].entries()) {
    for (const [name, stranger] of STRANGERS) {
      test(`${name} at the end of the ${where} fails`, () => {
        const parts = [headerPart, claimsPart, signaturePart]
        parts[index] = `${parts[index]}${stranger}`
        failsFormat(parts.join('.'))
      })
    }

    test(`a blank at the start of the ${where} fails`, () => {
      const parts = [headerPart, claimsPart, signaturePart]
      parts[index] = ` ${parts[index]}`
      failsFormat(parts.join('.'))
    })

    test(`a "+" inside the ${where} fails`, () => {
      const parts = [headerPart, claimsPart, signaturePart]
      const whole = String(parts[index])
      parts[index] = `${whole.slice(0, 8)}+${whole.slice(9)}`
      failsFormat(parts.join('.'))
    })
  }

  test('a header written in the alphabet of plain base64 fails', () => {
    const header = { ...goodHeader(), kid: 'key>>>>>>??????' }
    const plain = Buffer.from(JSON.stringify(header), 'utf8').toString('base64').replace(/=+$/, '')
    assert.match(plain, /[+/]/)
    assert.equal(checkToken(signed(header, goodClaims()), AUDIENCE).ok, true)
    failsFormat(signedParts(plain, claimsPart))
  })

  test('a payload written in the alphabet of plain base64 fails', () => {
    const claims = goodClaims({ fill: '>>>>>>??????' })
    const plain = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64').replace(/=+$/, '')
    assert.match(plain, /[+/]/)
    assert.equal(checkToken(signed(goodHeader(), claims), AUDIENCE).ok, true)
    failsFormat(signedParts(headerPart, plain))
  })

  test('a signature written in the alphabet of plain base64 fails', () => {
    let plain = ''
    let claims = ''
    for (let n = 0; !/[+/]/.test(plain); n += 1) {
      claims = part(goodClaims({ fill: `f${n}` }))
      plain = signature(`${headerPart}.${claims}`).replaceAll('-', '+').replaceAll('_', '/')
    }
    failsFormat(`${headerPart}.${claims}.${plain}`)
  })

  const NO_OBJECT = [
    ['a list', '[]'],
    ['a string', '"JWT"'],
    ['a number', '17'],
    ['null', 'null'],
    ['true', 'true'],
    ['no JSON', 'alg=RS256'],
  ]
  for (const [name, text] of NO_OBJECT) {
    test(`a header that is ${name} fails`, () => {
      failsFormat(signedParts(part(text), claimsPart))
    })

    test(`a payload that is ${name} fails`, () => {
      failsFormat(signedParts(headerPart, part(text)))
    })
  }

  test('a header that is the good header inside a list fails', () => {
    failsFormat(signedParts(part(`[${JSON.stringify(goodHeader())}]`), claimsPart))
  })

  test('a payload that is the good claims inside a list fails', () => {
    failsFormat(signedParts(headerPart, part(`[${JSON.stringify(goodClaims())}]`)))
  })

  test('a header that is the good header cut short fails', () => {
    failsFormat(signedParts(part(JSON.stringify(goodHeader()).slice(0, -1)), claimsPart))
  })

  test('a payload that is the good claims cut short fails', () => {
    failsFormat(signedParts(headerPart, part(JSON.stringify(goodClaims()).slice(0, -1))))
  })

  test('a header of bytes that are no text fails', () => {
    failsFormat(signedParts(Buffer.from([0xff, 0xfe, 0x00, 0x80]).toString('base64url'), claimsPart))
  })

  test('a payload of bytes that are no text fails', () => {
    failsFormat(signedParts(headerPart, Buffer.from([0xff, 0xfe, 0x00, 0x80]).toString('base64url')))
  })
})

describe('checkToken: a part of a length base64url never has', () => {
  // Bytes are written as groups of four characters and a last group of two or
  // three. Whole groups and one character more are the writing of no bytes.

  test('a header of whole groups and one character more fails format', () => {
    const headerPart = `${partOfWholeGroups((fill) => ({ ...goodHeader(), kid: `key-2026-a${fill}` }))}A`
    assert.equal(headerPart.length % 4, 1)
    assert.deepEqual(checkToken(signedParts(headerPart, part(goodClaims())), AUDIENCE), refused('format'))
  })

  test('a payload of whole groups and one character more fails format', () => {
    const claimsPart = `${partOfWholeGroups((fill) => goodClaims({ fill }))}A`
    assert.equal(claimsPart.length % 4, 1)
    assert.deepEqual(checkToken(signedParts(part(goodHeader()), claimsPart), AUDIENCE), refused('format'))
  })

  test('a signature of whole groups and one character more fails format', () => {
    const [headerPart, claimsPart, signaturePart] = GOOD_TOKEN.split('.')
    const cut = String(signaturePart).slice(0, -1)
    assert.equal(cut.length % 4, 1)
    assert.deepEqual(checkToken(`${headerPart}.${claimsPart}.${cut}`, AUDIENCE), refused('format'))
  })
})

describe('checkToken: a part whose last character holds a bit its bytes do not need', () => {
  // A last group of two or three characters has bits to spare, and base64url
  // writes them as zero. With one of them set, a lenient reader still finds
  // the same bytes.
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

  /**
   * A part whose last group is two or three characters.
   * @param {(fill: string) => unknown} make
   * @returns {string}
   */
  const partWithSpareBits = (make) => {
    for (let n = 0; n < 3; n += 1) {
      const encoded = part(make('x'.repeat(n)))
      if (encoded.length % 4 !== 0) return encoded
    }
    throw new Error('no part with spare bits could be made')
  }

  /**
   * The same part with a spare bit of its last character set.
   * @param {string} encoded
   * @returns {string}
   */
  const withStrayBit = (encoded) => {
    assert.notEqual(encoded.length % 4, 0)
    const out = `${encoded.slice(0, -1)}${ALPHABET[ALPHABET.indexOf(encoded.slice(-1)) + 1]}`
    assert.notEqual(out, encoded)
    assert.deepEqual(Buffer.from(out, 'base64url'), Buffer.from(encoded, 'base64url'))
    return out
  }

  test('a header with a stray bit fails format', () => {
    const headerPart = partWithSpareBits((fill) => ({ ...goodHeader(), kid: `key-2026-a${fill}` }))
    assert.equal(checkToken(signedParts(headerPart, part(goodClaims())), AUDIENCE).ok, true)
    assert.deepEqual(checkToken(signedParts(withStrayBit(headerPart), part(goodClaims())), AUDIENCE), refused('format'))
  })

  test('a payload with a stray bit fails format', () => {
    const claimsPart = partWithSpareBits((fill) => goodClaims({ fill }))
    assert.equal(checkToken(signedParts(part(goodHeader()), claimsPart), AUDIENCE).ok, true)
    assert.deepEqual(checkToken(signedParts(part(goodHeader()), withStrayBit(claimsPart)), AUDIENCE), refused('format'))
  })

  test('a signature with a stray bit fails format', () => {
    const [headerPart, claimsPart, signaturePart] = GOOD_TOKEN.split('.')
    assert.deepEqual(checkToken(`${headerPart}.${claimsPart}.${withStrayBit(String(signaturePart))}`, AUDIENCE), refused('format'))
  })
})

describe('checkToken: the header', () => {
  /** @param {Record<string, unknown>} changes */
  const withHeader = (changes) => signed({ ...goodHeader(), ...changes }, goodClaims())

  for (const alg of ['none', 'HS256', 'RS384', 'RS512', 'PS256', 'ES256', 'EdDSA', 'rs256', 'RS256 ', '', undefined, null, 256, true, ['RS256']]) {
    test(`alg ${show(alg)} fails signing`, () => {
      assert.deepEqual(checkToken(withHeader({ alg }), AUDIENCE), refused('signing'))
    })
  }

  for (const typ of ['JWT', undefined]) {
    test(`typ ${show(typ)} passes`, () => {
      assert.equal(checkToken(withHeader({ typ }), AUDIENCE).ok, true)
    })
  }

  for (const typ of ['jwt', 'Jwt', 'at+jwt', 'JWS', 'JOSE', 'JWTX', 'JWT ', ' JWT', '', null, 0, 1, true, ['JWT'], { name: 'JWT' }]) {
    test(`typ ${show(typ)} fails signing`, () => {
      assert.deepEqual(checkToken(withHeader({ typ }), AUDIENCE), refused('signing'))
    })
  }

  for (const crit of [['exp'], ['b64'], [], 'exp', null, false, {}]) {
    test(`a crit header of ${show(crit)} fails signing`, () => {
      assert.deepEqual(checkToken(withHeader({ crit }), AUDIENCE), refused('signing'))
    })
  }

  for (const kid of [undefined, '', null, 0, 17, true, ['key-2026-a'], { id: 'key-2026-a' }]) {
    test(`kid ${show(kid)} fails signing`, () => {
      assert.deepEqual(checkToken(withHeader({ kid }), AUDIENCE), refused('signing'))
    })
  }

  test('an empty header object fails signing', () => {
    assert.deepEqual(checkToken(signed({}, goodClaims()), AUDIENCE), refused('signing'))
  })
})

describe('checkToken: the audience', () => {
  /** @param {unknown} aud */
  const withAudience = (aud) => signed(goodHeader(), goodClaims({ aud }))

  const OTHERS = [
    ['the audience of another body', `open-messaging:${GATEWAY}:${SENDER}:${sha256(Buffer.from('{"text":"another"}', 'utf8'))}`],
    ['the audience of another sender', `open-messaging:${GATEWAY}:SN-0002:${BODY_DIGEST}`],
    ['the audience of another gateway', `open-messaging:${OTHER_GATEWAY}:${SENDER}:${BODY_DIGEST}`],
    ['an address', 'https://code.host.test/the-owner'],
    ['the audience in upper case', AUDIENCE.toUpperCase()],
    ['the audience and a blank', `${AUDIENCE} `],
    ['a blank and the audience', ` ${AUDIENCE}`],
    ['the audience without its last digit', AUDIENCE.slice(0, -1)],
    ['the audience and one digit more', `${AUDIENCE}0`],
    ['an empty text', ''],
  ]
  for (const [name, aud] of OTHERS) {
    test(`aud as ${name} fails audience`, () => {
      assert.deepEqual(checkToken(withAudience(aud), AUDIENCE), refused('audience'))
    })
  }

  test('aud as a list holding the right text fails audience', () => {
    assert.deepEqual(checkToken(withAudience([AUDIENCE]), AUDIENCE), refused('audience'))
  })

  test('aud as a list holding the right text and another fails audience', () => {
    assert.deepEqual(checkToken(withAudience([AUDIENCE, 'https://code.host.test/the-owner']), AUDIENCE), refused('audience'))
  })

  for (const aud of [undefined, null, 17, true]) {
    test(`aud ${show(aud)} fails audience`, () => {
      assert.deepEqual(checkToken(withAudience(aud), AUDIENCE), refused('audience'))
    })
  }

  test('aud as an object holding the right text fails audience', () => {
    assert.deepEqual(checkToken(withAudience({ value: AUDIENCE }), AUDIENCE), refused('audience'))
  })

  test('a good token fails audience when another audience was asked for', () => {
    assert.deepEqual(checkToken(GOOD_TOKEN, `open-messaging:${GATEWAY}:SN-0002:${BODY_DIGEST}`), refused('audience'))
  })
})

describe('checkToken: the issuer', () => {
  /** @param {unknown} iss */
  const withIssuer = (iss) => signed(goodHeader(), goodClaims({ iss }))

  test('the plain issuer with a slash after it fails issuer', () => {
    assert.deepEqual(checkToken(withIssuer(`${PLAIN_ISSUER}/`), AUDIENCE), refused('issuer'))
  })

  for (const slug of ['the-enterprise', 'enterprise-01', 'e']) {
    test(`the plain issuer, a slash and the slug ${show(slug)} fails enterprise_issuer`, () => {
      assert.deepEqual(checkToken(withIssuer(`${PLAIN_ISSUER}/${slug}`), AUDIENCE), refused('enterprise_issuer'))
    })
  }

  const OTHERS = [
    ['the plain issuer, a slug and a slash', `${PLAIN_ISSUER}/the-enterprise/`],
    ['the plain issuer and two slugs', `${PLAIN_ISSUER}/the-enterprise/more`],
    ['the plain issuer, two slashes and a slug', `${PLAIN_ISSUER}//the-enterprise`],
    ['the plain issuer, a slash and two words', `${PLAIN_ISSUER}/the enterprise`],
    ['another host', 'https://token.issuer.test'],
    ['another host and a slug', 'https://token.issuer.test/the-enterprise'],
    ['a host that starts as the plain issuer does', `${PLAIN_ISSUER}.issuer.test`],
    ['that host and a slug', `${PLAIN_ISSUER}.issuer.test/the-enterprise`],
    ['the plain issuer over http', PLAIN_ISSUER.replace('https://', 'http://')],
    ['the plain issuer in upper case', PLAIN_ISSUER.toUpperCase()],
    ['the plain issuer with a port', `${PLAIN_ISSUER}:443`],
    ['the plain issuer with a query', `${PLAIN_ISSUER}?enterprise=the-enterprise`],
    ['the plain issuer and a blank', `${PLAIN_ISSUER} `],
    ['a blank and the plain issuer', ` ${PLAIN_ISSUER}`],
    ['the plain issuer without its scheme', PLAIN_ISSUER.replace('https://', '')],
    ['the plain issuer without its last letter', PLAIN_ISSUER.slice(0, -1)],
    ['an empty text', ''],
  ]
  for (const [name, iss] of OTHERS) {
    test(`iss as ${name} fails issuer`, () => {
      assert.deepEqual(checkToken(withIssuer(iss), AUDIENCE), refused('issuer'))
    })
  }

  for (const iss of [undefined, null, 17, true]) {
    test(`iss ${show(iss)} fails issuer`, () => {
      assert.deepEqual(checkToken(withIssuer(iss), AUDIENCE), refused('issuer'))
    })
  }

  test('iss as a list holding the plain issuer fails issuer', () => {
    assert.deepEqual(checkToken(withIssuer([PLAIN_ISSUER]), AUDIENCE), refused('issuer'))
  })

  test('iss as an object holding the plain issuer fails issuer', () => {
    assert.deepEqual(checkToken(withIssuer({ name: PLAIN_ISSUER }), AUDIENCE), refused('issuer'))
  })
})

describe('checkToken: the lifetime', () => {
  /** @param {Record<string, unknown>} changes */
  const withTimes = (changes) => signed(goodHeader(), goodClaims(changes))

  const WRONG = [
    ['no iat', { iat: undefined }],
    ['no exp', { exp: undefined }],
    ['neither iat nor exp', { iat: undefined, exp: undefined }],
    ['iat with a fraction', { iat: ISSUED + 0.5 }],
    ['exp with a fraction', { exp: ISSUED + 300.5 }],
    ['both with a fraction, a whole number of seconds apart', { iat: ISSUED + 0.5, exp: ISSUED + 300.5 }],
    ['iat as a text', { iat: String(ISSUED) }],
    ['exp as a text', { exp: String(ISSUED + 300) }],
    ['both as texts', { iat: String(ISSUED), exp: String(ISSUED + 300) }],
    ['iat null', { iat: null }],
    ['exp null', { exp: null }],
    ['iat true', { iat: true }],
    ['exp as a list', { exp: [ISSUED + 300] }],
    ['exp equal to iat', { exp: ISSUED }],
    ['exp one second before iat', { exp: ISSUED - 1 }],
    ['exp long before iat', { exp: ISSUED - 86_400 }],
    ['a life of 601 seconds', { exp: ISSUED + 601 }],
    ['a life of an hour', { exp: ISSUED + 3600 }],
    ['a life of a day', { exp: ISSUED + 86_400 }],
  ]
  for (const [name, changes] of WRONG) {
    test(`${name} fails lifetime`, () => {
      assert.deepEqual(checkToken(withTimes(/** @type {Record<string, unknown>} */ (changes)), AUDIENCE), refused('lifetime'))
    })
  }

  for (const life of [1, 299, 599, 600]) {
    test(`a life of ${life} s passes`, () => {
      assert.equal(checkToken(withTimes({ exp: ISSUED + life }), AUDIENCE).ok, true)
    })
  }

  test('nbf is not what the life is counted from', () => {
    assert.equal(checkToken(withTimes({ nbf: ISSUED - 3600, exp: ISSUED + 600 }), AUDIENCE).ok, true)
    assert.deepEqual(checkToken(withTimes({ nbf: ISSUED + 300, exp: ISSUED + 601 }), AUDIENCE), refused('lifetime'))
  })
})

describe('checkToken: no check reads a clock', () => {
  const ERAS = [
    ['at the first second of 1970', 0],
    ['in 2001', 1_000_000_000],
    ['in 2100', 4_102_444_800],
  ]
  for (const [name, issued] of ERAS) {
    const second = Number(issued)

    test(`a token issued ${name} passes`, () => {
      const claims = goodClaims({ nbf: second, iat: second, exp: second + 600 })
      assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
    })

    test(`a token issued ${name} that lives 601 s fails lifetime`, () => {
      const claims = goodClaims({ nbf: second, iat: second, exp: second + 601 })
      assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), refused('lifetime'))
    })
  }

  const CLOCKS = [
    ['at the first second of 1970', 0],
    ['an hour before the token was issued', (ISSUED - 3600) * 1000],
    ['at the second the token was issued', ISSUED * 1000],
    ['at the second the token ends', (ISSUED + 300) * 1000],
    ['a day after the token ended', (ISSUED + 86_700) * 1000],
    ['in 2100', 4_102_444_800_000],
  ]
  const long = signed(goodHeader(), goodClaims({ exp: ISSUED + 601 }))
  const still = signed(goodHeader(), goodClaims({ exp: ISSUED }))
  for (const [name, now] of CLOCKS) {
    test(`with the clock ${name}, every token is judged as at any other time`, () => {
      const answers = withClockAt(Number(now), () => [checkToken(GOOD_TOKEN, AUDIENCE), checkToken(long, AUDIENCE), checkToken(still, AUDIENCE)])
      assert.deepEqual(answers, [{ ok: true, claims: goodClaims() }, refused('lifetime'), refused('lifetime')])
    })
  }
})

describe('checkToken: jti', () => {
  /** @param {unknown} jti */
  const withId = (jti) => signed(goodHeader(), goodClaims({ jti }))

  for (const jti of [undefined, '', null, 17, 0, true, ['6f1f2a9c'], { id: '6f1f2a9c' }]) {
    test(`jti ${show(jti)} fails jti`, () => {
      assert.deepEqual(checkToken(withId(jti), AUDIENCE), refused('jti'))
    })
  }

  // The action holds no bound of its own on the length of an id: a text that
  // is not empty passes, however long. The token as a whole has its bound.
  for (const [length, written] of /** @type {[number, string][]} */ ([
    [1, 'one character'],
    [2, '2 characters'],
    [36, '36 characters'],
    [300, '300 characters'],
    [1000, '1 000 characters'],
    [4000, '4 000 characters'],
  ])) {
    test(`a jti of ${written} passes`, () => {
      const claims = goodClaims({ jti: 'j'.repeat(length) })
      assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
    })
  }

  test('a jti of 300 characters, each outside the basic plane, passes', () => {
    const claims = goodClaims({ jti: ASTRAL.repeat(300) })
    assert.equal(Array.from(String(claims['jti'])).length, 300)
    assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
  })

  for (const [name, jti] of [
    ['one blank', ' '],
    ['a line break', '\n'],
    ['the digit 0', '0'],
    ['the word null', 'null'],
    ['two lines', '6f1f2a9c\n52b1'],
  ]) {
    test(`a jti that is ${name} passes: it is a text, and it is not empty`, () => {
      const claims = goodClaims({ jti })
      assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
    })
  }

  test('a jti too long for a token to hold fails the bound of the token, not jti', () => {
    const token = withId('j'.repeat(7000))
    assert.ok(token.length > TOKEN_MAX_CHARS)
    assert.deepEqual(checkToken(token, AUDIENCE), refused('format'))
  })
})

describe('checkToken: the two ids', () => {
  const RIGHT = [
    ['a string of digits', '65'],
    ['the string "0"', '0'],
    ['a string of digits that starts with zeros', '00065'],
    // The action holds no bound of its own on how many digits an id has.
    ['a string of 30 digits', '9'.repeat(30)],
    ['a string of 300 digits', '1'.repeat(300)],
    ['a string of 2 000 digits', '7'.repeat(2000)],
    ['the number 0', 0],
    ['a whole number', 65],
    ['a whole number of 16 digits', 9_007_199_254_740_991],
  ]
  const WRONG = [
    ['absent', undefined],
    ['a negative number', -1],
    ['a negative number written as a string', '-1'],
    ['a number with a fraction', 1.5],
    ['a number with a fraction written as a string', '1.5'],
    ['a whole number too large to be read exactly', 2 ** 53],
    ['a whole number of 22 digits, which JSON writes with an exponent', 1e21],
    ['digits of another script', `${String.fromCodePoint(0x0666)}${String.fromCodePoint(0x0665)}`],
    ['full-width digits', `${String.fromCodePoint(0xff16)}${String.fromCodePoint(0xff15)}`],
    ['an empty string', ''],
    ['a name', 'the-owner'],
    ['digits and a letter', '65a'],
    ['digits after a blank', ' 65'],
    ['digits before a blank', '65 '],
    ['digits before a line break', '65\n'],
    ['digits around a blank', '6 5'],
    ['digits after a plus sign', '+65'],
    ['hexadecimal digits', '0x41'],
    ['digits and an exponent written as a string', '1e3'],
    ['null', null],
    ['true', true],
    ['a list holding a number', [65]],
    ['an object', { id: 65 }],
  ]
  for (const claim of ['repository_owner_id', 'repository_id']) {
    for (const [name, value] of RIGHT) {
      test(`${claim} as ${name} passes`, () => {
        const claims = goodClaims({ [claim]: value })
        assert.deepEqual(checkToken(signed(goodHeader(), claims), AUDIENCE), { ok: true, claims })
      })
    }

    for (const [name, value] of WRONG) {
      test(`${claim} ${name === 'absent' ? name : `as ${name}`} fails ids`, () => {
        assert.deepEqual(checkToken(signed(goodHeader(), goodClaims({ [claim]: value })), AUDIENCE), refused('ids'))
      })
    }
  }

  test('both ids wrong fail ids', () => {
    const token = signed(goodHeader(), goodClaims({ repository_owner_id: 'the-owner', repository_id: 'the-repo' }))
    assert.deepEqual(checkToken(token, AUDIENCE), refused('ids'))
  })
})

// ---------------------------------------------------------------------------
// explainCheck
// ---------------------------------------------------------------------------

describe('explainCheck', () => {
  for (const check of CHECKS) {
    test(`${check} has a sentence, on one line`, () => {
      const text = explainCheck(/** @type {any} */ (check))
      assert.equal(typeof text, 'string')
      assert.ok(text.trim().length > 0)
      assert.doesNotMatch(text, /[\r\n]/)
    })

    test(`${check} has the same sentence every time`, () => {
      assert.equal(explainCheck(/** @type {any} */ (check)), explainCheck(/** @type {any} */ (check)))
    })
  }

  test('every check has a sentence of its own', () => {
    const sentences = CHECKS.map((check) => explainCheck(/** @type {any} */ (check)))
    assert.equal(new Set(sentences).size, CHECKS.length)
  })

  test("an enterprise's issuer is named as such", () => {
    assert.equal(explainCheck('enterprise_issuer'), `the token's issuer is an enterprise's own (${PLAIN_ISSUER}/<enterprise>): Open Messaging accepts the plain issuer only`)
    assert.match(explainCheck('enterprise_issuer'), /enterprise/i)
  })

  test('each check has its sentence, whole', () => {
    /** @type {Record<string, string>} */
    const sentences = {
      format: "the runner's answer is not a token of three parts, or it is over 8 192 characters",
      signing: 'the token is not signed the way the door takes: RS256, with a key id',
      audience: 'the token was issued for another audience than the one asked for',
      issuer: `the token's issuer is not ${PLAIN_ISSUER}`,
      enterprise_issuer: `the token's issuer is an enterprise's own (${PLAIN_ISSUER}/<enterprise>): Open Messaging accepts the plain issuer only`,
      lifetime: 'the token does not state a life of at most 600 seconds',
      jti: 'the token carries no id (`jti`)',
      ids: 'the token does not carry the two numbers `repository_owner_id` and `repository_id`',
    }
    assert.deepEqual(Object.keys(sentences), CHECKS)
    for (const check of CHECKS) assert.equal(explainCheck(/** @type {any} */ (check)), sentences[check], check)
  })

  test('the sentence for a token without an id says that, and names the claim', () => {
    assert.equal(explainCheck('jti'), 'the token carries no id (`jti`)')
  })

  test('the sentence for a token without an id names no length: the action holds none for it', () => {
    assert.doesNotMatch(explainCheck('jti'), /[0-9]|character|long|short|most|least/)
  })

  // A word no sentence of the action holds, put wherever a token has room.
  const MARK = 'zq7xmark'
  const MARKED = {
    format: () => `${MARK}one.${MARK}two`,
    signing: () => signed({ ...goodHeader(), alg: `${MARK}-alg`, kid: `${MARK}-kid` }, goodClaims({ sub: `${MARK}-sub` })),
    audience: () => signed(goodHeader(), goodClaims({ aud: `${MARK}-aud` })),
    issuer: () => signed(goodHeader(), goodClaims({ iss: `https://${MARK}.issuer.test` })),
    enterprise_issuer: () => signed(goodHeader(), goodClaims({ iss: `${PLAIN_ISSUER}/${MARK}-enterprise` })),
    lifetime: () => signed(goodHeader(), goodClaims({ sub: `${MARK}-sub`, exp: ISSUED + 987_654 })),
    // An id that is no text fails, whatever it holds.
    jti: () => signed(goodHeader(), goodClaims({ jti: [`${MARK}-jti`], sub: `${MARK}-sub` })),
    ids: () => signed(goodHeader(), goodClaims({ repository_owner_id: `${MARK}-owner`, repository_id: `${MARK}-repo` })),
  }
  for (const [check, make] of Object.entries(MARKED)) {
    test(`the sentence for a token that fails ${check} holds nothing of that token`, () => {
      const token = make()
      const result = checkToken(token, AUDIENCE)
      assert.deepEqual(result, refused(check))
      const text = explainCheck(/** @type {any} */ (check))
      assert.equal(text.includes(MARK), false)
      assert.equal(text.includes(token), false)
      for (const piece of token.split('.')) assert.equal(text.includes(piece), false)
      for (const number of [ISSUED, ISSUED + 987_654, 987_654]) assert.equal(text.includes(String(number)), false)
      assert.equal(text.includes(AUDIENCE), false)
      assert.equal(text.includes(BODY_DIGEST), false)
    })
  }
})

// ---------------------------------------------------------------------------
// requestToken
// ---------------------------------------------------------------------------

describe('requestToken: when no token can be asked for', () => {
  const NO_VARIABLES = [
    ['neither variable', {}],
    ['only the address', { ACTIONS_ID_TOKEN_REQUEST_URL: SERVICE }],
    ['only the request token', { ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER }],
    ['an empty address', { ACTIONS_ID_TOKEN_REQUEST_URL: '', ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER }],
    ['an empty request token', { ACTIONS_ID_TOKEN_REQUEST_URL: SERVICE, ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }],
    ['both empty', { ACTIONS_ID_TOKEN_REQUEST_URL: '', ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }],
    ['both undefined', { ACTIONS_ID_TOKEN_REQUEST_URL: undefined, ACTIONS_ID_TOKEN_REQUEST_TOKEN: undefined }],
  ]
  for (const [name, env] of NO_VARIABLES) {
    test(`${name}: kind none, and no request`, async () => {
      const { result, requests, tokens } = await ask({ env: /** @type {Record<string, string | undefined>} */ (env) })
      assert.deepEqual(result, { kind: 'none', reason: 'no_variables' })
      assert.equal(requests.length, 0)
      assert.equal(tokens.length, 0)
    })
  }

  // The variables are read from the environment given, never from the process.
  const ONLY_IN_THE_PROCESS = [
    ['both variables', {}],
    ['the request token', { ACTIONS_ID_TOKEN_REQUEST_URL: SERVICE }],
    ['the address', { ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER }],
  ]
  for (const [name, env] of ONLY_IN_THE_PROCESS) {
    test(`${name} set for the process, but not in the environment given: kind none, and no request`, async () => {
      const names = ['ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN']
      const before = names.map((variable) => process.env[variable])
      process.env['ACTIONS_ID_TOKEN_REQUEST_URL'] = SERVICE
      process.env['ACTIONS_ID_TOKEN_REQUEST_TOKEN'] = BEARER
      try {
        const { result, requests } = await ask({ env: /** @type {Record<string, string | undefined>} */ (env) })
        assert.deepEqual(result, { kind: 'none', reason: 'no_variables' })
        assert.equal(requests.length, 0)
      } finally {
        for (const [index, variable] of names.entries()) {
          if (before[index] === undefined) delete process.env[variable]
          else process.env[variable] = before[index]
        }
      }
    })
  }

  const BAD_ADDRESSES = [
    ['words', 'not an address'],
    ['a host and a path with no scheme', 'tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'],
    ['a path alone', '/_apis/idtoken/7c1d?api-version=2.0'],
    ['a scheme with no host', 'https://'],
    ['a host and a port with no scheme', 'localhost:8080/idtoken?api-version=2.0'],
    ['an ftp address', 'ftp://tokens.runner.test/idtoken?api-version=2.0'],
    ['a file address', 'file:///idtoken?api-version=2.0'],
    ['http to a host that is not this machine', 'http://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'],
    ['http, in upper case, to such a host', 'HTTP://TOKENS.RUNNER.TEST/_apis/idtoken/7c1d?api-version=2.0'],
    ['http to a private address', 'http://10.1.2.3/idtoken?api-version=2.0'],
    ['http to a host that starts with 127.0.0.1', 'http://127.0.0.1.runner.test/idtoken?api-version=2.0'],
    ['http to a host that starts with localhost', 'http://localhost.runner.test/idtoken?api-version=2.0'],
    ['http to a host that ends in the letters of localhost', 'http://notlocalhost/idtoken?api-version=2.0'],
    ['http to an IPv6 host that is not this machine', 'http://[2001:db8::1]/idtoken?api-version=2.0'],
  ]
  for (const [name, address] of BAD_ADDRESSES) {
    test(`${name}: kind none, and no request`, async () => {
      const { result, requests, tokens } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
      assert.deepEqual(result, { kind: 'none', reason: 'bad_address' })
      assert.equal(requests.length, 0)
      assert.equal(tokens.length, 0)
    })
  }

  const WITH_A_USER = [
    ['a user name and a password', 'https://runner:pass-word-0123@tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'],
    ['a user name', 'https://runner@tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'],
    ['a password and no user name', 'https://:pass-word-0123@tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0'],
    ['a user name, on this machine', 'http://runner@127.0.0.1:8080/idtoken?api-version=2.0'],
  ]
  for (const [name, address] of WITH_A_USER) {
    test(`an address with ${name} before its host: kind none, and no request`, async () => {
      const { result, requests, tokens } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
      assert.deepEqual(result, { kind: 'none', reason: 'bad_address' })
      assert.equal(requests.length, 0)
      assert.equal(tokens.length, 0)
    })
  }

  test('each of the two reasons is one of two words, and the result holds nothing else', async () => {
    const missing = await ask({ env: {} })
    const wrong = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: 'http://tokens.runner.test/idtoken' }) })
    assert.deepEqual(Object.entries(missing.result), [
      ['kind', 'none'],
      ['reason', 'no_variables'],
    ])
    assert.deepEqual(Object.entries(wrong.result), [
      ['kind', 'none'],
      ['reason', 'bad_address'],
    ])
  })

  test('with the request token missing, the address is not judged: the reason is the variables', async () => {
    const { result, requests } = await ask({ env: { ACTIONS_ID_TOKEN_REQUEST_URL: 'not an address' } })
    assert.deepEqual(result, { kind: 'none', reason: 'no_variables' })
    assert.equal(requests.length, 0)
  })
})

describe('requestToken: the addresses a token is asked at', () => {
  const GOOD_ADDRESSES = [
    ['https to any host', 'https://tokens.runner.test/idtoken?api-version=2.0', 'https:', 'tokens.runner.test', 443],
    ['https to this machine', 'https://127.0.0.1:8443/idtoken?api-version=2.0', 'https:', '127.0.0.1', 8443],
    ['http to 127.0.0.1', 'http://127.0.0.1:8080/idtoken?api-version=2.0', 'http:', '127.0.0.1', 8080],
    ['http to localhost', 'http://localhost:8080/idtoken?api-version=2.0', 'http:', 'localhost', 8080],
    ['http to a name under localhost', 'http://runner.localhost/idtoken?api-version=2.0', 'http:', 'runner.localhost', 80],
    ['http to [::1]', 'http://[::1]:8080/idtoken?api-version=2.0', 'http:', '::1', 8080],
  ]
  for (const [name, address, protocol, hostname, port] of GOOD_ADDRESSES) {
    test(`${name}: one request, to that host`, async () => {
      const { result, requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: String(address) }) })
      assert.equal(result.kind, 'token')
      assert.equal(requests.length, 1)
      assert.equal(requests[0].target.protocol, protocol)
      assert.equal(requests[0].target.hostname, hostname)
      assert.equal(requests[0].target.port, port)
    })
  }
})

describe('requestToken: the request', () => {
  const encodedAudience = AUDIENCE.replaceAll(':', '%3A')

  test('is one GET with no body', async () => {
    const { requests } = await ask()
    assert.equal(requests.length, 1)
    assert.equal(requests[0].method, 'GET')
    assert.equal(requests[0].body, null)
  })

  test("goes to the address's host, over https, on port 443", async () => {
    const { requests } = await ask()
    assert.equal(requests[0].target.protocol, 'https:')
    assert.equal(requests[0].target.hostname, 'tokens.runner.test')
    assert.equal(requests[0].target.port, 443)
    assert.equal(requests[0].target.hostHeader, 'tokens.runner.test')
  })

  test("keeps the address's port", async () => {
    const address = 'https://tokens.runner.test:8443/_apis/idtoken/7c1d?api-version=2.0'
    const { requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
    assert.equal(requests[0].target.hostname, 'tokens.runner.test')
    assert.equal(requests[0].target.port, 8443)
    assert.equal(requests[0].target.hostHeader, 'tokens.runner.test:8443')
  })

  test('carries the request token as its bearer', async () => {
    const { requests } = await ask()
    assert.equal(headerOf(requests[0], 'authorization'), `Bearer ${BEARER}`)
  })

  test('carries the request token nowhere else', async () => {
    const { requests } = await ask()
    const [request] = requests
    assert.equal(request.target.path.includes(BEARER), false)
    assert.equal(request.target.hostHeader.includes(BEARER), false)
    for (const [name, value] of Object.entries(request.headers)) {
      if (name.toLowerCase() !== 'authorization') assert.equal(String(value).includes(BEARER), false, name)
    }
  })

  test('adds the audience after the query of the address, with "&"', async () => {
    const { requests } = await ask()
    assert.equal(requests[0].target.path, `/_apis/idtoken/7c1d?api-version=2.0&audience=${encodedAudience}`)
  })

  test('adds the audience with "?" when the address has no query', async () => {
    const address = 'https://tokens.runner.test/_apis/idtoken/7c1d'
    const { requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
    assert.equal(requests[0].target.path, `/_apis/idtoken/7c1d?audience=${encodedAudience}`)
  })

  test('adds the audience after every parameter the address has', async () => {
    const address = 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0&flavour=plain'
    const { requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
    assert.equal(requests[0].target.path, `/_apis/idtoken/7c1d?api-version=2.0&flavour=plain&audience=${encodedAudience}`)
  })

  test('writes the audience percent-encoded: no ":" of it is left', async () => {
    const { requests } = await ask()
    const written = requests[0].target.path.split('audience=')[1]
    assert.equal(written, `open-messaging%3A${GATEWAY}%3A${SENDER}%3A${BODY_DIGEST}`)
  })

  test('an audience of marks and of characters outside ASCII reaches the service as one parameter', async () => {
    const audience = `a&b=c#d e+f%41/g?h:${String.fromCodePoint(0xe9)}${ASTRAL}`
    const { requests } = await ask({ audience })
    const { path } = requests[0].target
    const head = '/_apis/idtoken/7c1d?api-version=2.0&audience='
    assert.ok(path.startsWith(head))
    const written = path.slice(head.length)
    assert.doesNotMatch(written, /[&=#+ ]/)
    assert.match(written, /^[ -~]+$/)
    assert.equal(written, encodeURIComponent(audience))
    const read = new URL(`https://tokens.runner.test${path}`).searchParams
    assert.deepEqual([...read.keys()], ['api-version', 'audience'])
    assert.deepEqual(read.getAll('audience'), [audience])
  })

  // An address may end in a fragment. Whatever is done with it, no token is
  // asked for without the audience.
  const WITH_FRAGMENT = [
    ['a query and a fragment', 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0#part'],
    ['a fragment and no query', 'https://tokens.runner.test/_apis/idtoken/7c1d#part'],
  ]
  for (const [name, address] of WITH_FRAGMENT) {
    test(`an address with ${name}: no request leaves without the audience`, async () => {
      const { result, requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
      if (requests.length === 0) {
        assert.equal(result.kind, 'none')
        return
      }
      assert.equal(requests.length, 1)
      const read = new URL(`https://tokens.runner.test${requests[0].target.path}`).searchParams
      assert.deepEqual(read.getAll('audience'), [AUDIENCE])
      assert.equal([...read.keys()].at(-1), 'audience')
    })
  }

  const BEFORE_A_FRAGMENT = [
    ['a query and a fragment', 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0#part', `/_apis/idtoken/7c1d?api-version=2.0&audience=${encodedAudience}`],
    ['a fragment and no query', 'https://tokens.runner.test/_apis/idtoken/7c1d#part', `/_apis/idtoken/7c1d?audience=${encodedAudience}`],
    ['a fragment that holds a question mark, and no query', 'https://tokens.runner.test/_apis/idtoken/7c1d#part?api-version=2.0', `/_apis/idtoken/7c1d?audience=${encodedAudience}`],
    ['a query and an empty fragment', 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0#', `/_apis/idtoken/7c1d?api-version=2.0&audience=${encodedAudience}`],
    ['a query and a fragment that holds a second mark', 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0#one#two', `/_apis/idtoken/7c1d?api-version=2.0&audience=${encodedAudience}`],
  ]
  for (const [name, address, path] of BEFORE_A_FRAGMENT) {
    test(`an address with ${name}: the audience ends the query, and nothing of the fragment is sent`, async () => {
      const { result, requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
      assert.equal(result.kind, 'token')
      assert.equal(requests.length, 1)
      assert.equal(requests[0].target.path, path)
      assert.equal(requests[0].target.hostHeader, 'tokens.runner.test')
    })
  }

  test('an address that names an audience of its own: the audience asked for is the last one', async () => {
    const address = 'https://tokens.runner.test/_apis/idtoken/7c1d?api-version=2.0&audience=another'
    const { result, requests } = await ask({ env: serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: address }) })
    if (requests.length === 0) {
      assert.equal(result.kind, 'none')
      return
    }
    assert.equal(requests.length, 1)
    const read = new URL(`https://tokens.runner.test${requests[0].target.path}`).searchParams
    assert.equal(read.getAll('audience').at(-1), AUDIENCE)
    assert.equal([...read.keys()].at(-1), 'audience')
  })

  test('asks for up to 32 KB of the answer', async () => {
    const { requests } = await ask()
    assert.equal(requests[0].maxBytes, 32 * 1024)
  })

  test('has the deadline it was given', async () => {
    const { requests } = await ask({ deadlineMs: 2718 })
    assert.equal(requests[0].deadlineMs, 2718)
  })

  for (const deadlineMs of [1, 999.5, 2500, 10_000, 15_000]) {
    test(`a deadline of ${deadlineMs} ms is handed to the transport as it is: not rounded, not raised, not cut`, async () => {
      const { requests } = await ask({ deadlineMs })
      assert.equal(requests.length, 1)
      assert.equal(requests[0].deadlineMs, deadlineMs)
    })
  }

  test('goes out under the name every request of the action has', async () => {
    const { requests } = await ask()
    assert.equal(headerOf(requests[0], 'user-agent'), USER_AGENT)
  })

  test('hands the transport the environment given, proxy settings included', async () => {
    const env = serviceEnv({ https_proxy: 'http://proxy.runner.test:3128', no_proxy: 'inside.runner.test' })
    const { requests } = await ask({ env })
    assert.equal(requests[0].env['https_proxy'], 'http://proxy.runner.test:3128')
    assert.equal(requests[0].env['no_proxy'], 'inside.runner.test')
  })

  test('leaves the environment as it was', async () => {
    const env = serviceEnv()
    await ask({ env })
    assert.deepEqual(env, serviceEnv())
  })

  test('is made again by every call: no token is kept from one call to the next', async () => {
    const second = signed(goodHeader(), goodClaims({ jti: '0d3b9a57-1c2e-4f60-8a9b-7e6d5c4b3a21' }))
    const one = await ask()
    const two = await ask({ answer: answerOf({ count: 2, value: second }) })
    assert.equal(one.requests.length, 1)
    assert.equal(two.requests.length, 1)
    assert.equal(one.result.kind === 'token' && one.result.token, GOOD_TOKEN)
    assert.equal(two.result.kind === 'token' && two.result.token, second)
  })
})

describe('requestToken: an answer that gives no token', () => {
  const good = JSON.stringify({ count: 1, value: GOOD_TOKEN })

  for (const status of [201, 202, 204, 206, 301, 302, 304, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504]) {
    test(`status ${status}, with a good token in its body: kind retry`, async () => {
      const { result, requests } = await ask({ answer: answerOf(good, status) })
      assert.deepEqual(result, { kind: 'retry' })
      assert.equal(requests.length, 1)
    })
  }

  const FAILURES = [
    ['a timeout before the request left', { kind: 'failure', code: 'timeout', sent: false }],
    ['a timeout after the request left', { kind: 'failure', code: 'timeout', sent: true }],
    ['a connection that could not be made', { kind: 'failure', code: 'network_error', sent: false }],
    ['a connection lost after the request left', { kind: 'failure', code: 'network_error', sent: true }],
  ]
  for (const [name, failure] of FAILURES) {
    test(`${name}: kind retry, and onToken is not called`, async () => {
      const { result, requests, tokens } = await ask({ answer: failure })
      assert.deepEqual(result, { kind: 'retry' })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }

  test('a certificate that does not hold: kind unverified, not one to ask again, and onToken is not called', async () => {
    const { result, requests, tokens } = await ask({ answer: { kind: 'failure', code: 'tls_error', sent: false } })
    assert.deepEqual(result, { kind: 'unverified' })
    assert.equal(requests.length, 1)
    assert.equal(tokens.length, 0)
  })

  test('a truncated answer, with a good token in what was read: kind retry', async () => {
    const { result } = await ask({ answer: { ...answerOf(good), truncated: true } })
    assert.deepEqual(result, { kind: 'retry' })
  })

  test('a truncated answer, cut inside the token: kind retry', async () => {
    const { result, tokens } = await ask({ answer: { ...answerOf(good.slice(0, 200)), truncated: true } })
    assert.deepEqual(result, { kind: 'retry' })
    assert.equal(tokens.length, 0)
  })

  const NO_TOKEN = [
    ['an empty body', ''],
    ['a body of blanks', '   '],
    ['words', 'no token today'],
    ['a page', '<html><body>503</body></html>'],
    ['a bare token, not JSON', GOOD_TOKEN],
    ['JSON cut short', good.slice(0, -1)],
    ['JSON and more after it', `${good}${good}`],
    ['words and then the JSON of a good answer', `the answer: ${good}`],
    ['the JSON of a good answer inside a page', `<pre>${good}</pre>`],
    ['null', 'null'],
    ['a number', '17'],
    ['true', 'true'],
    ['the token as a JSON string', JSON.stringify(GOOD_TOKEN)],
    ['a list holding the answer', `[${good}]`],
    ['an empty list', '[]'],
    ['an empty object', '{}'],
    ['an object with no value', JSON.stringify({ count: 1 })],
    ['the token under another name', JSON.stringify({ token: GOOD_TOKEN })],
    ['the token under Value', JSON.stringify({ Value: GOOD_TOKEN })],
    ['a value of null', JSON.stringify({ value: null })],
    ['a value that is a number', JSON.stringify({ value: 17 })],
    ['a value that is true', JSON.stringify({ value: true })],
    ['a value that is a list', JSON.stringify({ value: [GOOD_TOKEN] })],
    ['a value that is an object', JSON.stringify({ value: { value: GOOD_TOKEN } })],
    ['an empty value', JSON.stringify({ value: '' })],
  ]
  for (const [name, body] of NO_TOKEN) {
    test(`${name}: kind retry, and onToken is not called`, async () => {
      const { result, requests, tokens } = await ask({ answer: answerOf(String(body)) })
      assert.deepEqual(result, { kind: 'retry' })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }
})

describe('requestToken: a proxy that cannot be gone through', () => {
  for (const sent of [false, true]) {
    test(`the transport says so, with the request ${sent ? 'sent' : 'not sent'}: kind no_route, not one to ask again, and onToken is not called`, async () => {
      const { result, requests, tokens } = await ask({ answer: { kind: 'failure', code: 'proxy_error', sent } })
      assert.deepEqual(result, { kind: 'no_route' })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }

  test('it is another kind than a certificate that does not hold, and than a service that did not answer', async () => {
    /** @type {Record<string, string>} */
    const kinds = {}
    for (const code of ['proxy_error', 'tls_error', 'network_error', 'timeout']) {
      kinds[code] = (await ask({ answer: { kind: 'failure', code, sent: false } })).result.kind
    }
    assert.deepEqual(kinds, { proxy_error: 'no_route', tls_error: 'unverified', network_error: 'retry', timeout: 'retry' })
  })
})

describe('requestToken: each kind of result, and the one request it came of', () => {
  const good = JSON.stringify({ count: 1, value: GOOD_TOKEN })
  const refusedToken = signed(goodHeader(), goodClaims({ iss: 'https://token.issuer.test' }))

  /**
   * What the transport gives, the result that comes of it, and what reached
   * onToken.
   * @type {[string, unknown, Record<string, unknown>, string[]][]}
   */
  const KINDS = [
    ['a good token', answerOf(good), { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() }, [GOOD_TOKEN]],
    ['a token that fails a check', answerOf({ count: 1, value: refusedToken }), { kind: 'bad', check: 'issuer' }, [refusedToken]],
    ['an answer of status 503', answerOf(good, 503), { kind: 'retry' }, []],
    ['an answer of status 429 that names a wait', { ...answerOf(good, 429), retryAfter: '30' }, { kind: 'retry', retryAfter: '30' }, []],
    ['an answer that was cut off', { ...answerOf(good), truncated: true }, { kind: 'retry' }, []],
    ['an answer that holds no token', answerOf('no token today'), { kind: 'retry' }, []],
    ['no answer in time', { kind: 'failure', code: 'timeout', sent: true }, { kind: 'retry' }, []],
    ['no connection', { kind: 'failure', code: 'network_error', sent: false }, { kind: 'retry' }, []],
    ['a certificate that does not hold', { kind: 'failure', code: 'tls_error', sent: false }, { kind: 'unverified' }, []],
    ['a proxy that cannot be gone through', { kind: 'failure', code: 'proxy_error', sent: false }, { kind: 'no_route' }, []],
  ]

  for (const [name, answer, expected, handed] of KINDS) {
    test(`${name}: kind ${expected['kind']}, of one request to the host of the service, the request token its bearer and nowhere else`, async () => {
      const { result, requests, tokens } = await ask({ answer, deadlineMs: 2718 })
      assert.deepEqual(result, expected)
      assert.deepEqual(tokens, handed)
      assert.equal(requests.length, 1)
      const [request] = requests
      assert.equal(request.method, 'GET')
      assert.equal(request.body, null)
      assert.deepEqual(
        [request.target.protocol, request.target.hostname, request.target.port, request.target.hostHeader],
        ['https:', 'tokens.runner.test', 443, 'tokens.runner.test'],
      )
      assert.equal(request.target.path, `/_apis/idtoken/7c1d?api-version=2.0&audience=${encodeURIComponent(AUDIENCE)}`)
      assert.equal(headerOf(request, 'authorization'), `Bearer ${BEARER}`)
      for (const [header, value] of Object.entries(request.headers)) {
        if (header.toLowerCase() !== 'authorization') assert.equal(String(value).includes(BEARER), false, header)
      }
      assert.equal(JSON.stringify(request.target).includes(BEARER), false)
      assert.equal(request.deadlineMs, 2718)
    })
  }

  test('every kind a result can be is among those above, beside the one of no request', async () => {
    const kinds = new Set(KINDS.map(([, , expected]) => expected['kind']))
    assert.deepEqual([...kinds].sort(), ['bad', 'no_route', 'retry', 'token', 'unverified'])
    // All a transport can give: each failure it names, sent or not, and each status from 100
    // to 599 with a good token, a refused one or none in its body, with a wait named or none.
    /** @type {unknown[]} */
    const given = [{ ...answerOf(good), truncated: true }]
    for (const code of ['timeout', 'network_error', 'tls_error', 'proxy_error']) {
      for (const sent of [false, true]) given.push({ kind: 'failure', code, sent })
    }
    for (let status = 100; status <= 599; status += 1) {
      for (const body of [good, JSON.stringify({ count: 1, value: refusedToken }), 'no token today']) {
        for (const retryAfter of [undefined, '30']) given.push({ ...answerOf(body, status), retryAfter })
      }
    }
    /** @type {Set<string>} */
    const seen = new Set()
    for (const answer of given) seen.add((await ask({ answer })).result.kind)
    assert.deepEqual([...seen].sort(), [...kinds].sort())
  })

  test('the request is the same whatever comes of it', async () => {
    /** @type {string[]} */
    const seen = []
    for (const [, answer] of KINDS) {
      const { requests } = await ask({ answer })
      const [request] = requests
      seen.push(JSON.stringify([request.method, request.target, request.headers, request.body, request.deadlineMs, request.maxBytes]))
    }
    assert.equal(seen.length, KINDS.length)
    assert.equal(new Set(seen).size, 1)
  })
})

describe('requestToken: the wait the service names', () => {
  const good = JSON.stringify({ count: 1, value: GOOD_TOKEN })

  /**
   * An answer that names a wait, as a transport hands it on.
   * @param {unknown} body
   * @param {number} status
   * @param {string | undefined} retryAfter The value of its Retry-After header.
   */
  const waiting = (body, status, retryAfter) => ({ ...answerOf(body, status), retryAfter })

  const AS_IT_CAME = [
    ['seconds', '30'],
    ['no seconds at all', '0'],
    ['a day of seconds', '86400'],
    ['seconds with zeros before them', '0030'],
    ['seconds with blanks around them', ' 30 '],
    ['a part of a second', '1.5'],
    ['less than nothing', '-5'],
    ['a date', 'Wed, 09 Dec 2026 07:28:00 GMT'],
    ['a word', 'soon'],
    ['two values', '30, 60'],
    ['a number of 400 digits', '9'.repeat(400)],
    ['a character outside ASCII', `30${String.fromCodePoint(0xa0)}s`],
    ['an empty value', ''],
  ]
  for (const [name, value] of AS_IT_CAME) {
    test(`an error that names ${name} as its wait: kind retry, with the wait as it came`, async () => {
      const { result, requests, tokens } = await ask({ answer: waiting(good, 503, String(value)) })
      assert.deepEqual(result, { kind: 'retry', retryAfter: value })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }

  for (const status of [201, 204, 301, 302, 400, 401, 403, 404, 408, 429, 500, 502, 503, 504]) {
    test(`status ${status} that names a wait, with a good token in its body: kind retry with that wait, and onToken is not called`, async () => {
      const { result, requests, tokens } = await ask({ answer: waiting(good, status, '7') })
      assert.deepEqual(result, { kind: 'retry', retryAfter: '7' })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }

  test('a truncated answer that names a wait: kind retry with that wait', async () => {
    const { result, tokens } = await ask({ answer: { ...waiting(good, 200, '12'), truncated: true } })
    assert.deepEqual(result, { kind: 'retry', retryAfter: '12' })
    assert.equal(tokens.length, 0)
  })

  // An answer of status 200 that holds no token comes in three shapes: a
  // body that is no JSON, a JSON with no value, and a value that is no text
  // or is empty. Each carries the wait the service named, like an error.
  /** @type {[string, string, string][]} */
  const NO_TOKEN_AT_200 = [
    ['a body that is no JSON', 'words', 'no token today'],
    ['a body that is no JSON', 'nothing at all', ''],
    ['a body that is no JSON', 'a page', '<html><body>try again</body></html>'],
    ['a body that is no JSON', 'JSON cut short', good.slice(0, -1)],
    ['a body that is no JSON', 'a bare token', GOOD_TOKEN],
    ['a JSON with no value', 'an empty object', '{}'],
    ['a JSON with no value', 'an object with another member', JSON.stringify({ count: 1 })],
    ['a JSON with no value', 'the token under another name', JSON.stringify({ token: GOOD_TOKEN })],
    ['a JSON with no value', 'null', 'null'],
    ['a JSON with no value', 'a number', '17'],
    ['a JSON with no value', 'a list holding a good answer', `[${good}]`],
    ['a JSON with no value', 'the token as a JSON text', JSON.stringify(GOOD_TOKEN)],
    ['a value that is no text', 'null', JSON.stringify({ value: null })],
    ['a value that is no text', 'a number', JSON.stringify({ value: 17 })],
    ['a value that is no text', 'true', JSON.stringify({ value: true })],
    ['a value that is no text', 'a list holding a good token', JSON.stringify({ value: [GOOD_TOKEN] })],
    ['a value that is no text', 'an object holding a good token', JSON.stringify({ value: { value: GOOD_TOKEN } })],
    ['a value that is empty', 'the empty text', JSON.stringify({ count: 1, value: '' })],
  ]

  test('the answers of status 200 with no token used below are of the three shapes, the third in its two halves', () => {
    assert.deepEqual([...new Set(NO_TOKEN_AT_200.map(([shape]) => shape))], ['a body that is no JSON', 'a JSON with no value', 'a value that is no text', 'a value that is empty'])
    for (const [shape, name, body] of NO_TOKEN_AT_200) {
      /** @type {unknown} */
      let parsed
      let isJson = true
      try {
        parsed = JSON.parse(body)
      } catch {
        isJson = false
      }
      assert.equal(isJson, shape !== 'a body that is no JSON', `${shape}, ${name}`)
      const hasValue = isJson && parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && Object.hasOwn(/** @type {object} */ (parsed), 'value')
      assert.equal(hasValue, shape.startsWith('a value'), `${shape}, ${name}`)
    }
  })

  for (const [shape, name, body] of NO_TOKEN_AT_200) {
    test(`status 200 with ${shape} (${name}), and a wait named: kind retry with that wait, and onToken is not called`, async () => {
      const { result, requests, tokens } = await ask({ answer: waiting(body, 200, '45') })
      assert.deepEqual(result, { kind: 'retry', retryAfter: '45' })
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })

    test(`status 200 with ${shape} (${name}), and no wait named: kind retry, and the result holds nothing else`, async () => {
      const { result, requests, tokens } = await ask({ answer: waiting(body, 200, undefined) })
      assert.deepEqual(Object.entries(result), [['kind', 'retry']])
      assert.equal(requests.length, 1)
      assert.equal(tokens.length, 0)
    })
  }

  for (const [name, value] of AS_IT_CAME) {
    test(`status 200 with no token, and ${name} as its wait: the wait is carried as it came`, async () => {
      for (const body of ['no token today', JSON.stringify({ count: 1 }), JSON.stringify({ value: 17 }), JSON.stringify({ value: '' })]) {
        const { result, tokens } = await ask({ answer: waiting(body, 200, String(value)) })
        assert.deepEqual(result, { kind: 'retry', retryAfter: value }, body)
        assert.equal(tokens.length, 0)
      }
    })
  }

  for (const status of [429, 500, 503]) {
    test(`status ${status} that names no wait: kind retry, and the result holds nothing else`, async () => {
      const { result } = await ask({ answer: waiting(good, status, undefined) })
      assert.deepEqual(Object.entries(result), [['kind', 'retry']])
    })
  }

  for (const code of ['timeout', 'network_error']) {
    test(`no answer (${code}) names no wait: kind retry, and the result holds nothing else`, async () => {
      const { result } = await ask({ answer: { kind: 'failure', code, sent: true } })
      assert.deepEqual(Object.entries(result), [['kind', 'retry']])
    })
  }

  test('a good answer that names a wait gives its token all the same, and the wait is no part of the result', async () => {
    const { result, tokens } = await ask({ answer: waiting(good, 200, '30') })
    assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
    assert.deepEqual(tokens, [GOOD_TOKEN])
  })

  test('a token that fails a check, in an answer that names a wait: kind bad, and the wait is no part of the result', async () => {
    const { result, tokens } = await ask({ answer: waiting({ value: 'not-a-token' }, 200, '30') })
    assert.deepEqual(result, { kind: 'bad', check: 'format' })
    assert.deepEqual(tokens, ['not-a-token'])
  })
})

describe('requestToken: the token', () => {
  test('a good answer is kind token, with the token and its claims', async () => {
    const { result } = await ask()
    assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
  })

  test('the value is read whatever else the answer holds', async () => {
    const { result } = await ask({ answer: answerOf({ value: GOOD_TOKEN, count: 4096, more: { value: 'not this one' } }) })
    assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
  })

  test('an answer with nothing but the value is read', async () => {
    const { result } = await ask({ answer: answerOf({ value: GOOD_TOKEN }) })
    assert.equal(result.kind, 'token')
  })

  test('the answer is read as JSON: blanks and line breaks around it and inside it do not matter', async () => {
    const good = JSON.stringify({ count: 1, value: GOOD_TOKEN })
    for (const body of [` ${good}`, `${good}\n`, `\r\n\t ${good} \r\n`, JSON.stringify({ count: 1, value: GOOD_TOKEN }, null, 2)]) {
      const { result, tokens } = await ask({ answer: answerOf(body) })
      assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() }, JSON.stringify(body.slice(0, 12)))
      assert.deepEqual(tokens, [GOOD_TOKEN])
    }
  })

  test('the body may be a Buffer as well as a Uint8Array', async () => {
    const answer = { ...answerOf(''), body: Buffer.from(JSON.stringify({ value: GOOD_TOKEN }), 'utf8') }
    const { result } = await ask({ answer })
    assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
  })

  test('onToken is called once, with the token', async () => {
    const { tokens } = await ask()
    assert.deepEqual(tokens, [GOOD_TOKEN])
  })

  test('onToken has the token before requestToken answers', async () => {
    /** @type {string[]} */
    const events = []
    await requestToken({
      env: serviceEnv(),
      transport: async () => /** @type {any} */ (answerOf({ value: GOOD_TOKEN })),
      audience: AUDIENCE,
      deadlineMs: 4321,
      onToken: () => {
        events.push('onToken')
      },
    }).then(() => {
      events.push('answered')
    })
    assert.deepEqual(events, ['onToken', 'answered'])
  })

  test('onToken has the token before its header or its claims are read', async (t) => {
    const [headerPart, claimsPart] = GOOD_TOKEN.split('.')
    const texts = [headerPart, claimsPart].map((piece) => Buffer.from(String(piece), 'base64url').toString('utf8'))
    /** @type {string[]} */
    const events = []
    const parse = JSON.parse
    t.mock.method(JSON, 'parse', (/** @type {string} */ text, /** @type {any} */ reviver) => {
      if (texts.includes(text)) events.push('read')
      return parse(text, reviver)
    })
    const result = await requestToken({
      env: serviceEnv(),
      transport: async () => /** @type {any} */ (answerOf({ value: GOOD_TOKEN })),
      audience: AUDIENCE,
      deadlineMs: 4321,
      onToken: () => {
        events.push('onToken')
      },
    })
    t.mock.restoreAll()
    assert.equal(result.kind, 'token')
    assert.equal(events[0], 'onToken')
    assert.equal(events.filter((event) => event === 'onToken').length, 1)
  })

  const BAD = {
    format: () => 'not-a-token',
    signing: () => signed({ ...goodHeader(), alg: 'HS256' }, goodClaims()),
    audience: () => signed(goodHeader(), goodClaims({ aud: `open-messaging:${GATEWAY}:${SENDER}:${sha256(Buffer.from('{"text":"another"}', 'utf8'))}` })),
    issuer: () => signed(goodHeader(), goodClaims({ iss: 'https://token.issuer.test' })),
    enterprise_issuer: () => signed(goodHeader(), goodClaims({ iss: `${PLAIN_ISSUER}/the-enterprise` })),
    lifetime: () => signed(goodHeader(), goodClaims({ exp: ISSUED + 601 })),
    jti: () => signed(goodHeader(), goodClaims({ jti: undefined })),
    ids: () => signed(goodHeader(), goodClaims({ repository_id: 'the-repo' })),
  }
  for (const [check, make] of Object.entries(BAD)) {
    test(`a token that fails ${check}: kind bad with that check, and onToken had it first`, async () => {
      const token = make()
      const { result, requests, tokens } = await ask({ answer: answerOf({ count: 1, value: token }) })
      assert.deepEqual(result, { kind: 'bad', check })
      assert.deepEqual(tokens, [token])
      assert.equal(requests.length, 1)
    })
  }

  // The list of this file and the table above name the same checks. Whether
  // the checks know of no other name is asked of them: each member of a good
  // token's header and of its claims is in turn left out and given a value of
  // every type, and the token is cut, joined and drawn out. A token that is
  // wrong in one such place is of kind bad with a check of the table, or it
  // is a token all the same.
  test('every check a token can fail is among those above', async () => {
    assert.deepEqual(Object.keys(BAD).sort(), [...CHECKS].sort())
    const signaturePart = String(GOOD_TOKEN.split('.')[2])
    /** @type {unknown[]} */
    const others = [undefined, null, false, true, 0, 1, -1, 1.5, 2 ** 53, ISSUED, '', ' ', 'x', '0', 'none', `${PLAIN_ISSUER}/x`, [], ['x'], {}, { x: 'x' }]
    const tokens = Object.values(BAD).map((make) => make())
    for (const name of [...Object.keys(goodHeader()), 'crit', 'zip']) {
      for (const other of others) tokens.push(`${part({ ...goodHeader(), [name]: other })}.${part(goodClaims())}.${signaturePart}`)
    }
    for (const name of [...Object.keys(goodClaims()), 'enterprise']) {
      for (const other of others) tokens.push(`${part(goodHeader())}.${part(goodClaims({ [name]: other }))}.${signaturePart}`)
    }
    for (const whole of [null, true, 7, 'text', '"text"', [], [goodClaims()]]) {
      tokens.push(`${part(whole)}.${part(goodClaims())}.${signaturePart}`, `${part(goodHeader())}.${part(whole)}.${signaturePart}`)
    }
    tokens.push('.', '..', 'x', 'x.y', 'x.y.z', `${GOOD_TOKEN}.x`, `.${GOOD_TOKEN}`, GOOD_TOKEN.replace('.', ''), `${GOOD_TOKEN}=`, ` ${GOOD_TOKEN}`, goodTokenOfLength(8193))
    /** @type {Set<string>} */
    const seen = new Set()
    for (const [index, token] of tokens.entries()) {
      const { result } = await ask({ answer: answerOf({ count: 1, value: token }) })
      if (result.kind === 'bad') seen.add(result.check)
      else assert.equal(result.kind, 'token', `token ${index} of this test`)
    }
    assert.deepEqual([...seen].sort(), Object.keys(BAD).sort())
  })

  for (const [check, make] of Object.entries(BAD)) {
    test(`a token that fails ${check}: onToken has it before its header or its claims are read`, async (t) => {
      const token = make()
      const texts = token
        .split('.')
        .slice(0, 2)
        .map((piece) => Buffer.from(piece, 'base64url').toString('utf8'))
      /** @type {string[]} */
      const events = []
      const parse = JSON.parse
      t.mock.method(JSON, 'parse', (/** @type {string} */ text, /** @type {any} */ reviver) => {
        if (texts.includes(text)) events.push('read')
        return parse(text, reviver)
      })
      const result = await requestToken({
        env: serviceEnv(),
        transport: async () => /** @type {any} */ (answerOf({ count: 1, value: token })),
        audience: AUDIENCE,
        deadlineMs: 4321,
        onToken: (handed) => {
          events.push(handed === token ? 'onToken' : 'onToken with another value')
        },
      })
      t.mock.restoreAll()
      assert.deepEqual(result, { kind: 'bad', check })
      assert.equal(events[0], 'onToken')
      assert.deepEqual(
        events.filter((event) => event !== 'read'),
        ['onToken'],
      )
      // The token of the format check has no header to read. Of every other one something is read, and after onToken.
      assert.equal(events.includes('read'), check !== 'format')
    })
  }

  // The token of the format check above is one part, and nothing of it is
  // read. This one has three parts and a header that reads: the check reads
  // into it to find that its claims are no JSON.
  test('a token of three parts that fails format: onToken has it before its header or its claims are read, and they are read after', async (t) => {
    const headerText = JSON.stringify(goodHeader())
    const claimsText = 'not the claims of a token'
    const token = signedParts(part(headerText), part(claimsText))
    /** @type {string[]} */
    const events = []
    const parse = JSON.parse
    t.mock.method(JSON, 'parse', (/** @type {string} */ text, /** @type {any} */ reviver) => {
      if (text === headerText || text === claimsText) events.push('read')
      return parse(text, reviver)
    })
    const result = await requestToken({
      env: serviceEnv(),
      transport: async () => /** @type {any} */ (answerOf({ count: 1, value: token })),
      audience: AUDIENCE,
      deadlineMs: 4321,
      onToken: (handed) => {
        events.push(handed === token ? 'onToken' : 'onToken with another value')
      },
    })
    t.mock.restoreAll()
    assert.deepEqual(result, { kind: 'bad', check: 'format' })
    assert.equal(events[0], 'onToken')
    assert.deepEqual(
      events.filter((event) => event !== 'read'),
      ['onToken'],
    )
    assert.ok(events.includes('read'), 'nothing of the token was read: the order was not seen')
  })

  test('a token that passes every check: onToken has it once, before its header or its claims are read, and both are read after', async (t) => {
    const texts = GOOD_TOKEN.split('.')
      .slice(0, 2)
      .map((piece) => Buffer.from(piece, 'base64url').toString('utf8'))
    /** @type {string[]} */
    const events = []
    const parse = JSON.parse
    t.mock.method(JSON, 'parse', (/** @type {string} */ text, /** @type {any} */ reviver) => {
      if (texts.includes(text)) events.push(`read ${texts.indexOf(text) === 0 ? 'the header' : 'the claims'}`)
      return parse(text, reviver)
    })
    const result = await requestToken({
      env: serviceEnv(),
      transport: async () => /** @type {any} */ (answerOf({ count: 1, value: GOOD_TOKEN })),
      audience: AUDIENCE,
      deadlineMs: 4321,
      onToken: (handed) => {
        events.push(handed === GOOD_TOKEN ? 'onToken' : 'onToken with another value')
      },
    })
    t.mock.restoreAll()
    assert.equal(result.kind, 'token')
    assert.equal(events[0], 'onToken')
    assert.deepEqual([...new Set(events)].sort(), ['onToken', 'read the claims', 'read the header'])
    assert.equal(events.filter((event) => event === 'onToken').length, 1)
  })

  test('a value of over 8 192 characters still goes to onToken, and is kind bad', async () => {
    const token = goodTokenOfLength(9000)
    const { result, tokens } = await ask({ answer: answerOf({ value: token }) })
    assert.deepEqual(result, { kind: 'bad', check: 'format' })
    assert.deepEqual(tokens, [token])
  })

  for (const [name, value] of [
    ['a blank and then a good token', ` ${GOOD_TOKEN}`],
    ['a good token and then a blank', `${GOOD_TOKEN} `],
    ['a good token and then a line break', `${GOOD_TOKEN}\n`],
  ]) {
    test(`a value that is ${name} goes to onToken as it arrived, and is kind bad`, async () => {
      const { result, tokens } = await ask({ answer: answerOf({ value }) })
      assert.deepEqual(result, { kind: 'bad', check: 'format' })
      assert.deepEqual(tokens, [value])
    })
  }

  test('a good token for another audience than the one asked for is kind bad', async () => {
    const audience = `open-messaging:${GATEWAY}:${SENDER}:${sha256(Buffer.from('{"text":"another"}', 'utf8'))}`
    const { result, tokens } = await ask({ audience })
    assert.deepEqual(result, { kind: 'bad', check: 'audience' })
    assert.deepEqual(tokens, [GOOD_TOKEN])
  })
})

// ---------------------------------------------------------------------------
// workflowFileOf
// ---------------------------------------------------------------------------

describe('workflowFileOf', () => {
  const READ = [
    ['a branch', 'the-owner/the-repo/.github/workflows/notify.yml@refs/heads/main', '.github/workflows/notify.yml'],
    ['a tag', 'the-owner/the-repo/.github/workflows/notify.yml@refs/tags/v1.2.3', '.github/workflows/notify.yml'],
    ['a pull request', 'the-owner/the-repo/.github/workflows/notify.yml@refs/pull/17/merge', '.github/workflows/notify.yml'],
    ['a commit', `the-owner/the-repo/.github/workflows/notify.yml@${'5e'.repeat(20)}`, '.github/workflows/notify.yml'],
    ['a file at the top of the repository', 'the-owner/the-repo/notify.yml@refs/heads/main', 'notify.yml'],
    ['a path of one character', 'the-owner/the-repo/n@refs/heads/main', 'n'],
    ['an "@" inside the path', 'the-owner/the-repo/.github/workflows/notify@night.yml@refs/heads/main', '.github/workflows/notify@night.yml'],
    ['two "@" inside the path', 'the-owner/the-repo/.github/work@flows/no@tify.yml@refs/heads/main', '.github/work@flows/no@tify.yml'],
    ['an "@" at the start of the path', 'the-owner/the-repo/@notify.yml@refs/heads/main', '@notify.yml'],
    ['an "@" inside the ref, where the last one ends the path', 'the-owner/the-repo/.github/workflows/notify.yml@refs/heads/team@2', '.github/workflows/notify.yml@refs/heads/team'],
    ['an "@" in the owner', 'the@owner/the-repo/.github/workflows/notify.yml@refs/heads/main', '.github/workflows/notify.yml'],
  ]
  for (const [name, ref, path] of READ) {
    test(`${name}: the part between the second "/" and the last "@"`, () => {
      assert.equal(workflowFileOf(ref), path)
    })
  }

  const NONE = [
    ['an empty text', ''],
    ['no "@"', 'the-owner/the-repo/.github/workflows/notify.yml'],
    ['no "/"', 'notify.yml@main'],
    ['no "/" and no "@"', 'notify.yml'],
    ['one "/"', 'the-owner/notify.yml@main'],
    ['one "/" before the last "@", more after it', 'the-owner/the-repo@refs/heads/main'],
    ['no "/" before the last "@", two after it', 'the-owner@refs/heads/main'],
    ['an empty path', 'the-owner/the-repo/@refs/heads/main'],
    ['an empty path and no ref', 'the-owner/the-repo/@'],
    ['an "@" alone', '@'],
    ['two "/" and an "@" alone', '//@'],
  ]
  for (const [name, ref] of NONE) {
    test(`${name}: empty`, () => {
      assert.equal(workflowFileOf(ref), '')
    })
  }

  for (const value of [undefined, null, 17, 0, true, ['the-owner/the-repo/notify.yml@main'], { ref: 'the-owner/the-repo/notify.yml@main' }]) {
    test(`${show(value)}, which is no text: empty`, () => {
      assert.equal(workflowFileOf(value), '')
    })
  }

  // The action holds no bound of its own on the length of the claim or of
  // the path in it: the file is read from a claim of any length, whole.
  for (const [length, written] of /** @type {[number, string][]} */ ([
    [600, '600'],
    [4000, '4 000'],
    [100_000, '100 000'],
  ])) {
    test(`a ref of ${written} characters is read: its path, whole`, () => {
      const path = '.github/workflows/notify.yml'
      const ref = `o/r/${path}@${'b'.repeat(length - path.length - 5)}`
      assert.equal(ref.length, length)
      assert.equal(workflowFileOf(ref), path)
    })
  }

  for (const [length, written] of /** @type {[number, string][]} */ ([
    [300, '300'],
    [1000, '1 000'],
    [50_000, '50 000'],
  ])) {
    test(`a path of ${written} characters is read whole`, () => {
      const path = `${'p'.repeat(length - 4)}.yml`
      assert.equal(path.length, length)
      assert.equal(workflowFileOf(`o/r/${path}@main`), path)
      assert.equal(workflowFileOf(`the-owner/the-repo/${path}@refs/heads/${'b'.repeat(length)}`), path)
    })
  }

  test('a ref of 300 characters is read, also when most are outside the basic plane', () => {
    const ref = `o/r/w.yml@${ASTRAL.repeat(290)}`
    assert.equal(Array.from(ref).length, 300)
    assert.equal(workflowFileOf(ref), 'w.yml')
  })

  test('a path of 200 characters is read, also when each is outside the basic plane', () => {
    const path = ASTRAL.repeat(200)
    assert.equal(Array.from(path).length, 200)
    assert.equal(workflowFileOf(`o/r/${path}@main`), path)
  })
})

// ---------------------------------------------------------------------------
// runFacts
// ---------------------------------------------------------------------------

describe('runFacts', () => {
  const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

  /**
   * `out` is `before`, something printable in place of what stood between, and `after`.
   * @param {string} out
   * @param {string} before
   * @param {string} after
   */
  const standsIn = (out, before, after) => {
    assert.equal(out, `${before}?${after}`, 'a question mark stands in its place, and the rest is as it was')
    assert.equal(UNPRINTABLE.test(out), false, 'no control, format or line-separator character is left')
    assert.ok(out.startsWith(before), 'the text before it is kept')
    assert.ok(out.endsWith(after), 'the text after it is kept')
    assert.ok(out.length > before.length + after.length, 'something stands in its place')
  }

  test('the five facts of a run', () => {
    assert.deepEqual(runFacts(goodClaims({ environment: 'production' })), {
      ownerId: '7700001',
      repositoryId: '8800002',
      workflow: '.github/workflows/notify.yml',
      event: 'push',
      environment: 'production',
    })
  })

  test('a run whose job names no environment has an empty one', () => {
    assert.deepEqual(runFacts(goodClaims()), {
      ownerId: '7700001',
      repositoryId: '8800002',
      workflow: '.github/workflows/notify.yml',
      event: 'push',
      environment: '',
    })
  })

  test('nothing but the five facts comes back, whatever else the token holds', () => {
    const facts = runFacts(goodClaims({ environment: 'production', ownerId: 'not this', more: { environment: 'nor this' } }))
    assert.deepEqual(Object.keys(facts).sort(), ['environment', 'event', 'ownerId', 'repositoryId', 'workflow'])
    for (const value of Object.values(facts)) assert.equal(typeof value, 'string')
    const text = JSON.stringify(facts)
    for (const claim of ['jti', 'sub', 'aud', 'sha', 'actor', 'run_id', 'iss']) {
      assert.equal(text.includes(String(goodClaims()[claim])), false, claim)
    }
  })

  test('with no claims, every fact is empty', () => {
    assert.deepEqual(runFacts({}), { ownerId: '', repositoryId: '', workflow: '', event: '', environment: '' })
  })

  for (const value of [null, true, ['push'], { name: 'push' }]) {
    test(`claims of ${show(value)}, neither text nor number, come back empty`, () => {
      const claims = { repository_owner_id: value, repository_id: value, workflow_ref: value, event_name: value, environment: value }
      assert.deepEqual(runFacts(claims), { ownerId: '', repositoryId: '', workflow: '', event: '', environment: '' })
    })
  }

  const DIGITS = [
    ['a string of digits', '65', '65'],
    ['a whole number', 65, '65'],
    ['the string "0"', '0', '0'],
    ['the number 0', 0, '0'],
    ['a string of 30 digits', '9'.repeat(30), '9'.repeat(30)],
    ['a string of 200 digits', '3'.repeat(200), '3'.repeat(200)],
    ['a whole number of 16 digits', 9_007_199_254_740_991, '9007199254740991'],
  ]
  for (const [name, value, text] of DIGITS) {
    test(`repository_owner_id as ${name} comes back as text`, () => {
      assert.equal(runFacts(goodClaims({ repository_owner_id: value })).ownerId, text)
    })

    test(`repository_id as ${name} comes back as text`, () => {
      assert.equal(runFacts(goodClaims({ repository_id: value })).repositoryId, text)
    })
  }

  test('the workflow is the file of workflow_ref, without the repository and the ref', () => {
    const facts = runFacts(goodClaims({ workflow_ref: 'the-owner/the-repo/.github/workflows/re@lease.yml@refs/tags/v1.2.3' }))
    assert.equal(facts.workflow, '.github/workflows/re@lease.yml')
  })

  test('the workflow is empty when workflow_ref has no such part', () => {
    assert.equal(runFacts(goodClaims({ workflow_ref: 'the-owner/the-repo' })).workflow, '')
    assert.equal(runFacts(goodClaims({ workflow_ref: undefined })).workflow, '')
  })

  test('job_workflow_ref is not what the workflow is read from', () => {
    const facts = runFacts(
      goodClaims({
        workflow_ref: 'the-owner/the-repo/.github/workflows/caller.yml@refs/heads/main',
        job_workflow_ref: 'the-owner/shared/.github/workflows/called.yml@refs/heads/main',
      }),
    )
    assert.equal(facts.workflow, '.github/workflows/caller.yml')
  })

  const MARKS = [
    ['a line feed', 0x0a],
    ['a carriage return', 0x0d],
    ['a tab', 0x09],
    ['a vertical tab', 0x0b],
    ['a form feed', 0x0c],
    ['NUL', 0x00],
    ['an escape', 0x1b],
    ['DEL', 0x7f],
    ['a next-line (U+0085)', 0x85],
    ['a soft hyphen (U+00AD)', 0xad],
    ['a zero-width space (U+200B)', 0x200b],
    ['a zero-width joiner (U+200D)', 0x200d],
    ['a right-to-left override (U+202E)', 0x202e],
    ['an isolate (U+2066)', 0x2066],
    ['a byte-order mark (U+FEFF)', 0xfeff],
    ['a line separator (U+2028)', 0x2028],
    ['a paragraph separator (U+2029)', 0x2029],
  ]
  for (const [name, code] of MARKS) {
    const mark = String.fromCodePoint(Number(code))

    test(`${name} in the environment name is replaced`, () => {
      standsIn(runFacts(goodClaims({ environment: `prod${mark}uction` })).environment, 'prod', 'uction')
    })

    test(`${name} in the workflow path is replaced`, () => {
      const facts = runFacts(goodClaims({ workflow_ref: `the-owner/the-repo/.github/workflows/no${mark}tify.yml@refs/heads/main` }))
      standsIn(facts.workflow, '.github/workflows/no', 'tify.yml')
    })
  }

  test('an environment name of two lines comes back as one', () => {
    const facts = runFacts(goodClaims({ environment: 'production\n::error::not a line of its own' }))
    assert.doesNotMatch(facts.environment, /[\r\n]/)
    standsIn(facts.environment, 'production', '::error::not a line of its own')
  })

  test('no fact holds a line break, whichever claim carried one', () => {
    const facts = runFacts({
      repository_owner_id: '77\n00001',
      repository_id: '88\r\n00002',
      workflow_ref: 'the-owner/the-repo/.github/workflows/no\ntify.yml@refs/heads/main',
      event_name: 'pu\nsh',
      environment: 'prod\r\nuction',
    })
    for (const [name, value] of Object.entries(facts)) assert.equal(UNPRINTABLE.test(value), false, name)
  })

  test('the claims are left as they were', () => {
    const claims = goodClaims({ environment: 'prod\nuction' })
    runFacts(claims)
    assert.deepEqual(claims, goodClaims({ environment: 'prod\nuction' }))
  })
})

// A fact is printed up to 200 characters, one bound for all five. A value of
// more is printed as its first 200 and a note of its whole length: a trust
// rule names the whole of a value, so a line that was cut must not be taken
// for the value.

describe('runFacts: a value of more than 200 characters is cut, and its line says so', () => {
  /**
   * What follows a value that was cut, of `count` characters in all.
   * @param {number} count
   * @returns {string}
   */
  const note = (count) => `... (cut: ${count} characters in all, and a trust rule names all of them)`

  /**
   * The five facts: the character its values are made of here, how a value
   * is written into the claim the fact is read from, and the fact as read.
   * @type {[string, string, (value: string) => Record<string, unknown>, (facts: import('../src/oidc.mjs').RunFacts) => string][]}
   */
  const FACTS = [
    ['the owner id', '4', (value) => ({ repository_owner_id: value }), (facts) => facts.ownerId],
    ['the repository id', '2', (value) => ({ repository_id: value }), (facts) => facts.repositoryId],
    ['the workflow file', 'w', (value) => ({ workflow_ref: `the-owner/the-repo/${value}@refs/heads/main` }), (facts) => facts.workflow],
    ['the event', 'e', (value) => ({ event_name: value }), (facts) => facts.event],
    ['the environment', 'n', (value) => ({ environment: value }), (facts) => facts.environment],
  ]

  test('the bound is one for all five facts: 200 characters', () => {
    assert.equal(FACT_MAX_CHARS, 200)
    assert.equal(FACTS.length, 5)
  })

  for (const [name, c, claim, read] of FACTS) {
    /** @param {string} value */
    const printed = (value) => read(runFacts(goodClaims(claim(value))))

    for (const length of [1, 30, 70, 199, 200]) {
      test(`${name} of ${length === 1 ? 'one character' : `${length} characters`} is printed whole, with no note`, () => {
        assert.equal(printed(c.repeat(length)), c.repeat(length))
      })
    }

    test(`${name} of 201 characters is printed as its first 200, and the note says 201`, () => {
      assert.equal(printed(`${c.repeat(200)}x`), `${c.repeat(200)}${note(201)}`)
      assert.equal(printed(c.repeat(201)), `${c.repeat(200)}${note(201)}`)
    })

    for (const [length, written] of /** @type {[number, string][]} */ ([
      [202, '202'],
      [300, '300'],
      [5000, '5 000'],
    ])) {
      test(`${name} of ${written} characters is printed as its first 200, and the note says ${length}`, () => {
        assert.equal(printed(c.repeat(length)), `${c.repeat(200)}${note(length)}`)
      })
    }

    test(`${name} of 200 characters, the last of them outside the basic plane, is printed whole`, () => {
      const value = `${c.repeat(199)}${ASTRAL}`
      assert.equal(value.length, 201)
      assert.equal(Array.from(value).length, 200)
      assert.equal(printed(value), value)
      assert.equal(printed(ASTRAL.repeat(200)), ASTRAL.repeat(200))
    })

    test(`${name} of 201 characters, the 200th outside the basic plane: that character is printed whole, then the note`, () => {
      assert.equal(printed(`${c.repeat(199)}${ASTRAL}x`), `${c.repeat(199)}${ASTRAL}${note(201)}`)
      assert.equal(printed(`${c.repeat(199)}${ASTRAL}tail`), `${c.repeat(199)}${ASTRAL}${note(204)}`)
    })

    test(`${name} of 201 characters, the 201st outside the basic plane: nothing of that character is printed`, () => {
      assert.equal(printed(`${c.repeat(200)}${ASTRAL}`), `${c.repeat(200)}${note(201)}`)
    })

    test(`${name} of 201 characters, each outside the basic plane: the first 200 of them, and the note says 201`, () => {
      const out = printed(ASTRAL.repeat(201))
      assert.equal(out, `${ASTRAL.repeat(200)}${note(201)}`)
      // No half of a character is left at the cut.
      assert.equal(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(out), false)
    })

    test(`${name}: what stands after the 200th character is not printed, and the line stays one line`, () => {
      const value = `${c.repeat(200)}\n::error::zq7xmark ${ASTRAL} more`
      assert.equal(Array.from(value).length, 225)
      const out = printed(value)
      assert.equal(out, `${c.repeat(200)}${note(225)}`)
      assert.doesNotMatch(out, /[\r\n]|::error::|zq7xmark/)
    })

    test(`${name}: a character that is replaced counts as the one it is, before the cut and after it`, () => {
      assert.equal(printed(`${c.repeat(199)}\n`), `${c.repeat(199)}?`)
      assert.equal(printed(`${c.repeat(199)}\nx`), `${c.repeat(199)}?${note(201)}`)
      assert.equal(printed(`${c.repeat(200)}\n\n\n`), `${c.repeat(200)}${note(203)}`)
    })

    test(`${name}: two values that differ after the 200th character alone, and are as long, are printed alike`, () => {
      const one = printed(`${c.repeat(200)}${'a'.repeat(50)}`)
      const two = printed(`${c.repeat(200)}${'b'.repeat(49)}${ASTRAL}`)
      assert.equal(one, two)
      assert.equal(one, `${c.repeat(200)}${note(250)}`)
    })
  }

  test('the note of a workflow file counts the path, not the claim it is read from', () => {
    const path = `${'w'.repeat(197)}.yml`
    assert.equal(path.length, 201)
    for (const ref of [`o/r/${path}@main`, `the-owner/the-repo/${path}@refs/heads/main`, `the-owner/the-repo/${path}@refs/heads/${'b'.repeat(5000)}`]) {
      assert.equal(runFacts(goodClaims({ workflow_ref: ref })).workflow, `${'w'.repeat(197)}.ym${note(201)}`, `a claim of ${ref.length} characters`)
    }
  })

  test('a workflow file of 200 characters in a claim of any length is printed whole, with no note', () => {
    const path = `${'w'.repeat(196)}.yml`
    assert.equal(path.length, 200)
    for (const ref of [`o/r/${path}@main`, `the-owner/the-repo/${path}@refs/heads/${'b'.repeat(5000)}`]) {
      assert.equal(runFacts(goodClaims({ workflow_ref: ref })).workflow, path, `a claim of ${ref.length} characters`)
    }
  })

  test('an id that is a number is never cut: it is printed as its digits', () => {
    const facts = runFacts(goodClaims({ repository_owner_id: 9_007_199_254_740_991, repository_id: 0 }))
    assert.equal(facts.ownerId, '9007199254740991')
    assert.equal(facts.repositoryId, '0')
  })

  test('the note holds nothing of the value but its length: fixed words, and the count in digits', () => {
    const shape = /^\.\.\. \(cut: ([0-9]+) characters in all, and a trust rule names all of them\)$/
    /** @type {[string, number][]} */
    const values = [
      ['n'.repeat(201), 201],
      [`${'n'.repeat(200)}zq7xmark`, 208],
      [`${'n'.repeat(200)}${ASTRAL.repeat(3)}`, 203],
      [`${'n'.repeat(200)}\r\n::add-mask::x`, 215],
      [`${'n'.repeat(200)})... (cut: 5 characters in all`, 230],
      [`${'n'.repeat(200)}${String.fromCodePoint(0x202e)}${String.fromCodePoint(0x0666)}`, 202],
      ['n'.repeat(123_456), 123_456],
    ]
    for (const [value, count] of values) {
      assert.equal(Array.from(value).length, count)
      const out = runFacts(goodClaims({ environment: value })).environment
      assert.ok(out.startsWith('n'.repeat(200)))
      const after = out.slice(200)
      const found = shape.exec(after)
      assert.ok(found !== null, `what follows the value is not the note: ${JSON.stringify(after)}`)
      assert.equal(found[1], String(count))
      assert.equal(after, note(count))
    }
  })

  test('the count of the note is written in plain digits, however large', () => {
    assert.equal(runFacts(goodClaims({ environment: 'n'.repeat(1_234_567) })).environment, `${'n'.repeat(200)}${note(1_234_567)}`)
    assert.equal(note(1_234_567), '... (cut: 1234567 characters in all, and a trust rule names all of them)')
  })

  test('every fact of one run is cut by itself: a long one beside short ones', () => {
    const facts = runFacts(goodClaims({ environment: 'n'.repeat(300), event_name: 'push' }))
    assert.deepEqual(facts, {
      ownerId: '7700001',
      repositoryId: '8800002',
      workflow: '.github/workflows/notify.yml',
      event: 'push',
      environment: `${'n'.repeat(200)}${note(300)}`,
    })
  })

  test('all five too long: each is its first 200 characters and the note of its own length', () => {
    const facts = runFacts({
      repository_owner_id: '4'.repeat(201),
      repository_id: '2'.repeat(210),
      workflow_ref: `o/r/${'w'.repeat(220)}@main`,
      event_name: 'e'.repeat(230),
      environment: 'n'.repeat(240),
    })
    assert.deepEqual(facts, {
      ownerId: `${'4'.repeat(200)}${note(201)}`,
      repositoryId: `${'2'.repeat(200)}${note(210)}`,
      workflow: `${'w'.repeat(200)}${note(220)}`,
      event: `${'e'.repeat(200)}${note(230)}`,
      environment: `${'n'.repeat(200)}${note(240)}`,
    })
  })
})

// ---------------------------------------------------------------------------
// Through the action's own transport
// ---------------------------------------------------------------------------

describe("requestToken through the action's own transport, to a stand-in on 127.0.0.1", () => {
  /**
   * A JSON answer of exactly `total` bytes that holds a good token.
   * @param {number} total
   * @returns {string}
   */
  const answerOfBytes = (total) => {
    const fill = total - JSON.stringify({ fill: '', value: GOOD_TOKEN }).length
    const text = JSON.stringify({ fill: 'f'.repeat(fill), value: GOOD_TOKEN })
    assert.equal(Buffer.byteLength(text, 'utf8'), total)
    return text
  }

  test('the stand-in is asked once, with the bearer and the audience, and its token comes back', { timeout: 20_000 }, async () => {
    /** @type {{ method: string | undefined, url: string | undefined, headers: http.IncomingHttpHeaders }[]} */
    const asked = []
    /** @type {string[]} */
    const tokens = []
    await withStandIn(
      (request, response) => {
        asked.push({ method: request.method, url: request.url, headers: request.headers })
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
      },
      async (origin) => {
        const result = await requestToken({
          env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/_apis/idtoken/7c1d?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
          transport: httpRequest,
          audience: AUDIENCE,
          deadlineMs: 10_000,
          onToken: (token) => {
            tokens.push(token)
          },
        })
        assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
        assert.deepEqual(tokens, [GOOD_TOKEN])
        assert.equal(asked.length, 1)
        const [request] = asked
        assert.equal(request?.method, 'GET')
        assert.equal(request?.headers.authorization, `Bearer ${BEARER}`)
        assert.equal(request?.headers.host, origin.replace('http://', ''))
        const url = new URL(String(request?.url), origin)
        assert.equal(url.pathname, '/_apis/idtoken/7c1d')
        assert.deepEqual([...url.searchParams.entries()], [
          ['api-version', '2.0'],
          ['audience', AUDIENCE],
        ])
      },
    )
  })

  test('an answer of exactly 32 KB is read, and its token comes back', { timeout: 20_000 }, async () => {
    const text = answerOfBytes(32 * 1024)
    await withStandIn(
      (_request, response) => {
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end(text)
      },
      async (origin) => {
        const result = await requestToken({
          env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
          transport: httpRequest,
          audience: AUDIENCE,
          deadlineMs: 10_000,
          onToken: () => {},
        })
        assert.deepEqual(result, { kind: 'token', token: GOOD_TOKEN, claims: goodClaims() })
      },
    )
  })

  test('an answer of one byte over 32 KB gives no token: kind retry', { timeout: 20_000 }, async () => {
    const text = answerOfBytes(32 * 1024 + 1)
    await withStandIn(
      (_request, response) => {
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end(text)
      },
      async (origin) => {
        const result = await requestToken({
          env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
          transport: httpRequest,
          audience: AUDIENCE,
          deadlineMs: 10_000,
          onToken: () => {},
        })
        assert.deepEqual(result, { kind: 'retry' })
      },
    )
  })

  test('an answer of status 500 gives no token: kind retry', { timeout: 20_000 }, async () => {
    await withStandIn(
      (_request, response) => {
        response.writeHead(500, { 'content-type': 'application/json' })
        response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
      },
      async (origin) => {
        const result = await requestToken({
          env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
          transport: httpRequest,
          audience: AUDIENCE,
          deadlineMs: 10_000,
          onToken: () => {},
        })
        assert.deepEqual(result, { kind: 'retry' })
      },
    )
  })

  for (const [name, status, wait] of /** @type {[string, number, string][]} */ ([
    ['seconds', 429, '7'],
    ['seconds', 503, '120'],
    ['a date', 503, 'Wed, 09 Dec 2026 07:28:00 GMT'],
  ])) {
    test(`an answer of status ${status} that names ${name} as its wait: kind retry, with the wait as the stand-in wrote it`, { timeout: 20_000 }, async () => {
      /** @type {string[]} */
      const tokens = []
      let asked = 0
      await withStandIn(
        (_request, response) => {
          asked += 1
          response.writeHead(status, { 'content-type': 'application/json', 'retry-after': wait })
          response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
        },
        async (origin) => {
          const result = await requestToken({
            env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
            transport: httpRequest,
            audience: AUDIENCE,
            deadlineMs: 10_000,
            onToken: (token) => {
              tokens.push(token)
            },
          })
          assert.deepEqual(result, { kind: 'retry', retryAfter: wait })
        },
      )
      assert.equal(asked, 1)
      assert.deepEqual(tokens, [])
    })
  }

  for (const [name, body] of /** @type {[string, string][]} */ ([
    ['a body that is no JSON', 'no token today'],
    ['a JSON with no value', JSON.stringify({ count: 0 })],
    ['a value that is no text', JSON.stringify({ count: 1, value: null })],
    ['a value that is empty', JSON.stringify({ count: 1, value: '' })],
  ])) {
    for (const wait of ['9', undefined]) {
      const named = wait === undefined ? 'names no wait: kind retry, and the result holds nothing else' : 'names a wait: kind retry, with the wait as the stand-in wrote it'
      test(`an answer of status 200 with ${name} that ${named}`, { timeout: 20_000 }, async () => {
        /** @type {string[]} */
        const tokens = []
        let asked = 0
        await withStandIn(
          (_request, response) => {
            asked += 1
            response.writeHead(200, wait === undefined ? { 'content-type': 'application/json' } : { 'content-type': 'application/json', 'retry-after': wait })
            response.end(body)
          },
          async (origin) => {
            const result = await requestToken({
              env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
              transport: httpRequest,
              audience: AUDIENCE,
              deadlineMs: 10_000,
              onToken: (token) => {
                tokens.push(token)
              },
            })
            assert.deepEqual(Object.entries(result), wait === undefined ? [['kind', 'retry']] : [['kind', 'retry'], ['retryAfter', wait]])
          },
        )
        assert.equal(asked, 1)
        assert.deepEqual(tokens, [])
      })
    }
  }

  for (const status of [301, 302, 307, 308]) {
    test(`an answer of status ${status} that points to another address: that address is not asked, and the result is kind retry`, { timeout: 20_000 }, async () => {
      /** @type {(string | undefined)[]} */
      const elsewhere = []
      /** @type {string[]} */
      const tokens = []
      let asked = 0
      await withStandIn(
        (request, response) => {
          // Another address, which would give a good token to whoever asked it.
          elsewhere.push(request.headers.authorization)
          response.writeHead(200, { 'content-type': 'application/json' })
          response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
        },
        (other) =>
          withStandIn(
            (request, response) => {
              asked += 1
              response.writeHead(status, { location: `${other}${request.url}` })
              response.end()
            },
            async (origin) => {
              const result = await requestToken({
                env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
                transport: httpRequest,
                audience: AUDIENCE,
                deadlineMs: 10_000,
                onToken: (token) => {
                  tokens.push(token)
                },
              })
              assert.deepEqual(result, { kind: 'retry' })
            },
          ),
      )
      assert.equal(asked, 1)
      assert.deepEqual(elsewhere, [])
      assert.deepEqual(tokens, [])
    })
  }

  test('a stand-in whose certificate nobody signed: kind unverified, and no request reaches it', { timeout: 20_000 }, async () => {
    const certificate = makeCertificate({ names: ['localhost'], ips: ['127.0.0.1'] })
    /** @type {string[]} */
    const tokens = []
    let asked = 0
    const server = https.createServer({ key: certificate.key, cert: certificate.cert }, (_request, response) => {
      asked += 1
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
    })
    // The one who asks leaves in the middle of the handshake or right after it: that is no error of this test.
    server.on('tlsClientError', () => {})
    server.on('clientError', (_error, socket) => {
      socket.destroy()
    })
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', () => resolve(undefined))
    })
    const address = server.address()
    const port = address !== null && typeof address === 'object' ? address.port : 0
    try {
      const result = await requestToken({
        env: { ACTIONS_ID_TOKEN_REQUEST_URL: `https://127.0.0.1:${port}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
        transport: httpRequest,
        audience: AUDIENCE,
        deadlineMs: 10_000,
        onToken: (token) => {
          tokens.push(token)
        },
      })
      assert.deepEqual(result, { kind: 'unverified' })
    } finally {
      server.closeAllConnections()
      await new Promise((resolve) => server.close(() => resolve(undefined)))
    }
    assert.equal(asked, 0)
    assert.deepEqual(tokens, [])
  })
})

describe("requestToken through the action's own transport, where every connection is refused before it is opened", () => {
  /**
   * Run `use` with every connection this process would open recorded and
   * refused, so that a test of what must open none opens none, whatever the
   * transport does.
   * @template T
   * @param {import('node:test').TestContext} t
   * @param {(opened: { host?: string, port?: number }[]) => Promise<T>} use
   * @returns {Promise<T>}
   */
  async function withNoConnection(t, use) {
    /** @type {{ host?: string, port?: number }[]} */
    const opened = []
    const refuse = (/** @type {any} */ options) => {
      opened.push({ host: options?.host, port: options?.port })
      throw new Error('this test opens no connection')
    }
    t.mock.method(net, 'connect', refuse)
    t.mock.method(net, 'createConnection', refuse)
    t.mock.method(tls, 'connect', refuse)
    syncBuiltinESMExports()
    try {
      return await use(opened)
    } finally {
      t.mock.restoreAll()
      syncBuiltinESMExports()
    }
  }

  /**
   * Ask for a token through the action's own transport.
   * @param {Record<string, string | undefined>} env
   */
  async function askForReal(env) {
    /** @type {string[]} */
    const tokens = []
    const result = await requestToken({
      env,
      transport: httpRequest,
      audience: AUDIENCE,
      deadlineMs: 10_000,
      onToken: (token) => {
        tokens.push(token)
      },
    })
    return { result, tokens }
  }

  const NO_PROXY_TO_GO_THROUGH = [
    ['a proxy of another kind', 'socks5://127.0.0.1:1080'],
    ['a proxy of another kind, with a user and a password', 'socks5h://runner:pass-word-0123@proxy.runner.test:1080'],
    ['an address that is no proxy', 'ftp://proxy.runner.test:2121'],
    ['a scheme and nothing after it', 'http://'],
    ['what does not read as an address', 'http://[::1'],
  ]
  for (const [name, value] of NO_PROXY_TO_GO_THROUGH) {
    for (const variable of ['https_proxy', 'HTTPS_PROXY']) {
      test(`${variable} names ${name}: kind no_route, no connection is opened, and onToken is not called`, { timeout: 20_000 }, async (t) => {
        await withNoConnection(t, async (opened) => {
          const { result, tokens } = await askForReal(serviceEnv({ [variable]: value }))
          assert.deepEqual(result, { kind: 'no_route' })
          assert.deepEqual(opened, [])
          assert.deepEqual(tokens, [])
        })
      })
    }
  }

  test('with no proxy set, the one connection the request would open is to the host and the port of the address', { timeout: 20_000 }, async (t) => {
    await withNoConnection(t, async (opened) => {
      const { result, tokens } = await askForReal(serviceEnv({ ACTIONS_ID_TOKEN_REQUEST_URL: 'https://tokens.runner.test:8443/_apis/idtoken/7c1d?api-version=2.0' }))
      // The connection was refused here, as one the machine cannot make: the service did not answer.
      assert.deepEqual(result, { kind: 'retry' })
      assert.deepEqual(opened, [{ host: 'tokens.runner.test', port: 8443 }])
      assert.deepEqual(tokens, [])
    })
  })

  test('the connections of this group are refused for the test alone: the next one is opened again', { timeout: 20_000 }, async (t) => {
    await withNoConnection(t, async (opened) => {
      assert.deepEqual(opened, [])
    })
    /** @type {string[]} */
    const tokens = []
    await withStandIn(
      (_request, response) => {
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end(JSON.stringify({ count: 1, value: GOOD_TOKEN }))
      },
      async (origin) => {
        const result = await requestToken({
          env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${origin}/idtoken?api-version=2.0`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: BEARER },
          transport: httpRequest,
          audience: AUDIENCE,
          deadlineMs: 10_000,
          onToken: (token) => {
            tokens.push(token)
          },
        })
        assert.equal(result.kind, 'token')
      },
    )
    assert.deepEqual(tokens, [GOOD_TOKEN])
  })
})
