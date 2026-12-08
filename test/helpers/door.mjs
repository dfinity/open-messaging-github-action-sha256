// A mock of the door: the HTTP address of an Open Messaging install that
// takes posts in Slack's format. It listens on 127.0.0.1, on a port the
// system picks, and answers with the statuses, words, headers and JSON
// shapes of the door's contract, in the order the contract gives.
//
//   import { startDoor, send } from './helpers/door.mjs'
//
//   const door = await startDoor()
//   const hook = door.addWebhook()            // { id, secret, channel, path, url, ... }
//   const answer = await send(hook.url, {
//     headers: { 'content-type': 'application/json', accept: 'application/json' },
//     body: '{"text":"the nightly build is green"}',
//   })
//   // answer.status === 200, answer.text === '{"ok":true,"id":"MSG-000001"}'
//   // door.messages[0].payload.text === 'the nightly build is green'
//   await door.close()
//
// STARTING
//   startDoor({ tls, now, gatewayId, firstMessage, limits, modes })
//     tls           { key, cert } in PEM: listen with TLS (see tls.mjs)
//     now           the clock, a function that gives milliseconds (Date.now)
//     gatewayId     the canister id the audience of an identity token names
//                   (ryjl3-tyaaa-aaaaa-aaaba-cai: the id of a well-known
//                   system canister stands in for a gateway's, and any
//                   canister id will do)
//     firstMessage  the number of the first message id (1: MSG-000001)
//     limits, modes first values of door.limits and door.modes
//   door.port, door.origin               'http://127.0.0.1:<port>' (https with tls)
//   door.originAt(host, port)            the same with another host, and another port when given
//   door.close()                         closes the server and every connection
//
// WHAT IT SERVES
//   POST /api/hooks/WH-<4..9 digits>/<64 hex>       a channel webhook
//   POST /api/senders/SN-<4..9 digits>/<64 hex>     a sender, with its credential
//   POST /api/senders/SN-<4..9 digits>              a sender, with `Authorization: Bearer <identity token>`
//   .../api/senders/<id>/<credential>/<word>        a sender's ask: no posting address. The mock knows no
//                                                   ask: it is answered in JSON, `404 unknown_method`
//   Three refusals need no lookup: `404` for a path that is none of these,
//   `405` for a method other than POST, `400` for more than 16 384 bytes of
//   body. Each has the same JSON body of one key, `{"error":"..."}`, with
//   or without an `Accept` header. The order of all checks is that of
//   `#webhook`, `#afterProof` and `#keyless` below.
//   An answer is JSON when `Accept` is `application/json` alone, else the
//   plain word: `ok` / `{"ok":true,"id":"MSG-000001"}`, `no_text` /
//   `{"ok":false,"error":"no_text"}`.
//   The body is the payload: UTF-8 JSON.
//
// STATE (every maker returns the record it stored; the maps are open)
//   door.addChannel({ id, name, kind, archived, takesBots })   CH-0001 ...; kind 'standard' | 'direct' | 'group'
//   door.addWebhook({ id, secret, channel, wholeChannel, kind, active })
//                                    with no channel given, one is made. -> { id, secret, channel, path, url }
//   door.addSender({ id, credential, channels, rules })
//                                    -> { id, credential, path, url, keylessPath, keylessUrl, rules, used, ... }
//                                    keylessUrl is http://<gateway id>.localhost:<port>/api/senders/<id>
//   door.accept(sender, channel, { name, wholeChannel })   the channel takes the sender in, who may name it
//                                    by its name unless `name` is null
//   door.addRule(sender, { ownerId, repositoryId, workflow, event, environment })   a trust rule
//   door.addKey(kid, publicKey)      a key identity tokens are verified with (KeyObject, PEM or JWK)
//   door.archive(channel, yes)       archive a channel, or bring it back
//   door.blockContent(rule)          the data-loss rule: a RegExp, a string, a function of the stored
//                                    text, or null for none
//   door.erase(messageId)            remove a message, and the keys that name it; a reference it was
//                                    posted under is not freed
//   door.resetBuckets()              every rate bucket is full again
//   door.channels, door.webhooks, door.senders, door.keys      Maps by id
//   sender.used                      Map of a used token's `jti` to its `exp`, in seconds
//   door.limits                      the figures: bodyBytes 16384, burst 5, perSecond 1, retryAfter null
//                                    (a number replaces the computed Retry-After of a bucket's 429),
//                                    webhookKeys 500, senderKeys 5000, keyMs 24 h, usedTokens 2000,
//                                    rules 20, storedChars 8000
//   door.clock                       { now(), set(ms), advance(ms), release() }; door.now is its now()
//
// MODES (door.modes, each false at first)
//   olderGateway    plain answers, also to a request that asks for JSON; an ask has no address
//   olderBackend    a posted answer names no message (`{"ok":true}`), `thread_ts` and `reference`
//                   are not read, a sender's buttons are held to no rule, and an ask is `503`
//                   straight away
//   noButtonRules   a sender's buttons are held to no rule (and nothing else is older)
//   unwired         every post is `404 no_service`
//   forbidden       every post is `403 forbidden`
//   platformDown    every request gets the platform's own 503: a JSON body that holds
//                   "error_type": "canister_error", and no Retry-After
//   door.away({ holdMs, retryAfter, waitingMax, backAfterMs })
//                   the backend is away: every post is held for `holdMs` (6000) and then answered
//                   `503 try_again_later`, its `Retry-After` being `retryAfter` (30). Nothing of it is
//                   posted or remembered. No more than `waitingMax` (200) posts are held together:
//                   the next one gets its 503 without a hold.
//   door.back()     the backend is back: the posts that wait are answered, the earliest first
//
// A SCRIPT FOR THE NEXT REQUESTS (fault injection)
//   door.script(behaviour, ...)   each behaviour takes the next request (`times` of them); door.clearScript()
//     times        how many requests take it (1); Infinity: every one, until clearScript()
//     delayMs      wait this long first
//   what is answered (none of these: the door handles the request as it would)
//     status, headers, body, bodySize, fill   an answer of the test's own, hostile ones included;
//                                             `bodySize` makes a body of that many bytes
//     word, status, id, existed, detail, retryAfter   an answer of the door's own, plain or JSON as
//                                             `Accept` asks: { word: 'rate_limited', retryAfter: 0 }; the status is
//                                             the word's own unless given, and a word the door does
//                                             not know comes with its status
//     redirect, status                        a redirect to that Location (302)
//     platform: true                          the platform's own 503
//     raw                                     these bytes in place of an HTTP answer; the connection ends
//   how
//     hang: true        no answer, ever; the connection stays open
//     close: 'before'   the connection is closed without a byte
//     close: 'body'     the head and the first `cutAt` bytes of the body (half of it) are sent, then
//                       the connection is closed
//     handle: true      with `hang` or `close: 'before'`: the door first handles the request as it
//                       would, so a post is made, and only its answer is withheld
//
// RECORDS
//   door.requests   every request, in order: { n, time (the door's clock), real (a monotonic clock,
//                   for the gap between two requests), method, path, headers (lower-case names, the
//                   first of each), rawHeaders, body (Buffer), route ('webhook' | 'sender' | 'keyless'
//                   | 'ask' | 'none'), status, outcome (the word answered, or 'free', 'platform',
//                   'scripted'), why (which check answered), message (the id the answer names),
//                   posted (it made a message), answer ({ status, headers, body } as written, or null),
//                   withheld (an answer that was not sent), fault ('hang' | 'closed' | 'cut' | null),
//                   scripted (the behaviour that took it) }
//   door.messages   every posted message, in order: { id, n, conversation, thread (the root message
//                   of its thread, or null), via ('webhook' | 'sender' | 'keyless'), webhook,
//                   sender, key (the Idempotency-Key it carried), reference, payload (parsed),
//                   payloadText, text (the stored text), shortened, mentions ({ people, channel }:
//                   what the scan finds), notified ({ members, channel }: the same people, and the
//                   channel only where the whole-channel switch is on), time, request }
//   door.messagesIn(channel)
//   door.events     'request' (a request arrived) and 'answer' (the door is done with it), each with
//                   the request's record
//   door.waitFor(predicate, timeoutMs)   resolves when the predicate holds, tried at every event
//
// ALSO EXPORTED
//   send(url, { method, headers, body, ca, socket, timeoutMs })   one request to this machine ->
//                   { status, headers, rawHeaders, body, text, json, error }; never rejects
//   unusedPort()    a port of 127.0.0.1 on which nothing listens
//   audienceFor(gatewayId, senderId, body), asksForJson(accept), readBearer(value), readKey(value),
//   readJson(text), storedText(payload), scanMentions(payload), WORDS, LIMITS, MODES
//
// CHOICES OF THE MOCK (where the contract leaves a choice, the stricter one)
//   - A payload, and each part of an identity token, is JSON with nothing around it: a byte-order
//     mark or a blank before or after the document is refused.
//   - A key stated twice at any depth of a payload, or of a token's header or claims, is refused.
//   - In a string, the escape of half a surrogate pair counts only with its other half behind it:
//     alone it makes a payload, or a part of a token, unreadable.
//   - An identity token is held to more than its signature, its issuer, its audience and its times:
//     each part is base64url in its one spelling, a `typ` is `JWT`, a `crit` is refused, a `nbf` may
//     be no further ahead than `iat` may, and `workflow_ref`, `event_name` and `environment` are
//     texts where the token states them.
//   - With `limits.usedTokens` entries in `sender.used`, a new token gets `429 rate_limited`. The
//     `Retry-After` of that answer is the mock's own reckoning: the seconds until the entry with the
//     lowest `exp` goes, and 1 at the least.
//   - The five lines of a `not_trusted` answer show a fact of the run without its control
//     characters: each fact stays on a line of its own.
//   - A payload has something to show when its stored text is not empty: a card or a block shows
//     something by a string that stands under a key `text` or `title`, and nothing without one.
//   - A sender's buttons are judged rule by rule over the whole message, once its thread is found
//     and before the data-loss rule is asked. The mock asks the six rules in the order WORDS lists
//     their words: the earliest rule that some button breaks decides the answer.
//   - During an outage of the backend all held posts share one queue, whatever their address, and
//     are answered in its order.
//   - Mentions are looked for in every string of a payload's `text`, `attachments` and `blocks`,
//     at any depth, keys included: the mock finds a token wherever the action could have left one.
//     Whatever follows the `@` of a token is read as a person's id, an empty one too.
//   - The mock knows no members: everyone a token names counts as told (`notified.members`).
//   - The stored text is a model of the mock's own (see `storedText`). A text that is cut to the
//     stored length has `shortened: true`, and the mock writes nothing behind it.
//   - The mock serves no other address of an install than the ones above, and it knows no ask.

import { constants, createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { EventEmitter } from 'node:events'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'

/** The status each word of the door comes with. */
export const WORDS = Object.freeze({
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
})

/** The door's figures, as `door.limits` starts. */
export const LIMITS = Object.freeze({
  bodyBytes: 16_384,
  burst: 5,
  perSecond: 1,
  retryAfter: null,
  webhookKeys: 500,
  senderKeys: 5000,
  keyMs: 24 * 60 * 60 * 1000,
  usedTokens: 2000,
  rules: 20,
  storedChars: 8000,
})

/** The door's modes, as `door.modes` starts. */
export const MODES = Object.freeze({
  olderGateway: false,
  olderBackend: false,
  noButtonRules: false,
  unwired: false,
  forbidden: false,
  platformDown: false,
})

/** The one issuer of identity tokens the door takes. */
export const ISSUER = 'https://token.actions.githubusercontent.com'

const HOOK_PATH = /^\/api\/hooks\/(WH-[0-9]{4,9})\/([0-9a-f]{64})$/
const CREDENTIAL_PATH = /^\/api\/senders\/(SN-[0-9]{4,9})\/([0-9a-f]{64})$/
const KEYLESS_PATH = /^\/api\/senders\/(SN-[0-9]{4,9})$/
const ASK_PATH = /^\/api\/senders\/(SN-[0-9]{4,9})\/([0-9a-f]{64})\/([a-z]{1,32})$/

const PLAIN_TYPE = 'text/plain; charset=utf-8'
const JSON_TYPE = 'application/json; charset=utf-8'
/** How much of a request's body is kept; the rest is read and dropped. */
const BODY_KEPT_BYTES = 1 << 20
const TOKEN_AHEAD_S = 60n
const TOKEN_LIFE_S = 600n
const TOKEN_AGE_S = 600n

const FREE_BODY = Buffer.from(
  JSON.stringify({
    error:
      'the mock door answers this request without a lookup. 404: the path is not /api/hooks/<id>/<secret>, /api/senders/<id>/<credential>, or /api/senders/<id> sent with a bearer token; 405: a method other than POST; 400: a body of more than 16384 bytes',
  }),
  'utf8',
)
const FREE_CERTIFICATE = `certificate=:${Buffer.from('a mock certificate').toString('base64')}:, tree=:${Buffer.from('a mock tree').toString('base64')}:`
const PLATFORM_BODY = Buffer.from(
  '{"error_type": "canister_error", "description": "a mock of the answer the platform gives by itself: the request did not reach the canister"}',
  'utf8',
)

const BEHAVIOUR_KEYS = new Set([
  'times',
  'delayMs',
  'status',
  'headers',
  'body',
  'bodySize',
  'fill',
  'word',
  'id',
  'existed',
  'detail',
  'retryAfter',
  'redirect',
  'platform',
  'raw',
  'hang',
  'close',
  'cutAt',
  'handle',
])

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/**
 * @param {unknown} value
 * @returns {value is Record<string, any>}
 */
function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * How many characters (code points) a text holds.
 * @param {string} text
 * @returns {number}
 */
function count(text) {
  let n = 0
  for (const _ of text) n += 1
  return n
}

/**
 * Bytes as text, or null when they are no UTF-8. A byte-order mark is kept.
 * @param {Uint8Array} bytes
 * @returns {string | null}
 */
function utf8(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return null
  }
}

/** A number of a JSON document, kept as it was written. */
class JsonNumber {
  /** @param {string} raw */
  constructor(raw) {
    this.raw = raw
  }
}

const BAD_JSON = Symbol('bad json')

/**
 * Read one JSON document, with nothing before or after it. An object that
 * states a key twice makes the document unreadable. The reader keeps its own
 * list of the objects and arrays it is inside, so a document may be nested
 * as deep as its length allows.
 * @param {string} text
 * @param {{ rawNumbers?: boolean }} [options] `rawNumbers`: numbers come as objects with their spelling in `raw`.
 * @returns {{ ok: true, value: any } | { ok: false }}
 */
export function readJson(text, options = {}) {
  const rawNumbers = options.rawNumbers === true
  const number = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y
  let at = 0

  /** @returns {never} */
  const fail = () => {
    throw BAD_JSON
  }
  const blanks = () => {
    while (at < text.length && (text[at] === ' ' || text[at] === '\t' || text[at] === '\n' || text[at] === '\r')) at += 1
  }
  const hex4 = () => {
    const digits = text.slice(at, at + 4)
    if (!/^[0-9A-Fa-f]{4}$/.test(digits)) fail()
    at += 4
    return parseInt(digits, 16)
  }
  const string = () => {
    at += 1
    let out = ''
    for (;;) {
      if (at >= text.length) fail()
      const c = text[at]
      if (c === '"') {
        at += 1
        return out
      }
      if (text.charCodeAt(at) < 0x20) fail()
      if (c !== '\\') {
        out += c
        at += 1
        continue
      }
      const escape = text[at + 1]
      at += 2
      if (escape === '"' || escape === '\\' || escape === '/') out += escape
      else if (escape === 'b') out += '\b'
      else if (escape === 'f') out += '\f'
      else if (escape === 'n') out += '\n'
      else if (escape === 'r') out += '\r'
      else if (escape === 't') out += '\t'
      else if (escape === 'u') {
        const unit = hex4()
        if (unit >= 0xd800 && unit <= 0xdbff) {
          // The first half of a pair: the escape of the second half follows, or the text is refused.
          if (text[at] !== '\\' || text[at + 1] !== 'u') fail()
          at += 2
          const second = hex4()
          if (second < 0xdc00 || second > 0xdfff) fail()
          out += String.fromCharCode(unit, second)
        } else if (unit >= 0xdc00 && unit <= 0xdfff) fail()
        else out += String.fromCharCode(unit)
      } else fail()
    }
  }
  /** The key of an object's next member, and the colon behind it. */
  const key = () => {
    blanks()
    if (text[at] !== '"') fail()
    const name = string()
    blanks()
    if (text[at] !== ':') fail()
    at += 1
    blanks()
    return name
  }
  /** A value that is neither an object nor an array. */
  const plain = () => {
    if (text[at] === '"') return string()
    if (text.startsWith('true', at)) {
      at += 4
      return true
    }
    if (text.startsWith('false', at)) {
      at += 5
      return false
    }
    if (text.startsWith('null', at)) {
      at += 4
      return null
    }
    number.lastIndex = at
    const match = number.exec(text)
    if (match === null) fail()
    at += match[0].length
    return rawNumbers ? new JsonNumber(match[0]) : Number(match[0])
  }
  const whole = () => {
    /**
     * The objects and arrays the reader is inside, the innermost last. `key`
     * is the key the next value of an object goes under.
     * @type {{ holder: any, key: string }[]}
     */
    const open = []
    for (;;) {
      // A value starts here.
      /** @type {any} */
      let item
      const c = text[at]
      if (c === '{' || c === '[') {
        at += 1
        blanks()
        if (text[at] !== (c === '{' ? '}' : ']')) {
          open.push(c === '{' ? { holder: {}, key: key() } : { holder: [], key: '' })
          continue
        }
        at += 1
        item = c === '{' ? {} : []
      } else item = plain()
      // The value is whole. It goes into what holds it; a holder that it completes is a value in its turn.
      for (;;) {
        const top = open.at(-1)
        if (top === undefined) return item
        const list = Array.isArray(top.holder)
        if (list) top.holder.push(item)
        else if (Object.hasOwn(top.holder, top.key)) fail()
        else Object.defineProperty(top.holder, top.key, { value: item, enumerable: true, writable: true, configurable: true })
        blanks()
        if (text[at] === ',') {
          at += 1
          if (list) blanks()
          else top.key = key()
          break
        }
        if (text[at] !== (list ? ']' : '}')) fail()
        at += 1
        open.pop()
        item = top.holder
      }
    }
  }

  try {
    const read = whole()
    if (at !== text.length) fail()
    return { ok: true, value: read }
  } catch (error) {
    if (error === BAD_JSON) return { ok: false }
    throw error
  }
}

/**
 * Whether a caller wants its answer as JSON, judged by its `Accept` value:
 * yes for `application/json` alone, which is 1 to 200 characters, no comma,
 * and that type, in upper or lower case, before the first `;`.
 * @param {unknown} accept
 * @returns {boolean}
 */
export function asksForJson(accept) {
  if (typeof accept !== 'string' || accept.length < 1 || accept.length > 200 || accept.includes(',')) return false
  const semicolon = accept.indexOf(';')
  const type = (semicolon === -1 ? accept : accept.slice(0, semicolon)).replace(/^[ \t]+|[ \t]+$/g, '')
  return type.replace(/[A-Z]/g, (letter) => letter.toLowerCase()) === 'application/json'
}

/**
 * What the mock reads out of an `Authorization` header: the bearer token,
 * or null. Two rules are the contract's: the case of `Bearer` does not
 * matter, and a token has 8 192 characters at most. The strict rest is the
 * mock's own: a space or several after `Bearer`, then visible ASCII and
 * nothing else until the value ends.
 * @param {unknown} value
 * @returns {string | null}
 */
export function readBearer(value) {
  if (typeof value !== 'string') return null
  const token = /^bearer +([!-~]+)$/i.exec(value)?.[1] ?? ''
  return token !== '' && token.length <= 8192 ? token : null
}

/**
 * The key an `Idempotency-Key` header states: 1 to 128 characters of
 * printable ASCII. Null for every other value, and where the request has
 * no such header.
 * @param {unknown} value
 * @returns {string | null}
 */
export function readKey(value) {
  return typeof value === 'string' && /^[ -~]{1,128}$/.test(value) ? value : null
}

/**
 * The audience an identity token must name for one request.
 * @param {string} gatewayId The gateway's canister id.
 * @param {string} senderId
 * @param {Uint8Array | string} body The bytes of the request's body.
 * @returns {string}
 */
export function audienceFor(gatewayId, senderId, body) {
  return `open-messaging:${gatewayId}:${senderId}:${createHash('sha256').update(body).digest('hex')}`
}

/**
 * The text of a text object (`{ "type": "mrkdwn", "text": "..." }`) or of a
 * bare string.
 * @param {unknown} value
 * @returns {string | undefined}
 */
function textOf(value) {
  if (typeof value === 'string') return value
  if (isObject(value) && typeof value['text'] === 'string') return value['text']
  return undefined
}

/**
 * The items of a list that are objects.
 * @param {unknown} value
 * @returns {Record<string, any>[]}
 */
function objectsOf(value) {
  return Array.isArray(value) ? value.filter(isObject) : []
}

/**
 * Every string under a value, at any depth and in the order of the
 * document: a string that is a value with the key it stands under (null for
 * an item of a list), and every key as a string of its own. The walk keeps
 * its own list of where it is, so a value may be nested as deep as it likes.
 * @param {unknown} root
 * @returns {Generator<{ text: string, under: string | null, isKey: boolean }>}
 */
function* stringsOf(root) {
  /** What is still to visit: the items of each open list or object, the innermost last. @type {{ items: [string | null, unknown][], next: number }[]} */
  const open = [{ items: [[null, root]], next: 0 }]
  for (;;) {
    const top = open.at(-1)
    if (top === undefined) return
    const entry = top.items[top.next]
    if (entry === undefined) {
      open.pop()
      continue
    }
    top.next += 1
    const [under, value] = entry
    if (under !== null) yield { text: under, under: null, isKey: true }
    if (typeof value === 'string') yield { text: value, under, isKey: false }
    else if (Array.isArray(value)) open.push({ items: value.map((item) => [null, item]), next: 0 })
    else if (isObject(value)) open.push({ items: Object.entries(value), next: 0 })
  }
}

/** The keys under which a card (an item of `attachments`) or a block holds words. */
const WORD_KEYS = new Set(['text', 'title'])

/**
 * The text the mock stores for a payload, a model of its own: the payload's
 * `text`, then every string of its cards, and then of its blocks, that
 * stands under a key `text` or `title`, at any depth and in the order the
 * payload states them, each as a piece of its own with a line break between
 * two. In each piece the entities `&amp;`, `&lt;` and `&gt;` are read, once.
 * A string that holds nothing but blanks is no piece. Empty when the payload
 * gives no piece: it shows nothing.
 * @param {Record<string, any>} payload
 * @returns {string}
 */
export function storedText(payload) {
  /** @type {string[]} */
  const pieces = []
  /** @param {string} text */
  const add = (text) => {
    if (text.trim() !== '') pieces.push(text.replace(/&(amp|lt|gt);/g, (_all, name) => (name === 'amp' ? '&' : name === 'lt' ? '<' : '>')))
  }
  if (typeof payload['text'] === 'string') add(payload['text'])
  for (const { text, under, isKey } of stringsOf([payload['attachments'], payload['blocks']])) {
    if (!isKey && under !== null && WORD_KEYS.has(under)) add(text)
  }
  return pieces.join('\n')
}

/**
 * The mentions of a payload. A token runs from a `<` to the next `>` and is
 * read by what stands before its first `|`: `@` names a person, by whatever
 * follows it, and each of the three words `!channel`, `!here` and
 * `!everyone` is meant for the whole channel. Every string of `text`,
 * `attachments` and `blocks` is searched, at any depth, keys included. No
 * entity is read, and code hides nothing.
 * @param {Record<string, any>} payload
 * @returns {{ people: string[], channel: boolean }} The people by the ids the tokens give, each once, the first named first.
 */
export function scanMentions(payload) {
  /** @type {string[]} */
  const people = []
  let channel = false
  for (const { text } of stringsOf([payload['text'], payload['attachments'], payload['blocks']])) {
    let from = 0
    for (;;) {
      const start = text.indexOf('<', from)
      const end = start === -1 ? -1 : text.indexOf('>', start + 1)
      if (end === -1) break
      const head = text.slice(start + 1, end).split('|', 1)[0] ?? ''
      if (head === '!channel' || head === '!here' || head === '!everyone') channel = true
      else if (head.startsWith('@') && !people.includes(head.slice(1))) people.push(head.slice(1))
      from = end + 1
    }
  }
  return { people, channel }
}

/**
 * The first rule a sender's buttons break, as the word the door answers.
 * @param {Record<string, any>} payload
 * @returns {string | null}
 */
function buttonProblem(payload) {
  /** @param {Record<string, any>} element */
  const label = (element) => textOf(element['text']) ?? ''
  /** @param {unknown} value */
  const text = (value) => (typeof value === 'string' ? value : '')
  /** @param {Record<string, any>} element */
  const isButton = (element) =>
    element['type'] === 'button' && label(element) !== '' && (/^https?:\/\//i.test(text(element['url'])) || text(element['action_id']) !== '')
  const groups = objectsOf(payload['blocks'])
    .filter((block) => block['type'] === 'actions')
    .map((block) => objectsOf(block['elements']).filter(isButton))
  const buttons = groups.flat()
  /** @param {Record<string, any>} button */
  const longConfirm = (button) => {
    const confirm = button['confirm']
    if (!isObject(confirm)) return false
    return (
      count(textOf(confirm['title']) ?? '') > 100 ||
      count(textOf(confirm['text']) ?? '') > 300 ||
      count(textOf(confirm['confirm']) ?? '') > 30 ||
      count(textOf(confirm['deny']) ?? '') > 30
    )
  }
  if (buttons.some((button) => count(label(button)) > 75)) return 'button_text_too_long'
  if (buttons.some((button) => count(text(button['action_id'])) > 255)) return 'action_id_too_long'
  if (buttons.some((button) => count(text(button['value'])) > 2000)) return 'button_value_too_long'
  if (buttons.some(longConfirm)) return 'confirm_too_long'
  if (groups.some((group) => group.length > 25)) return 'too_many_buttons'
  const seen = new Set()
  for (const button of buttons) {
    const id = text(button['action_id'])
    if (id === '') continue
    if (seen.has(id)) return 'duplicate_action_id'
    seen.add(id)
  }
  return null
}

/**
 * The bytes a base64url text stands for. Null where the text holds a `=`
 * or any other character from outside that alphabet, and where it is not
 * the spelling its own bytes give.
 * @param {string} text
 * @returns {Buffer | null}
 */
function strictBase64url(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null
  const bytes = Buffer.from(text, 'base64url')
  return bytes.toString('base64url') === text ? bytes : null
}

/**
 * A part of a token as a JSON object with no key stated twice.
 * @param {Buffer} bytes
 * @returns {Record<string, any> | null}
 */
function tokenObject(bytes) {
  const text = utf8(bytes)
  if (text === null) return null
  const read = readJson(text, { rawNumbers: true })
  return read.ok && isObject(read.value) ? read.value : null
}

/**
 * A whole number of a token, written with no fraction and no exponent.
 * @param {unknown} value
 * @returns {bigint | null}
 */
function wholeOf(value) {
  return value instanceof JsonNumber && /^-?(?:0|[1-9][0-9]*)$/.test(value.raw) ? BigInt(value.raw) : null
}

/**
 * An id as the token carries it: a string of digits, or a non-negative
 * integer.
 * @param {unknown} value
 * @returns {bigint | null}
 */
function numericId(value) {
  if (typeof value === 'string') return /^[0-9]+$/.test(value) ? BigInt(value) : null
  return value instanceof JsonNumber && /^(?:0|[1-9][0-9]*)$/.test(value.raw) ? BigInt(value.raw) : null
}

/**
 * The workflow file a token states: its `workflow_ref` with the two names in
 * front and the ref behind taken off. The cut is made after the second `/`
 * and before the last `@`.
 * @param {unknown} ref
 * @returns {string}
 */
function workflowFact(ref) {
  if (typeof ref !== 'string') return ''
  const first = ref.indexOf('/')
  const second = first === -1 ? -1 : ref.indexOf('/', first + 1)
  const at = ref.lastIndexOf('@')
  return second === -1 || at <= second ? '' : ref.slice(second + 1, at)
}

/**
 * A JSON string as the door writes one.
 * @param {string} text
 * @returns {string}
 */
function jsonString(text) {
  let out = '"'
  for (const c of text) {
    const code = c.codePointAt(0) ?? 0
    if (c === '\\') out += '\\\\'
    else if (c === '"') out += '\\"'
    else if (c === '\n') out += '\\n'
    else if (c === '\r') out += '\\r'
    else if (c === '\t') out += '\\t'
    else if (code < 0x20) out += `\\${'u'}${code.toString(16).padStart(4, '0')}`
    else out += c
  }
  return `${out}"`
}

/**
 * The first header of each name, names in lower case.
 * @param {string[]} raw Names and values in turn, as they arrived.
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
 * @param {{ id: string } | string} thing A record, or its id.
 * @returns {string}
 */
function idText(thing) {
  return typeof thing === 'string' ? thing : thing.id
}

/**
 * @param {() => number} base
 */
function makeClock(base) {
  /** @type {number | null} */
  let fixed = null
  let offset = 0
  return {
    /** The door's time, in milliseconds. */
    now: () => (fixed !== null ? fixed : base() + offset),
    /**
     * Stop the clock at an instant.
     * @param {number | Date} ms
     */
    set(ms) {
      fixed = ms instanceof Date ? ms.getTime() : ms
    },
    /**
     * Move the clock on.
     * @param {number} ms
     */
    advance(ms) {
      if (fixed !== null) fixed += ms
      else offset += ms
    },
    /** Let the clock run as it did at the start. */
    release() {
      fixed = null
      offset = 0
    },
  }
}

// ---------------------------------------------------------------------------
// The door
// ---------------------------------------------------------------------------

/**
 * @typedef {{ id: string } & Record<string, any>} Stored A record of the door's state: its id, and the fields its maker lists.
 */

/**
 * @typedef {object} Answer What the door decided for one request.
 * @property {'door' | 'free' | 'platform' | 'given'} kind
 * @property {number} status
 * @property {string} [word]
 * @property {string | null} [id]
 * @property {boolean} [existed]
 * @property {string} [detail]
 * @property {number | string} [retryAfter]
 * @property {boolean} [json] Written as JSON, asked for or not.
 * @property {string} [why]
 * @property {string | null} [message]
 * @property {boolean} [posted]
 * @property {Record<string, string>} [headers]
 * @property {Buffer} [body]
 */

/**
 * @param {number} status
 * @param {string} why
 * @returns {Answer}
 */
function free(status, why) {
  return { kind: 'free', status, why }
}

/**
 * @param {keyof typeof WORDS} word
 * @param {string} why
 * @param {Partial<Answer>} [extra]
 * @returns {Answer}
 */
function refusal(word, why, extra = {}) {
  return { kind: 'door', status: WORDS[word], word, why, ...extra }
}

/** The mock door. `startDoor()` makes one and starts it; the header of this file lists what it holds and does. */
export class Door {
  /** @type {http.Server | https.Server} */
  #server
  #secure
  /** @type {Set<net.Socket>} */
  #sockets = new Set()
  /** @type {Set<NodeJS.Timeout>} */
  #timers = new Set()
  /** @type {Record<string, any>[]} */
  #script = []
  /** @type {{ holdMs: number, retryAfter: number | string, waitingMax: number } | null} */
  #away = null
  /** @type {{ go: () => void, timer: NodeJS.Timeout }[]} */
  #waiting = []
  /** @type {NodeJS.Timeout | null} */
  #backTimer = null
  /** @type {((text: string) => boolean) | null} */
  #blocked = null
  /** @type {Map<string, Record<string, any>>} */
  #byId = new Map()
  #nextMessage
  #nextChannel = 1
  #nextWebhook = 1
  #nextSender = 1
  #closed = false

  /**
   * @param {object} [options]
   * @param {{ key: string | Buffer, cert: string | Buffer }} [options.tls]
   * @param {() => number} [options.now]
   * @param {string} [options.gatewayId]
   * @param {number} [options.firstMessage]
   * @param {Partial<Record<keyof typeof LIMITS, number | null>>} [options.limits]
   * @param {Partial<Record<keyof typeof MODES, boolean>>} [options.modes]
   */
  constructor(options = {}) {
    /** The canister id the audience of an identity token names. */
    this.gatewayId = options.gatewayId ?? 'ryjl3-tyaaa-aaaaa-aaaba-cai'
    this.clock = makeClock(options.now ?? Date.now)
    /** The door's clock, as a function: give it to the issuer's stand-in. */
    this.now = () => this.clock.now()
    /** @type {Record<keyof typeof LIMITS, any>} */
    this.limits = { ...LIMITS, ...options.limits }
    /** @type {Record<keyof typeof MODES, boolean>} */
    this.modes = { ...MODES, ...options.modes }
    /** @type {Record<string, any>[]} Every request, in order. */
    this.requests = []
    /** @type {Record<string, any>[]} Every posted message, in order. */
    this.messages = []
    /** @type {Map<string, Record<string, any>>} */
    this.channels = new Map()
    /** @type {Map<string, Record<string, any>>} */
    this.webhooks = new Map()
    /** @type {Map<string, Record<string, any>>} */
    this.senders = new Map()
    /** @type {Map<string, import('node:crypto').KeyObject>} The keys identity tokens are verified with, by key id. */
    this.keys = new Map()
    this.events = new EventEmitter()
    this.port = 0
    this.origin = ''
    this.#nextMessage = options.firstMessage ?? 1
    this.#secure = options.tls !== undefined
    const listener = (/** @type {http.IncomingMessage} */ req, /** @type {http.ServerResponse} */ res) => this.#onRequest(req, res)
    this.#server = options.tls !== undefined ? https.createServer({ key: options.tls.key, cert: options.tls.cert }, listener) : http.createServer(listener)
    this.#server.on('connection', (socket) => {
      this.#sockets.add(socket)
      socket.on('close', () => this.#sockets.delete(socket))
      socket.on('error', () => {})
    })
    this.#server.on('clientError', (_error, socket) => socket.destroy())
    this.#server.on('tlsClientError', () => {})
  }

  /**
   * Start listening on 127.0.0.1, on a port the system picks.
   * @returns {Promise<void>}
   */
  listen() {
    return new Promise((resolve, reject) => {
      this.#server.once('error', reject)
      this.#server.listen(0, '127.0.0.1', () => {
        this.#server.removeListener('error', reject)
        this.port = /** @type {net.AddressInfo} */ (this.#server.address()).port
        this.origin = this.originAt('127.0.0.1')
        resolve()
      })
    })
  }

  /**
   * The door's origin under another host name, and another port when given.
   * A port that is the scheme's own is left out.
   * @param {string} host
   * @param {number} [port]
   * @returns {string}
   */
  originAt(host, port = this.port) {
    const scheme = this.#secure ? 'https' : 'http'
    return port === (this.#secure ? 443 : 80) ? `${scheme}://${host}` : `${scheme}://${host}:${port}`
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
    this.#waiting.length = 0
    this.#script.length = 0
    return new Promise((resolve) => {
      this.#server.close(() => resolve())
      for (const socket of this.#sockets) socket.destroy()
    })
  }

  // --- state -----------------------------------------------------------------

  /**
   * Make a conversation.
   * @param {object} [options]
   * @param {string} [options.id] `CH-<digits>`; the next free one when not given.
   * @param {string | null} [options.name]
   * @param {'standard' | 'direct' | 'group'} [options.kind]
   * @param {boolean} [options.archived]
   * @param {boolean} [options.takesBots] False: a conversation no sender posts in.
   * @returns {Stored}
   */
  addChannel(options = {}) {
    const n = this.#nextChannel
    this.#nextChannel += 1
    const id = options.id ?? `CH-${String(n).padStart(4, '0')}`
    if (this.channels.has(id)) throw new TypeError(`the door has a channel ${id} already`)
    const channel = {
      id,
      name: options.name === undefined ? `channel-${n}` : options.name,
      kind: options.kind ?? 'standard',
      archived: options.archived ?? false,
      takesBots: options.takesBots ?? true,
    }
    this.channels.set(id, channel)
    return channel
  }

  /**
   * Make a channel webhook. Without a channel, one is made for it.
   * @param {object} [options]
   * @param {string} [options.id] `WH-<4..9 digits>`; the next free one when not given.
   * @param {string} [options.secret] 64 lower-case hex digits; random when not given.
   * @param {{ id: string } | string} [options.channel]
   * @param {boolean} [options.wholeChannel] The switch for whole-channel mentions (on).
   * @param {'slack' | 'github' | 'older'} [options.kind] Only a `slack` webhook takes posts.
   * @param {boolean} [options.active]
   * @returns {Stored}
   */
  addWebhook(options = {}) {
    const id = options.id ?? `WH-${String(this.#nextWebhook).padStart(4, '0')}`
    this.#nextWebhook += 1
    if (this.webhooks.has(id)) throw new TypeError(`the door has a webhook ${id} already`)
    const secret = options.secret ?? randomBytes(32).toString('hex')
    const channel = options.channel === undefined ? this.addChannel().id : idText(options.channel)
    const path = `/api/hooks/${id}/${secret}`
    const hook = {
      id,
      secret,
      channel,
      kind: options.kind ?? 'slack',
      active: options.active ?? true,
      wholeChannel: options.wholeChannel ?? true,
      path,
      url: `${this.origin}${path}`,
      keys: new Map(),
      bucket: { tokens: 0, at: null },
    }
    this.webhooks.set(id, hook)
    return hook
  }

  /**
   * Make a sender.
   * @param {object} [options]
   * @param {string} [options.id] `SN-<4..9 digits>`; the next free one when not given.
   * @param {string} [options.credential] 64 lower-case hex digits; random when not given.
   * @param {({ id: string } | string)[]} [options.channels] The conversations that take the sender in.
   * @param {Parameters<Door['addRule']>[1][]} [options.rules] Trust rules, as `addRule` takes them.
   * @returns {Stored}
   */
  addSender(options = {}) {
    const id = options.id ?? `SN-${String(this.#nextSender).padStart(4, '0')}`
    this.#nextSender += 1
    if (this.senders.has(id)) throw new TypeError(`the door has a sender ${id} already`)
    const credential = options.credential ?? randomBytes(32).toString('hex')
    const keylessPath = `/api/senders/${id}`
    const path = `${keylessPath}/${credential}`
    const sender = {
      id,
      credential,
      path,
      url: `${this.origin}${path}`,
      keylessPath,
      keylessUrl: `${this.originAt(`${this.gatewayId}.localhost`)}${keylessPath}`,
      /** @type {Record<string, any>[]} */
      rules: [],
      accepted: new Map(),
      names: new Map(),
      keys: new Map(),
      references: new Map(),
      used: new Map(),
      buckets: new Map(),
    }
    this.senders.set(id, sender)
    for (const channel of options.channels ?? []) this.accept(sender, channel)
    for (const rule of options.rules ?? []) this.addRule(sender, rule)
    return sender
  }

  /**
   * A conversation takes a sender in. From then on the sender can name it
   * by its name, unless `name` is null.
   * @param {{ id: string } | string} sender
   * @param {{ id: string } | string} channel
   * @param {{ name?: string | null, wholeChannel?: boolean }} [options]
   */
  accept(sender, channel, options = {}) {
    const to = this.#sender(sender)
    const where = this.channels.get(idText(channel))
    if (where === undefined) throw new TypeError(`the door has no channel ${idText(channel)}`)
    to.accepted.set(where.id, { wholeChannel: options.wholeChannel ?? true })
    const name = options.name === undefined ? where.name : options.name
    if (name === null) return
    // Capitals make no difference to a name.
    const taken = to.names.get(name.toLowerCase())
    if (taken !== undefined && taken !== where.id) throw new TypeError(`${to.id} names ${taken} by that name already`)
    to.names.set(name.toLowerCase(), where.id)
  }

  /**
   * Give a sender one more trust rule: it says which runs' identity tokens
   * prove the sender. The two ids are needed. `workflow`, `event` and
   * `environment` are optional: a rule that states one of them is met only
   * by a token that states the very same value. No sender has more than
   * `limits.rules` rules.
   * @param {{ id: string } | string} sender
   * @param {{ ownerId: number | string | bigint, repositoryId: number | string | bigint, workflow?: string, event?: string, environment?: string }} rule
   * @returns {Record<string, any>} The rule as stored.
   */
  addRule(sender, rule) {
    /** @param {unknown} value */
    const id = (value) => {
      const text = String(value)
      if (!/^[0-9]+$/.test(text)) throw new TypeError('the two ids of a trust rule must be numbers')
      return BigInt(text)
    }
    // Where the rule names no workflow, event or environment, the empty text is stored there, and it matches every run.
    /** @param {string | null | undefined} stated */
    const orEmpty = (stated) => stated ?? ''
    const stored = {
      ownerId: id(rule.ownerId),
      repositoryId: id(rule.repositoryId),
      workflow: orEmpty(rule.workflow),
      event: orEmpty(rule.event),
      environment: orEmpty(rule.environment),
    }
    const { rules } = this.#sender(sender)
    if (rules.length >= this.limits.rules) throw new TypeError(`no sender has more than ${this.limits.rules} trust rules`)
    rules.push(stored)
    return stored
  }

  /**
   * Register a key that identity tokens are verified with.
   * @param {string} kid The key id a token's header names.
   * @param {import('node:crypto').KeyObject | string | Buffer | Record<string, any>} key A public key: a KeyObject, PEM, or a JWK.
   */
  addKey(kid, key) {
    /** @type {any} */
    const given = key
    /** @type {import('node:crypto').KeyObject} */
    let object
    if (typeof given === 'string' || Buffer.isBuffer(given)) object = createPublicKey(given)
    else if (typeof given?.kty === 'string') object = createPublicKey({ key: given, format: 'jwk' })
    else object = given.type === 'private' ? createPublicKey(given) : given
    this.keys.set(kid, object)
  }

  /**
   * Archive a channel, or bring it back.
   * @param {{ id: string } | string} channel
   * @param {boolean} [yes]
   */
  archive(channel, yes = true) {
    const where = this.channels.get(idText(channel))
    if (where === undefined) throw new TypeError(`the door has no channel ${idText(channel)}`)
    where.archived = yes
  }

  /**
   * Set the data-loss rule: a post whose stored text it matches is refused
   * `400 content_blocked`.
   * @param {RegExp | string | ((text: string) => boolean) | null} rule
   */
  blockContent(rule) {
    if (rule === null) this.#blocked = null
    else if (typeof rule === 'function') this.#blocked = rule
    else if (typeof rule === 'string') this.#blocked = (text) => text.includes(rule)
    else {
      const pattern = new RegExp(rule.source, rule.flags.replace(/[gy]/g, ''))
      this.#blocked = (text) => pattern.test(text)
    }
  }

  /**
   * Remove a message, and with it the `Idempotency-Key`s that name it. A
   * `reference` it was posted under is not freed: it goes on naming the id.
   * @param {string} messageId
   */
  erase(messageId) {
    this.#byId.delete(messageId)
    const at = this.messages.findIndex((message) => message.id === messageId)
    if (at !== -1) this.messages.splice(at, 1)
    for (const owner of [...this.webhooks.values(), ...this.senders.values()]) {
      for (const [key, entry] of owner.keys) if (entry.id === messageId) owner.keys.delete(key)
    }
  }

  /** Every rate bucket is full again. */
  resetBuckets() {
    for (const hook of this.webhooks.values()) hook.bucket.at = null
    for (const sender of this.senders.values()) sender.buckets.clear()
  }

  /**
   * The messages of one conversation, in order.
   * @param {{ id: string } | string} channel
   * @returns {Record<string, any>[]}
   */
  messagesIn(channel) {
    const id = idText(channel)
    return this.messages.filter((message) => message.conversation === id)
  }

  /**
   * The backend is away: every post is held, and answered `503 try_again_later`
   * when the hold runs out.
   * @param {object} [options]
   * @param {number} [options.holdMs] How long a post is held (6000).
   * @param {number | string} [options.retryAfter] The Retry-After of the 503 (30).
   * @param {number} [options.waitingMax] How many posts may be held together (200).
   * @param {number} [options.backAfterMs] The backend comes back by itself after this long.
   */
  away(options = {}) {
    this.#away = { holdMs: options.holdMs ?? 6000, retryAfter: options.retryAfter ?? 30, waitingMax: options.waitingMax ?? 200 }
    if (this.#backTimer !== null) this.#cancel(this.#backTimer)
    this.#backTimer = options.backAfterMs === undefined ? null : this.#after(options.backAfterMs, () => this.back())
  }

  /** The backend is back: the posts that wait are answered, the earliest first. */
  back() {
    this.#away = null
    if (this.#backTimer !== null) this.#cancel(this.#backTimer)
    this.#backTimer = null
    for (const entry of this.#waiting.splice(0)) {
      this.#cancel(entry.timer)
      entry.go()
    }
  }

  /**
   * Say what happens to the next requests, one behaviour each (or `times`
   * of them). The header of this file lists what a behaviour may hold.
   * @param {...Record<string, any>} behaviours
   */
  script(...behaviours) {
    for (const behaviour of behaviours) {
      if (!isObject(behaviour)) throw new TypeError('a scripted behaviour is an object')
      for (const key of Object.keys(behaviour)) if (!BEHAVIOUR_KEYS.has(key)) throw new TypeError(`a scripted behaviour has no \`${key}\``)
      const given = ['status', 'body', 'bodySize', 'word', 'redirect', 'platform', 'raw'].some((key) => behaviour[key] !== undefined)
      if (behaviour['close'] !== undefined && behaviour['close'] !== 'before' && behaviour['close'] !== 'body') {
        throw new TypeError("`close` is 'before' or 'body'")
      }
      if ((behaviour['hang'] === true || behaviour['close'] === 'before') && given) {
        throw new TypeError('a request that is not answered takes no answer: use `handle: true` to let the door handle it first')
      }
      if (behaviour['raw'] !== undefined && (behaviour['close'] !== undefined || behaviour['hang'] === true)) {
        throw new TypeError('`raw` is written whole, and the connection ends')
      }
      if (behaviour['word'] !== undefined && behaviour['status'] === undefined && !Object.hasOwn(WORDS, String(behaviour['word']))) {
        throw new TypeError('a word the door does not know comes with its `status`')
      }
    }
    // Nothing is scripted unless every behaviour is one the door knows.
    for (const behaviour of behaviours) this.#script.push({ ...behaviour, times: behaviour['times'] ?? 1 })
  }

  /** Forget the scripted behaviours that no request has taken yet. */
  clearScript() {
    this.#script.length = 0
  }

  /**
   * Wait until a predicate holds. It is tried now, and again whenever a
   * request arrives or is done with.
   * @param {() => boolean} predicate
   * @param {number} [timeoutMs]
   * @returns {Promise<void>}
   */
  waitFor(predicate, timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
      if (predicate()) {
        resolve()
        return
      }
      const done = () => {
        clearTimeout(timer)
        this.events.removeListener('request', check)
        this.events.removeListener('answer', check)
      }
      const check = () => {
        if (!predicate()) return
        done()
        resolve()
      }
      const timer = setTimeout(() => {
        done()
        reject(new Error('the door waited in vain'))
      }, timeoutMs)
      this.events.on('request', check)
      this.events.on('answer', check)
    })
  }

  // --- one request -------------------------------------------------------------

  /**
   * @param {{ id: string } | string} sender
   * @returns {Record<string, any>}
   */
  #sender(sender) {
    const found = this.senders.get(idText(sender))
    if (found === undefined) throw new TypeError(`the door has no sender ${idText(sender)}`)
    return found
  }

  /**
   * @param {number} ms
   * @param {() => void} fn
   * @returns {NodeJS.Timeout}
   */
  #after(ms, fn) {
    const timer = setTimeout(() => {
      this.#timers.delete(timer)
      fn()
    }, ms)
    this.#timers.add(timer)
    return timer
  }

  /** @param {NodeJS.Timeout} timer */
  #cancel(timer) {
    clearTimeout(timer)
    this.#timers.delete(timer)
  }

  /**
   * @param {http.IncomingMessage} req
   * @param {http.ServerResponse} res
   */
  #onRequest(req, res) {
    const time = this.clock.now()
    const real = performance.now()
    /** @type {Buffer[]} */
    const chunks = []
    let kept = 0
    let length = 0
    req.on('data', (/** @type {Buffer} */ chunk) => {
      length += chunk.length
      if (kept < BODY_KEPT_BYTES) {
        chunks.push(chunk)
        kept += chunk.length
      }
    })
    req.on('error', () => {})
    req.on('end', () => {
      if (this.#closed) return
      /** @type {Record<string, any>} */
      const record = {
        n: this.requests.length + 1,
        time,
        real,
        method: req.method ?? '',
        path: req.url ?? '',
        headers: firstHeaders(req.rawHeaders),
        rawHeaders: req.rawHeaders,
        body: Buffer.concat(chunks),
        bodyLength: length,
        route: 'none',
        status: null,
        outcome: null,
        why: null,
        message: null,
        posted: false,
        answer: null,
        withheld: null,
        fault: null,
        scripted: null,
      }
      this.requests.push(record)
      this.events.emit('request', record)

      const behaviour = this.#script[0]
      if (behaviour === undefined) {
        this.#decide(record, (answer) => this.#deliver(record, res, answer, null))
        return
      }
      behaviour['times'] -= 1
      if (behaviour['times'] <= 0) this.#script.shift()
      record.scripted = behaviour
      const act = () => this.#perform(behaviour, record, res)
      if (typeof behaviour['delayMs'] === 'number' && behaviour['delayMs'] > 0) this.#after(behaviour['delayMs'], act)
      else act()
    })
  }

  /**
   * Do what a scripted behaviour says.
   * @param {Record<string, any>} behaviour
   * @param {Record<string, any>} record
   * @param {http.ServerResponse} res
   */
  #perform(behaviour, record, res) {
    const fault = behaviour['hang'] === true ? 'hang' : behaviour['close'] === 'before' ? 'closed' : behaviour['close'] === 'body' ? 'cut' : null
    /** @type {Answer | null} */
    let given = null
    if (behaviour['raw'] !== undefined) {
      const bytes = Buffer.isBuffer(behaviour['raw']) ? behaviour['raw'] : Buffer.from(String(behaviour['raw']), 'utf8')
      record.outcome = 'scripted'
      record.answer = { status: null, headers: {}, body: bytes }
      res.socket?.end(bytes)
      this.events.emit('answer', record)
      return
    }
    if (behaviour['platform'] === true) given = { kind: 'platform', status: 503 }
    else if (behaviour['word'] !== undefined) {
      const word = String(behaviour['word'])
      given = {
        kind: 'door',
        status: behaviour['status'] ?? WORDS[/** @type {keyof typeof WORDS} */ (word)] ?? 200,
        word,
        id: behaviour['id'] ?? (word === 'ok' ? null : undefined),
        existed: behaviour['existed'],
        detail: behaviour['detail'],
        retryAfter: behaviour['retryAfter'],
        why: 'scripted',
      }
    } else if (behaviour['redirect'] !== undefined) {
      given = { kind: 'given', status: behaviour['status'] ?? 302, headers: { location: String(behaviour['redirect']) }, body: Buffer.alloc(0) }
    } else if (behaviour['status'] !== undefined || behaviour['body'] !== undefined || behaviour['bodySize'] !== undefined) {
      /** @type {Record<string, string>} */
      const headers = {}
      for (const [name, value] of Object.entries(behaviour['headers'] ?? {})) headers[name.toLowerCase()] = /** @type {any} */ (value)
      const body =
        behaviour['bodySize'] !== undefined
          ? Buffer.alloc(behaviour['bodySize'], behaviour['fill'] ?? 'x')
          : Buffer.isBuffer(behaviour['body'])
            ? behaviour['body']
            : Buffer.from(String(behaviour['body'] ?? ''), 'utf8')
      given = { kind: 'given', status: behaviour['status'] ?? 200, headers, body }
    }

    if (given !== null) {
      this.#deliver(record, res, given, fault, behaviour['cutAt'])
      return
    }
    if ((fault === 'hang' || fault === 'closed') && behaviour['handle'] !== true) {
      // The request is not handled at all.
      record.fault = fault
      if (fault === 'closed') res.socket?.destroy()
      this.events.emit('answer', record)
      return
    }
    this.#decide(record, (answer) => this.#deliver(record, res, answer, fault, behaviour['cutAt']))
  }

  /**
   * Write an answer, or break it the way a scripted fault says.
   * @param {Record<string, any>} record
   * @param {http.ServerResponse} res
   * @param {Answer} answer
   * @param {'hang' | 'closed' | 'cut' | null} fault
   * @param {number} [cutAt]
   */
  #deliver(record, res, answer, fault, cutAt) {
    const out = this.#render(record, answer)
    const headers = { ...out.headers }
    if (!Object.hasOwn(headers, 'content-length')) headers['content-length'] = String(out.body.length)
    record.status = out.status
    record.outcome = answer.kind === 'door' ? (record.scripted !== null && answer.why === 'scripted' ? 'scripted' : answer.word) : answer.kind === 'given' ? 'scripted' : answer.kind
    record.why = answer.why ?? null
    record.message = answer.message ?? null
    record.posted = answer.posted === true
    record.fault = fault
    const socket = res.socket
    const gone = this.#closed || socket === null || socket.destroyed
    if (fault === 'hang' || fault === 'closed') {
      record.withheld = { status: out.status, headers, body: out.body }
      if (fault === 'closed' && !gone) socket.destroy()
    } else if (fault === 'cut') {
      const size = Math.max(0, Math.min(cutAt ?? Math.floor(out.body.length / 2), out.body.length - 1))
      const part = out.body.subarray(0, size)
      record.answer = { status: out.status, headers, body: part }
      if (!gone) {
        let head = `HTTP/1.1 ${out.status} ${http.STATUS_CODES[out.status] ?? 'Answer'}\r\n`
        for (const [name, value] of Object.entries(headers)) head += `${name}: ${value}\r\n`
        socket.end(Buffer.concat([Buffer.from(`${head}connection: close\r\n\r\n`, 'latin1'), part]))
      }
    } else {
      record.answer = { status: out.status, headers, body: out.body }
      if (!gone && !res.headersSent) {
        res.writeHead(out.status, headers)
        res.end(out.body)
      }
    }
    this.events.emit('answer', record)
  }

  /**
   * An answer as bytes: plain, or JSON when the request asked for JSON.
   * @param {Record<string, any>} record
   * @param {Answer} answer
   * @returns {{ status: number, headers: Record<string, string>, body: Buffer }}
   */
  #render(record, answer) {
    if (answer.kind === 'free') {
      return {
        status: answer.status,
        headers: { 'content-type': JSON_TYPE, 'access-control-allow-origin': '*', 'ic-certificate': FREE_CERTIFICATE },
        body: FREE_BODY,
      }
    }
    if (answer.kind === 'platform') return { status: 503, headers: { 'content-type': 'application/json' }, body: PLATFORM_BODY }
    if (answer.kind === 'given') return { status: answer.status, headers: answer.headers ?? {}, body: answer.body ?? Buffer.alloc(0) }

    const word = answer.word ?? ''
    const asJson = answer.json === true || (!this.modes.olderGateway && asksForJson(record.headers['accept']))
    let body
    if (asJson) {
      if (word === 'ok') {
        body =
          answer.id === null || answer.id === undefined
            ? '{"ok":true}'
            : `{"ok":true,"id":${jsonString(answer.id)}${answer.existed === true ? ',"existed":true' : ''}}`
      } else {
        body = `{"ok":false,"error":${jsonString(word)}${answer.detail === undefined ? '' : `,"detail":${jsonString(answer.detail)}`}}`
      }
    } else {
      body = answer.detail === undefined ? word : `${word}\n${answer.detail}`
    }
    /** @type {Record<string, string>} */
    const headers = { 'content-type': asJson ? JSON_TYPE : PLAIN_TYPE, 'access-control-allow-origin': '*' }
    if (answer.retryAfter !== undefined) headers['retry-after'] = String(answer.retryAfter)
    return { status: answer.status, headers, body: Buffer.from(body, 'utf8') }
  }

  /**
   * Decide what a request is answered. `deliver` gets the answer: at once,
   * or, for a post that is held, when the hold ends.
   * @param {Record<string, any>} record
   * @param {(answer: Answer) => void} deliver
   */
  #decide(record, deliver) {
    if (this.modes.platformDown) return deliver({ kind: 'platform', status: 503 })

    // The refusals that need no lookup: the address, the method, the size.
    const path = record.path.split('?', 1)[0] ?? ''
    /** @type {{ kind: string, id?: string, secret?: string, token?: string, why?: string }} */
    let route = { kind: 'none', why: 'no_such_address' }
    let match
    if ((match = HOOK_PATH.exec(path)) !== null) route = { kind: 'webhook', id: match[1], secret: match[2] }
    else if ((match = CREDENTIAL_PATH.exec(path)) !== null) route = { kind: 'sender', id: match[1], secret: match[2] }
    else if ((match = KEYLESS_PATH.exec(path)) !== null) {
      const token = readBearer(record.headers['authorization'])
      route = token === null ? { kind: 'none', why: 'no_bearer_token' } : { kind: 'keyless', id: match[1], token }
    } else if (!this.modes.olderGateway && (match = ASK_PATH.exec(path)) !== null) route = { kind: 'ask', id: match[1], secret: match[2] }
    record.route = route.kind
    if (route.kind === 'none') return deliver(free(404, route.why ?? ''))
    if (record.method !== 'POST') return deliver(free(405, 'not_a_post'))
    if (record.bodyLength > this.limits.bodyBytes) return deliver(free(400, 'body_too_large'))

    if (route.kind === 'ask') return deliver(this.#ask(route))

    if (this.modes.unwired) return deliver(refusal('no_service', 'gateway_not_wired'))

    const go = () => deliver(this.#backend(route, record))
    const away = this.#away
    if (away === null) return go()
    if (this.#waiting.length >= away.waitingMax) {
      return deliver(refusal('try_again_later', 'too_many_waiting', { retryAfter: away.retryAfter }))
    }
    const entry = {
      go,
      timer: this.#after(away.holdMs, () => {
        this.#waiting.splice(this.#waiting.indexOf(entry), 1)
        deliver(refusal('try_again_later', 'backend_away', { retryAfter: away.retryAfter }))
      }),
    }
    this.#waiting.push(entry)
  }

  /**
   * A word after a sender's credential: an ask, which posts nothing. It is
   * answered in JSON, asked for or not, and it is never held.
   * @param {{ id?: string, secret?: string }} route
   * @returns {Answer}
   */
  #ask(route) {
    if (this.modes.unwired) return refusal('no_service', 'gateway_not_wired', { json: true })
    if (this.#away !== null) return refusal('try_again_later', 'backend_away', { json: true, retryAfter: this.#away.retryAfter })
    if (this.modes.olderBackend) return refusal('try_again_later', 'backend_knows_no_ask', { json: true, retryAfter: 30 })
    if (this.modes.forbidden) return refusal('forbidden', 'gateway_not_known', { json: true })
    const sender = this.senders.get(route.id ?? '')
    if (sender === undefined || sender.credential !== route.secret) return refusal('no_service', 'wrong_credential', { json: true })
    return refusal('unknown_method', 'the_mock_knows_no_ask', { json: true })
  }

  /**
   * @param {{ kind: string, id?: string, secret?: string, token?: string }} route
   * @param {Record<string, any>} record
   * @returns {Answer}
   */
  #backend(route, record) {
    if (this.modes.forbidden) return refusal('forbidden', 'gateway_not_known')
    if (route.kind === 'webhook') return this.#webhook(route, record)
    if (route.kind === 'keyless') return this.#keyless(route, record)
    const sender = this.senders.get(route.id ?? '')
    if (sender === undefined) return refusal('no_service', 'no_such_sender')
    if (sender.credential !== route.secret) return refusal('no_service', 'wrong_credential')
    return this.#afterProof(sender, record, 'sender')
  }

  /**
   * The payload of a request: its body, which must be UTF-8 and one JSON
   * object.
   * @param {Record<string, any>} record
   * @returns {{ doc: Record<string, any>, text: string } | { refused: Answer }}
   */
  #payload(record) {
    const text = utf8(record.body)
    if (text === null) return { refused: refusal('invalid_payload', 'body_not_readable') }
    if (text === '') return { refused: refusal('invalid_payload', 'empty_payload') }
    const read = readJson(text)
    if (!read.ok || !isObject(read.value)) return { refused: refusal('invalid_payload', 'not_a_json_object') }
    return { doc: read.value, text }
  }

  /**
   * The order of a webhook's checks.
   * @param {{ id?: string, secret?: string }} route
   * @param {Record<string, any>} record
   * @returns {Answer}
   */
  #webhook(route, record) {
    const hook = this.webhooks.get(route.id ?? '')
    if (hook === undefined || hook.active !== true) return refusal('no_service', 'no_such_webhook')
    if (hook.secret !== route.secret) return refusal('no_service', 'wrong_secret')
    if (hook.kind !== 'slack') return refusal('no_service', 'not_a_posting_webhook')

    const key = readKey(record.headers['idempotency-key'])
    const first = this.#recall(hook.keys, key)
    if (first !== null) return this.#again(first, 'key_repeat')

    const channel = this.channels.get(hook.channel)
    if (channel === undefined || channel.kind !== 'standard') return refusal('no_service', 'channel_gone')
    if (channel.archived === true) return refusal('channel_is_archived', 'archived')

    const wait = this.#charge(hook.bucket, record)
    if (wait !== null) return refusal('rate_limited', 'bucket_empty', { retryAfter: wait })

    const payload = this.#payload(record)
    if ('refused' in payload) return payload.refused
    const { doc } = payload

    const stored = this.#stored(doc)
    if (stored === null) return refusal('no_text', 'nothing_to_show')
    const thread = this.#thread(doc, channel)
    if (thread === undefined) return refusal('thread_not_found', 'no_such_message_there')
    if (this.#blocked !== null && this.#blocked(stored.text)) return refusal('content_blocked', 'data_loss_rule')

    const message = this.#post({
      record,
      channel,
      thread,
      via: 'webhook',
      webhook: hook.id,
      sender: null,
      key,
      reference: null,
      doc,
      payload: payload.text,
      stored,
      wholeChannel: hook.wholeChannel === true,
    })
    this.#remember(hook.keys, key, message.id, this.limits.webhookKeys)
    return this.#made(message)
  }

  /**
   * The order of the checks of the keyless address, up to the point where
   * the sender is proved.
   * @param {{ id?: string, token?: string }} route
   * @param {Record<string, any>} record
   * @returns {Answer}
   */
  #keyless(route, record) {
    // Judging the token comes first, for every id alike: a request under an id that belongs to no sender takes as long as any other.
    const judged = this.#judgeToken(route.token ?? '', route.id ?? '', record.body)
    const sender = this.senders.get(route.id ?? '')
    if (sender === undefined) return refusal('no_service', 'no_such_sender')
    if (sender.rules.length === 0) return refusal('no_service', 'sender_has_no_rule')
    if (!judged.ok) return refusal('no_service', `token_${judged.why}`)

    const { facts } = judged
    const rule = sender.rules.find(
      (/** @type {Record<string, any>} */ candidate) =>
        candidate.ownerId === facts.ownerId &&
        candidate.repositoryId === facts.repositoryId &&
        (candidate.workflow === '' || candidate.workflow === facts.workflow) &&
        (candidate.event === '' || candidate.event === facts.event) &&
        (candidate.environment === '' || candidate.environment === facts.environment),
    )
    if (rule === undefined) {
      /** @param {string} value */
      const shown = (value) => value.replace(/\p{Cc}/gu, '')
      const detail = [
        `repository_owner_id: ${facts.ownerId}`,
        `repository_id: ${facts.repositoryId}`,
        `workflow: ${shown(facts.workflow)}`,
        `event: ${shown(facts.event)}`,
        `environment: ${shown(facts.environment)}`,
      ].join('\n')
      return refusal('not_trusted', 'no_rule_matches', { detail })
    }

    // A token is taken once: its `jti` is kept until the token expires.
    const now = Math.floor(this.clock.now() / 1000)
    for (const [jti, expires] of sender.used) if (expires <= now) sender.used.delete(jti)
    if (sender.used.has(judged.jti)) return refusal('no_service', 'token_used_before')
    if (sender.used.size >= this.limits.usedTokens) {
      const earliest = sender.used.size === 0 ? now : Math.min(...sender.used.values())
      return refusal('rate_limited', 'token_memory_full', { retryAfter: Math.max(1, earliest - now) })
    }
    sender.used.set(judged.jti, judged.expires)
    return this.#afterProof(sender, record, 'keyless')
  }

  /**
   * Judge an identity token, check by check. `why` names the first check
   * that refused it.
   * @param {string} token
   * @param {string} senderId
   * @param {Buffer} body
   * @returns {{ ok: true, jti: string, expires: number, facts: { ownerId: bigint, repositoryId: bigint, workflow: string, event: string, environment: string } } | { ok: false, why: string }}
   */
  #judgeToken(token, senderId, body) {
    /** @param {string} why */
    const bad = (why) => /** @type {const} */ ({ ok: false, why })
    const audience = audienceFor(this.gatewayId, senderId, body)
    const parts = token.split('.')
    if (parts.length !== 3) return bad('parts')
    const first = parts[0] ?? ''
    const second = parts[1] ?? ''
    const third = parts[2] ?? ''

    const decodedHeader = strictBase64url(first)
    if (decodedHeader === null) return bad('header_encoding')
    const header = tokenObject(decodedHeader)
    if (header === null) return bad('header_json')
    if (header['alg'] !== 'RS256') return bad('alg')
    if (Object.hasOwn(header, 'typ') && header['typ'] !== 'JWT') return bad('typ')
    if (Object.hasOwn(header, 'crit')) return bad('crit')
    const kid = header['kid']
    if (typeof kid !== 'string' || kid === '') return bad('kid')
    const key = this.keys.get(kid)
    if (key === undefined) return bad('unknown_kid')
    const bits = key.asymmetricKeyType === 'rsa' ? (key.asymmetricKeyDetails?.modulusLength ?? 0) : 0
    if (bits < 2048) return bad('key_size')
    const signature = strictBase64url(third)
    if (signature === null) return bad('signature_encoding')
    let signedByKey = false
    try {
      signedByKey = verify('RSA-SHA256', Buffer.from(`${first}.${second}`, 'latin1'), { key, padding: constants.RSA_PKCS1_PADDING }, signature)
    } catch {
      signedByKey = false
    }
    if (!signedByKey) return bad('signature')

    const decodedClaims = strictBase64url(second)
    if (decodedClaims === null) return bad('claims_encoding')
    const claims = tokenObject(decodedClaims)
    if (claims === null) return bad('claims_json')
    if (claims['iss'] !== ISSUER) return bad('issuer')
    if (claims['aud'] !== audience) return bad('audience')

    const issued = wholeOf(claims['iat'])
    const expires = wholeOf(claims['exp'])
    const from = Object.hasOwn(claims, 'nbf') ? wholeOf(claims['nbf']) : issued
    if (issued === null || expires === null || from === null) return bad('times')
    const now = BigInt(Math.floor(this.clock.now() / 1000))
    if (expires <= issued) return bad('expires_before_issued')
    if (issued > now + TOKEN_AHEAD_S || from > now + TOKEN_AHEAD_S) return bad('issued_ahead')
    if (expires - issued > TOKEN_LIFE_S) return bad('life')
    if (now - issued > TOKEN_AGE_S) return bad('age')
    if (now >= expires) return bad('expired')

    const jti = claims['jti']
    if (typeof jti !== 'string' || jti === '') return bad('jti')
    const ownerId = numericId(claims['repository_owner_id'])
    const repositoryId = numericId(claims['repository_id'])
    if (ownerId === null || repositoryId === null) return bad('ids')
    // The three claims a trust rule can ask for are texts wherever the token states them.
    for (const name of ['workflow_ref', 'event_name', 'environment']) {
      if (Object.hasOwn(claims, name) && typeof claims[name] !== 'string') return bad('optional_claims')
    }
    return {
      ok: true,
      jti,
      expires: Number(expires),
      facts: {
        ownerId,
        repositoryId,
        workflow: workflowFact(claims['workflow_ref']),
        event: typeof claims['event_name'] === 'string' ? claims['event_name'] : '',
        environment: typeof claims['environment'] === 'string' ? claims['environment'] : '',
      },
    }
  }

  /**
   * The order of a sender's checks after its proof, which is the credential
   * or a token.
   * @param {Record<string, any>} sender
   * @param {Record<string, any>} record
   * @param {'sender' | 'keyless'} via
   * @returns {Answer}
   */
  #afterProof(sender, record, via) {
    const key = readKey(record.headers['idempotency-key'])
    const first = this.#recall(sender.keys, key)
    if (first !== null) return this.#again(first, 'key_repeat')

    const payload = this.#payload(record)
    if ('refused' in payload) return payload.refused
    const { doc } = payload

    /** @type {string | null} */
    let reference = null
    if (!this.modes.olderBackend) {
      const given = doc['reference']
      if (given !== undefined && given !== null) {
        if (typeof given !== 'string' || count(given) < 1 || count(given) > 200) return refusal('invalid_reference', 'reference')
        reference = given
      }
      const known = reference === null ? undefined : sender.references.get(reference)
      if (known !== undefined) {
        // The answer is `200 ok`, so the key of this request is remembered as well: it names the first message.
        this.#remember(sender.keys, key, known, this.limits.senderKeys)
        return this.#again(known, 'reference_repeat', true)
      }
    }

    const channel = this.#conversation(sender, doc['channel'])
    if (channel === null) return refusal('channel_not_found', 'no_such_conversation_for_the_sender')
    if (channel.archived === true) return refusal('channel_is_archived', 'archived')

    let bucket = sender.buckets.get(channel.id)
    if (bucket === undefined) {
      bucket = { tokens: 0, at: null }
      sender.buckets.set(channel.id, bucket)
    }
    const wait = this.#charge(bucket, record)
    if (wait !== null) return refusal('rate_limited', 'bucket_empty', { retryAfter: wait })

    const stored = this.#stored(doc)
    if (stored === null) return refusal('no_text', 'nothing_to_show')
    const thread = this.#thread(doc, channel)
    if (thread === undefined) return refusal('thread_not_found', 'no_such_message_there')
    if (!this.modes.noButtonRules && !this.modes.olderBackend) {
      const problem = buttonProblem(doc)
      if (problem !== null) return refusal(/** @type {keyof typeof WORDS} */ (problem), 'buttons')
    }
    if (this.#blocked !== null && this.#blocked(stored.text)) return refusal('content_blocked', 'data_loss_rule')

    const message = this.#post({
      record,
      channel,
      thread,
      via,
      webhook: null,
      sender: sender.id,
      key,
      reference,
      doc,
      payload: payload.text,
      stored,
      wholeChannel: sender.accepted.get(channel.id)?.wholeChannel === true,
    })
    this.#remember(sender.keys, key, message.id, this.limits.senderKeys)
    if (reference !== null) sender.references.set(reference, message.id)
    return this.#made(message)
  }

  /**
   * The conversation a sender's `channel` field leads to: an id, or a name
   * the sender has for one. Null when it leads to none that took the sender
   * in.
   * @param {Record<string, any>} sender
   * @param {unknown} value
   * @returns {Record<string, any> | null}
   */
  #conversation(sender, value) {
    if (typeof value !== 'string') return null
    // The blanks at its two ends do not count, and neither does one `#` at its start.
    const name = value.trim().replace(/^#/, '')
    if (name === '') return null
    const byId = /^ch-([0-9]+)$/i.exec(name)
    const id = byId !== null ? `CH-${byId[1]}` : sender.names.get(name.toLowerCase())
    if (id === undefined) return null
    const channel = this.channels.get(id)
    if (channel === undefined || !sender.accepted.has(id) || channel.takesBots !== true) return null
    return channel
  }

  /**
   * The text stored for a payload: `storedText`, and of a longer one its
   * first `limits.storedChars` characters. Null for a payload that gives
   * none.
   * @param {Record<string, any>} doc
   * @returns {{ text: string, shortened: boolean } | null}
   */
  #stored(doc) {
    const text = storedText(doc)
    if (text === '') return null
    const points = Array.from(text)
    if (points.length <= this.limits.storedChars) return { text, shortened: false }
    return { text: points.slice(0, this.limits.storedChars).join(''), shortened: true }
  }

  /**
   * Where a payload's `thread_ts` puts the post: the root message of a
   * thread (its id), null for no thread at all, undefined when the
   * conversation holds no message of that id.
   * @param {Record<string, any>} doc
   * @param {Record<string, any>} channel
   * @returns {string | null | undefined}
   */
  #thread(doc, channel) {
    if (this.modes.olderBackend) return null
    const value = doc['thread_ts']
    if (value === undefined || value === null || value === '') return null
    if (typeof value !== 'string') return undefined
    const target = this.#byId.get(value)
    if (target === undefined || target.conversation !== channel.id) return undefined
    return target.thread ?? target.id
  }

  /**
   * Take one post out of a bucket.
   * @param {{ tokens: number, at: number | null }} bucket Thousandths of a post, and when they were counted.
   * @param {Record<string, any>} record
   * @returns {number | null} Null when the post is taken; else the Retry-After of the refusal.
   */
  #charge(bucket, record) {
    const { burst, perSecond } = this.limits
    const full = burst * 1000
    // The post is charged at the instant it arrived, however long it was held since. A bucket is never counted backwards.
    const at = bucket.at === null ? record.time : Math.max(record.time, bucket.at)
    bucket.tokens = bucket.at === null ? full : Math.min(full, bucket.tokens + Math.floor((at - bucket.at) * perSecond))
    bucket.at = at
    if (bucket.tokens >= 1000) {
      bucket.tokens -= 1000
      return null
    }
    if (this.limits.retryAfter !== null) return this.limits.retryAfter
    return perSecond > 0 ? Math.max(1, Math.ceil((1000 - bucket.tokens) / (perSecond * 1000))) : 1
  }

  /**
   * The message a remembered key names, or null.
   * @param {Map<string, { id: string, at: number }>} memory
   * @param {string | null} key
   * @returns {string | null}
   */
  #recall(memory, key) {
    if (key === null) return null
    const entry = memory.get(key)
    if (entry === undefined) return null
    if (this.clock.now() - entry.at >= this.limits.keyMs) {
      memory.delete(key)
      return null
    }
    return entry.id
  }

  /**
   * Remember the key of a request that made a message. Keys past their
   * time leave first, then the oldest.
   * @param {Map<string, { id: string, at: number }>} memory
   * @param {string | null} key
   * @param {string} id
   * @param {number} most
   */
  #remember(memory, key, id, most) {
    if (key === null || most <= 0) return
    const now = this.clock.now()
    for (const [known, entry] of memory) if (now - entry.at >= this.limits.keyMs) memory.delete(known)
    while (memory.size >= most) {
      const oldest = memory.keys().next().value
      if (oldest === undefined) break
      memory.delete(oldest)
    }
    memory.set(key, { id, at: now })
  }

  /**
   * @param {Record<string, any>} given
   * @returns {Record<string, any>}
   */
  #post(given) {
    const n = this.#nextMessage
    this.#nextMessage += 1
    const mentions = scanMentions(given.doc)
    const message = {
      id: `MSG-${String(n).padStart(6, '0')}`,
      n,
      conversation: given.channel.id,
      thread: given.thread,
      via: given.via,
      webhook: given.webhook,
      sender: given.sender,
      key: given.key,
      reference: given.reference,
      payload: given.doc,
      payloadText: given.payload,
      text: given.stored.text,
      shortened: given.stored.shortened,
      mentions,
      // The mock knows no members: everyone a token names is told. The channel is told where its switch is on.
      notified: { members: [...mentions.people], channel: mentions.channel && given.wholeChannel === true },
      time: this.clock.now(),
      request: given.record.n,
    }
    this.messages.push(message)
    this.#byId.set(message.id, message)
    return message
  }

  /**
   * @param {Record<string, any>} message
   * @returns {Answer}
   */
  #made(message) {
    return { kind: 'door', status: 200, word: 'ok', id: this.modes.olderBackend ? null : message.id, why: 'posted', message: message.id, posted: true }
  }

  /**
   * The answer to a repeat: it names the message the first request made,
   * and makes none.
   * @param {string} id
   * @param {string} why
   * @param {boolean} [existed]
   * @returns {Answer}
   */
  #again(id, why, existed = false) {
    return { kind: 'door', status: 200, word: 'ok', id: this.modes.olderBackend ? null : id, existed, why, message: id, posted: false }
  }
}

/**
 * Start a mock door on 127.0.0.1. The header of this file lists what it
 * takes and what the door it returns can do.
 * @param {ConstructorParameters<typeof Door>[0]} [options]
 * @returns {Promise<Door>}
 */
export async function startDoor(options = {}) {
  const door = new Door(options)
  await door.listen()
  return door
}

// ---------------------------------------------------------------------------
// A client for the tests
// ---------------------------------------------------------------------------

/**
 * Make one HTTP request to a server on this machine and read its answer. It
 * never rejects: a failure is told by `error`, with `status` 0 when no
 * answer came.
 * @param {string} url An address of 127.0.0.1, [::1], localhost or a name under .localhost (connected to 127.0.0.1); any other name needs `socket`.
 * @param {object} [options]
 * @param {string} [options.method] POST with a body, else GET.
 * @param {Record<string, string | string[] | undefined>} [options.headers] A list sends one header for each value; undefined sends none.
 * @param {string | Uint8Array} [options.body]
 * @param {string | Buffer} [options.ca] With https: the certificate to trust.
 * @param {net.Socket} [options.socket] A connection to send the request on, such as a tunnel through a proxy. It is closed when the answer has come.
 * @param {number} [options.timeoutMs] 5000.
 * @returns {Promise<{ status: number, headers: Record<string, any>, rawHeaders: string[], body: Buffer, text: string, json: any, error?: string }>}
 */
export function send(url, options = {}) {
  const target = new URL(url)
  const secure = target.protocol === 'https:'
  if (!secure && target.protocol !== 'http:') throw new TypeError('send: the address is not http(s)')
  const hostname = target.hostname.startsWith('[') ? target.hostname.slice(1, -1) : target.hostname
  const local = hostname === '127.0.0.1' || hostname === '::1' || hostname === 'localhost' || hostname.endsWith('.localhost')
  if (!local && options.socket === undefined) throw new TypeError('send: only this machine is connected to; another name needs a `socket`')
  const port = target.port === '' ? (secure ? 443 : 80) : Number(target.port)
  const body = options.body === undefined ? null : typeof options.body === 'string' ? Buffer.from(options.body, 'utf8') : Buffer.from(options.body)
  /** @type {Record<string, string | string[]>} */
  const headers = {}
  for (const [name, value] of Object.entries(options.headers ?? {})) if (value !== undefined && value !== null) headers[name.toLowerCase()] = value
  if (headers['host'] === undefined) headers['host'] = target.host
  if (body !== null && headers['content-length'] === undefined && headers['transfer-encoding'] === undefined) {
    headers['content-length'] = String(body.length)
  }

  return new Promise((resolve) => {
    let settled = false
    /** @type {{ destroy(): unknown }[]} */
    const open = []
    /** @param {Record<string, any>} result */
    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      for (const socket of open) socket.destroy()
      resolve(/** @type {any} */ ({ status: 0, headers: {}, rawHeaders: [], body: Buffer.alloc(0), text: '', json: undefined, ...result }))
    }
    const timer = setTimeout(() => finish({ error: 'timeout' }), options.timeoutMs ?? 5000)
    const createConnection = () => {
      const plain = options.socket ?? net.connect({ host: hostname === '::1' ? '::1' : '127.0.0.1', port })
      open.push(plain)
      if (!secure) return plain
      const secured = tls.connect({ socket: plain, host: hostname, servername: net.isIP(hostname) === 0 ? hostname : undefined, ca: options.ca })
      open.push(secured)
      return secured
    }
    /** @type {http.ClientRequest} */
    let request
    try {
      request = http.request({
        method: options.method ?? (body === null ? 'GET' : 'POST'),
        path: `${target.pathname}${target.search}`,
        headers,
        setHost: false,
        createConnection,
      })
    } catch (error) {
      finish({ error: error instanceof Error ? error.message : 'error' })
      return
    }
    request.once('error', (/** @type {any} */ error) => finish({ error: typeof error?.code === 'string' ? error.code : String(error?.message ?? 'error') }))
    // A socket that was handed in may be paused: it is read from here on.
    request.once('socket', (used) => used.resume())
    request.once('response', (response) => {
      /** @type {Buffer[]} */
      const chunks = []
      /** @param {string} [error] */
      const done = (error) => {
        const bytes = Buffer.concat(chunks)
        const text = bytes.toString('utf8')
        /** @type {unknown} */
        let json
        try {
          json = JSON.parse(text)
        } catch {
          json = undefined
        }
        finish({
          status: response.statusCode ?? 0,
          headers: response.headers,
          rawHeaders: response.rawHeaders,
          body: bytes,
          text,
          json,
          ...(error === undefined ? {} : { error }),
        })
      }
      response.on('data', (/** @type {Buffer} */ chunk) => chunks.push(chunk))
      response.once('end', () => done())
      response.once('error', () => done('aborted'))
      response.once('close', () => done(response.complete ? undefined : 'aborted'))
    })
    request.end(body ?? undefined)
  })
}

/**
 * A port of 127.0.0.1 on which nothing listens: a connection to it is
 * refused.
 * @returns {Promise<number>}
 */
export function unusedPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = /** @type {net.AddressInfo} */ (server.address())
      server.close(() => resolve(port))
    })
  })
}
