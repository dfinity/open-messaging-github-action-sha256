// The answers of the door, as data: every word it gives to a new post, the
// class each answer falls into, and the sentence the log prints for it.
//
// An answer is never printed. It is read into one closed code, and only the
// code reaches the log and the outputs.

/**
 * What an answer means for the post.
 * - `posted`: the message is in the conversation.
 * - `wait`: not posted; the same request may be sent again after a wait.
 * - `unknown`: it may or may not have been posted; a repeat carries the same key.
 * - `final`: not posted, and a repeat would be answered the same.
 * @typedef {'posted' | 'wait' | 'unknown' | 'final'} AnswerClass
 */

/**
 * @typedef {object} Outcome
 * @property {string} code A closed result code.
 * @property {AnswerClass} cls
 * @property {string} messageId The id of the posted message, or '' when the answer names none.
 * @property {'json' | 'plain' | 'other'} form How the code was read: from the door's JSON, from the door's plain word, or (`other`) from the status alone.
 * @property {boolean} [oddId] The answer states an `id` that is not the id of a message: it is not taken.
 * @property {boolean} [unknownWord] The answer is a refusal in the door's form with a word that this version does not know: the status decided the code.
 */

/**
 * The door's words for a new post, each with the one status it comes with.
 * @type {Readonly<Record<string, { status: number, cls: AnswerClass }>>}
 */
export const WORDS = Object.freeze({
  ok: { status: 200, cls: 'posted' },
  invalid_payload: { status: 400, cls: 'final' },
  no_text: { status: 400, cls: 'final' },
  content_blocked: { status: 400, cls: 'final' },
  button_text_too_long: { status: 400, cls: 'final' },
  action_id_too_long: { status: 400, cls: 'final' },
  button_value_too_long: { status: 400, cls: 'final' },
  confirm_too_long: { status: 400, cls: 'final' },
  too_many_buttons: { status: 400, cls: 'final' },
  duplicate_action_id: { status: 400, cls: 'final' },
  invalid_view: { status: 400, cls: 'final' },
  view_title_missing: { status: 400, cls: 'final' },
  view_text_too_long: { status: 400, cls: 'final' },
  view_inputs_not_allowed: { status: 400, cls: 'final' },
  input_label_missing: { status: 400, cls: 'final' },
  input_text_too_long: { status: 400, cls: 'final' },
  invalid_length: { status: 400, cls: 'final' },
  invalid_options: { status: 400, cls: 'final' },
  duplicate_block_id: { status: 400, cls: 'final' },
  forbidden: { status: 403, cls: 'final' },
  not_trusted: { status: 403, cls: 'final' },
  no_service: { status: 404, cls: 'final' },
  channel_not_found: { status: 404, cls: 'final' },
  thread_not_found: { status: 404, cls: 'final' },
  channel_is_archived: { status: 410, cls: 'final' },
  rate_limited: { status: 429, cls: 'wait' },
  try_again_later: { status: 503, cls: 'wait' },
})

/** The codes the action itself gives, beside the door's words and `platform_<status>`. */
export const OWN_CODES = Object.freeze([
  'refused',
  'unexpected',
  'redirect',
  'tls_error',
  'network_error',
  'timeout',
  'no_token',
  'bad_token',
  'invalid_input',
])

/** The word that a plain answer follows with lines of its own: the run's facts. The lines are never read. */
const WITH_LINES = new Set(['not_trusted'])

/** What the closing line says of a post that was refused with a word this version does not know. */
export const UNKNOWN_WORD = 'the request was refused with an answer that this version of the action does not know: a newer version may name the reason'

// What a word of the door looks like. Only a text of this form counts as a word that is not known.
const WORD_FORM = /^[a-z][a-z0-9_]{0,63}$/
// At most 36 digits: with its `MSG-` an id is then at most the 40 characters that `thread` takes, so every id read here can be given back as a `thread`.
const MESSAGE_ID = /^MSG-[0-9]{1,36}$/
// A byte-order mark stays in the text: the door writes none, so an answer that starts with one is not the door's.
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/**
 * The code of an answer the door did not write, or wrote with a word this
 * version does not know: its status alone decides.
 * @param {number} status
 * @returns {Outcome}
 */
export function byStatus(status) {
  /** @type {(code: string, cls: AnswerClass) => Outcome} */
  const of = (code, cls) => ({ code, cls, messageId: '', form: 'other' })
  if (status === 400 || status === 404 || status === 405) return of('refused', 'final')
  if (status === 429) return of('platform_429', 'wait')
  if (status >= 500 && status <= 599) return of(`platform_${status}`, 'unknown')
  if (status >= 300 && status <= 399) return of('redirect', 'final')
  return of('unexpected', 'final')
}

/**
 * @param {string} word
 * @param {number} status
 * @returns {{ status: number, cls: AnswerClass } | null}
 */
function known(word, status) {
  if (!Object.hasOwn(WORDS, word)) return null
  const entry = WORDS[word]
  return entry !== undefined && entry.status === status ? entry : null
}

/**
 * Read one answer.
 * @param {number} status
 * @param {Uint8Array} body At most the first 4 KB of the answer's body.
 * @param {boolean} truncated The body was longer than what was read.
 * @returns {Outcome}
 */
export function classify(status, body, truncated) {
  if (truncated) return byStatus(status)
  /** @type {string} */
  let text
  try {
    text = decoder.decode(body)
  } catch {
    return byStatus(status)
  }

  if (text.trimStart().startsWith('{')) {
    /** @type {unknown} */
    let doc
    try {
      doc = JSON.parse(text)
    } catch {
      return byStatus(status)
    }
    if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return byStatus(status)
    const answer = /** @type {Record<string, unknown>} */ (doc)
    if (answer['ok'] === true) {
      if (status !== 200) return byStatus(status)
      const id = answer['id']
      if (typeof id === 'string' && MESSAGE_ID.test(id)) return { code: 'ok', cls: 'posted', messageId: id, form: 'json' }
      return Object.hasOwn(answer, 'id')
        ? { code: 'ok', cls: 'posted', messageId: '', form: 'json', oddId: true }
        : { code: 'ok', cls: 'posted', messageId: '', form: 'json' }
    }
    if (answer['ok'] === false) {
      const word = answer['error']
      const entry = typeof word === 'string' && word !== 'ok' ? known(word, status) : null
      if (typeof word === 'string' && entry !== null) return { code: word, cls: entry.cls, messageId: '', form: 'json' }
      // An install can be newer than this file. Its word is not taken and not printed: the status decides, and the outcome says that a word was there.
      // Only a refusal counts: a 4xx that is no 405 (which says of itself all that a word could) and no 429 (which is waited out).
      const refusal = status >= 400 && status <= 499 && status !== 405 && status !== 429
      if (refusal && typeof word === 'string' && WORD_FORM.test(word) && !Object.hasOwn(WORDS, word)) return { ...byStatus(status), unknownWord: true }
    }
    return byStatus(status)
  }

  // A gateway that does not answer in JSON yet: one word, or a word that comes with lines of its own.
  // One line break after the word is taken, as text that ends its last line has one; a word followed by anything else is not the door's.
  const lines = text.split(/\r?\n/)
  const word = lines[0] ?? ''
  const rest = lines.slice(1)
  const oneWord = rest.length === 0 || (rest.length === 1 && rest[0] === '')
  const entry = known(word, status)
  if (entry !== null && (oneWord || WITH_LINES.has(word))) return { code: word, cls: entry.cls, messageId: '', form: 'plain' }
  return byStatus(status)
}

/**
 * The sentence the log prints for a result. It is fixed text: nothing of the
 * answer, the address or the message is in it.
 * @param {string} code
 * @param {{ kind: 'webhook' | 'sender', keyless: boolean }} route
 * @returns {string}
 */
export function explain(code, route) {
  const what = route.kind === 'webhook' ? 'webhook' : 'sender'
  switch (code) {
    case 'ok':
      return 'posted'
    case 'invalid_payload':
      return 'the door could not read the payload'
    case 'no_text':
      return 'the payload holds nothing to show'
    case 'content_blocked':
      return 'a data-loss rule of the install blocked the text'
    case 'button_text_too_long':
    case 'action_id_too_long':
    case 'button_value_too_long':
    case 'confirm_too_long':
    case 'too_many_buttons':
    case 'duplicate_action_id':
      return 'the buttons of the payload break a rule of the door, which the result code names'
    case 'invalid_view':
    case 'view_title_missing':
    case 'view_text_too_long':
    case 'view_inputs_not_allowed':
    case 'input_label_missing':
    case 'input_text_too_long':
    case 'invalid_length':
    case 'invalid_options':
    case 'duplicate_block_id':
      return 'the form that a button of the payload carries breaks a rule of the door, which the result code names'
    case 'forbidden':
      return 'the backend does not take this gateway for its own: the install\'s wiring is its operator\'s to fix'
    case 'not_trusted':
      return 'no trust rule of the sender matches this run'
    case 'no_service':
      if (route.keyless) {
        return 'the sender did not accept the identity token: the sender id is wrong, or the sender has no trust rule yet, or the host of the address is not the install\'s gateway, or the install does not hold the key GitHub signed with, or the body was changed on the way'
      }
      return route.kind === 'webhook'
        ? 'no webhook answers at this address: it was deleted, its address was replaced, the secret is wrong, its channel is gone, or the install\'s gateway is wired to no backend. Running the job again will not help'
        : 'no sender answers at this address: it was deleted, its address was replaced, the secret is wrong, or the install\'s gateway is wired to no backend. Running the job again will not help'
    case 'channel_not_found':
      return 'the channel\'s name or id is wrong, or the channel\'s managers have not accepted the sender'
    case 'thread_not_found':
      return '`thread` is not a message of that conversation'
    case 'channel_is_archived':
      return 'the channel is archived'
    case 'rate_limited':
      return `the ${what} is over its rate, and the wait it asked for did not fit in the time this step has left`
    case 'platform_429':
      return 'something in front of the door answered that it is asked too often, and the wait did not fit in the time this step has left'
    case 'try_again_later':
      return 'the install was away (an update, most likely) and did not come back within the repeats and the time this step has'
    case 'refused':
      return 'the gateway refused the request before it reached a webhook or a sender: the address, the method or the size is not what it takes'
    case 'unexpected':
      return 'the answer is not one the door gives: the address may lead somewhere else'
    case 'redirect':
      return 'the address answered with a redirect, which is never followed'
    case 'tls_error':
      return 'the server\'s certificate was not accepted'
    case 'network_error':
      return 'the request could not be delivered'
    case 'timeout':
      return 'no answer came in time'
    case 'no_token':
      return 'the run has no identity token to prove the sender with'
    case 'bad_token':
      return 'the identity token failed a check before it was sent'
    case 'invalid_input':
      return 'an input was refused'
    default:
      return /^platform_[0-9]{3}$/.test(code)
        ? 'the platform in front of the door answered with an error of its own'
        : 'the post failed'
  }
}
