// From `message` or `payload` to the bytes of the body.
//
// - The caller's bytes never travel. A payload is parsed, reduced to the keys
//   that carry content, and written out again.
// - A value of the run is inserted escaped, only into a field that is read
//   as text, never inside a token, and it is never read again.
// - Mention tokens are escaped unless `allow-mentions` admits them.
// - The body is UTF-8 JSON that starts with `{`, holds no raw `&`, and fits
//   the door's size.

import { InputError, expandable, isEnvName } from './inputs.mjs'

/** The largest body the door takes, in bytes. */
export const BODY_MAX_BYTES = 16_384
/** The longest an inserted value may be, in code points. */
export const VALUE_MAX = 1000
/** The longest a button's label may be, in code points. */
export const BUTTON_LABEL_MAX = 75
/** What a clipped `message` ends with. It holds no `<`, `>`, `&` or backtick. */
export const CLIP_NOTE = '\n[message shortened to fit the size limit]'

const PAYLOAD_INPUT_MAX = 1_048_576
const DEPTH_MAX = 32
const CUT_MARK = '\u2026'
const FILL = '\uE000'
const PLACEHOLDER_OPEN = '${env:'
const ATTACHMENT_TEXT = new Set(['pretext', 'title', 'text', 'author_name', 'footer', 'fallback'])
const ENTITIES = ['&amp;', '&lt;', '&gt;']

const REFUSED_FIELD =
  'a `${env:...}` placeholder stands where no value is inserted: a value goes only into a text field (the README lists them), never into a name, an address, a type, a colour or a key'
const REFUSED_NAME = 'a `${env:...}` placeholder names a variable that `escape-env` does not list'
const REFUSED_SHAPE = 'what stands between `${env:` and the next `}` is not the name of an environment variable'
const REFUSED_OWN = 'a `${env:...}` placeholder names a variable that is never put into a message (INPUT_*, ACTIONS_* and GITHUB_TOKEN)'
const REFUSED_SECRET = 'the message holds a secret of this step (an address with its credential, or a token), which is never sent as text'
/** How often the mention tokens of one text are looked for again after an escape changed what a reader sees. */
const ESCAPE_ROUNDS = 32
const REFUSED_TOKEN =
  'a `${env:...}` placeholder stands between a `<` and the next `>`: it would be read as part of a link or a mention. Put it outside, as in `<url|label> ${env:NAME}`, and write a literal `<` as `&lt;`'
const REFUSED_WORD =
  'a `${env:...}` placeholder stands in one word with an address, a `<` or a `>`: leave a blank between them, as in `<url|label> ${env:NAME}`, or write a literal `<` or `>` as `&lt;` or `&gt;`'

/**
 * @typedef {{ code: 'mentions_escaped', count: number }
 *   | { code: 'keys_dropped', count: number }
 *   | { code: 'payload_channel_dropped' }
 *   | { code: 'payload_thread_dropped' }
 *   | { code: 'message_clipped' }
 *   | { code: 'values_clipped' }
 *   | { code: 'label_clipped' }} Warning
 */

/**
 * @typedef {object} BodyInput
 * @property {import('./inputs.mjs').Content} content
 * @property {string | null} channel
 * @property {string | null} thread
 * @property {string[]} escapeEnv
 * @property {'none' | 'users' | 'all'} allowMentions
 */

/**
 * @typedef {object} Context
 * @property {Record<string, string | undefined>} env
 * @property {Set<string>} names
 * @property {string[]} secrets The action's own secrets: no value that holds one is inserted.
 * @property {Map<string, Known>} known What was read of each variable, once for the whole body.
 * @property {number} limit The longest an inserted value may be in this pass.
 * @property {'none' | 'users' | 'all'} mode
 * @property {number} mentions How many mention tokens were escaped.
 * @property {boolean} labelCut A button's label was shortened.
 * @property {number} fixed The UTF-16 units written so far that are no inserted value: each is at least a byte of the body.
 */

/**
 * A variable's value, read once: its first code points on one line, and
 * whether the value as a whole holds a secret of the step.
 * @typedef {{ head: string[], secret: boolean }} Known
 */

/**
 * @param {unknown} value
 * @returns {value is Record<string, unknown>}
 */
function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/**
 * How many code points a text holds.
 * @param {string} text
 * @returns {number}
 */
function countPoints(text) {
  let n = 0
  for (const _ of text) n += 1
  return n
}

/**
 * A value of the run on one line, without the characters no reader shows.
 * @param {string} value
 * @returns {string}
 */
function cleanValue(value) {
  const out = value.replace(/\r\n/g, ' ').replace(/[\n\r\t\u000b\u000c\u0085\u2028\u2029]/g, ' ')
  return out.replace(/[\p{Cc}\p{Cf}\p{Co}\p{Cs}]/gu, '')
}

/**
 * The first code points of a cleaned value: one more than a value may keep,
 * which is enough to cut it at any limit.
 * @param {string} clean
 * @returns {string[]}
 */
function headOf(clean) {
  /** @type {string[]} */
  const head = []
  for (const point of clean) {
    head.push(point)
    if (head.length > VALUE_MAX) break
  }
  return head
}

/**
 * A cleaned value, cut at `limit` code points and made safe to stand in a
 * text field. A value that is cut ends with a mark.
 * @param {string[]} head What `headOf` gave.
 * @param {number} limit
 * @returns {string}
 */
function escapeHead(head, limit) {
  const most = Math.min(limit, VALUE_MAX)
  const cut = head.length <= most ? head.join('') : most <= 0 ? '' : head.slice(0, most - 1).join('') + CUT_MARK
  return cut.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/`/g, "'")
}

/**
 * Make a value of the run safe to stand in a text field.
 * @param {string} value
 * @param {number} [limit]
 * @returns {string}
 */
export function escapeValue(value, limit = VALUE_MAX) {
  return escapeHead(headOf(cleanValue(value)), limit)
}

/**
 * The tokens of a text: each runs from a `<` to the next `>`, and the search
 * goes on behind it.
 * @param {string} text
 * @returns {{ start: number, end: number }[]} `start` is the index of the `<`, `end` of the `>`.
 */
export function tokensOf(text) {
  /** @type {{ start: number, end: number }[]} */
  const out = []
  let from = 0
  for (;;) {
    const start = text.indexOf('<', from)
    if (start === -1) return out
    const end = text.indexOf('>', start + 1)
    if (end === -1) return out
    out.push({ start, end })
    from = end + 1
  }
}

/**
 * A copy of a text in which code is blanked out, index for index: what
 * stands between two code fences, and every code span outside them. A reader
 * that takes code out before it looks for tokens sees the tokens of this
 * copy.
 * @param {string} text
 * @returns {string}
 */
export function maskCode(text) {
  const parts = text.split('```')
  let out = ''
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] ?? ''
    if (i > 0) out += FILL.repeat(3)
    out += i % 2 === 1 ? FILL.repeat(part.length) : part.replace(/`[^`\n]+`/g, (span) => FILL.repeat(span.length))
  }
  return out
}

/**
 * The tokens of a text for a reader that takes code out first and reads what
 * stands before, between and behind the code fences each on its own: a `<`
 * before a fence is never closed by a `>` behind it.
 * @param {string} text
 * @returns {{ start: number, end: number }[]} In the order of the text.
 */
export function tokensByStretch(text) {
  /** @type {{ start: number, end: number }[]} */
  const out = []
  const parts = text.split('```')
  let offset = 0
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] ?? ''
    if (i % 2 === 0 && part.includes('<')) {
      const seen = part.replace(/`[^`\n]+`/g, (span) => FILL.repeat(span.length))
      for (const token of tokensOf(seen)) out.push({ start: token.start + offset, end: token.end + offset })
    }
    offset += part.length + 3
  }
  return out
}

/**
 * The readings a text is given: as it stands, with code blanked out, and
 * stretch by stretch between the code fences. Each names the tokens it sees.
 * @type {((text: string) => { start: number, end: number }[])[]}
 */
const READINGS = [tokensOf, (text) => tokensOf(maskCode(text)), tokensByStretch]

/**
 * What kind of mention a token's head names, if any. The reading is wider
 * than the door's own.
 * @param {string} head What stands before the token's first `|`.
 * @returns {'user' | 'broadcast' | null}
 */
export function mentionClass(head) {
  const text = head.trim()
  // An `@` that is followed by `!` names no person: such a token counts as a whole-channel one.
  if (/^@+\s*!/.test(text)) return 'broadcast'
  if (text.startsWith('@')) return 'user'
  if (/^!(?:channel|here|everyone|group)$/i.test(text) || /^!subteam\^/i.test(text)) return 'broadcast'
  return null
}

/**
 * Escape the mention tokens one reader sees.
 * @param {string} text
 * @param {{ start: number, end: number }[]} tokens The tokens that reader sees, in the order of the text.
 * @param {'none' | 'users'} mode
 * @returns {{ text: string, count: number }}
 */
function escapePass(text, tokens, mode) {
  let out = ''
  let at = 0
  let count = 0
  for (const token of tokens) {
    const content = text.slice(token.start + 1, token.end)
    const bar = content.indexOf('|')
    const cls = mentionClass(bar === -1 ? content : content.slice(0, bar))
    if (cls === null || (cls === 'user' && mode === 'users')) continue
    // The token's own `<` and `>`, and every `<` inside it: nothing in it can open a token afterwards.
    out += `${text.slice(at, token.start)}&lt;${content.replaceAll('<', '&lt;')}&gt;`
    at = token.end + 1
    count += 1
  }
  return count === 0 ? { text, count } : { text: out + text.slice(at), count }
}

/**
 * Escape the mention tokens `mode` does not admit. A token is looked for in
 * every reading, and again after an escape, since an escape can change what
 * another reading pairs: the text that is returned shows a mention token to
 * none of them.
 * @param {string} text
 * @param {'none' | 'users' | 'all'} mode
 * @returns {{ text: string, count: number }}
 */
export function escapeMentions(text, mode) {
  if (mode === 'all' || !text.includes('<')) return { text, count: 0 }
  let out = text
  let count = 0
  for (let round = 0; round < ESCAPE_ROUNDS; round += 1) {
    let found = 0
    for (const reading of READINGS) {
      const pass = escapePass(out, reading(out), mode)
      out = pass.text
      found += pass.count
    }
    if (found === 0) return { text: out, count }
    count += found
  }
  throw new InputError('the mention tokens of a text could not be escaped')
}

/**
 * The placeholders of a text: each runs from `${env:` to the next `}`, and
 * the search goes on behind it. Read in one pass over the text, however many
 * beginnings it holds that are never closed.
 * @param {string} text
 * @returns {{ start: number, end: number, name: string }[]} `end` is the index behind the `}`.
 */
function slotsOf(text) {
  /** @type {{ start: number, end: number, name: string }[]} */
  const out = []
  let from = 0
  for (;;) {
    const start = text.indexOf(PLACEHOLDER_OPEN, from)
    if (start === -1) return out
    const close = text.indexOf('}', start + PLACEHOLDER_OPEN.length)
    if (close === -1) return out
    out.push({ start, end: close + 1, name: text.slice(start + PLACEHOLDER_OPEN.length, close) })
    from = close + 1
  }
}

/**
 * @param {string} text
 * @returns {boolean}
 */
function hasPlaceholder(text) {
  const start = text.indexOf(PLACEHOLDER_OPEN)
  return start !== -1 && text.includes('}', start + PLACEHOLDER_OPEN.length)
}

/**
 * Does one of these stretches of a text begin inside a token of some
 * reading? The text is read as it stands and with code blanked out: a
 * stretch in a code span of its own counts too where that span stands inside
 * a token. What the reading stretch by stretch takes for a token, one of
 * these two does.
 * @param {string} text
 * @param {{ start: number, end: number }[]} stretches In the order of the text.
 * @returns {boolean}
 */
function inToken(text, stretches) {
  if (stretches.length === 0 || !text.includes('<')) return false
  for (const tokens of [tokensOf(text), tokensOf(maskCode(text))]) {
    let next = 0
    for (const stretch of stretches) {
      while (next < tokens.length && (tokens[next]?.end ?? 0) < stretch.start) next += 1
      const token = tokens[next]
      if (token === undefined) break
      if (token.start < stretch.start) return true
    }
  }
  return false
}

/**
 * Is a text as the rules promise it, whoever reads it? No reading finds a
 * mention token that `mode` does not admit, and none takes an inserted value
 * as part of a token. Every text that holds a value is held to this as it
 * leaves, whatever was done to it before.
 * @param {string} text
 * @param {'none' | 'users' | 'all'} mode
 * @param {{ start: number, end: number }[]} values Where the inserted values stand, in the order of the text.
 * @returns {boolean}
 */
function keepsPromises(text, mode, values) {
  if (escapeMentions(text, mode).count > 0) return false
  return !inToken(
    text,
    values.filter((value) => value.end > value.start),
  )
}

/**
 * Where a placeholder may not stand in its text.
 * @param {string} template
 * @param {{ start: number, end: number }[]} slots
 */
function checkPositions(template, slots) {
  if (inToken(template, slots)) throw new InputError(REFUSED_TOKEN)

  // The word a placeholder stands in: an address is looked for word by word.
  let next = 0
  for (const match of template.matchAll(/\S+/g)) {
    const to = match.index + match[0].length
    while (next < slots.length && (slots[next]?.start ?? 0) < match.index) next += 1
    if (next >= slots.length) break
    // The word without its placeholders.
    let word = ''
    let at = match.index
    while (next < slots.length && (slots[next]?.start ?? to) < to) {
      const slot = slots[next]
      if (slot === undefined) break
      word += template.slice(at, slot.start)
      at = Math.min(slot.end, to)
      next += 1
    }
    if (at === match.index) continue
    word += template.slice(at, to)
    if (/https?:\/\//i.test(word) || /[<>]/.test(word)) throw new InputError(REFUSED_WORD)
  }
}

/**
 * The placeholders of a template, each of a name that may be inserted.
 * @param {Context} ctx
 * @param {string} template
 * @returns {{ start: number, end: number, name: string }[]}
 */
function namedSlots(ctx, template) {
  const slots = slotsOf(template)
  for (const slot of slots) {
    if (!isEnvName(slot.name)) throw new InputError(REFUSED_SHAPE)
    if (!ctx.names.has(slot.name)) throw new InputError(REFUSED_NAME)
    if (!expandable(slot.name)) throw new InputError(REFUSED_OWN)
  }
  return slots
}

/**
 * The last steps of every string of the body that holds no placeholder.
 * @param {Context} ctx
 * @param {string} text
 * @returns {string}
 */
function finish(ctx, text) {
  const escaped = escapeMentions(text.toWellFormed(), ctx.mode)
  ctx.mentions += escaped.count
  ctx.fixed += escaped.text.length
  return escaped.text
}

/**
 * What is known of a listed variable. Its value is read once, however many
 * placeholders name it and however often the body is built: the work of a
 * placeholder is then that of the characters it inserts.
 * @param {Context} ctx
 * @param {string} name
 * @returns {Known}
 */
function knownValue(ctx, name) {
  let known = ctx.known.get(name)
  if (known === undefined) {
    const set = ctx.env[name]
    const raw = typeof set === 'string' ? set : ''
    const clean = cleanValue(raw)
    // Looked at whole, before anything is cut: a secret that a cut would part is a secret all the same.
    const secret = ctx.secrets.length > 0 && (holdsSecret(raw, ctx.secrets) || holdsSecret(clean, ctx.secrets))
    known = { head: headOf(clean), secret }
    ctx.known.set(name, known)
  }
  return known
}

/**
 * A text field: every `${env:NAME}` is replaced by its value, made safe. One
 * pass: what a value holds is never read again.
 *
 * The mention tokens are escaped in the template, before a value stands in
 * it, and the placeholders are looked at once as the template is written and
 * once more after that escape, which can change what a reader pairs. A value
 * holds nothing a token or a code span is made of, so the text with its
 * values reads as the template did; `keepsPromises` holds it to that.
 * @param {Context} ctx
 * @param {string} text
 * @param {number} [limit] The longest a value may be.
 * @returns {{ text: string, values: { start: number, end: number }[] }}
 */
function expand(ctx, text, limit = ctx.limit) {
  const written = text.toWellFormed()
  const asWritten = namedSlots(ctx, written)
  if (asWritten.length === 0) return { text: finish(ctx, written), values: [] }
  checkPositions(written, asWritten)

  const escaped = escapeMentions(written, ctx.mode)
  const template = escaped.text
  const slots = namedSlots(ctx, template)
  checkPositions(template, slots)

  /** @type {{ start: number, end: number }[]} */
  const values = []
  let out = ''
  let at = 0
  for (const slot of slots) {
    const known = knownValue(ctx, slot.name)
    if (known.secret) throw new InputError(REFUSED_SECRET)
    let value = escapeHead(known.head, limit)
    // Two backticks with nothing between are no code span, and they un-pair the backticks after them.
    if (value === '' && (template[slot.start - 1] === '`' || template[slot.end] === '`')) value = ' '
    out += template.slice(at, slot.start)
    values.push({ start: out.length, end: out.length + value.length })
    out += value
    at = slot.end
  }
  out += template.slice(at)
  if (!keepsPromises(out, ctx.mode, values)) throw new InputError(REFUSED_TOKEN)
  ctx.mentions += escaped.count
  return { text: out, values }
}

/**
 * A text field: placeholders are expanded.
 * @param {Context} ctx
 * @param {string} text
 * @returns {string}
 */
function templateText(ctx, text) {
  return expand(ctx, text).text
}

/**
 * A button's label: placeholders are expanded, and their values shortened
 * until the whole label fits. A label that is too long without any value
 * goes out as it is written: no value made it so, and nothing of the
 * template is cut.
 * @param {Context} ctx
 * @param {string} text
 * @returns {string}
 */
function labelText(ctx, text) {
  if (!hasPlaceholder(text)) return finish(ctx, text)
  /** @param {number} limit How long the label would be, counted on a context of its own. */
  const sizeAt = (limit) => countPoints(expand({ ...ctx }, text, limit).text)
  let limit = ctx.limit
  if (sizeAt(limit) > BUTTON_LABEL_MAX && sizeAt(0) <= BUTTON_LABEL_MAX) {
    let low = 0
    let high = limit
    while (low < high) {
      const middle = Math.ceil((low + high) / 2)
      if (sizeAt(middle) <= BUTTON_LABEL_MAX) low = middle
      else high = middle - 1
    }
    limit = low
    ctx.labelCut = true
  }
  return expand(ctx, text, limit).text
}

/**
 * A key of the payload, as it is written out: a string of the body like any
 * other, in which no value is inserted.
 * @param {Context} ctx
 * @param {string} key
 * @returns {string}
 */
function cleanKey(ctx, key) {
  if (hasPlaceholder(key)) throw new InputError(REFUSED_FIELD)
  return finish(ctx, key)
}

/**
 * Copy an object, giving each value to `each`. Every object of a payload is
 * copied here, so what is held here holds wherever the object stands.
 * @param {Context} ctx
 * @param {Record<string, unknown>} object
 * @param {(key: string, value: unknown) => unknown} each
 * @returns {Record<string, unknown>}
 */
function mapObject(ctx, object, each) {
  /** @type {[string, unknown][]} */
  const entries = []
  for (const [key, value] of Object.entries(object)) entries.push([cleanKey(ctx, key), each(key, value)])
  const out = Object.fromEntries(entries)
  // Two keys that are one as they are sent (a mention token escaped, half of a surrogate pair replaced): neither value is dropped without a word.
  if (Object.keys(out).length !== entries.length) {
    throw new InputError('two keys of `payload` would be sent as one key: a key is sent with its mention tokens escaped and with half of a surrogate pair replaced')
  }
  // Each run of rich text is escaped by itself: a token that the runs show when they are read together is one parted over them.
  // Once the text that no value made is longer than a body may be, the payload is refused for its size in any case: the runs are not read again.
  if (isRich(object['type']) && ctx.mode !== 'all' && ctx.fixed <= BODY_MAX_BYTES && richTexts(out).some((text) => escapeMentions(text, ctx.mode).count > 0)) {
    throw new InputError('a mention token is parted over the runs of a `rich_text` block: it is written in one run, where it is escaped, or not at all')
  }
  return out
}

/**
 * Anything that is not a text field: copied as it is, at any depth. A
 * placeholder is refused; mention tokens are escaped all the same.
 * @param {Context} ctx
 * @param {unknown} value
 * @param {number} depth
 * @returns {unknown}
 */
function literal(ctx, value, depth) {
  if (typeof value === 'string') {
    if (hasPlaceholder(value)) throw new InputError(REFUSED_FIELD)
    return finish(ctx, value)
  }
  if (value === null || typeof value !== 'object') return value
  if (depth >= DEPTH_MAX) throw new InputError('`payload` is nested too deep')
  if (Array.isArray(value)) return value.map((item) => literal(ctx, item, depth + 1))
  return mapObject(ctx, /** @type {Record<string, unknown>} */ (value), (_key, item) => literal(ctx, item, depth + 1))
}

/**
 * A field that holds text when it is a string.
 * @param {Context} ctx
 * @param {unknown} value
 * @param {number} depth
 * @returns {unknown}
 */
function textField(ctx, value, depth) {
  return typeof value === 'string' ? templateText(ctx, value) : literal(ctx, value, depth)
}

/**
 * A text object (`{ "type": "mrkdwn", "text": "..." }`) or a bare string.
 * @param {Context} ctx
 * @param {unknown} value
 * @param {number} depth
 * @param {'text' | 'label'} [kind]
 * @returns {unknown}
 */
function textObject(ctx, value, depth, kind = 'text') {
  /** @param {string} text */
  const read = (text) => (kind === 'label' ? labelText(ctx, text) : templateText(ctx, text))
  if (typeof value === 'string') return read(value)
  if (!isObject(value)) return literal(ctx, value, depth)
  return mapObject(ctx, value, (key, item) => (key === 'text' && typeof item === 'string' ? read(item) : literal(ctx, item, depth + 1)))
}

/**
 * @param {Context} ctx
 * @param {unknown} value
 * @returns {unknown}
 */
function attachment(ctx, value) {
  if (!isObject(value)) return literal(ctx, value, 2)
  return mapObject(ctx, value, (key, item) => {
    if (ATTACHMENT_TEXT.has(key)) return textField(ctx, item, 3)
    if (key === 'fields' && Array.isArray(item)) {
      return item.map((field) =>
        isObject(field)
          ? mapObject(ctx, field, (name, part) => (name === 'title' || name === 'value' ? textField(ctx, part, 5) : literal(ctx, part, 5)))
          : literal(ctx, field, 4),
      )
    }
    return literal(ctx, item, 3)
  })
}

/**
 * Is this the `type` of a `rich_text` block, or of a part of one? Their runs
 * are read together wherever they stand: in a block of an attachment as at
 * the top of a payload.
 * @param {unknown} type
 * @returns {boolean}
 */
function isRich(type) {
  return typeof type === 'string' && type.startsWith('rich_text')
}

/**
 * The texts the runs of a `rich_text` block are read as. The runs that stand
 * together under one `elements` make a line, at any depth. A reader takes a
 * line by itself, or all of them as one text: one to a line, or with nothing
 * between them.
 * @param {Record<string, unknown>} value
 * @returns {string[]}
 */
function richTexts(value) {
  /** @type {string[]} */
  const lines = []
  /** @param {unknown} node */
  const walk = (node) => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item)
    } else if (isObject(node)) {
      const runs = node['elements']
      if (Array.isArray(runs)) {
        lines.push(runs.map((run) => (isObject(run) && typeof run['text'] === 'string' ? run['text'] : '')).join(''))
      }
      for (const item of Object.values(node)) walk(item)
    }
  }
  walk(value)
  return [...lines, lines.join('\n'), lines.join('')]
}

/**
 * @param {Context} ctx
 * @param {unknown} value
 * @returns {unknown}
 */
function block(ctx, value) {
  if (!isObject(value)) return literal(ctx, value, 2)
  const type = value['type']
  // No field of rich text takes a value: it is copied, and its runs are read together there.
  if (isRich(type)) return literal(ctx, value, 2)
  return mapObject(ctx, value, (key, item) => {
    if (type === 'section') {
      if (key === 'text') return textObject(ctx, item, 3)
      if (key === 'fields' && Array.isArray(item)) return item.map((field) => textObject(ctx, field, 4))
    } else if (type === 'header') {
      if (key === 'text') return textObject(ctx, item, 3)
    } else if (type === 'context') {
      if (key === 'elements' && Array.isArray(item)) {
        return item.map((element) =>
          isObject(element) && (element['type'] === 'mrkdwn' || element['type'] === 'plain_text')
            ? textObject(ctx, element, 4)
            : literal(ctx, element, 4),
        )
      }
    } else if (type === 'image') {
      if (key === 'title') return textObject(ctx, item, 3)
      if (key === 'alt_text') return textField(ctx, item, 3)
    } else if (type === 'actions') {
      if (key === 'elements' && Array.isArray(item)) {
        return item.map((element) =>
          isObject(element) && element['type'] === 'button'
            ? mapObject(ctx, element, (name, part) => (name === 'text' ? textObject(ctx, part, 5, 'label') : literal(ctx, part, 5)))
            : literal(ctx, element, 4),
        )
      }
    }
    return literal(ctx, item, 3)
  })
}

/**
 * Read the `payload` input into an object.
 * @param {string} json
 * @returns {Record<string, unknown>}
 */
function parsePayload(json) {
  if (json.length > PAYLOAD_INPUT_MAX) throw new InputError('`payload` is far over the size the door takes')
  /** @type {unknown} */
  let parsed
  try {
    parsed = JSON.parse(json)
  } catch {
    // The parser's own words quote the input: they are not printed.
    throw new InputError(
      '`payload` is not valid JSON. If a value is written into one of its strings with `${{ }}`, a `"` or a line break in that value breaks it: write the value as `${{ toJSON(...) }}` with no quotes around it, or hand it over as `${env:NAME}`',
    )
  }
  if (!isObject(parsed)) throw new InputError('`payload` must be a JSON object')
  return parsed
}

/**
 * Reduce a payload to the keys that carry content, with every text field
 * expanded.
 * @param {Context} ctx
 * @param {Record<string, unknown>} source
 * @returns {Record<string, unknown>}
 */
function content(ctx, source) {
  /** @type {Record<string, unknown>} */
  const out = {}
  // A key that is `null` carries nothing: it is read as absent, as the door reads it.
  for (const key of ['text', 'username', 'icon_url', 'icon_emoji']) {
    if (!Object.hasOwn(source, key) || source[key] === null) continue
    const value = source[key]
    if (typeof value !== 'string') throw new InputError(`\`payload\`: \`${key}\` must be a string`)
    out[key] = key === 'text' ? templateText(ctx, value) : literal(ctx, value, 1)
  }
  for (const key of ['attachments', 'blocks']) {
    if (!Object.hasOwn(source, key) || source[key] === null) continue
    const value = source[key]
    if (!Array.isArray(value)) throw new InputError(`\`payload\`: \`${key}\` must be a list`)
    out[key] = value.map((item) => (key === 'attachments' ? attachment(ctx, item) : block(ctx, item)))
  }
  return out
}

/**
 * Write a payload out. Every `&` leaves as its JSON escape, so the body
 * holds none.
 * @param {Record<string, unknown>} payload
 * @returns {Buffer}
 */
export function serialise(payload) {
  const escape = '\\' + 'u0026'
  return Buffer.from(JSON.stringify(payload).replaceAll('&', escape), 'utf8')
}

/**
 * Does a string of the payload, a key or a value, hold one of these secrets?
 * @param {unknown} value
 * @param {string[]} secrets
 * @returns {boolean}
 */
function holdsSecret(value, secrets) {
  if (typeof value === 'string') {
    if (secrets.some((secret) => value.includes(secret))) return true
    // Written with entities, a secret is shown whole all the same: the text is looked at as a reader shows it too.
    if (!value.includes('&')) return false
    const shown = value.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&amp;', '&')
    return secrets.some((secret) => shown.includes(secret))
  }
  if (value === null || typeof value !== 'object') return false
  if (Array.isArray(value)) return value.some((item) => holdsSecret(item, secrets))
  return Object.entries(value).some(([key, item]) => holdsSecret(key, secrets) || holdsSecret(item, secrets))
}

/**
 * The code spans of a text, as a reader finds them that takes the code
 * fences out first.
 * @param {string} text
 * @returns {{ start: number, end: number }[]} `start` is the index of the opening backtick, `end` of the closing one.
 */
function spansOf(text) {
  /** @type {{ start: number, end: number }[]} */
  const out = []
  const parts = text.split('```')
  let offset = 0
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] ?? ''
    if (i % 2 === 0) {
      for (const span of part.matchAll(/`[^`\n]+`/g)) out.push({ start: span.index + offset, end: span.index + offset + span[0].length - 1 })
    }
    offset += part.length + 3
  }
  return out
}

/**
 * The stretches of a text that some reading takes for a token, joined where
 * they overlap, in the order of the text.
 * @param {string} text
 * @returns {{ start: number, end: number }[]}
 */
function tokenStretches(text) {
  const all = READINGS.flatMap((reading) => reading(text)).sort((a, b) => a.start - b.start)
  /** @type {{ start: number, end: number }[]} */
  const out = []
  for (const token of all) {
    const last = out[out.length - 1]
    if (last !== undefined && token.start <= last.end) last.end = Math.max(last.end, token.end)
    else out.push({ start: token.start, end: token.end })
  }
  return out
}

/**
 * Shorten a text until `fits` takes it. The cut falls between two
 * characters, outside an entity and outside what any reading takes for a
 * token. A code span the cut falls in is closed again, so that what is left
 * of it stays code.
 * @param {string} text
 * @param {(kept: string) => boolean} fits
 * @returns {string | null} What was kept, or null when not even nothing fits.
 */
function clip(text, fits) {
  if (!fits('')) return null
  const tokens = tokenStretches(text)
  const spans = spansOf(text)
  /** @type {number[]} Where each code fence stands: the index of the first of its three backticks. */
  const fences = []
  for (let at = text.indexOf('```'); at !== -1; at = text.indexOf('```', at + 3)) fences.push(at)
  /** @type {number[]} The index at which each code point starts, and the end. */
  const starts = []
  let index = 0
  for (const point of text) {
    if (starts.length > BODY_MAX_BYTES) break
    starts.push(index)
    index += point.length
  }
  starts.push(index)

  /** @param {number} points */
  const keptAt = (points) => {
    let at = starts[points] ?? 0
    for (;;) {
      for (const token of tokens) {
        if (token.start >= at) break
        if (at <= token.end) {
          at = token.start
          break
        }
      }
      for (const entity of ENTITIES) {
        for (let back = 1; back < entity.length; back += 1) {
          if (at - back >= 0 && text.startsWith(entity, at - back)) {
            at -= back
            break
          }
        }
      }
      // A cut between the three backticks of a fence moves in front of them.
      const parted = fences.find((start) => start < at && at < start + 3)
      if (parted !== undefined) {
        at = parted
        continue
      }
      const kept = text.slice(0, at).trimEnd()
      // The span whose closing backtick the cut takes away, if any.
      const open = spans.find((span) => span.start < kept.length && kept.length <= span.end)
      if (open !== undefined) {
        if (kept.length > open.start + 1) return `${kept}\``
        // Nothing of the span's code is left: the cut moves in front of it, and is looked at again there.
        at = open.start
        continue
      }
      // The fenced block the cut falls in, if any: it is closed again, so
      // that what follows the cut is not drawn as code.
      const whole = fences.filter((start) => start + 3 <= kept.length)
      if (whole.length % 2 === 0) return kept
      const opening = whole[whole.length - 1] ?? 0
      if (kept.slice(opening + 3).trim() !== '') return `${kept}\n\`\`\``
      // Nothing of the block's code is left: the cut moves in front of its fence.
      at = opening
    }
  }

  let low = 0
  let high = starts.length - 1
  while (low < high) {
    const middle = Math.ceil((low + high) / 2)
    if (fits(keptAt(middle))) low = middle
    else high = middle - 1
  }
  return keptAt(low)
}

/**
 * Build the body of the post.
 * @param {BodyInput} input
 * @param {Record<string, string | undefined>} env
 * @param {string[]} secrets The action's own secrets: a body that holds one is refused. One of fewer than 8 characters is not
 *   looked for: ordinary words would hold it.
 * @returns {{ bytes: Buffer, warnings: Warning[] }}
 */
export function buildBody(input, env, secrets) {
  /** @type {Warning[]} */
  const warnings = []
  const names = new Set(input.escapeEnv)
  const source = input.content.kind === 'payload' ? parsePayload(input.content.json) : null

  if (source !== null) {
    if (Object.hasOwn(source, 'reference')) {
      throw new InputError('`payload` carries `reference`, which the action does not send: without it a repeated item would be posted twice')
    }
    const known = new Set(['text', 'attachments', 'blocks', 'username', 'icon_url', 'icon_emoji', 'channel', 'thread_ts'])
    const dropped = Object.keys(source).filter((key) => !known.has(key)).length
    if (Object.hasOwn(source, 'channel')) warnings.push({ code: 'payload_channel_dropped' })
    if (Object.hasOwn(source, 'thread_ts')) warnings.push({ code: 'payload_thread_dropped' })
    if (dropped > 0) warnings.push({ code: 'keys_dropped', count: dropped })
  }

  /** @type {Record<string, string>} Where the post goes comes from the inputs alone. */
  const routing = {}
  if (input.channel !== null) routing['channel'] = input.channel
  if (input.thread !== null) routing['thread_ts'] = input.thread
  for (const [key, value] of Object.entries(routing)) {
    const name = key === 'channel' ? 'channel' : 'thread'
    if (!value.isWellFormed()) {
      throw new InputError(`\`${name}\` holds half of a surrogate pair, which names no conversation and no message`)
    }
    // Whatever `allow-mentions` says: a token names no conversation, and escaped it would name another one.
    if (escapeMentions(value, 'none').count > 0) {
      throw new InputError(`\`${name}\` holds a mention token, which names no conversation and no message`)
    }
  }

  const hidden = secrets.filter((secret) => secret.length >= 8)
  /** @param {unknown} payload */
  const refuseSecret = (payload) => {
    if (hidden.length > 0 && holdsSecret(payload, hidden)) throw new InputError(REFUSED_SECRET)
  }

  /** @type {Map<string, Known>} What was read of each variable: once, for every pass below. */
  const read = new Map()
  /** @param {number} limit */
  const pass = (limit) => {
    /** @type {Context} */
    const ctx = { env, names, secrets: hidden, known: read, limit, mode: input.allowMentions, mentions: 0, labelCut: false, fixed: 0 }
    if (source !== null) return { ctx, payload: { ...content(ctx, source), ...routing }, values: [] }
    const text = expand(ctx, input.content.kind === 'message' ? input.content.text : '')
    return { ctx, payload: { text: text.text, ...routing }, values: text.values }
  }

  let built = pass(VALUE_MAX)
  // Looked at before anything is cut: a secret that a cut would part is a secret all the same.
  refuseSecret(built.payload)
  let bytes = serialise(built.payload)
  if (bytes.length > BODY_MAX_BYTES) {
    if (source === null) {
      const text = String(built.payload['text'] ?? '')
      const values = built.values
      // A cut can take a backtick away, and with it change what a reader pairs: a cut text is held to the same promises.
      const kept = clip(
        text,
        (candidate) =>
          keepsPromises(candidate + CLIP_NOTE, input.allowMentions, values) &&
          serialise({ text: candidate + CLIP_NOTE, ...routing }).length <= BODY_MAX_BYTES,
      )
      if (kept === null) throw new InputError('the body is over the size the door takes')
      built = { ctx: built.ctx, payload: { text: kept + CLIP_NOTE, ...routing }, values: [] }
      warnings.push({ code: 'message_clipped' })
    } else {
      // The inserted values are cut further, the longest first, until the body fits.
      if (serialise(pass(0).payload).length > BODY_MAX_BYTES) {
        throw new InputError(`\`payload\` is over ${BODY_MAX_BYTES} bytes without the values it inserts`)
      }
      let low = 0
      let high = VALUE_MAX - 1
      while (low < high) {
        const middle = Math.ceil((low + high) / 2)
        if (serialise(pass(middle).payload).length <= BODY_MAX_BYTES) low = middle
        else high = middle - 1
      }
      built = pass(low)
      warnings.push({ code: 'values_clipped' })
    }
    bytes = serialise(built.payload)
    if (bytes.length > BODY_MAX_BYTES) throw new InputError('the body is over the size the door takes')
  }

  if (built.ctx.labelCut) warnings.push({ code: 'label_clipped' })
  if (built.ctx.mentions > 0) warnings.push({ code: 'mentions_escaped', count: built.ctx.mentions })

  refuseSecret(built.payload)
  return { bytes, warnings }
}
