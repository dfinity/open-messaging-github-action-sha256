// The runner's protocol: inputs, masks, annotations and the outputs file.
//
// One logger writes to stdout and redacts every registered secret itself, so
// a secret stays out of the log even where the runner's own masking does not
// reach. Of Open Messaging this file knows the title of its annotations and
// nothing else.
//
// The formats are those of actions/toolkit's core package, under the MIT
// licence: Copyright 2019 GitHub. The tests hold them to vectors generated
// from it. One thing is this file's own: a mask of several lines is given
// to the runner line by line (`mask`).

import { appendFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { EOL } from 'node:os'

/** A shorter value is never masked: it would blank out half the log. */
export const MIN_SECRET_LENGTH = 8

const TITLE = 'Open Messaging'

/**
 * Append a text to a file of the runner's. This is the one place where the
 * action writes to a file.
 * @param {string} path
 * @param {string} text
 */
export function appendText(path, text) {
  appendFileSync(path, text, { encoding: 'utf8' })
}

/**
 * Escape the data of a workflow command.
 * @param {string} s
 * @returns {string}
 */
export function escapeData(s) {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')
}

/**
 * Escape a property of a workflow command.
 * @param {string} s
 * @returns {string}
 */
export function escapeProperty(s) {
  return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C')
}

/**
 * The environment variable the runner puts an input in.
 * @param {string} name
 * @returns {string}
 */
export function inputVariable(name) {
  return `INPUT_${name.replace(/ /g, '_').toUpperCase()}`
}

/**
 * One entry of the outputs file.
 * @param {string} key
 * @param {string} value
 * @param {string} delimiter
 * @returns {string}
 */
export function keyValueMessage(key, value, delimiter) {
  return `${key}<<${delimiter}${EOL}${value}${EOL}${delimiter}`
}

/**
 * A line that the runner may read as a `::` command. The runner trims the
 * line's start by its own notion of white space, which is wider than
 * JavaScript's (U+0085 is one). So every blank, control and format
 * character counts here: taking one `::` apart too often costs nothing.
 */
const LINE_START = /^[\s\p{Cc}\p{Cf}\p{Z}]*::/u

/**
 * Take what the runner would read as a command out of a line.
 * The runner reads `::name::` at a line's start, after any blanks, and
 * `##[name]` anywhere in a line.
 * @param {string} line
 * @returns {string}
 */
export function neutralise(line) {
  let out = line.replace(/[\r\n]+/g, ' ').replace(/##\[/g, '# #[')
  if (LINE_START.test(out)) out = out.replace('::', ': :')
  return out
}

/**
 * @typedef {object} CoreDeps
 * @property {Record<string, string | undefined>} env
 * @property {(text: string) => void} write Writes to stdout.
 * @property {(path: string, text: string) => void} [appendFile]
 * @property {() => void} [onOutput] Called each time an output is in the runner's file.
 * @property {() => string} [uuid]
 */

/**
 * @typedef {object} Core
 * @property {(name: string) => string} input An input's value, trimmed; empty when it is not set.
 * @property {(value: string) => void} mask Register a secret with the runner and with this logger. The runner masks every line of a mask, however short: a value of several lines is given to it line by line, and a line shorter than MIN_SECRET_LENGTH not at all.
 * @property {(value: string) => void} hide Register a secret with this logger only.
 * @property {(text: string) => string} redact
 * @property {(text: string) => void} info
 * @property {(text: string) => void} debug
 * @property {(text: string) => void} notice
 * @property {(text: string) => void} warning
 * @property {(text: string) => void} error
 * @property {(name: string, value: string) => boolean} output
 */

/**
 * @param {CoreDeps} deps
 * @returns {Core}
 */
export function createCore(deps) {
  const { env, write } = deps
  const appendFile = deps.appendFile ?? appendText
  const uuid = deps.uuid ?? randomUUID

  /** @type {string[]} */
  const secrets = []

  /** @param {string} value */
  function remember(value) {
    if (value.length < MIN_SECRET_LENGTH || secrets.includes(value)) return
    secrets.push(value)
  }

  /**
   * The whole value, and each of its lines as written and without the blanks
   * at its ends, as the runner does for a mask of several lines. A line
   * shorter than MIN_SECRET_LENGTH is left alone here.
   * @param {string} value
   */
  function hide(value) {
    if (typeof value !== 'string') return
    remember(value)
    for (const line of value.split(/[\r\n]+/)) {
      remember(line)
      remember(line.trim())
    }
  }

  /**
   * Every stretch of the text that a secret covers is written as one mark:
   * where two secrets overlap or touch, nothing of either is left.
   * @param {string} text
   */
  function redact(text) {
    /** @type {Array<{ start: number, end: number }>} */
    const found = []
    for (const secret of secrets) {
      for (let at = text.indexOf(secret); at !== -1; at = text.indexOf(secret, at + 1)) {
        found.push({ start: at, end: at + secret.length })
      }
    }
    if (found.length === 0) return text
    found.sort((a, b) => a.start - b.start)
    let out = ''
    let from = 0
    let open = -1
    let close = -1
    for (const { start, end } of found) {
      if (start > close) {
        if (open !== -1) {
          out += `${text.slice(from, open)}***`
          from = close
        }
        open = start
        close = end
      } else if (end > close) {
        close = end
      }
    }
    return `${out}${text.slice(from, open)}***${text.slice(close)}`
  }

  /**
   * What may be written of a text: no secret and no command. The secrets are
   * taken out before the line breaks are (a secret of several lines goes
   * whole) and once more after, since a blank in a line break's place can
   * put a secret together.
   * @param {string} text
   */
  function safe(text) {
    return redact(neutralise(redact(text)))
  }

  /**
   * One command line. A line break in the data is written as a blank, not as
   * the toolkit's `%0A`: an annotation stays one line.
   * @param {string} name
   * @param {string} data
   * @param {boolean} titled
   */
  function command(name, data, titled) {
    const properties = titled ? ` title=${escapeProperty(safe(TITLE))}` : ''
    write(`::${name}${properties}::${escapeData(safe(data))}${EOL}`)
  }

  return {
    input(name) {
      return (env[inputVariable(name)] ?? '').trim()
    },

    mask(value) {
      if (typeof value !== 'string' || value.length < MIN_SECRET_LENGTH) return
      // The lines that carry a secret: the runner reads them and prints nothing. No mask holds a line break.
      for (const line of value.split(/[\r\n]+/)) {
        // Trimmed as the runner trims a line of a mask, which also takes U+0085 (NEL) off its ends.
        const text = line.replace(/^[\s\u0085]+|[\s\u0085]+$/g, '')
        if (text.length >= MIN_SECRET_LENGTH) write(`::add-mask::${escapeData(text)}${EOL}`)
      }
      hide(value)
    },

    hide,
    redact,

    info(text) {
      write(`${safe(text)}${EOL}`)
    },

    debug(text) {
      command('debug', text, false)
    },

    notice(text) {
      command('notice', text, true)
    },

    warning(text) {
      command('warning', text, true)
    },

    error(text) {
      command('error', text, true)
    },

    output(name, value) {
      const path = env['GITHUB_OUTPUT']
      if (!path) return false
      const delimiter = `ghadelimiter_${uuid()}`
      const text = redact(value)
      if (name.includes(delimiter) || text.includes(delimiter)) return false
      appendFile(path, `${keyValueMessage(name, text, delimiter)}${EOL}`)
      deps.onOutput?.()
      return true
    },
  }
}
