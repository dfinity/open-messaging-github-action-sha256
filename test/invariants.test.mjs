// The invariants of the repository itself: what package.json may hold, what
// the source may import and touch, that action.yml and the source say the
// same, how the files are written, and the rules the workflow files keep.
//
// Every check reads files of this repository as text, or calls the source
// with everything handed in. Nothing is installed, started or sent.

import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { isBuiltin } from 'node:module'
import path from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

// The modules of the source that some checks call. Each is loaded when a
// check asks for it, so a module that cannot be loaded fails those checks
// and leaves the others to say why.
const answersModule = () => import('../src/answers.mjs')
const loggerModule = () => import('../src/core.mjs')
const inputsModule = () => import('../src/inputs.mjs')
const stepModule = () => import('../src/run.mjs')

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SRC = path.join(ROOT, 'src')
const TEST = path.join(ROOT, 'test')

/** The inputs of the action, each with the default action.yml gives it; null where it gives none. */
const INPUTS = {
  webhook: null,
  sender: null,
  channel: null,
  message: null,
  payload: null,
  thread: null,
  'escape-env': null,
  'allow-mentions': 'none',
  'fail-on-error': 'true',
  retries: '3',
  timeout: '60',
}

/** The outputs of the action. */
const OUTPUTS = ['ok', 'status', 'attempts', 'result', 'message-id']

/** The result codes of the action's own, beside the door's words and the platform form. */
const OWN_CODES = ['refused', 'unexpected', 'redirect', 'tls_error', 'network_error', 'timeout', 'no_token', 'bad_token', 'invalid_input']
const PLATFORM_FORM = 'platform_<status>'

/** The one address the source may hold: the issuer of a run's identity token. */
const ISSUER = 'https://token.actions.githubusercontent.com'

/** The name of the action's repository: the name in package.json. */
const NAME = String(JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).name ?? '')

/** The owners, in lower case, that the README's `uses:` lines give this action: one, while the README names one home. */
const OWNERS = [
  ...new Set(
    [...readFileSync(path.join(ROOT, 'README.md'), 'utf8').matchAll(/^ *-? *uses: ([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)@/gm)]
      .filter((match) => match[2] === NAME)
      .map((match) => (match[1] ?? '').toLowerCase()),
  ),
]

/** A made-up webhook address of the right shape, and the least a step must be given. */
const ADDRESS = `https://chat.example.test/api/hooks/WH-0007/${'ab'.repeat(32)}`
const ASKED = { webhook: ADDRESS, message: 'hello' }

/** Where a step is told to write its outputs, and the other files a runner names to a step. */
const OUTPUTS_FILE = 'the-outputs-file'
const OTHER_RUNNER_FILES = {
  GITHUB_ENV: 'the-env-file',
  GITHUB_PATH: 'the-path-file',
  GITHUB_STATE: 'the-state-file',
  GITHUB_STEP_SUMMARY: 'the-summary-file',
  GITHUB_EVENT_PATH: 'the-event-file',
}

/** A file the desktop leaves in a folder is not one of the repository's. */
const LEFT_BY_THE_DESKTOP = new Set(['.DS_Store'])

/**
 * @template T
 * @param {Iterable<T>} list
 * @returns {T[]}
 */
const sorted = (list) => [...list].sort()

/**
 * The variable the runner puts an input in.
 * @param {string} name
 * @returns {string}
 */
const variableOf = (name) => `INPUT_${name.replace(/ /g, '_').toUpperCase()}`

/**
 * A file as a finding names it: from the repository's root, with `/`.
 * @param {string} file
 * @returns {string}
 */
const named = (file) => path.relative(ROOT, file).split(path.sep).join('/')

/**
 * What a text holds between two backticks.
 * @param {string} text
 * @returns {string[]}
 */
const quoted = (text) => [...text.matchAll(/`([^`]+)`/g)].map((match) => match[1] ?? '')

// ---- Reading the repository ----

/**
 * @param {unknown} error
 * @returns {boolean} A file or a folder was not there, or is not there any more.
 */
function gone(error) {
  return error !== null && typeof error === 'object' && 'code' in error && error.code === 'ENOENT'
}

/**
 * Every file under a folder, at any depth, as the disk holds them at the
 * moment of the call.
 * @param {string} folder
 * @returns {string[]} Absolute paths, in the order of their names.
 */
function filesUnder(folder) {
  let entries
  try {
    entries = readdirSync(folder, { withFileTypes: true })
  } catch (error) {
    if (gone(error)) return []
    throw error
  }
  /** @type {string[]} */
  const out = []
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    const full = path.join(folder, entry.name)
    if (entry.isDirectory()) out.push(...filesUnder(full))
    else if (entry.isFile() && !LEFT_BY_THE_DESKTOP.has(entry.name)) out.push(full)
  }
  return out
}

/**
 * @param {string} file
 * @returns {Buffer | null} Null when the file is not there any more.
 */
function bytesOf(file) {
  try {
    return readFileSync(file)
  } catch (error) {
    if (gone(error)) return null
    throw error
  }
}

/**
 * @typedef {object} Source
 * @property {string} file Its absolute path.
 * @property {string} name From the repository's root, with `/`.
 * @property {string} text With `\n` for every line break.
 */

/** @type {Source[] | null} */
let sources = null

/**
 * The files of src/.
 * @returns {Source[]}
 */
function sourceFiles() {
  sources ??= filesUnder(SRC).map((file) => ({ file, name: named(file), text: readFileSync(file, 'utf8').replaceAll('\r\n', '\n') }))
  return sources
}

/** @type {Map<string, Token[]>} */
const lexed = new Map()

/**
 * The tokens of a file of src/.
 * @param {Source} source
 * @returns {Token[]}
 */
function tokensIn(source) {
  let tokens = lexed.get(source.name)
  if (tokens === undefined) {
    try {
      tokens = tokensOf(source.text)
    } catch (error) {
      throw new Error(`${source.name}, ${error instanceof Error ? error.message : 'which cannot be read'}`)
    }
    lexed.set(source.name, tokens)
  }
  return tokens
}

// ---- Reading JavaScript ----

/**
 * @typedef {object} Token
 * @property {'word' | 'number' | 'punct' | 'string' | 'template' | 'regex'} type
 * @property {string} value Of a string or a template: what stands between its quotes, as it is written.
 * @property {number} line
 */

/** After one of these words a `/` opens a regular expression, as it does after most punctuation. */
const BEFORE_A_REGEX = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await'])
const WORD = /[A-Za-z_$][A-Za-z0-9_$]*/y
const NUMBER = /[0-9][A-Za-z0-9_.]*/y

/**
 * The tokens of a JavaScript source. Comments are left out, so a word of a
 * comment is no word of the code, and what a string, a template or a regular
 * expression holds is kept apart from the code around it. In a template,
 * what stands in `${ }` is read as code.
 *
 * This is no parser. Where it cannot tell what it reads it throws, and the
 * check that asked fails.
 * @param {string} source
 * @returns {Token[]}
 */
function tokensOf(source) {
  /** @type {Token[]} */
  const tokens = []
  let at = 0
  let line = 1
  if (source.startsWith('#!')) {
    const end = source.indexOf('\n')
    at = end === -1 ? source.length : end
  }

  /**
   * @param {string} why
   * @returns {never}
   */
  const fail = (why) => {
    throw new Error(`line ${line}: ${why}`)
  }

  /**
   * @param {Token['type']} type
   * @param {string} value
   * @param {number} [on]
   */
  const push = (type, value, on = line) => {
    tokens.push({ type, value, line: on })
  }

  /** Does a `/` here open a regular expression, and not divide? */
  const regexMayStart = () => {
    const last = tokens[tokens.length - 1]
    if (last === undefined) return true
    if (last.type === 'punct') return !')]}'.includes(last.value)
    return last.type === 'word' && BEFORE_A_REGEX.has(last.value)
  }

  /** A quoted string; `at` is on its opening quote. */
  const string = () => {
    const quote = source[at]
    const start = line
    let end = at + 1
    for (;;) {
      const c = source[end]
      if (c === undefined || c === '\n') fail('a string that does not end on its line')
      if (c === quote) break
      if (c === '\\') {
        if (source[end + 1] === '\n') line += 1
        end += 2
      } else {
        end += 1
      }
    }
    push('string', source.slice(at + 1, end), start)
    at = end + 1
  }

  /** A regular expression; `at` is on its opening `/`. */
  const regex = () => {
    let end = at + 1
    let inClass = false
    for (;;) {
      const c = source[end]
      if (c === undefined || c === '\n') fail('a regular expression that does not end on its line')
      if (c === '\\') {
        end += 2
        continue
      }
      if (c === '[') inClass = true
      else if (c === ']') inClass = false
      else if (c === '/' && !inClass) break
      end += 1
    }
    let last = end + 1
    while (/[A-Za-z]/.test(source[last] ?? '')) last += 1
    try {
      new RegExp(source.slice(at + 1, end), source.slice(end + 1, last))
    } catch {
      fail('what stands where a regular expression may stand is none')
    }
    push('regex', source.slice(at, last))
    at = last
  }

  /** A template; `at` is on its opening backtick. Each stretch of its text is one token. */
  const template = () => {
    let start = line
    let from = at + 1
    let end = from
    for (;;) {
      const c = source[end]
      if (c === undefined) fail('a template that does not end')
      if (c === '`') break
      if (c === '\\') {
        if (source[end + 1] === '\n') line += 1
        end += 2
        continue
      }
      if (c === '$' && source[end + 1] === '{') {
        push('template', source.slice(from, end), start)
        push('punct', '${')
        at = end + 2
        code(true)
        from = at
        end = at
        start = line
        continue
      }
      if (c === '\n') line += 1
      end += 1
    }
    push('template', source.slice(from, end), start)
    at = end + 1
  }

  /**
   * Code, to the end of the source or, inside a template, to the `}` that
   * closes its `${`.
   * @param {boolean} inTemplate
   */
  const code = (inTemplate) => {
    let depth = 0
    for (;;) {
      const c = source[at]
      if (c === undefined) {
        if (inTemplate) fail('a `${` that is not closed')
        return
      }
      const next = source[at + 1]
      if (c === '\n') {
        line += 1
        at += 1
      } else if (c === ' ' || c === '\t' || c === '\r') {
        at += 1
      } else if (c === '/' && next === '/') {
        const end = source.indexOf('\n', at)
        at = end === -1 ? source.length : end
      } else if (c === '/' && next === '*') {
        const end = source.indexOf('*/', at + 2)
        if (end === -1) fail('a comment that does not end')
        line += source.slice(at, end).split('\n').length - 1
        at = end + 2
      } else if (c === '"' || c === "'") {
        string()
      } else if (c === '`') {
        template()
      } else if (c === '/' && regexMayStart()) {
        regex()
      } else {
        WORD.lastIndex = at
        NUMBER.lastIndex = at
        const word = WORD.exec(source)
        const number = word === null ? NUMBER.exec(source) : null
        if (word !== null) {
          push('word', word[0])
          at += word[0].length
        } else if (number !== null) {
          push('number', number[0])
          at += number[0].length
        } else {
          if (inTemplate && c === '{') depth += 1
          if (inTemplate && c === '}') {
            if (depth === 0) {
              push('punct', '}')
              at += 1
              return
            }
            depth -= 1
          }
          push('punct', c)
          at += 1
        }
      }
    }
  }

  code(false)
  return tokens
}

/**
 * @param {Token[]} tokens
 * @param {number} index
 * @param {Token['type']} type
 * @param {string} [value]
 * @returns {boolean}
 */
function is(tokens, index, type, value) {
  const token = tokens[index]
  return token !== undefined && token.type === type && (value === undefined || token.value === value)
}

/**
 * Do the brackets of a source pair up? A source that is read wrongly, with
 * code taken for a string or a string for code, seldom keeps them paired.
 * @param {Token[]} tokens
 * @returns {boolean}
 */
function paired(tokens) {
  /** @type {Record<string, string[]>} */
  const opens = { ')': ['('], ']': ['['], '}': ['{', '${'] }
  /** @type {string[]} */
  const open = []
  for (const token of tokens) {
    if (token.type !== 'punct') continue
    if (['(', '[', '{', '${'].includes(token.value)) open.push(token.value)
    else if (Object.hasOwn(opens, token.value) && !(opens[token.value] ?? []).includes(open.pop() ?? '')) return false
  }
  return open.length === 0
}

/**
 * @typedef {object} Import
 * @property {'static' | 'dynamic' | 're-export'} kind
 * @property {string} specifier The module, as the source names it.
 * @property {string[]} clause What stands between the keyword and `from`.
 * @property {number} line
 */

/**
 * The modules a source loads through `import`, `import()` and
 * `export ... from`.
 * @param {Token[]} tokens
 * @returns {{ imports: Import[], unread: number[] }} `unread`: the lines of imports whose module is not one string on the page.
 */
function importsOf(tokens) {
  /** @type {Import[]} */
  const imports = []
  /** @type {number[]} */
  const unread = []
  /** @type {Set<number>} */
  const placed = new Set()

  /**
   * @param {Import['kind']} kind
   * @param {number} index Of the string that names the module.
   * @param {Token[]} clause
   */
  const take = (kind, index, clause) => {
    placed.add(index)
    imports.push({ kind, specifier: tokens[index]?.value ?? '', clause: clause.map((part) => part.value), line: tokens[index]?.line ?? 0 })
  }
  /** Is the word at `index` the name of a member, as in `x.import`? */
  const member = (/** @type {number} */ index) => is(tokens, index - 1, 'punct', '.') && !is(tokens, index - 2, 'punct', '.')

  tokens.forEach((token, i) => {
    if (token.type !== 'word' || member(i)) return
    if (token.value === 'import') {
      if (is(tokens, i + 1, 'string')) {
        take('static', i + 1, [])
        return
      }
      if (is(tokens, i + 1, 'punct', '(')) {
        if (is(tokens, i + 2, 'string') && is(tokens, i + 3, 'punct', ')')) take('dynamic', i + 2, [])
        else unread.push(token.line)
        return
      }
      if (is(tokens, i + 1, 'punct', '.') && is(tokens, i + 2, 'word', 'meta')) return
      let j = i + 1
      const ends = () => is(tokens, j, 'word', 'from') && is(tokens, j + 1, 'string')
      while (!ends() && (is(tokens, j, 'word') || (is(tokens, j, 'punct') && '{},*'.includes(tokens[j]?.value ?? ' ')))) j += 1
      if (ends()) take('static', j + 1, tokens.slice(i + 1, j))
      else unread.push(token.line)
    } else if (token.value === 'export') {
      let j = i + 1
      if (is(tokens, j, 'punct', '*')) {
        j += is(tokens, j + 1, 'word', 'as') ? 3 : 1
      } else if (is(tokens, j, 'punct', '{')) {
        while (j < tokens.length && !is(tokens, j, 'punct', '}')) j += 1
        j += 1
      } else {
        return
      }
      if (is(tokens, j, 'word', 'from') && is(tokens, j + 1, 'string')) take('re-export', j + 1, tokens.slice(i + 1, j))
      else if (is(tokens, i + 1, 'punct', '*')) unread.push(token.line)
    }
  })

  // A `from '...'` that none of the forms above placed.
  tokens.forEach((token, i) => {
    if (token.type === 'string' && is(tokens, i - 1, 'word', 'from') && !placed.has(i)) unread.push(token.line)
  })
  return { imports, unread }
}

/**
 * Does a text name this built-in module, with or without `node:` before it,
 * or a part of it?
 * @param {string} text
 * @param {string} module
 * @returns {boolean}
 */
function moduleNamed(text, module) {
  const bare = text.startsWith('node:') ? text.slice('node:'.length) : text
  return bare === module || bare.startsWith(`${module}/`)
}

/**
 * Why a file of src/ may not import a module, or null when it may.
 * @param {string} specifier The module, as the source names it.
 * @param {string} from The absolute path of the importing file.
 * @returns {string | null}
 */
function refusedSpecifier(specifier, from) {
  if (specifier.includes('\\')) return 'is written with an escape'
  if (specifier.startsWith('node:')) return isBuiltin(specifier) ? null : 'is no built-in of node'
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return 'is neither a node: built-in nor a relative file'
  if (!specifier.endsWith('.mjs')) return 'is no .mjs file'
  const inside = path.relative(SRC, path.resolve(path.dirname(from), specifier))
  if (inside === '' || inside.split(path.sep)[0] === '..' || path.isAbsolute(inside)) return 'leaves src/'
  return null
}

/**
 * The names a source hands to a method as its first argument.
 * @param {Token[]} tokens
 * @param {string} method As in `core.input(...)`: `input`.
 * @returns {{ names: string[], unread: number[] }} `unread`: the lines of calls whose name is not one string on the page.
 */
function namesHandedTo(tokens, method) {
  /** @type {string[]} */
  const names = []
  /** @type {number[]} */
  const unread = []
  tokens.forEach((token, i) => {
    if (!is(tokens, i, 'word', method) || !is(tokens, i - 1, 'punct', '.') || !is(tokens, i + 1, 'punct', '(')) return
    const alone = is(tokens, i + 3, 'punct', ')') || is(tokens, i + 3, 'punct', ',')
    if (is(tokens, i + 2, 'string') && alone) names.push(tokens[i + 2]?.value ?? '')
    else unread.push(token.line)
  })
  return { names, unread }
}

/**
 * @typedef {(tokens: Token[]) => { line: number, what: string }[]} Finder
 */

/**
 * @param {Token} token
 * @returns {{ line: number, what: string }}
 */
const hit = (token) => ({ line: token.line, what: token.value })

/**
 * @param {Token} token
 * @returns {boolean} A string, or a stretch of a template.
 */
const isText = (token) => token.type === 'string' || token.type === 'template'

/**
 * Where one of these words stands in the code.
 * @param {...string} names
 * @returns {Finder}
 */
const words = (...names) => (tokens) => tokens.filter((token) => token.type === 'word' && names.includes(token.value)).map(hit)

/**
 * Where a string is one of these texts, and nothing more.
 * @param {...string} texts
 * @returns {Finder}
 */
const strings = (...texts) => (tokens) => tokens.filter((token) => isText(token) && texts.includes(token.value)).map(hit)

/**
 * Where a string names one of these built-in modules.
 * @param {...string} names
 * @returns {Finder}
 */
const modules = (...names) => (tokens) => tokens.filter((token) => isText(token) && names.some((name) => moduleNamed(token.value, name))).map(hit)

/**
 * @param {...Finder} finders
 * @returns {Finder}
 */
const either = (...finders) => (tokens) => finders.flatMap((find) => find(tokens))

/**
 * Every place in src/ where a finder sees something.
 * @param {Finder} find
 * @returns {string[]} Each as `src/file.mjs:line what`.
 */
function across(find) {
  /** @type {string[]} */
  const out = []
  for (const source of sourceFiles()) {
    for (const found of find(tokensIn(source))) out.push(`${source.name}:${found.line} ${found.what}`)
  }
  return out
}

/**
 * What the source must leave alone. Each row is checked over src/, and its
 * finder is held to samples: it sees every use, and passes what is none.
 * @type {{ title: string, find: Finder, uses: string[], clean: string[] }[]}
 */
const LEFT_ALONE = [
  {
    title: 'no file in src/ loads a module another way than by import: require, createRequire, getBuiltinModule',
    find: either(words('require', 'createRequire', 'getBuiltinModule'), strings('getBuiltinModule')),
    uses: [
      "const fs = require('node:fs')",
      'const load = createRequire(import.meta.url)',
      "const fs = process.getBuiltinModule('node:fs')",
      "const fs = process['getBuiltinModule']('node:fs')",
    ],
    clean: ["// require('node:fs')", "const text = 'require is never called'", 'const required = true'],
  },
  {
    title: 'no file in src/ uses eval',
    find: either(words('eval'), strings('eval')),
    uses: ["eval('1 + 1')", "globalThis.eval('1')", "globalThis['eval']('1')"],
    clean: ['// never eval', "const text = 'eval is a word of this text'", 'const medieval = 1'],
  },
  {
    title: 'no file in src/ uses new Function',
    find: either(words('Function'), strings('Function')),
    uses: ["const f = new Function('return 1')", "const g = Function('return 1')"],
    clean: ["const is = typeof f === 'function'", '/** @type {Function} */ const f = null', 'function f() {}'],
  },
  {
    title: 'no file in src/ uses child_process',
    find: either(modules('child_process'), words('child_process')),
    uses: ["import { spawn } from 'node:child_process'", "import cp from 'child_process'", "const cp = await import('node:child_process')"],
    clean: ['// no child_process here', "const text = 'a child_process is never started'"],
  },
  {
    title: 'no file in src/ uses node:vm',
    find: modules('vm'),
    uses: ["import vm from 'node:vm'", "const vm = await import('vm')"],
    clean: ['const vm = 1', "const text = 'node:vm is not used'"],
  },
  {
    title: 'no file in src/ uses node:worker_threads',
    find: either(modules('worker_threads'), words('worker_threads')),
    uses: ["import { Worker } from 'node:worker_threads'", "import threads from 'worker_threads'"],
    clean: ['// no worker_threads here', "const text = 'no worker_threads are started'"],
  },
  {
    title: 'no file in src/ uses node:dgram',
    find: modules('dgram'),
    uses: ["import dgram from 'node:dgram'", "const d = await import('dgram')"],
    clean: ["const text = 'no datagram is sent'", '// node:dgram is not used'],
  },
  {
    title: 'no file in src/ uses process.binding',
    find: either(words('binding', '_linkedBinding'), strings('binding', '_linkedBinding')),
    uses: ["process.binding('fs')", "process['binding']('fs')", "process._linkedBinding('made_up')"],
    clean: ['// process.binding is left alone', 'const bindings = 1'],
  },
  {
    title: 'no file in src/ calls console',
    find: either(words('console'), strings('console'), modules('console')),
    uses: ["console.log('x')", "globalThis.console.error('x')", "globalThis['console'].warn('x')", "import { Console } from 'node:console'"],
    clean: ["// console.log('x')", "const text = 'the console shows nothing'"],
  },
  {
    title: 'no file in src/ writes to stderr',
    find: either(words('stderr', 'emitWarning', '_rawDebug'), strings('stderr')),
    uses: ["process.stderr.write('x')", "process['stderr'].write('x')", "process.emitWarning('x')"],
    clean: ['// nothing goes to stderr', "const text = 'nothing is written to stderr'", "process.stdout.write('x')"],
  },
]

// ---- Reading action.yml ----

/**
 * Read the part of YAML that action.yml is written in: mappings nested by
 * indentation, whose values are plain, quoted or block scalars. Every scalar
 * is read as text. What is none of that (a list, a flow collection, an
 * anchor, a tab) throws, so a manifest this reader cannot follow fails its
 * checks and is not half read.
 * @param {string} text
 * @returns {Map<string, unknown>} Each value is a text or a mapping of its own.
 */
function readYaml(text) {
  const lines = text.split(/\r?\n/)
  let at = lines[0] === '---' ? 1 : 0

  /**
   * @param {number} index
   * @param {string} why
   * @returns {never}
   */
  const fail = (index, why) => {
    throw new Error(`line ${index + 1}: ${why}`)
  }
  /** @param {string} line */
  const empty = (line) => /^\s*(?:#.*)?$/.test(line)
  /** @param {number} index */
  const indentOf = (index) => {
    const lead = /^[ \t]*/.exec(lines[index] ?? '')?.[0] ?? ''
    if (lead.includes('\t')) fail(index, 'a tab in the indentation')
    return lead.length
  }

  /**
   * A value written on its key's line.
   * @param {string} written
   * @param {number} index
   * @returns {string}
   */
  const scalar = (written, index) => {
    if (written.startsWith("'")) {
      const match = /^'((?:[^']|'')*)'\s*(?:#.*)?$/.exec(written)
      if (match === null) fail(index, 'a quoted value that does not end on its line')
      return (match[1] ?? '').replaceAll("''", "'")
    }
    if (written.startsWith('"')) {
      const match = /^"((?:[^"\\]|\\["\\])*)"\s*(?:#.*)?$/.exec(written)
      if (match === null) fail(index, 'a quoted value that does not end on its line, or holds an escape this reader does not take')
      return (match[1] ?? '').replace(/\\(["\\])/g, '$1')
    }
    const plain = written.replace(/\s+#.*$/, '')
    if (/^[[\]{}&*!|>%@`,]/.test(plain) || /^[-?:](?:\s|$)/.test(plain) || /:(?:\s|$)/.test(plain)) {
      fail(index, 'a value this reader does not take')
    }
    return plain
  }

  /**
   * A block scalar; `at` is on its first line.
   * @param {number} parent The indentation of its key.
   * @param {string} header `>` or `|`, with `-` when the last line break is left out.
   * @returns {string}
   */
  const block = (parent, header) => {
    /** @type {string[]} */
    const body = []
    let indent = -1
    for (; at < lines.length; at += 1) {
      const line = lines[at] ?? ''
      if (line.trim() === '') {
        body.push('')
        continue
      }
      const here = indentOf(at)
      if (here <= parent) break
      if (indent === -1) indent = here
      if (here < indent) fail(at, 'a line of a block that stands left of its first line')
      if (here > indent && header.startsWith('>')) fail(at, 'a deeper line in a folded block, which this reader does not take')
      body.push(line.slice(indent))
    }
    while (body.length > 0 && body[body.length - 1] === '') body.pop()
    let out = ''
    body.forEach((line, index) => {
      if (index === 0) out = line
      else if (header.startsWith('|')) out += `\n${line}`
      else if (line === '') out += '\n'
      else out += (body[index - 1] === '' ? '' : ' ') + line
    })
    return header.endsWith('-') || out === '' ? out : `${out}\n`
  }

  /**
   * @param {number} indent
   * @returns {Map<string, unknown>}
   */
  const mapping = (indent) => {
    /** @type {Map<string, unknown>} */
    const out = new Map()
    while (at < lines.length) {
      const line = lines[at] ?? ''
      if (empty(line)) {
        at += 1
        continue
      }
      const here = indentOf(at)
      if (here < indent) break
      if (here > indent) fail(at, 'a line that stands deeper than the lines beside it')
      const match = /^([A-Za-z0-9_-]+):(?:\s+(.*))?$/.exec(line.slice(here))
      if (match === null) fail(at, 'not a line of the form `key: value`')
      const key = match[1] ?? ''
      const written = (match[2] ?? '').trim()
      if (out.has(key)) fail(at, `the key ${key} stands twice`)
      const index = at
      at += 1
      if (written === '' || written.startsWith('#')) {
        let next = at
        while (next < lines.length && empty(lines[next] ?? '')) next += 1
        const deeper = next < lines.length && indentOf(next) > indent
        if (deeper) at = next
        out.set(key, deeper ? mapping(indentOf(next)) : '')
      } else if (/^[>|]-?(?:\s+#.*)?$/.test(written)) {
        out.set(key, block(indent, written.replace(/\s+#.*$/, '')))
      } else {
        out.set(key, scalar(written, index))
      }
    }
    return out
  }

  return mapping(0)
}

/**
 * A mapping as plain objects, to compare it with.
 * @param {unknown} value
 * @returns {unknown}
 */
function plain(value) {
  return value instanceof Map ? Object.fromEntries([...value].map(([key, item]) => [key, plain(item)])) : value
}

/** @type {Map<string, unknown> | null} */
let manifest = null

/**
 * A mapping of action.yml, by the keys that lead to it.
 * @param {...string} keys
 * @returns {Map<string, unknown>}
 */
function mappingAt(...keys) {
  manifest ??= readYaml(readFileSync(path.join(ROOT, 'action.yml'), 'utf8'))
  let at = manifest
  for (const key of keys) {
    const next = at.get(key)
    assert.ok(next instanceof Map, `action.yml: ${keys.join('.')} is no mapping`)
    at = next
  }
  return at
}

/**
 * A text of action.yml, by the keys that lead to it.
 * @param {...string} keys
 * @returns {string | undefined} Undefined when the last key is not given.
 */
function textAt(...keys) {
  const value = mappingAt(...keys.slice(0, -1)).get(keys[keys.length - 1] ?? '')
  assert.ok(value === undefined || typeof value === 'string', `action.yml: ${keys.join('.')} is no text`)
  return value
}

/**
 * @param {...string} keys
 * @returns {string} The text, which must be given.
 */
function givenAt(...keys) {
  const value = textAt(...keys)
  assert.ok(value !== undefined, `action.yml: ${keys.join('.')} is not given`)
  return value
}

const inputNames = () => [...mappingAt('inputs').keys()]
const outputNames = () => [...mappingAt('outputs').keys()]

/** The defaults action.yml gives, by input. */
const defaults = () =>
  Object.fromEntries(
    inputNames()
      .map((name) => [name, textAt('inputs', name, 'default')])
      .filter(([, value]) => value !== undefined),
  )

/**
 * The names src/ hands to a method of the logger.
 * @param {string} method
 * @returns {{ names: string[], unread: string[] }}
 */
function handedAcross(method) {
  /** @type {string[]} */
  const names = []
  /** @type {string[]} */
  const unread = []
  for (const source of sourceFiles()) {
    const found = namesHandedTo(tokensIn(source), method)
    names.push(...found.names)
    unread.push(...found.unread.map((line) => `${source.name}:${line}`))
  }
  return { names, unread }
}

/**
 * The logger of the source, with these inputs set the way the runner sets them.
 * @param {Record<string, string>} values By input name.
 */
async function coreWith(values) {
  const { createCore } = await loggerModule()
  /** @type {Record<string, string>} */
  const env = {}
  for (const [name, value] of Object.entries(values)) env[variableOf(name)] = value
  return createCore({ env, write: () => {} })
}

/**
 * The inputs as the source reads them. The promise is rejected where the
 * source refuses one.
 * @param {Record<string, string>} values By input name.
 */
async function readWith(values) {
  const { readInputs } = await inputsModule()
  return readInputs(await coreWith(values))
}

// ---- Reading a workflow file ----

const WORKFLOWS = path.join(ROOT, '.github', 'workflows')

/**
 * @typedef {object} Entry A value of a workflow file: a text, a mapping or a list.
 * @property {number} line The line its key, or its dash, stands on.
 * @property {string} [text] A value that is one text. A block of text is its lines, joined by line breaks, or folded to the text a `>` makes of them.
 * @property {string} [comment] What stands behind a value on its line, after the `#`: behind a text, or behind the bracket or brace that closes it.
 * @property {Map<string, Entry>} [map] A mapping: its values, by key.
 * @property {Entry[]} [list] A list: its items.
 */

/** A key, in quotes or not, its colon, and what stands behind it on the line. */
const KEY_LINE = /^(?:([A-Za-z0-9_][A-Za-z0-9_.-]*)|'((?:[^']|'')*)'|"((?:[^"\\]|\\["\\])*)")\s*:(?:\s+(.*))?$/

/**
 * What a quoted text holds.
 * @param {string} quote The quote it is written in.
 * @param {string} inner What stands between the two quotes.
 * @returns {string}
 */
const unquoted = (quote, inner) => (quote === "'" ? inner.replaceAll("''", "'") : inner.replace(/\\(["\\])/g, '$1'))

/**
 * Read the part of YAML that a workflow file is written in: mappings and
 * lists nested by indentation, a list in brackets or a mapping in braces on
 * one line, and values that are plain, quoted or a block of text. Every value
 * is read as text, and a comment behind a value is kept beside it. What is
 * none of that (an anchor, a tag, a value that runs on over several lines, a
 * tab) throws, so a workflow this reader cannot follow fails its checks and
 * is not half read.
 * @param {string} text
 * @returns {Entry} The mapping at the top.
 */
function readWorkflow(text) {
  const lines = text.split(/\r?\n/).map((line) => line.trimEnd())
  let at = lines[0] === '---' ? 1 : 0

  /**
   * @param {number} index
   * @param {string} why
   * @returns {never}
   */
  const fail = (index, why) => {
    throw new Error(`line ${index + 1}: ${why}`)
  }
  /** @param {number} index */
  const indentOf = (index) => {
    const lead = /^[ \t]*/.exec(lines[index] ?? '')?.[0] ?? ''
    if (lead.includes('\t')) fail(index, 'a tab in the indentation')
    return lead.length
  }
  /** Go on to the next line that holds more than a comment. False at the end. */
  const more = () => {
    while (at < lines.length && /^\s*(?:#.*)?$/.test(lines[at] ?? '')) at += 1
    return at < lines.length
  }
  /** @param {string} written What a line holds behind its indentation. */
  const isItem = (written) => written === '-' || written.startsWith('- ')

  /**
   * A list in brackets or a mapping in braces, with all it holds, on one line.
   * @param {string} written
   * @param {number} index Its line.
   * @returns {{ entry: Entry, end: number }} `end`: where it closes.
   */
  const bracketed = (written, index) => {
    let i = 0
    const blanks = () => {
      while (written[i] === ' ') i += 1
    }
    /** @returns {Entry} */
    const one = () => {
      blanks()
      const c = written[i] ?? ''
      if (c === '[' || c === '{') {
        const close = c === '[' ? ']' : '}'
        /** @type {Entry[]} */
        const list = []
        /** @type {Map<string, Entry>} */
        const map = new Map()
        i += 1
        for (blanks(); written[i] !== close; blanks()) {
          if (i >= written.length) fail(index, 'brackets or braces that do not close on their line')
          const item = one()
          blanks()
          if (c === '[') {
            list.push(item)
          } else {
            if (item.text === undefined || written[i] !== ':' || map.has(item.text)) fail(index, 'a mapping in braces this reader does not take')
            i += 1
            map.set(item.text, one())
            blanks()
          }
          if (written[i] === ',') i += 1
          else if (written[i] !== close) fail(index, 'brackets or braces that do not close on their line')
        }
        i += 1
        return c === '[' ? { line: index + 1, list } : { line: index + 1, map }
      }
      if (c === "'" || c === '"') {
        const match = (c === "'" ? /^'((?:[^']|'')*)'/ : /^"((?:[^"\\]|\\["\\])*)"/).exec(written.slice(i))
        if (match === null) fail(index, 'a quoted value that does not end on its line, or holds an escape this reader does not take')
        i += match[0].length
        return { line: index + 1, text: unquoted(c, match[1] ?? '') }
      }
      // A plain text ends at a comma, a bracket, a brace, the colon of a key, or a comment.
      let end = i
      while (end < written.length) {
        const here = written[end] ?? ''
        if (',[]{}'.includes(here) || (here === ':' && /^(?:[\s,\]}]|$)/.test(written.slice(end + 1))) || (here === '#' && written[end - 1] === ' ')) break
        end += 1
      }
      const plain = written.slice(i, end).trimEnd()
      if (plain === '' || /^[&*!|>%@`#]/.test(plain)) fail(index, 'a value in brackets or braces this reader does not take')
      i = end
      return { line: index + 1, text: plain }
    }
    return { entry: one(), end: i }
  }

  /**
   * A block of text; `at` is on its first line. Its indentation is made of
   * blanks: a tab behind them is a character of the text.
   * @param {number} parent The indentation of the key, or the dash, that opens it.
   * @param {number} line The line of that key or dash.
   * @param {boolean} folded Does it open with `>`? Then the text is the one YAML folds its lines to.
   * @returns {Entry}
   */
  const block = (parent, line, folded) => {
    /** @type {string[]} */
    const body = []
    let indent = -1
    for (; at < lines.length; at += 1) {
      const written = lines[at] ?? ''
      if (written === '') {
        body.push('')
        continue
      }
      const here = (/^ */.exec(written)?.[0] ?? '').length
      if (here <= parent) break
      if (indent === -1) indent = here
      if (here < indent) fail(at, 'a line of a block that stands left of its first line')
      body.push(written.slice(indent))
    }
    while (body.length > 0 && body[body.length - 1] === '') body.pop()
    if (!folded) return { line, text: body.join('\n') }
    // Folded: the break between two lines is a blank, an empty line between
    // them is a line break, and a line that stands deeper keeps its breaks.
    let text = ''
    let empty = 0
    /** @type {string | null} */
    let before = null
    for (const written of body) {
      if (written === '') {
        empty += 1
        continue
      }
      if (before === null) text = '\n'.repeat(empty) + written
      else if (written.startsWith(' ') || before.startsWith(' ')) text += '\n'.repeat(empty + 1) + written
      else text += (empty === 0 ? ' ' : '\n'.repeat(empty)) + written
      before = written
      empty = 0
    }
    return { line, text }
  }

  /**
   * @param {Entry} entry
   * @param {string | undefined} comment
   * @returns {Entry} The entry, with the comment that stands behind it.
   */
  const commented = (entry, comment) => (comment === undefined ? entry : { ...entry, comment: comment.trim() })

  /**
   * What stands behind the colon of a key, or behind the dash of an item.
   * @param {string} written
   * @param {number} index Its line.
   * @param {number} parent The indentation of that key or dash.
   * @param {boolean} beside May a list stand right below, no deeper than this line? It may below a key.
   * @returns {Entry}
   */
  const value = (written, index, parent, beside) => {
    const line = index + 1
    if (written === '' || written.startsWith('#')) {
      // Nothing on the line: what stands deeper below it, a list beside its key, or nothing at all.
      if (more()) {
        const here = indentOf(at)
        const item = isItem((lines[at] ?? '').slice(here))
        if (here > parent) return item ? list(here, line) : mapping(here, line)
        if (here === parent && item && beside) return list(here, line)
      }
      return { line, text: '' }
    }
    if (written.startsWith('|') || written.startsWith('>')) {
      if (!/^[|>][+-]?(?:\s+#.*)?$/.test(written)) fail(index, 'a block of text whose first line this reader does not take')
      return block(parent, line, written.startsWith('>'))
    }
    if (written.startsWith('[') || written.startsWith('{')) {
      const { entry, end } = bracketed(written, index)
      const behind = /^(?:\s+#(.*))?$/.exec(written.slice(end))
      if (behind === null) fail(index, 'something behind a closing bracket or brace')
      return commented(entry, behind[1])
    }
    if (written.startsWith("'") || written.startsWith('"')) {
      const quote = written.slice(0, 1)
      const match = (quote === "'" ? /^'((?:[^']|'')*)'(?:\s+#(.*))?$/ : /^"((?:[^"\\]|\\["\\])*)"(?:\s+#(.*))?$/).exec(written)
      if (match === null) fail(index, 'a quoted value that does not end on its line, or holds an escape this reader does not take')
      return commented({ line, text: unquoted(quote, match[1] ?? '') }, match[2])
    }
    const match = /^(.*?)(?:\s+#(.*))?$/.exec(written)
    const plain = match?.[1] ?? ''
    if (/^[\]}&*!%@`,]/.test(plain) || /^[-?:](?:\s|$)/.test(plain) || /:(?:\s|$)/.test(plain)) fail(index, 'a value this reader does not take')
    return commented({ line, text: plain }, match?.[2])
  }

  /**
   * A mapping; `at` is on its first key.
   * @param {number} indent
   * @param {number} line The line to know it by.
   * @returns {Entry}
   */
  const mapping = (indent, line) => {
    /** @type {Map<string, Entry>} */
    const map = new Map()
    while (more()) {
      const here = indentOf(at)
      if (here < indent) break
      if (here > indent) fail(at, 'a line that stands deeper than the lines beside it')
      const written = (lines[at] ?? '').slice(here)
      if (isItem(written)) break
      const match = KEY_LINE.exec(written)
      if (match === null) fail(at, 'not a line of the form `key: value`')
      const key = match[1] ?? (match[2] !== undefined ? unquoted("'", match[2]) : unquoted('"', match[3] ?? ''))
      if (map.has(key)) fail(at, `the key ${key} stands twice`)
      const index = at
      at += 1
      map.set(key, value((match[4] ?? '').trim(), index, indent, true))
    }
    return { line, map }
  }

  /**
   * A list; `at` is on its first item.
   * @param {number} indent
   * @param {number} line The line to know it by.
   * @returns {Entry}
   */
  const list = (indent, line) => {
    /** @type {Entry[]} */
    const items = []
    while (more()) {
      const here = indentOf(at)
      if (here < indent) break
      if (here > indent) fail(at, 'a line that stands deeper than the lines beside it')
      const whole = lines[at] ?? ''
      if (!isItem(whole.slice(here))) break
      // What an item holds stands where its dash stood, one step deeper.
      const behind = whole.slice(here + 1)
      const written = behind.trimStart()
      const deeper = here + 1 + behind.length - written.length
      const index = at
      if (isItem(written) || KEY_LINE.test(written)) {
        lines[at] = ' '.repeat(deeper) + written
        items.push(isItem(written) ? list(deeper, index + 1) : mapping(deeper, index + 1))
      } else {
        at += 1
        items.push(value(written, index, here, false))
      }
    }
    return { line, list: items }
  }

  if (!more()) return { line: 1, map: new Map() }
  if (indentOf(at) !== 0) fail(at, 'a first line that is indented')
  const top = mapping(0, 1)
  if (more()) fail(at, 'a line this reader does not take')
  return top
}

/**
 * A value of a workflow file as plain objects, lists and texts, to compare it with.
 * @param {Entry | undefined} entry
 * @returns {unknown}
 */
function plainOf(entry) {
  if (entry === undefined) return undefined
  if (entry.map !== undefined) return Object.fromEntries([...entry.map].map(([key, item]) => [key, plainOf(item)]))
  return entry.list !== undefined ? entry.list.map(plainOf) : entry.text
}

/**
 * A value of a workflow file as a finding shows it.
 * @param {Entry | undefined} entry
 * @returns {string}
 */
function shown(entry) {
  if (entry === undefined || entry.text === '') return 'nothing'
  return entry.text ?? JSON.stringify(plainOf(entry)) ?? 'nothing'
}

/**
 * A value of a mapping, by the keys that lead to it.
 * @param {Entry | undefined} entry
 * @param {...string} keys
 * @returns {Entry | undefined} Undefined where a key is not given.
 */
function under(entry, ...keys) {
  let at = entry
  for (const key of keys) at = at?.map?.get(key)
  return at
}

/**
 * @typedef {object} Workflow
 * @property {string} name From the repository's root, with `/`.
 * @property {string} text With `\n` for every line break.
 * @property {Entry} top The mapping at its top.
 */

/**
 * @param {string} name
 * @param {string} written
 * @returns {Workflow}
 */
function workflowDefinition(name, written) {
  const text = written.replaceAll('\r\n', '\n')
  try {
    return { name, text, top: readWorkflow(text) }
  } catch (error) {
    throw new Error(`${name}, ${error instanceof Error ? error.message : 'which cannot be read'}`)
  }
}

/** @type {Workflow[] | null} */
let workflows = null

/**
 * The workflow files.
 * @returns {Workflow[]}
 */
function workflowFiles() {
  workflows ??= filesUnder(WORKFLOWS)
    .filter((file) => /\.ya?ml$/.test(file))
    .map((file) => workflowDefinition(named(file), readFileSync(file, 'utf8')))
  assert.ok(workflows.length > 0, '.github/workflows/ holds no workflow file')
  return workflows
}

/**
 * One workflow file, by its name in .github/workflows/.
 * @param {string} file
 * @returns {Workflow}
 */
function workflowNamed(file) {
  const found = workflowFiles().find((workflow) => workflow.name === `.github/workflows/${file}`)
  assert.ok(found !== undefined, `.github/workflows/ holds no ${file}`)
  return found
}

/**
 * The jobs of a workflow file, each with its id.
 * @param {Workflow} workflow
 * @returns {[string, Entry][]}
 */
const jobsOf = (workflow) => [...(under(workflow.top, 'jobs')?.map ?? [])]

/**
 * @param {Entry} job
 * @returns {Entry[]} Its steps.
 */
const stepsOf = (job) => under(job, 'steps')?.list ?? []

/**
 * Every `uses:` of a workflow file: of a job that calls a workflow, and of a
 * step. A step written between braces on one line has its comment behind the
 * brace: it is the comment of its `uses:`. A comment behind the key of a
 * job, or behind another value of a step, is none of its `uses:`.
 * @param {Workflow} workflow
 * @returns {Entry[]}
 */
function usesOf(workflow) {
  return jobsOf(workflow)
    .flatMap(([, job]) => [job, ...stepsOf(job)])
    .flatMap((holder) => {
      const use = under(holder, 'uses')
      if (use === undefined) return []
      return use.comment === undefined && holder.comment !== undefined ? [{ ...use, comment: holder.comment }] : [use]
    })
}

/**
 * The events that start a workflow, whichever way `on:` names them: one
 * event, a list of them, or a mapping with what each is limited to. A list
 * that holds anything but the names of events is not half read: it gives
 * none.
 * @param {Workflow} workflow
 * @returns {string[]}
 */
function eventsOf(workflow) {
  const on = under(workflow.top, 'on')
  if (on === undefined) return []
  if (on.map !== undefined) return [...on.map.keys()]
  const events = (on.list ?? [on]).map((event) => event.text ?? '')
  return events.includes('') ? [] : events
}

/**
 * The environment a job names: a text, or the `name` of a mapping.
 * @param {Entry} job
 * @returns {Entry | undefined} Undefined where the job names none.
 */
function environmentOf(job) {
  const stated = under(job, 'environment')
  if (stated === undefined || stated.text === '') return undefined
  return stated.map === undefined ? stated : (stated.map.get('name') ?? { line: stated.line })
}

/**
 * The values a job's matrix gives a name: those of the name's own list, and
 * those the legs under `include` give it.
 * @param {Entry} job
 * @param {string} name
 * @returns {Entry[] | null} Null where the matrix is not written out in the file, or takes legs away again (`exclude`): what is left is not worked out.
 */
function matrixValues(job, name) {
  const matrix = under(job, 'strategy', 'matrix')
  if (matrix === undefined) return []
  const own = matrix.map?.get(name)
  const legs = matrix.map?.get('include')
  if (matrix.map === undefined || matrix.map.has('exclude') || (own !== undefined && own.list === undefined)) return null
  if (legs !== undefined && (legs.list === undefined || legs.list.some((leg) => leg.map === undefined))) return null
  return [...(own?.list ?? []), ...(legs?.list ?? []).flatMap((leg) => leg.map?.get(name) ?? [])]
}

/**
 * The jobs of a workflow file that are granted an access.
 * @param {Workflow} workflow
 * @param {string} scope As in `id-token: write`: `id-token`.
 * @param {string} access
 * @returns {[string, Entry][]} Each with its id.
 */
const grantedIn = (workflow, scope, access) => jobsOf(workflow).filter(([, job]) => under(job, 'permissions', scope)?.text === access)

/**
 * Call a function with every value of a workflow file, at any depth, and
 * the keys that lead to it. An item of a list is led to by the keys of its
 * list.
 * @param {Entry} entry
 * @param {(entry: Entry, keys: string[]) => void} visit
 * @param {string[]} [keys]
 */
function eachValue(entry, visit, keys = []) {
  visit(entry, keys)
  for (const [key, item] of entry.map ?? []) eachValue(item, visit, [...keys, key])
  for (const item of entry.list ?? []) eachValue(item, visit, keys)
}

/**
 * Where a workflow file reads a secret: a value with an expression that
 * names the `secrets` of the run, in any letter case, and a job that hands
 * secrets to the workflow it calls. A condition is an expression without
 * the braces. A text between quotes, inside an expression, names nothing.
 * @param {Workflow} workflow
 * @returns {{ line: number, what: string }[]} `what`: the keys that lead to the value, and the value.
 */
function secretsRead(workflow) {
  /** @type {{ line: number, what: string }[]} */
  const found = []
  eachValue(workflow.top, (entry, keys) => {
    const handed = keys.length === 3 && keys[0] === 'jobs' && keys[2] === 'secrets'
    const text = entry.text ?? ''
    const expressions = keys[keys.length - 1] === 'if' ? [text] : [...text.matchAll(/\$\{\{([\s\S]*?)(?:\}\}|$)/g)].map((match) => match[1] ?? '')
    const mentioned = expressions.some((expression) => /(?<![\w.-])secrets(?![\w-])/i.test(expression.replace(/'(?:[^']|'')*'/g, "''")))
    if (handed || mentioned) found.push({ line: entry.line, what: `${keys.join('.')}: ${shown(entry)}` })
  })
  return found
}

/**
 * The jobs a job needs.
 * @param {Entry} job
 * @returns {string[]}
 */
function neededBy(job) {
  const needs = under(job, 'needs')
  if (needs === undefined) return []
  return (needs.list ?? [needs]).map((needed) => needed.text ?? '').filter((needed) => needed !== '')
}

/**
 * Is the failure of a job, or of a step, passed over? It is unless
 * `continue-on-error` is left out, or says `false` in so many letters.
 * @param {Entry | undefined} holder A job or a step.
 * @returns {boolean}
 */
function passedOver(holder) {
  const stated = under(holder, 'continue-on-error')
  return stated !== undefined && stated.text !== 'false'
}

/** The outcomes of a needed job that a closing job may let pass: it succeeded, or it was left out. */
const MAY_PASS = ['success', 'skipped']

/**
 * A test in a script: `[ "$NAME" = word ]`, the word bare or between quotes.
 * `"${NAME}"` is read as `"$NAME"`. A name begins with a letter: under `$_`
 * a shell keeps a word of its own.
 */
const A_TEST = /^\[ "\$([A-Za-z][A-Za-z0-9_]*)" = (["']?)([A-Za-z0-9_-]+)\2 \]$/
/**
 * A line that prints one text and runs nothing: the text holds no more of
 * the shell than the names of variables. It may be added to the summary of
 * the job.
 */
const ECHO = /^echo (?:"(?:[^"$`\\]|\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})*"|'[^']*')(?: >> "\$GITHUB_STEP_SUMMARY")?$/
/** A line that makes the shell stricter and nothing else: `set` with `e`, `u` and `x`, with `-o pipefail` or not. */
const STRICTER = /^set -(?:[eux]+(?:o pipefail)?|o pipefail)$/

/**
 * What a script holds its variables to, when a shell runs it that stops at
 * a line that fails: for each variable, the words it can be while the script
 * still reaches its end. A variable that is not in the answer is held to
 * nothing.
 *
 * The script is followed, not searched: each of its lines must be one this
 * check knows, and a line that is none (`exit 0`, `set +e`, a function, a
 * test with `|| true` or `&&` behind it) leaves the whole script unread. The
 * lines it knows:
 * - `set` with `e`, `u` and `x`, and with `-o pipefail` or not: it makes the
 *   shell stricter, and nothing else;
 * - `echo` with one text in quotes, to the log or to the summary of the job;
 * - a test, `[ "$NAME" = word ]`, alone or with more tests behind `||`: where
 *   all of them test one variable, it is held to their words;
 * - `if` with one test and `; then`, then `else`, then `fi`: where the test
 *   holds, its variable is the word it was tested for; behind the `fi` a
 *   variable is held to what either way holds it to, and to nothing where one
 *   of the two ways does not hold it;
 * - a comment, on a line of its own or behind another, and an empty line.
 * @param {string} script
 * @returns {{ held: Map<string, Set<string>>, unread: string | null }} `unread`: the first line this check does not know, or null.
 */
function heldTo(script) {
  /** @type {Map<string, Set<string>>} */
  let held = new Map()
  /**
   * The conditions that are open: what was held before each, and what its first way held once its `else` is reached.
   * @type {{ before: Map<string, Set<string>>, first: Map<string, Set<string>> | null }[]}
   */
  const open = []
  /**
   * @param {string} name A variable.
   * @param {string[]} words What it is now known to be one of.
   */
  const narrow = (name, words) => {
    const so = held.get(name)
    held.set(name, new Set(so === undefined ? words : words.filter((word) => so.has(word))))
  }
  for (const written of script.split('\n')) {
    // An echo is looked for first: its text may hold a `#`.
    if (ECHO.test(written.trim())) continue
    const line = written
      .trim()
      .replace(/(?:^|\s+)#.*$/, '')
      .replace(/"\$\{([A-Za-z][A-Za-z0-9_]*)\}"/g, '"$$$1"')
    if (line === '' || ECHO.test(line) || STRICTER.test(line)) continue
    const tests = line.split(' || ').map((part) => A_TEST.exec(part))
    if (!tests.includes(null)) {
      const names = [...new Set(tests.map((test) => test?.[1] ?? ''))]
      // Tests of two variables behind `||` hold neither of them to anything.
      if (names.length === 1) narrow(names[0] ?? '', tests.map((test) => test?.[3] ?? ''))
      continue
    }
    const top = open[open.length - 1]
    const condition = A_TEST.exec(/^if (.*); then$/.exec(line)?.[1] ?? '')
    if (condition !== null) {
      open.push({ before: held, first: null })
      held = new Map(held)
      narrow(condition[1] ?? '', [condition[3] ?? ''])
    } else if (line === 'else' && top !== undefined && top.first === null) {
      top.first = held
      held = new Map(top.before)
    } else if (line === 'fi' && top !== undefined) {
      open.pop()
      const other = top.first ?? top.before
      held = new Map([...held].flatMap(([name, words]) => (other.has(name) ? [[name, new Set([...(other.get(name) ?? []), ...words])]] : [])))
    } else {
      return { held: new Map(), unread: line }
    }
  }
  return open.length === 0 ? { held, unread: null } : { held: new Map(), unread: 'an `if` that no `fi` closes' }
}

/**
 * Does the shell that runs a step's script run each of its lines, and stop
 * at one that fails? The shell a runner takes when none is named does, and
 * so do `bash` and `sh` named by that one word. A shell named another way
 * (`bash {0}`, `bash -n {0}`, `pwsh`) is not known to, whatever the script
 * says of itself.
 * @param {Workflow} workflow
 * @param {Entry} job
 * @param {Entry} step
 * @returns {boolean}
 */
function stopsAtAFailure(workflow, job, step) {
  const shell = under(step, 'shell') ?? under(job, 'defaults', 'run', 'shell') ?? under(workflow.top, 'defaults', 'run', 'shell')
  return shell === undefined || shell.text === 'bash' || shell.text === 'sh'
}

/**
 * The jobs a closing job needs whose result it does not test. A result is
 * tested where a step takes it in through `env:`, as
 * `${{ needs.<job>.result }}`, and the step's script holds that variable to
 * `success`, or to `success` and `skipped` (see `heldTo`), in a shell that
 * stops at a line that fails (see `stopsAtAFailure`). A step that runs on a
 * condition of its own, or whose failure is passed over
 * (`continue-on-error`), tests nothing; nor does a step whose script cannot
 * be followed, nor any step of a job whose failure is passed over.
 * @param {Workflow} workflow
 * @param {Entry} job
 * @returns {string[]}
 */
function resultsNotTested(workflow, job) {
  /** @type {Set<string>} */
  const tested = new Set()
  for (const step of passedOver(job) ? [] : stepsOf(job)) {
    if (passedOver(step) || under(step, 'if') !== undefined) continue
    const { held, unread } = heldTo(under(step, 'run')?.text ?? '')
    if (unread !== null || !stopsAtAFailure(workflow, job, step)) continue
    const env = new Map([...(under(job, 'env')?.map ?? []), ...(under(step, 'env')?.map ?? [])])
    for (const [name, taken] of env) {
      const needed = /^\$\{\{\s*needs\.([A-Za-z0-9_-]+)\.result\s*\}\}$/.exec(taken.text ?? '')?.[1]
      const outcomes = [...(held.get(name) ?? [])]
      if (needed !== undefined && outcomes.includes('success') && outcomes.every((outcome) => MAY_PASS.includes(outcome))) tested.add(needed)
    }
  }
  return neededBy(job).filter((needed) => !tested.has(needed))
}

/**
 * The lines of a job's scripts that `heldTo` does not know: the first of each script.
 * @param {Entry} job
 * @returns {string[]}
 */
const linesNotKnown = (job) => stepsOf(job).flatMap((step) => heldTo(under(step, 'run')?.text ?? '').unread ?? [])

/**
 * Does a document name a file? It does where it holds the file's name as a
 * word of its own, behind a path or not, and not as a part of a longer name.
 * @param {string} text
 * @param {string} name The name of the file, without its folder.
 * @returns {boolean}
 */
function namesFile(text, name) {
  for (let at = text.indexOf(name); at !== -1; at = text.indexOf(name, at + 1)) {
    const before = text[at - 1] ?? ''
    const behind = text.slice(at + name.length, at + name.length + 2)
    if (!/[\w.-]/.test(before) && !/^(?:[\w-]|\.\w)/.test(behind)) return true
  }
  return false
}

/**
 * What a document lists under a heading: the name each point of the list
 * begins with, in bold and between backticks.
 * @param {string} text
 * @param {string} heading
 * @returns {string[]}
 */
function listedUnder(text, heading) {
  const lines = text.split(/\r?\n/)
  const from = lines.findIndex((line) => /^#+ /.test(line) && line.replace(/^#+ /, '').trim() === heading)
  if (from === -1) return []
  /** @type {string[]} */
  const out = []
  for (const line of lines.slice(from + 1)) {
    if (/^#+ /.test(line)) break
    const name = /^- (?:\[[ xX]\] )?\*\*`([^`]+)`/.exec(line)?.[1]
    if (name !== undefined) out.push(name)
  }
  return out
}

/**
 * The order of two versions of Node, the older one first. A version that is
 * cut short, as `24` is, stands for the newest of its line.
 * @param {string} a A version, as `major.minor.patch`.
 * @param {string} b
 * @returns {number} Below zero where `a` is the older one.
 */
function byVersion(a, b) {
  /** @param {string} version */
  const parts = (version) =>
    [0, 1, 2].map((index) => (/^[0-9]+$/.test(version.split('.')[index] ?? '') ? Number(version.split('.')[index]) : Number.MAX_SAFE_INTEGER))
  const [x, y] = [parts(a), parts(b)]
  for (const index of [0, 1, 2]) {
    if (x[index] !== y[index]) return (x[index] ?? 0) < (y[index] ?? 0) ? -1 : 1
  }
  return 0
}

/** An action or a workflow of another repository, pinned by a full commit SHA. */
const PINNED = /^[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9_.-]+(?:\/[^@\s]+)?@[0-9a-f]{40}$/
/** A path of this repository: it begins with `./` and never climbs out of it. */
const OWN_PATH = /^\.\/(?!(?:.*\/)?\.\.(?:\/|$))/
/**
 * A comment that names a version, as `# v7.0.1` does: a `v` and a number, or
 * numbers with a point between them, as a word of its own.
 */
const NAMES_A_VERSION = /(?:^|[\s(=@])(?:v[0-9]+(?:\.[0-9]+)*|[0-9]+(?:\.[0-9]+)+)(?:[-+][0-9A-Za-z.-]*[0-9A-Za-z])?(?=$|[\s,;:)]|\.(?:\s|$))/
/** An image pinned by its digest. */
const BY_DIGEST = /^[^\s@]+@sha256:[0-9a-f]{64}$/
/** A job that takes its image from its matrix names it so. */
const FROM_THE_MATRIX = /^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$/

/** A made-up commit and a made-up digest, for the samples below. */
const SHA = '5e'.repeat(20)
const DIGEST = 'c4'.repeat(32)

/**
 * A made-up workflow whose one job, `build`, holds these lines.
 * @param {...string} lines
 * @returns {string[]}
 */
const ofJob = (...lines) => ['on: push', 'permissions: {}', 'jobs:', '  build:', ...lines.map((line) => `    ${line}`)]

/**
 * A made-up workflow whose one job holds these steps.
 * @param {...string} lines
 * @returns {string[]}
 */
const ofSteps = (...lines) => ofJob('runs-on: ubuntu-latest', 'timeout-minutes: 5', 'permissions: {}', 'steps:', ...lines.map((line) => `  ${line}`))

/**
 * @param {string[]} lines
 * @returns {Workflow} A made-up workflow, read.
 */
const sample = (lines) => workflowDefinition('a made-up workflow', lines.join('\n'))

/**
 * @typedef {(workflow: Workflow) => { line: number, what: string }[]} Breaks
 */

/**
 * What every workflow file keeps to. Each row is checked over
 * .github/workflows/, and its reading is held to samples: it names what
 * breaks the rule, each by its own words, and passes what keeps it.
 * @type {{ title: string, breaks: Breaks, broken: [string[], string[]][], kept: string[][] }[]}
 */
const WORKFLOW_RULES = [
  {
    title: 'every workflow file has permissions: {} at its top, and grants nothing there',
    breaks: (workflow) => {
      const stated = under(workflow.top, 'permissions')
      if (stated === undefined) return [{ line: 1, what: 'no permissions at the top' }]
      return stated.map !== undefined && stated.map.size === 0 ? [] : [{ line: stated.line, what: `permissions at the top: ${shown(stated)}` }]
    },
    broken: [
      [['on: push', 'jobs:', '  build:', '    runs-on: ubuntu-latest'], ['no permissions at the top']],
      [['on: push', 'permissions: read-all'], ['permissions at the top: read-all']],
      [['on: push', 'permissions: write-all'], ['permissions at the top: write-all']],
      [['on: push', 'permissions:', '  contents: read'], ['permissions at the top: {"contents":"read"}']],
      [['on: push', 'permissions: { id-token: write }'], ['permissions at the top: {"id-token":"write"}']],
      [['on: push', 'permissions:', 'jobs:'], ['permissions at the top: nothing']],
    ],
    kept: [
      ['on: push', 'permissions: {}'],
      ['on: push', "'permissions': {}"],
      ['on: push', '"permissions": {}'],
      ['on: push', 'permissions:   { }   # each job asks for what it needs'],
    ],
  },
  {
    title: 'every job has permissions of its own: a mapping of what it is granted, or {}',
    breaks: (workflow) => {
      /** @type {{ line: number, what: string }[]} */
      const found = []
      for (const [id, job] of jobsOf(workflow)) {
        const stated = under(job, 'permissions')
        const grants = [...(stated?.map?.values() ?? [])]
        if (stated === undefined) found.push({ line: job.line, what: `the job ${id} has no permissions of its own` })
        else if (stated.map === undefined || grants.some((grant) => !['read', 'write', 'none'].includes(grant.text ?? '')))
          found.push({ line: stated.line, what: `the job ${id} has permissions that are no mapping of grants: ${shown(stated)}` })
      }
      return found
    },
    broken: [
      [ofJob('runs-on: ubuntu-latest'), ['the job build has no permissions of its own']],
      [ofJob('uses: ./.github/workflows/called.yml'), ['the job build has no permissions of its own']],
      [ofJob('runs-on: ubuntu-latest', 'permissions: write-all'), ['the job build has permissions that are no mapping of grants: write-all']],
      [ofJob('runs-on: ubuntu-latest', 'permissions: read-all'), ['the job build has permissions that are no mapping of grants: read-all']],
      [ofJob('runs-on: ubuntu-latest', 'permissions:'), ['the job build has permissions that are no mapping of grants: nothing']],
      [
        ofJob('runs-on: ubuntu-latest', 'permissions:', '  contents: admin'),
        ['the job build has permissions that are no mapping of grants: {"contents":"admin"}'],
      ],
      [[...ofJob('runs-on: ubuntu-latest', 'permissions: {}'), '  ship:', '    runs-on: ubuntu-latest'], ['the job ship has no permissions of its own']],
    ],
    kept: [
      ofJob('runs-on: ubuntu-latest', 'permissions: {}'),
      ofJob('runs-on: ubuntu-latest', 'permissions:', '  contents: read', '  id-token: write', '  actions: none'),
      ofJob('runs-on: ubuntu-latest', 'permissions: { contents: read }'),
      ofJob('uses: ./.github/workflows/called.yml', "'permissions':", '  id-token: write # the called jobs ask for a token'),
    ],
  },
  {
    title: 'every job that runs on a runner has a timeout-minutes',
    breaks: (workflow) => {
      /** @type {{ line: number, what: string }[]} */
      const found = []
      for (const [id, job] of jobsOf(workflow)) {
        const stated = under(job, 'timeout-minutes')
        if (under(job, 'runs-on') === undefined || /^(?:[1-9][0-9]*|\$\{\{.+\}\})$/.test(stated?.text ?? '')) continue
        found.push(
          stated === undefined
            ? { line: job.line, what: `the job ${id} has no timeout-minutes` }
            : { line: stated.line, what: `the job ${id} has a timeout-minutes that is no number of minutes: ${shown(stated)}` },
        )
      }
      return found
    },
    broken: [
      [ofJob('runs-on: ubuntu-latest'), ['the job build has no timeout-minutes']],
      [ofJob('runs-on: ubuntu-latest', 'timeout-minutes:'), ['the job build has a timeout-minutes that is no number of minutes: nothing']],
      [ofJob('runs-on: ubuntu-latest', 'timeout-minutes: 0'), ['the job build has a timeout-minutes that is no number of minutes: 0']],
      [ofJob('runs-on: ubuntu-latest', 'timeout-minutes: soon'), ['the job build has a timeout-minutes that is no number of minutes: soon']],
      [ofJob('runs-on: ubuntu-latest', 'steps:', '  - run: make', '    timeout-minutes: 5'), ['the job build has no timeout-minutes']],
    ],
    kept: [
      ofJob('runs-on: ubuntu-latest', 'timeout-minutes: 5'),
      ofJob('runs-on: ubuntu-latest', "timeout-minutes: '360' # the longest a job may take"),
      ofJob('runs-on: ${{ matrix.os }}', 'timeout-minutes: ${{ matrix.minutes }}'),
      ofJob('uses: ./.github/workflows/called.yml'),
    ],
  },
  {
    title: 'every uses: of a step or a job is a path of this repository, or pinned by a full commit SHA with a version named in a comment behind it',
    breaks: (workflow) => {
      /** @type {{ line: number, what: string }[]} */
      const found = []
      for (const use of usesOf(workflow)) {
        const text = use.text ?? ''
        if (OWN_PATH.test(text)) continue
        if (!PINNED.test(text))
          found.push({ line: use.line, what: `uses: ${shown(use)}, which is neither a path of this repository nor pinned by a full commit SHA` })
        else if (!NAMES_A_VERSION.test(use.comment ?? '')) found.push({ line: use.line, what: `uses: ${text}, with no comment behind it that names a version` })
      }
      return found
    },
    broken: [
      [
        ofSteps('- uses: actions/checkout@v7 # v7.0.1'),
        ['uses: actions/checkout@v7, which is neither a path of this repository nor pinned by a full commit SHA'],
      ],
      [ofSteps('- uses: actions/checkout@main'), ['uses: actions/checkout@main, which is neither a path of this repository nor pinned by a full commit SHA']],
      [ofSteps('- uses: actions/checkout'), ['uses: actions/checkout, which is neither a path of this repository nor pinned by a full commit SHA']],
      [
        ofSteps(`- uses: actions/checkout@${SHA.slice(1)} # v7.0.1`),
        [`uses: actions/checkout@${SHA.slice(1)}, which is neither a path of this repository nor pinned by a full commit SHA`],
      ],
      [
        ofSteps(`- uses: actions/checkout@${SHA}5 # v7.0.1`),
        [`uses: actions/checkout@${SHA}5, which is neither a path of this repository nor pinned by a full commit SHA`],
      ],
      [
        ofSteps(`- uses: actions/checkout@${SHA.toUpperCase()} # v7.0.1`),
        [`uses: actions/checkout@${SHA.toUpperCase()}, which is neither a path of this repository nor pinned by a full commit SHA`],
      ],
      [
        ofSteps(`- uses: docker://alpine:3.24@sha256:${DIGEST}`),
        [`uses: docker://alpine:3.24@sha256:${DIGEST}, which is neither a path of this repository nor pinned by a full commit SHA`],
      ],
      [ofSteps('- uses: ../elsewhere/prepare'), ['uses: ../elsewhere/prepare, which is neither a path of this repository nor pinned by a full commit SHA']],
      [ofSteps('- uses: ./../elsewhere/prepare'), ['uses: ./../elsewhere/prepare, which is neither a path of this repository nor pinned by a full commit SHA']],
      [
        ofSteps(`- uses: ../elsewhere@${SHA} # v7.0.1`),
        [`uses: ../elsewhere@${SHA}, which is neither a path of this repository nor pinned by a full commit SHA`],
      ],
      [ofSteps('- uses:'), ['uses: nothing, which is neither a path of this repository nor pinned by a full commit SHA']],
      [ofSteps(`- uses: actions/checkout@${SHA}`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- uses: actions/checkout@${SHA} # the newest`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- uses: actions/checkout@${SHA} # 7 of them`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- uses: actions/checkout@${SHA} # raised on 2026-11-30`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1x`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- uses: actions/checkout@${SHA}`, '  # v7.0.1'), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- { uses: actions/checkout@${SHA} }`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [ofSteps(`- { uses: actions/checkout@${SHA} } # the newest`), [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`]],
      [
        ofSteps('- { uses: actions/checkout@v7 } # v7.0.1'),
        ['uses: actions/checkout@v7, which is neither a path of this repository nor pinned by a full commit SHA'],
      ],
      [
        ofSteps('- name: Check out # v7.0.1', `  uses: actions/checkout@${SHA}`),
        [`uses: actions/checkout@${SHA}, with no comment behind it that names a version`],
      ],
      [
        ['jobs:', '  call: # v1.2.0', '    permissions: {}', `    uses: sample-owner/sample-workflows/.github/workflows/called.yml@${SHA}`],
        [`uses: sample-owner/sample-workflows/.github/workflows/called.yml@${SHA}, with no comment behind it that names a version`],
      ],
      [
        ofJob('permissions: {}', 'uses: sample-owner/sample-workflows/.github/workflows/called.yml@main'),
        ['uses: sample-owner/sample-workflows/.github/workflows/called.yml@main, which is neither a path of this repository nor pinned by a full commit SHA'],
      ],
      [
        ofJob('permissions: {}', `uses: sample-owner/sample-workflows/.github/workflows/called.yml@${SHA}`),
        [`uses: sample-owner/sample-workflows/.github/workflows/called.yml@${SHA}, with no comment behind it that names a version`],
      ],
    ],
    kept: [
      ofSteps('- uses: ./'),
      ofSteps('- uses: ./ # the action is the root of this repository'),
      ofSteps('- uses: ./.github/actions/prepare'),
      ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`),
      ofSteps(`- uses: actions/checkout@${SHA}    #   v7 and a word more`),
      ofSteps(`- uses: actions/checkout@${SHA} # 7.0.1`),
      ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1-rc.2`),
      ofSteps(`- uses: actions/checkout@${SHA} # raised by hand to v7.0.1.`),
      ofSteps(`- uses: actions/checkout@${SHA} # tag=v7.0.1, of 2026-11-30`),
      ofSteps(`- uses: sample-owner/sample-action/of/a/folder@${SHA} # v4.39.5`),
      ofSteps('- name: Check out', `  uses: actions/checkout@${SHA} # v7.0.1`),
      ofSteps(`- 'uses': 'actions/checkout@${SHA}' # v7.0.1`),
      ofSteps(`- { uses: actions/checkout@${SHA} } # v7.0.1`),
      ofSteps(`- { name: Check out, uses: actions/checkout@${SHA}, with: { persist-credentials: false } }   # v7.0.1`),
      ofJob('permissions: {}', 'uses: ./.github/workflows/called.yml'),
      ofJob('permissions: {}', `uses: sample-owner/sample-workflows/.github/workflows/called.yml@${SHA} # v1.2.0`),
      ofJob('permissions: {}', `uses: sample-owner/.github/.github/workflows/called.yml@${SHA} # v1.2.0`),
    ],
  },
  {
    title: 'every line of a workflow file that begins with uses: is read as the uses: of a step or a job',
    breaks: (workflow) => {
      // A step between braces is read too, and its line begins with no uses:. It makes up for no line that is not read.
      const read = new Set(usesOf(workflow).map((use) => use.line))
      return workflow.text
        .split('\n')
        .flatMap((line, index) =>
          /^\s*(?:-\s+)?(?:uses|'uses'|"uses")\s*:/.test(line) && !read.has(index + 1)
            ? [{ line: index + 1, what: `a line that begins with uses: and is the uses: of no step or job: ${line.trim()}` }]
            : [],
        )
    },
    broken: [
      [ofSteps('- with:', '    uses: actions/checkout@v7'), ['a line that begins with uses: and is the uses: of no step or job: uses: actions/checkout@v7']],
      [
        ofSteps('- uses: ./', '- run: |', '    uses: actions/checkout@v7'),
        ['a line that begins with uses: and is the uses: of no step or job: uses: actions/checkout@v7'],
      ],
      [
        ['on: push', 'permissions: {}', 'uses: actions/checkout@v7'],
        ['a line that begins with uses: and is the uses: of no step or job: uses: actions/checkout@v7'],
      ],
      [
        ofSteps('- { uses: ./ }', '- with:', '    list:', '      - "uses": actions/checkout@v7'),
        ['a line that begins with uses: and is the uses: of no step or job: - "uses": actions/checkout@v7'],
      ],
    ],
    kept: [
      ofSteps('- uses: ./', '- name: Check out', "  'uses': ./", '- run: echo uses'),
      ofJob('permissions: {}', 'uses: ./.github/workflows/called.yml'),
      ofSteps('- run: make'),
      ofSteps('- { uses: ./ }', '- { name: Check out, uses: ./ }'),
    ],
  },
  {
    title: 'every path of this repository that a uses: names is one these checks read: the action at the root for a step, a workflow file for a job',
    breaks: (workflow) =>
      jobsOf(workflow)
        .flatMap(([, job]) => [job, ...stepsOf(job)].map((holder) => ({ use: under(holder, 'uses'), called: holder === job })))
        .flatMap(({ use, called }) => {
          const text = use?.text ?? ''
          // An action kept in a folder of this repository has steps and pins of its own, and no check here reads them.
          if (use === undefined || !OWN_PATH.test(text) || (called ? /^\.\/\.github\/workflows\/[^/]+\.ya?ml$/.test(text) : text === './')) return []
          return [{ line: use.line, what: `uses: ${text}, which no check here reads` }]
        }),
    broken: [
      [ofSteps('- uses: ./.github/actions/prepare'), ['uses: ./.github/actions/prepare, which no check here reads']],
      [ofSteps('- name: Prepare', '  uses: ./prepare # of this repository'), ['uses: ./prepare, which no check here reads']],
      [ofSteps('- uses: ./.github/workflows/called.yml'), ['uses: ./.github/workflows/called.yml, which no check here reads']],
      [ofSteps('- uses: ./.'), ['uses: ./., which no check here reads']],
      [ofJob('permissions: {}', 'uses: ./'), ['uses: ./, which no check here reads']],
      [ofJob('permissions: {}', 'uses: ./.github/workflows/deeper/called.yml'), ['uses: ./.github/workflows/deeper/called.yml, which no check here reads']],
      [ofJob('permissions: {}', 'uses: ./elsewhere/called.yml'), ['uses: ./elsewhere/called.yml, which no check here reads']],
      [ofJob('permissions: {}', 'uses: ./.github/workflows/called.yml.txt'), ['uses: ./.github/workflows/called.yml.txt, which no check here reads']],
    ],
    kept: [
      ofSteps('- uses: ./ # the action is the root of this repository'),
      ofSteps("- name: Post", "  'uses': './'"),
      ofJob('permissions: {}', 'uses: ./.github/workflows/called.yml'),
      ofJob('permissions: {}', "uses: './.github/workflows/called.yaml' # in quotes"),
      ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '- run: make'),
      ofSteps(`- uses: sample-owner/sample-action/of/a/folder@${SHA} # v4.39.5`),
    ],
  },
  {
    title: 'every step that uses actions/checkout sets persist-credentials: false',
    breaks: (workflow) =>
      jobsOf(workflow)
        .flatMap(([, job]) => stepsOf(job))
        .filter((step) => /^actions\/checkout(?:[@/]|$)/i.test(under(step, 'uses')?.text ?? '') && under(step, 'with', 'persist-credentials')?.text !== 'false')
        .map((step) => ({ line: under(step, 'uses')?.line ?? step.line, what: 'a checkout that does not set persist-credentials: false' })),
    broken: [
      [ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`), ['a checkout that does not set persist-credentials: false']],
      [
        ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '  with:', '    persist-credentials: true'),
        ['a checkout that does not set persist-credentials: false'],
      ],
      [ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '  with:', '    fetch-depth: 0'), ['a checkout that does not set persist-credentials: false']],
      [
        ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '  env:', '    persist-credentials: false'),
        ['a checkout that does not set persist-credentials: false'],
      ],
      [ofSteps(`- uses: Actions/Checkout@${SHA} # v7.0.1`), ['a checkout that does not set persist-credentials: false']],
      [ofSteps('- uses: actions/checkout@v7', '  with:', '    persist-credentials:'), ['a checkout that does not set persist-credentials: false']],
      [
        ofSteps(
          `- uses: actions/checkout@${SHA} # v7.0.1`,
          '  with:',
          '    persist-credentials: false',
          `- uses: actions/checkout@${SHA} # v7.0.1`,
          '  with:',
          '    path: twice',
        ),
        ['a checkout that does not set persist-credentials: false'],
      ],
    ],
    kept: [
      ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '  with:', '    persist-credentials: false'),
      ofSteps(`- uses: actions/checkout@${SHA} # v7.0.1`, '  with:', '    fetch-depth: 0', "    persist-credentials: 'false' # the token is not left on disk"),
      ofSteps('- with:', '    persist-credentials: false', `  uses: actions/checkout@${SHA} # v7.0.1`),
      ofSteps(`- uses: actions/setup-node@${SHA} # v7.1.0`, '- uses: ./'),
    ],
  },
  {
    title: 'no workflow is started by pull_request_target or workflow_run',
    breaks: (workflow) => {
      const events = eventsOf(workflow)
      const line = under(workflow.top, 'on')?.line ?? 1
      if (events.length === 0) return [{ line, what: 'no event that starts it can be read' }]
      return events
        .filter((event) => ['pull_request_target', 'workflow_run'].includes(event.toLowerCase()))
        .map((event) => ({ line, what: `is started by ${event}` }))
    },
    broken: [
      [['on: pull_request_target', 'permissions: {}'], ['is started by pull_request_target']],
      [['on: [push, workflow_run]', 'permissions: {}'], ['is started by workflow_run']],
      [['on:', '  - push', '  - pull_request_target'], ['is started by pull_request_target']],
      [['on:', '  pull_request_target:', '    types: [opened]'], ['is started by pull_request_target']],
      [['on:', '  push:', '  workflow_run:', '    workflows: [CI]', '    types:', '      - completed'], ['is started by workflow_run']],
      [['"on": { pull_request_target: {}, workflow_run: {} }'], ['is started by pull_request_target', 'is started by workflow_run']],
      [['on: Pull_Request_Target', 'permissions: {}'], ['is started by Pull_Request_Target']],
      [['on:', '  push:', '  WORKFLOW_RUN:', '    workflows: [CI]'], ['is started by WORKFLOW_RUN']],
      [['permissions: {}', 'jobs:'], ['no event that starts it can be read']],
      [['on:', 'permissions: {}'], ['no event that starts it can be read']],
      [['on: [push, { pull_request_target: {} }]', 'permissions: {}'], ['no event that starts it can be read']],
      [['on:', '  - push', '  - pull_request_target:', '      types: [opened]'], ['no event that starts it can be read']],
      [['on: [push, [workflow_run]]'], ['no event that starts it can be read']],
    ],
    kept: [
      ['on: push'],
      ['on: [push, pull_request]'],
      ["'on': workflow_dispatch"],
      [
        'on:',
        '  pull_request:',
        '  push:',
        '    branches:',
        '      - main',
        '  schedule:',
        "    - cron: '17 6 * * *'",
        '  workflow_dispatch:',
        '  workflow_call:',
      ],
    ],
  },
  {
    title: 'no run: script holds an expression: a value reaches a script through env:',
    breaks: (workflow) =>
      jobsOf(workflow)
        .flatMap(([, job]) => stepsOf(job))
        .flatMap((step) => under(step, 'run') ?? [])
        .filter((run) => run.text === undefined || run.text.includes('${{'))
        .map((run) => ({
          line: run.line,
          what:
            run.text === undefined
              ? `a run: that is no text: ${shown(run)}`
              : `a run: script that holds an expression: ${/\$\{\{[\s\S]*?(?:\}\}|$)/.exec(run.text)?.[0]}`,
        })),
    broken: [
      [ofSteps('- run: echo ${{ github.event.pull_request.title }}'), ['a run: script that holds an expression: ${{ github.event.pull_request.title }}']],
      [
        ofSteps('- name: Say it', '  run: echo "${{ github.head_ref }}" # the name of the branch'),
        ['a run: script that holds an expression: ${{ github.head_ref }}'],
      ],
      [ofSteps('- run: |', '    set -euo pipefail', '    echo "${{ inputs.text }}"'), ['a run: script that holds an expression: ${{ inputs.text }}']],
      [ofSteps('- run: >-', '    echo', '    ${{ matrix.os }}'), ['a run: script that holds an expression: ${{ matrix.os }}']],
      [ofSteps("- run: 'echo ${{ github.actor }}'"), ['a run: script that holds an expression: ${{ github.actor }}']],
      [ofSteps('- run: echo ${{ github.sha'), ['a run: script that holds an expression: ${{ github.sha']],
      [ofSteps('- run: [make, test]'), ['a run: that is no text: ["make","test"]']],
    ],
    kept: [
      ofSteps('- env:', '    TITLE: ${{ github.event.pull_request.title }}', '  run: echo "$TITLE"'),
      ofSteps('- if: ${{ !cancelled() }}', '  run: |', '    set -euo pipefail', '    echo "${TITLE} $ {{ and no expression }}"'),
      ofSteps('- uses: ./', '  with:', '    message: ${{ github.sha }}'),
    ],
  },
  {
    title: 'every image a job runs in, or beside, is pinned by a digest',
    breaks: (workflow) => {
      /** @type {{ line: number, what: string }[]} */
      const found = []
      for (const [, job] of jobsOf(workflow)) {
        /**
         * @param {Entry | undefined} stated A container, a service, or what the matrix gives in the place of one.
         * @param {boolean} followed Is it what the matrix gave?
         */
        const look = (stated, followed) => {
          if (stated === undefined || stated.text === '') return
          const image = stated.map === undefined ? stated : stated.map.get('image')
          const text = image?.text
          const name = FROM_THE_MATRIX.exec(text ?? '')?.[1]
          if (image === undefined || text === undefined) {
            found.push({ line: stated.line, what: `a container that names no image: ${shown(stated)}` })
          } else if (name !== undefined && !followed) {
            const given = matrixValues(job, name)
            if (given === null) found.push({ line: image.line, what: `an image this check cannot follow into the matrix: ${text}` })
            else for (const value of given) look(value, true)
          } else if (!BY_DIGEST.test(text) && text !== '') {
            found.push({ line: image.line, what: `the image ${text} is not pinned by a digest` })
          }
        }
        look(under(job, 'container'), false)
        const services = under(job, 'services')
        if (services !== undefined && services.map === undefined && services.text !== '')
          found.push({ line: services.line, what: `services this check cannot read: ${shown(services)}` })
        for (const service of services?.map?.values() ?? []) look(service, false)
      }
      return found
    },
    broken: [
      [ofJob('container: node:24'), ['the image node:24 is not pinned by a digest']],
      [ofJob(`container: node:24@sha256:${DIGEST.slice(1)}`), [`the image node:24@sha256:${DIGEST.slice(1)} is not pinned by a digest`]],
      [ofJob(`container: node:24@sha256:${DIGEST.toUpperCase()}`), [`the image node:24@sha256:${DIGEST.toUpperCase()} is not pinned by a digest`]],
      [ofJob('container:', '  image: alpine:3.24'), ['the image alpine:3.24 is not pinned by a digest']],
      [ofJob('container:', '  options: --cpus 1'), ['a container that names no image: {"options":"--cpus 1"}']],
      [ofJob('services:', '  store:', '    image: postgres:17'), ['the image postgres:17 is not pinned by a digest']],
      [ofJob('services: ${{ fromJSON(vars.SERVICES) }}'), ['services this check cannot read: ${{ fromJSON(vars.SERVICES) }}']],
      [ofJob('services:', '  - image: postgres:17'), ['services this check cannot read: [{"image":"postgres:17"}]']],
      [ofJob('container: ${{ inputs.image }}'), ['the image ${{ inputs.image }} is not pinned by a digest']],
      [
        ofJob(
          'container: ${{ matrix.container }}',
          'strategy:',
          '  matrix:',
          '    include:',
          '      - name: one',
          `        container: debian:13@sha256:${DIGEST}`,
          '      - name: two',
          '        container: debian:13',
        ),
        ['the image debian:13 is not pinned by a digest'],
      ],
      [
        ofJob(
          'container:',
          '  image: ${{ matrix.image }}',
          'strategy:',
          '  matrix:',
          '    image:',
          '      - alpine:3.24',
          `      - alpine:3.24@sha256:${DIGEST}`,
        ),
        ['the image alpine:3.24 is not pinned by a digest'],
      ],
      [
        ofJob('container: ${{ matrix.container }}', 'strategy:', '  matrix: ${{ fromJSON(needs.plan.outputs.matrix) }}'),
        ['an image this check cannot follow into the matrix: ${{ matrix.container }}'],
      ],
      [
        ofJob('container: ${{ matrix.container }}', 'strategy:', '  matrix:', '    include: ${{ fromJSON(needs.plan.outputs.legs) }}'),
        ['an image this check cannot follow into the matrix: ${{ matrix.container }}'],
      ],
      [
        ofJob('container: ${{ matrix.container }}', 'strategy:', '  matrix:', "    container: ['${{ matrix.other }}']"),
        ['the image ${{ matrix.other }} is not pinned by a digest'],
      ],
      [
        ofJob(
          'container: ${{ matrix.container }}',
          'strategy:',
          '  matrix:',
          `    container: ['debian:13@sha256:${DIGEST}']`,
          '    exclude:',
          '      - os: none',
        ),
        ['an image this check cannot follow into the matrix: ${{ matrix.container }}'],
      ],
    ],
    kept: [
      ofJob('runs-on: ubuntu-latest'),
      ofJob(`container: node:24@sha256:${DIGEST}`),
      ofJob('container:', `  image: registry.example.test/sample-owner/sample-image:1.2@sha256:${DIGEST} # raised by hand`),
      ofJob('services:', '  store:', `    image: postgres:17@sha256:${DIGEST}`, '    ports:', '      - 5432'),
      ofJob('services:'),
      ofJob('services: {}'),
      ofJob(
        'container: ${{ matrix.container }}',
        'strategy:',
        '  matrix:',
        '    include:',
        '      - name: one',
        `        container: debian:13@sha256:${DIGEST}`,
        '      - name: on the runner itself',
      ),
      ofJob('container: ${{ matrix.container }}', 'strategy:', '  matrix:', '    os: [ubuntu-latest]'),
    ],
  },
]

/**
 * Everything in .github/workflows/ that breaks a rule.
 * @param {Breaks} breaks
 * @returns {string[]} Each as `.github/workflows/file.yml:line what`.
 */
function acrossWorkflows(breaks) {
  return workflowFiles().flatMap((workflow) => breaks(workflow).map((found) => `${workflow.name}:${found.line} ${found.what}`))
}

/**
 * The jobs that may ask for an identity token of their run, as the documents
 * name them: the job of the self-test that runs the keyless route with a
 * token of the run (docs/design.md), the keyless post of the canary, the job
 * that publishes the Scorecard results, and the probe that prints what a
 * token states, with the workflow that calls it (docs/releasing.md).
 */
const TOKEN_JOBS = [
  '.github/workflows/canary.yml: keyless',
  '.github/workflows/probe-claims.yml: with-deployment',
  '.github/workflows/probe-claims.yml: without-deployment',
  '.github/workflows/probe.yml: claims',
  '.github/workflows/scorecard.yml: analysis',
  '.github/workflows/selftest.yml: keyless',
]

/** The closing job of each workflow that a ruleset requires of a pull request: its file, and the name the check goes by. */
const REQUIRED_CHECKS = [
  ['ci.yml', 'ci'],
  ['selftest.yml', 'selftest'],
]

// ---- Reading how a file is written ----

/**
 * @typedef {'ascii' | 'tab' | 'trailing' | 'ending'} Rule
 */

/**
 * What is wrong with the way a file is written.
 * - `ascii`: a character that is not a printable ASCII character, a tab or a line break.
 * - `tab`: a tab.
 * - `trailing`: a blank at the end of a line.
 * - `ending`: the file does not end with one line break. A file with nothing in it has no line to end.
 *
 * A checkout may write every line break as CR LF: that is one line break. A
 * CR anywhere else is a character of the first kind.
 * @param {Uint8Array} bytes
 * @returns {{ rule: Rule, line: number }[]}
 */
function writtenWrong(bytes) {
  let text = Buffer.from(bytes).toString('latin1') // one character for each byte
  if (text.includes('\r\n') && !/(?<!\r)\n/.test(text)) text = text.replaceAll('\r\n', '\n')
  /** @type {{ rule: Rule, line: number }[]} */
  const found = []
  const lines = text.split('\n')
  lines.forEach((line, index) => {
    if (/[^\t\x20-\x7e]/.test(line)) found.push({ rule: 'ascii', line: index + 1 })
    if (line.includes('\t')) found.push({ rule: 'tab', line: index + 1 })
    if (/[ \t]$/.test(line)) found.push({ rule: 'trailing', line: index + 1 })
  })
  if (text !== '' && (!text.endsWith('\n') || text.endsWith('\n\n'))) found.push({ rule: 'ending', line: lines.length })
  return found
}

/**
 * @param {string} file
 * @param {Rule} rule
 * @returns {number[]} The lines of a file that break a rule; none when the file is not there any more.
 */
function linesBreaking(file, rule) {
  const bytes = bytesOf(file)
  if (bytes === null) return []
  return writtenWrong(bytes)
    .filter((found) => found.rule === rule)
    .map((found) => found.line)
}

/** A moment, for a file that another program may be in the middle of saving. */
const moment = () => new Promise((resolve) => setTimeout(resolve, 25))

/**
 * Where the files under a folder break one rule of writing. The folder is
 * listed and read at the moment of the call. A file that breaks the rule is
 * read once more, a moment later, before it is named: another program may be
 * in the middle of saving it.
 * @param {string} folder
 * @param {Rule} rule
 * @returns {Promise<{ files: number, found: string[] }>}
 */
async function wronglyWritten(folder, rule) {
  const files = filesUnder(folder)
  /** @type {string[]} */
  const found = []
  for (const file of files) {
    let lines = linesBreaking(file, rule)
    if (lines.length > 0) {
      await moment()
      lines = linesBreaking(file, rule)
    }
    if (lines.length === 0) continue
    const more = lines.length > 8 ? ` and ${lines.length - 8} more` : ''
    found.push(`${named(file)}: line ${lines.slice(0, 8).join(', ')}${more}`)
  }
  return { files: files.length, found }
}

/**
 * The addresses a text holds: a scheme, `://` and a host. A scheme with
 * nothing behind it, and one followed by a placeholder, are none.
 * @param {string} text
 * @returns {string[]}
 */
function urlsIn(text) {
  return [...text.matchAll(/[A-Za-z][A-Za-z0-9+.-]*:\/\/[A-Za-z0-9[][^\s'"`<>()]*/g)].map((match) => match[0].replace(/[.,;:!?]+$/, ''))
}

// ---- The checks ----

describe('package.json', () => {
  /** @returns {Record<string, unknown>} */
  const read = () => JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8'))

  test('says that the files are ES modules', () => {
    assert.equal(read()['type'], 'module')
  })

  for (const key of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies']) {
    test(`has no ${key}`, () => {
      assert.equal(Object.hasOwn(read(), key), false)
    })
  }

  test('has typescript and @types/node as its development dependencies, and no other', () => {
    const dev = read()['devDependencies']
    assert.ok(dev !== null && typeof dev === 'object', 'package.json has no devDependencies')
    assert.deepEqual(Object.keys(dev).sort(), ['@types/node', 'typescript'])
  })

  test('has no build step', () => {
    const scripts = read()['scripts'] ?? {}
    assert.equal(Object.hasOwn(scripts, 'build'), false)
  })
})

describe('what the source imports', () => {
  test('src/ holds .mjs files, and nothing else', () => {
    const names = sourceFiles().map((source) => source.name)
    assert.ok(names.length > 0, 'src/ holds no file')
    assert.deepEqual(
      names.filter((name) => !name.endsWith('.mjs')),
      [],
    )
  })

  test('every file in src/ can be read by the checks below, and its brackets pair up as they read it', () => {
    for (const source of sourceFiles()) {
      const tokens = tokensIn(source)
      assert.ok(tokens.length > 0, `${source.name} holds no code`)
      assert.ok(paired(tokens), `${source.name} is not read as it is written: its brackets do not pair up`)
    }
  })

  test('every line of src/ that starts with import is seen as an import', () => {
    for (const source of sourceFiles()) {
      const lines = source.text.split('\n').filter((line) => /^import[\s{*'"]/.test(line)).length
      const seen = importsOf(tokensIn(source)).imports.filter((entry) => entry.kind === 'static').length
      assert.equal(seen, lines, `${source.name}: ${lines} line(s) start with import, and ${seen} import(s) were read`)
    }
  })

  test('every import in src/ names its module as one string on the page', () => {
    /** @type {string[]} */
    const unread = []
    for (const source of sourceFiles()) {
      for (const line of importsOf(tokensIn(source)).unread) unread.push(`${source.name}:${line}`)
    }
    assert.deepEqual(unread, [])
  })

  test('every import in src/ is a node: built-in or a relative .mjs file inside src/', () => {
    /** @type {string[]} */
    const refused = []
    let seen = 0
    for (const source of sourceFiles()) {
      for (const entry of importsOf(tokensIn(source)).imports) {
        seen += 1
        const why = refusedSpecifier(entry.specifier, source.file)
        if (why !== null) refused.push(`${source.name}:${entry.line} ${entry.specifier} ${why}`)
      }
    }
    assert.ok(seen > 0, 'no import was read in src/')
    assert.deepEqual(refused, [])
  })

  test('every relative import in src/ names a file that is there', () => {
    const there = new Set(sourceFiles().map((source) => source.name))
    /** @type {string[]} */
    const missing = []
    for (const source of sourceFiles()) {
      for (const entry of importsOf(tokensIn(source)).imports) {
        if (!entry.specifier.startsWith('.')) continue
        const target = named(path.resolve(path.dirname(source.file), entry.specifier))
        if (!there.has(target)) missing.push(`${source.name}:${entry.line} ${entry.specifier}`)
      }
    }
    assert.deepEqual(missing, [])
  })
})

describe('what the source leaves alone', () => {
  for (const row of LEFT_ALONE) {
    test(row.title, () => {
      assert.deepEqual(across(row.find), [])
    })
  }

  /** @param {Finder} find */
  const outsideTheEntryPoint = (find) => across(find).filter((found) => !found.startsWith('src/main.mjs:'))

  test('no file in src/ but the entry point names stdout: every other line goes through the logger', () => {
    assert.deepEqual(outsideTheEntryPoint(either(words('stdout'), strings('stdout'))), [])
  })

  test('no file in src/ but the entry point names process: what a step touches is handed to it', () => {
    assert.deepEqual(outsideTheEntryPoint(either(words('process'), strings('process'))), [])
  })
})

describe('the files the source touches', () => {
  test('node:fs is imported in one place, src/core.mjs, and for appendFileSync alone', () => {
    /** @type {string[]} */
    const found = []
    for (const source of sourceFiles()) {
      for (const entry of importsOf(tokensIn(source)).imports) {
        if (moduleNamed(entry.specifier, 'fs')) found.push(`${source.name}: ${entry.kind} ${entry.clause.join(' ')} from ${entry.specifier}`)
      }
    }
    assert.deepEqual(found, ['src/core.mjs: static { appendFileSync } from node:fs'])
  })

  test('appendFileSync is named in that import and called in one place', () => {
    /** @type {string[]} */
    const uses = []
    for (const source of sourceFiles()) {
      const tokens = tokensIn(source)
      tokens.forEach((token, index) => {
        if (token.type !== 'word' || token.value !== 'appendFileSync') return
        uses.push(`${source.name}: ${is(tokens, index + 1, 'punct', '(') ? 'called' : 'named'}`)
      })
    }
    assert.deepEqual(uses, ['src/core.mjs: named', 'src/core.mjs: called'])
  })

  test('the logger appends to the file GITHUB_OUTPUT names, for an output and for nothing else', async () => {
    const { createCore } = await loggerModule()
    /** @type {string[]} */
    const appended = []
    const made = createCore({
      env: { ...OTHER_RUNNER_FILES, GITHUB_OUTPUT: OUTPUTS_FILE },
      write: () => {},
      appendFile: (file) => {
        appended.push(file)
      },
    })
    const { output: _output, ...others } = made
    for (const method of Object.values(others)) method('a-made-up-value-0001')
    assert.deepEqual(appended, [])
    made.output('ok', 'true')
    assert.deepEqual(appended, [OUTPUTS_FILE])
  })

  test('src/ names the outputs file in one place, and no other file of the runner', () => {
    assert.deepEqual(across(strings(...Object.keys(OTHER_RUNNER_FILES))), [])
    assert.deepEqual(
      across(strings('GITHUB_OUTPUT')).map((found) => found.slice(0, found.indexOf(':'))),
      ['src/core.mjs'],
    )
  })
})

describe('action.yml and the source: the inputs', () => {
  test('action.yml names the eleven inputs of the action', () => {
    assert.deepEqual(sorted(inputNames()), sorted(Object.keys(INPUTS)))
  })

  test('the source reads every input by a name that is one string on the page', () => {
    assert.deepEqual(handedAcross('input').unread, [])
  })

  test('the inputs of action.yml are exactly the names the source reads through core.input(...)', () => {
    assert.deepEqual(sorted(new Set(handedAcross('input').names)), sorted(inputNames()))
  })

  test('an input the source reads straight from the environment is one action.yml names', () => {
    const known = new Set(inputNames().map(variableOf))
    /** @type {string[]} */
    const unknown = []
    for (const source of sourceFiles()) {
      for (const token of tokensIn(source)) {
        if (!isText(token)) continue
        for (const match of token.value.matchAll(/\bINPUT_[A-Za-z0-9_-]+/g)) {
          if (!known.has(match[0])) unknown.push(`${source.name}:${token.line} ${match[0]}`)
        }
      }
    }
    assert.deepEqual(unknown, [])
  })

  test('no input is marked as required: each can be left out by itself', () => {
    const required = inputNames().filter((name) => (textAt('inputs', name, 'required') ?? 'false') !== 'false')
    assert.deepEqual(required, [])
  })

  test('action.yml gives allow-mentions, fail-on-error, retries and timeout their defaults, and no other input one', () => {
    const expected = Object.fromEntries(Object.entries(INPUTS).filter(([, value]) => value !== null))
    assert.deepEqual(defaults(), expected)
  })

  test('the default of retries is the RETRIES_DEFAULT of the source', async () => {
    const inputs = await inputsModule()
    assert.equal(inputs.RETRIES_DEFAULT, 3)
    assert.equal(textAt('inputs', 'retries', 'default'), String(inputs.RETRIES_DEFAULT))
  })

  test('the default of timeout is the TIMEOUT_DEFAULT_S of the source', async () => {
    const inputs = await inputsModule()
    assert.equal(inputs.TIMEOUT_DEFAULT_S, 60)
    assert.equal(textAt('inputs', 'timeout', 'default'), String(inputs.TIMEOUT_DEFAULT_S))
  })

  test('the default of allow-mentions is one of the MENTION_MODES of the source', async () => {
    const inputs = await inputsModule()
    assert.ok(Array.isArray(inputs.MENTION_MODES), 'the source exports no MENTION_MODES')
    assert.ok(inputs.MENTION_MODES.includes(givenAt('inputs', 'allow-mentions', 'default')))
  })

  test('an input left out is read as the default action.yml gives it', async () => {
    const left = await readWith(ASKED)
    const given = await readWith({ ...ASKED, ...defaults() })
    assert.deepEqual(left, given)
    assert.equal(left.allowMentions, 'none')
    assert.equal(left.retries, 3)
    assert.equal(left.timeoutMs, 60_000)
  })

  test('fail-on-error left out is read as the default action.yml gives it: a failed post fails the step', async () => {
    const { readFailOnError } = await inputsModule()
    assert.equal(readFailOnError(await coreWith(ASKED)), true)
    assert.equal(readFailOnError(await coreWith({ ...ASKED, 'fail-on-error': givenAt('inputs', 'fail-on-error', 'default') })), true)
  })

  test('the modes action.yml describes for allow-mentions are none, users and all, the MENTION_MODES of the source', async () => {
    const inputs = await inputsModule()
    const described = quoted(givenAt('inputs', 'allow-mentions', 'description')).filter((word) => /^[a-z]+$/.test(word))
    assert.deepEqual(sorted(described), ['all', 'none', 'users'])
    assert.deepEqual(sorted(inputs.MENTION_MODES), ['all', 'none', 'users'])
  })

  test('each mode action.yml describes for allow-mentions is read as it is written', async () => {
    const described = quoted(givenAt('inputs', 'allow-mentions', 'description')).filter((word) => /^[a-z]+$/.test(word))
    assert.ok(described.length > 0, 'action.yml describes no mode')
    for (const mode of described) {
      assert.equal((await readWith({ ...ASKED, 'allow-mentions': mode })).allowMentions, mode)
    }
  })

  /**
   * The two inputs that are numbers: the range each may lie in, the constants
   * of the source that keep it there, and where the value read ends up.
   * @type {{ input: string, low: number, high: number, kept: (inputs: Record<string, any>) => number[], of: (config: Record<string, any>) => number }[]}
   */
  const RANGES = [
    { input: 'retries', low: 0, high: 5, kept: (inputs) => [0, inputs['RETRIES_MAX']], of: (config) => config['retries'] },
    { input: 'timeout', low: 15, high: 180, kept: (inputs) => [inputs['TIMEOUT_MIN_S'], inputs['TIMEOUT_MAX_S']], of: (config) => config['timeoutMs'] / 1000 },
  ]
  for (const range of RANGES) {
    /** The range the description of the input states, as `<low> to <high>`. */
    const stated = () => {
      const match = /\b([0-9]+) to ([0-9]+)\b/.exec(givenAt('inputs', range.input, 'description'))
      assert.ok(match !== null, `action.yml states no range for ${range.input}`)
      return { low: Number(match[1]), high: Number(match[2]) }
    }
    /** @param {number} value */
    const read = (value) => readWith({ ...ASKED, [range.input]: String(value) })

    test(`action.yml states the range of ${range.input} as ${range.low} to ${range.high}`, () => {
      assert.deepEqual(stated(), { low: range.low, high: range.high })
    })

    test(`the constants of the source keep ${range.input} to ${range.low} to ${range.high}`, async () => {
      assert.deepEqual(range.kept(await inputsModule()), [range.low, range.high])
    })

    test(`${range.input} is read at both ends of the range action.yml states, and refused one past each`, async () => {
      const { InputError } = await inputsModule()
      const { low, high } = stated()
      assert.equal(range.of(await read(low)), low)
      assert.equal(range.of(await read(high)), high)
      await assert.rejects(read(low - 1), InputError)
      await assert.rejects(read(high + 1), InputError)
    })

    test(`the default of ${range.input} lies in the range action.yml states`, () => {
      const { low, high } = stated()
      const value = Number(givenAt('inputs', range.input, 'default'))
      assert.ok(value >= low && value <= high)
    })
  }
})

describe('action.yml and the source: the outputs', () => {
  test('action.yml names the five outputs of the action', () => {
    assert.deepEqual(sorted(outputNames()), sorted(OUTPUTS))
  })

  test('the source writes every output by a name that is one string on the page', () => {
    assert.deepEqual(handedAcross('output').unread, [])
  })

  test('the outputs of action.yml are exactly the names the source passes to core.output(...)', () => {
    assert.deepEqual(sorted(new Set(handedAcross('output').names)), sorted(outputNames()))
  })

  const STEPS = [
    { title: 'a step whose inputs are refused', env: {}, answers: false, ok: false },
    { title: 'a step that posts', env: { [variableOf('webhook')]: ADDRESS, [variableOf('message')]: 'hello' }, answers: true, ok: true },
  ]
  for (const scene of STEPS) {
    test(`${scene.title} writes each output of action.yml once, into the outputs file`, async () => {
      /** @type {{ file: string, text: string }[]} */
      const appended = []
      const { run } = await stepModule()
      const { result } = await run({
        env: { ...scene.env, ...OTHER_RUNNER_FILES, GITHUB_OUTPUT: OUTPUTS_FILE },
        write: () => {},
        appendFile: (file, text) => {
          appended.push({ file, text })
        },
        transport: async () => {
          assert.ok(scene.answers, 'a step whose inputs are refused makes no request')
          return { kind: 'answer', status: 200, retryAfter: undefined, body: Buffer.from(JSON.stringify({ id: 'MSG-000321', ok: true })), truncated: false }
        },
        now: () => 0,
        sleep: async () => {},
        random: () => 0.5,
        uuid: () => '00000000-0000-4000-8000-000000000000',
      })
      assert.equal(result.ok, scene.ok)
      assert.deepEqual(sorted(appended.map((entry) => entry.text.slice(0, entry.text.indexOf('<<')))), sorted(outputNames()))
      assert.deepEqual([...new Set(appended.map((entry) => entry.file))], [OUTPUTS_FILE])
    })
  }
})

describe('action.yml: how the action runs', () => {
  test('runs.using is node24', () => {
    assert.equal(textAt('runs', 'using'), 'node24')
  })

  test('runs.main is src/main.mjs', () => {
    assert.equal(textAt('runs', 'main'), 'src/main.mjs')
  })

  test('src/main.mjs is there', () => {
    assert.ok(
      sourceFiles().some((source) => source.name === 'src/main.mjs'),
      'src/ holds no main.mjs',
    )
  })

  test('runs names the entry point and nothing else', () => {
    assert.deepEqual(sorted(mappingAt('runs').keys()), ['main', 'using'])
  })
})

describe('the result codes action.yml documents', () => {
  const documented = () => quoted(givenAt('outputs', 'result', 'description'))

  test('each is a code the action can give: a word of the door, a code of its own, or the platform form', async () => {
    const answers = await answersModule()
    const unknown = documented().filter((code) => !Object.hasOwn(answers.WORDS, code) && !answers.OWN_CODES.includes(code) && code !== PLATFORM_FORM)
    assert.deepEqual(unknown, [])
  })

  for (const code of ['ok', ...OWN_CODES, PLATFORM_FORM]) {
    test(`${code} is among them`, () => {
      assert.ok(documented().includes(code))
    })
  }

  test('every code of its own that the source gives is among them', async () => {
    const answers = await answersModule()
    assert.deepEqual(
      [...answers.OWN_CODES].filter((code) => !documented().includes(code)),
      [],
    )
  })

  test('the codes of its own that the source gives are the nine of the action', async () => {
    const answers = await answersModule()
    assert.deepEqual(sorted(answers.OWN_CODES), sorted(OWN_CODES))
  })

  test('the platform form is what the source writes for a 429 or a 5xx the door did not answer', async () => {
    const answers = await answersModule()
    assert.equal(answers.byStatus(429).code, 'platform_429')
    assert.equal(answers.byStatus(502).code, 'platform_502')
  })

  test('no code stands for two things: a word of the door is no code of the action, and neither has the platform form', async () => {
    const answers = await answersModule()
    const all = [...Object.keys(answers.WORDS), ...answers.OWN_CODES]
    assert.equal(new Set(all).size, all.length)
    assert.deepEqual(
      all.filter((code) => code.startsWith('platform_')),
      [],
    )
  })
})

describe('the result codes the README lists', () => {
  /** The codes in the first cell of each row of the README's table of result codes. */
  const listed = () => {
    const lines = readFileSync(path.join(ROOT, 'README.md'), 'utf8').replaceAll('\r\n', '\n').split('\n')
    const head = lines.indexOf('| Code | What happened | Repeated? |')
    assert.notEqual(head, -1, 'the README has no table headed "| Code | What happened | Repeated? |"')
    const codes = []
    for (let at = head + 2; (lines[at] ?? '').startsWith('|'); at += 1) codes.push(...quoted((lines[at] ?? '').split('|')[1] ?? ''))
    return codes
  }

  test('the table has rows', () => {
    assert.ok(listed().length > 0)
  })

  test('every word of the door that the source knows, and every code of its own, has a row', async () => {
    const answers = await answersModule()
    assert.deepEqual(
      [...Object.keys(answers.WORDS), ...answers.OWN_CODES].filter((code) => !listed().includes(code)),
      [],
    )
  })

  test('the platform form has a row, and so has the 429 the platform gives', async () => {
    const answers = await answersModule()
    assert.ok(listed().includes(PLATFORM_FORM))
    assert.ok(listed().includes(answers.byStatus(429).code))
  })

  test('no row names a code the action cannot give', async () => {
    const answers = await answersModule()
    const known = new Set([...Object.keys(answers.WORDS), ...answers.OWN_CODES, PLATFORM_FORM, answers.byStatus(429).code])
    assert.deepEqual(
      listed().filter((code) => !known.has(code)),
      [],
    )
  })

  test('no code has two rows', () => {
    const codes = listed()
    assert.deepEqual(
      codes.filter((code, at) => codes.indexOf(code) !== at),
      [],
    )
  })
})

describe('how the files are written', () => {
  /** @type {[Rule, string][]} */
  const RULES = [
    ['ascii', 'holds ASCII characters only'],
    ['tab', 'holds no tab'],
    ['trailing', 'holds no blank at the end of a line'],
    ['ending', 'ends with one line break'],
  ]
  for (const folder of [SRC, TEST]) {
    for (const [rule, title] of RULES) {
      test(`every file under ${named(folder)}/ ${title}`, async () => {
        const { files, found } = await wronglyWritten(folder, rule)
        assert.ok(files > 0, `${named(folder)}/ holds no file`)
        assert.deepEqual(found, [])
      })
    }
  }
})

describe('what the source names', () => {
  test('the README gives the action one owner, in the `uses:` lines that name it as package.json does', () => {
    assert.notEqual(NAME, '', 'package.json gives no name')
    assert.equal(OWNERS.length, 1, `the \`uses:\` lines of the README give this action ${OWNERS.length} owners`)
    assert.notEqual(OWNERS[0], '')
  })

  test('no file under src/ names the owner of the repository, in any letter case', () => {
    assert.ok(OWNERS.length > 0, 'the README names no owner in a `uses:` line of this action')
    assert.deepEqual(
      sourceFiles()
        .filter((source) => OWNERS.some((owner) => owner !== '' && source.text.toLowerCase().includes(owner)))
        .map((source) => source.name),
      [],
    )
  })

  test("the one address a file under src/ may hold is the issuer of a run's identity token", () => {
    /** @type {string[]} */
    const others = []
    for (const source of sourceFiles()) {
      source.text.split('\n').forEach((line, index) => {
        for (const address of urlsIn(line)) {
          if (address !== ISSUER) others.push(`${source.name}:${index + 1} ${address}`)
        }
      })
    }
    assert.deepEqual(others, [])
  })
})

describe('the workflow files', () => {
  test('the checks below can read every file of .github/workflows/: each holds jobs, and each job either runs on a runner or calls a workflow', () => {
    for (const workflow of workflowFiles()) {
      const jobs = jobsOf(workflow)
      assert.ok(jobs.length > 0, `${workflow.name} holds no job`)
      for (const [id, job] of jobs) {
        assert.notEqual(
          under(job, 'runs-on') === undefined,
          under(job, 'uses') === undefined,
          `${workflow.name}: the job ${id} must either run on a runner or call a workflow`,
        )
      }
    }
  })

  for (const row of WORKFLOW_RULES) {
    test(row.title, () => {
      assert.deepEqual(acrossWorkflows(row.breaks), [])
    })
  }

  test('one value of the workflow files reads a secret: the webhook address of the canary, in a job of the canary environment', () => {
    // The blanks inside the braces of an expression are free.
    const read = workflowFiles().flatMap((workflow) =>
      secretsRead(workflow).map((found) => `${workflow.name} ${found.what.replace(/\$\{\{\s*/g, '${{ ').replace(/\s*\}\}/g, ' }}')}`),
    )
    // The job that reads it is known by what it reads: its id is free.
    const id = /^\.github\/workflows\/canary\.yml jobs\.([^.]+)\./.exec(read[0] ?? '')?.[1] ?? ''
    assert.deepEqual(read, [`.github/workflows/canary.yml jobs.${id}.steps.with.webhook: \${{ secrets.CANARY_WEBHOOK }}`])
    const job = under(workflowNamed('canary.yml').top, 'jobs', id)
    assert.equal(job === undefined ? undefined : environmentOf(job)?.text, 'canary')
  })

  test('id-token: write is granted to no job but those listed in TOKEN_JOBS, each by its workflow file and its id', () => {
    const others = workflowFiles()
      .flatMap((workflow) => grantedIn(workflow, 'id-token', 'write').map(([id]) => `${workflow.name}: ${id}`))
      .filter((job) => !TOKEN_JOBS.includes(job))
    assert.deepEqual(others, [])
  })

  test('contents: write is granted to no job but one of release.yml that names the release environment', () => {
    const others = workflowFiles()
      .flatMap((workflow) => grantedIn(workflow, 'contents', 'write').map(([id, job]) => ({ file: workflow.name, id, environment: environmentOf(job)?.text })))
      .filter((job) => job.file !== '.github/workflows/release.yml' || job.environment !== 'release')
      .map((job) => `${job.file}: ${job.id}`)
    assert.deepEqual(others, [])
  })
})

describe('the closing jobs that are required checks', () => {
  for (const [file = '', check = ''] of REQUIRED_CHECKS) {
    /**
     * The jobs of the workflow files that go by the name of the check: a job
     * goes by its `name`, and by its id where it has none.
     * @returns {{ workflow: Workflow, id: string, job: Entry }[]}
     */
    const named = () =>
      workflowFiles().flatMap((workflow) =>
        jobsOf(workflow)
          .filter(([id, job]) => (under(job, 'name')?.text ?? id) === check)
          .map(([id, job]) => ({ workflow, id, job })),
      )

    /** @returns {{ workflow: Workflow, id: string, job: Entry }} The one job of the file that goes by the name of the check. */
    const closing = () => {
      const [found, ...more] = named().filter(({ workflow }) => workflow.name === `.github/workflows/${file}`)
      assert.ok(found !== undefined, `no job of ${file} goes by the name ${check}`)
      assert.equal(more.length, 0, `more than one job of ${file} goes by the name ${check}`)
      return found
    }

    test(`one job of the workflow files goes by the name of the required check ${check}, and it is a job of ${file}`, () => {
      assert.deepEqual(
        named().map(({ workflow }) => workflow.name),
        [`.github/workflows/${file}`],
      )
    })

    test(`the job ${check} of ${file} runs whatever became of the others: if: always()`, () => {
      const { job } = closing()
      assert.match(under(job, 'if')?.text ?? '', /^(?:always\(\)|\$\{\{\s*always\(\)\s*\}\})$/)
    })

    test(`the job ${check} of ${file} needs every other job of its file`, () => {
      const { workflow, id, job } = closing()
      const others = jobsOf(workflow)
        .map(([other]) => other)
        .filter((other) => other !== id)
      assert.ok(others.length > 0, `${file} holds no other job`)
      assert.deepEqual(sorted(neededBy(job)), sorted(others))
    })

    // A job that passes over its failure does not fail its run: its result is no more to go by.
    test(`no job that the job ${check} of ${file} needs passes over its own failure (continue-on-error)`, () => {
      const { workflow, job } = closing()
      assert.deepEqual(
        neededBy(job).filter((needed) => passedOver(under(workflow.top, 'jobs', needed))),
        [],
      )
    })

    test(`the job ${check} of ${file} tests the result of every job it needs`, () => {
      const { workflow, job } = closing()
      assert.ok(neededBy(job).length > 0, `the job ${check} needs no job`)
      const unread = linesNotKnown(job)
      const shells = stepsOf(job).some((step) => under(step, 'run') !== undefined && !stopsAtAFailure(workflow, job, step))
      const why =
        (unread.length === 0 ? '' : `; a script of the job is not followed, for its line: ${unread.join(' / ')}`) +
        (shells ? '; a script of the job runs in a shell that is not known to stop at a line that fails' : '')
      assert.deepEqual(
        resultsNotTested(workflow, job).map((needed) => `the result of ${needed} is not tested${why}`),
        [],
      )
    })
  }
})

describe('the Node the action runs on, in CI and in package.json', () => {
  /**
   * @param {string} name
   * @returns {Record<string, any>}
   */
  const json = (name) => JSON.parse(readFileSync(path.join(ROOT, name), 'utf8'))

  /**
   * The oldest Node that a job of ci.yml sets up from its matrix: of the
   * values the matrix gives the name that a step of actions/setup-node
   * takes its `node-version` from. A Node that the matrix names and no step
   * sets up is run by no leg, and is not counted.
   * @returns {string}
   */
  const oldest = () => {
    const versions = jobsOf(workflowNamed('ci.yml')).flatMap(([id, job]) =>
      stepsOf(job)
        .filter((step) => /^actions\/setup-node(?:[@/]|$)/i.test(under(step, 'uses')?.text ?? ''))
        .flatMap((step) => FROM_THE_MATRIX.exec(under(step, 'with', 'node-version')?.text ?? '')?.[1] ?? [])
        .flatMap((name) => {
          const given = matrixValues(job, name)
          assert.ok(given !== null, `ci.yml: this check cannot follow the matrix of the job ${id}`)
          return given.map((version) => version.text ?? '')
        }),
    )
    const [first] = versions.sort(byVersion)
    assert.ok(first !== undefined, 'no job of ci.yml sets up a Node that its matrix names')
    return first
  }

  /** @returns {string} The major of the Node that action.yml runs on. */
  const major = () => {
    const match = /^node([0-9]+)$/.exec(givenAt('runs', 'using'))
    assert.ok(match !== null, 'action.yml does not run on a Node')
    return match[1] ?? ''
  }

  test('the oldest Node that a job of ci.yml sets up from its matrix is the lower bound of engines.node in package.json', () => {
    const version = oldest()
    assert.match(version, /^[0-9]+\.[0-9]+\.[0-9]+$/, 'the oldest Node of the matrix of ci.yml is not named by its whole version')
    assert.equal(json('package.json')['engines']?.node, `>=${version}`)
  })

  test('the oldest Node that ci.yml sets up, and the lower bound of engines.node, are of the major action.yml runs on', () => {
    assert.equal(oldest().split('.')[0], major())
    assert.equal(/^>=([0-9]+)\.[0-9]+\.[0-9]+$/.exec(String(json('package.json')['engines']?.node))?.[1], major())
  })

  test('package-lock.json states the engines of package.json', () => {
    const engines = json('package.json')['engines']
    assert.equal(typeof engines?.node, 'string', 'package.json states no engines.node')
    assert.deepEqual(json('package-lock.json')['packages']?.['']?.engines, engines)
  })
})

describe('the workflow files and the documents', () => {
  /**
   * @param {string} name From the repository's root, with `/`.
   * @returns {string}
   */
  const document = (name) => readFileSync(path.join(ROOT, ...name.split('/')), 'utf8')

  test('every environment a workflow names is listed in docs/releasing.md under "Environments"', () => {
    const listed = listedUnder(document('docs/releasing.md'), 'Environments')
    assert.ok(listed.length > 0, 'docs/releasing.md lists no environment')
    const others = acrossWorkflows((workflow) =>
      jobsOf(workflow).flatMap(([id, job]) => {
        const stated = environmentOf(job)
        return stated === undefined || listed.includes(stated.text ?? '')
          ? []
          : [{ line: stated.line, what: `the job ${id} names the environment ${shown(stated)}` }]
      }),
    )
    assert.deepEqual(others, [])
  })

  test('every workflow file is named in docs/releasing.md or docs/design.md', () => {
    const documents = ['docs/releasing.md', 'docs/design.md'].map(document)
    const unnamed = workflowFiles()
      .map((workflow) => workflow.name)
      .filter((name) => !documents.some((text) => namesFile(text, path.posix.basename(name))))
    assert.deepEqual(unnamed, [])
  })
})

describe('the checks themselves: reading JavaScript', () => {
  /** @type {[string, string, string[]][]} */
  const READ = [
    ['a default import', "import fs from 'node:fs'", ['node:fs']],
    ['named imports', 'import { a, b as c } from "./x.mjs"', ['./x.mjs']],
    ['a namespace import', "import * as all from './x.mjs'", ['./x.mjs']],
    ['a default beside named imports', "import d, { e } from './x.mjs'", ['./x.mjs']],
    ['an import for its effect', "import './x.mjs'", ['./x.mjs']],
    ['an import over several lines', "import {\n  a,\n  b,\n} from './x.mjs'", ['./x.mjs']],
    ['a binding named from', "import { from } from './x.mjs'", ['./x.mjs']],
    ['a dynamic import', "const m = await import('./x.mjs')", ['./x.mjs']],
    ['a re-export by name', "export { a } from './x.mjs'", ['./x.mjs']],
    ['a re-export of everything', "export * from './x.mjs'", ['./x.mjs']],
    ['a re-export as a namespace', "export * as all from './x.mjs'", ['./x.mjs']],
    ['two imports', "import a from './a.mjs'\nimport b from './b.mjs'", ['./a.mjs', './b.mjs']],
    ['an import behind a regular expression that holds quotes', "const r = /['\"`]/g\nimport a from './a.mjs'", ['./a.mjs']],
    ['an import behind a string that holds a backtick', "const s = '`'\nimport a from './a.mjs'", ['./a.mjs']],
    ['an import inside a template', "const t = `${await import('./a.mjs')}`", ['./a.mjs']],
    ['an import behind a template in a template', "const t = `a ${b ? `c ${d}` : ''} e`\nimport a from './a.mjs'", ['./a.mjs']],
  ]
  for (const [title, source, expected] of READ) {
    test(`the import scan reads ${title}`, () => {
      const { imports, unread } = importsOf(tokensOf(source))
      assert.deepEqual(unread, [])
      assert.deepEqual(
        imports.map((entry) => entry.specifier),
        expected,
      )
    })
  }

  /** @type {[string, string][]} */
  const NOT_AN_IMPORT = [
    ['a line comment', "// import x from 'pkg'"],
    ['a block comment', "/* import('pkg') */ const a = 1"],
    ['a type in a comment', "/** @type {import('pkg').Thing} */ const v = null"],
    ['a string', "const s = \"import x from 'pkg'\""],
    ['a template', "const t = `import('pkg') from 'pkg'`"],
    ['a regular expression', "const r = /import\\('pkg'\\)/.test(s)"],
    ['the meta of a module', 'const u = import.meta.url'],
    ['a variable named from', "let from = 0\nconst list = Array.from('abc')"],
    ['an export of its own', "export const a = 'from'\nexport { a as b }"],
    ['a division', "const q = (a + b) / 2 / c\nconst s = 'x'"],
  ]
  for (const [title, source] of NOT_AN_IMPORT) {
    test(`the import scan takes ${title} for no import`, () => {
      assert.deepEqual(importsOf(tokensOf(source)), { imports: [], unread: [] })
    })
  }

  /** @type {[string, string][]} */
  const UNREAD = [
    ['a name in a variable', 'const m = await import(name)'],
    ['a name put together', "const m = await import('./a' + '.mjs')"],
    ['a name in a template', 'const m = await import(`./x.mjs`)'],
  ]
  for (const [title, source] of UNREAD) {
    test(`the import scan reports a dynamic import of ${title}`, () => {
      const { imports, unread } = importsOf(tokensOf(source))
      assert.deepEqual(imports, [])
      assert.deepEqual(unread, [1])
    })
  }

  test('the import scan keeps what stands between import and from', () => {
    const [entry] = importsOf(tokensOf("import { a, b } from './x.mjs'")).imports
    assert.deepEqual(entry, { kind: 'static', specifier: './x.mjs', clause: ['{', 'a', ',', 'b', '}'], line: 1 })
  })

  test('a token carries the line it stands on', () => {
    const tokens = tokensOf("const a = 1\n/* two\nlines */\nconst b = `x\ny`\nconst c = 'z'")
    assert.deepEqual(
      tokens.filter((token) => isText(token)).map((token) => [token.value, token.line]),
      [
        ['x\ny', 4],
        ['z', 6],
      ],
    )
  })

  for (const source of ["const s = 'no end", 'const t = `no end', 'const r = /no end', '/* no end', 'const t = `${a']) {
    test(`a source that breaks off is refused, not half read: ${source}`, () => {
      assert.throws(() => tokensOf(source))
    })
  }

  test('brackets that pair up are told from brackets that do not', () => {
    assert.equal(paired(tokensOf('f(a[0], { b: `${c({ d })}` })')), true)
    assert.equal(paired(tokensOf('f(a[0], { b: 1 )}')), false)
    assert.equal(paired(tokensOf('f(a[0]')), false)
  })

  const HERE = path.join(SRC, 'a.mjs')
  const DEEPER = path.join(SRC, 'deeper', 'b.mjs')
  /** @type {[string, string][]} */
  const TAKEN = [
    ['node:fs', HERE],
    ['node:crypto', HERE],
    ['node:fs/promises', HERE],
    ['./b.mjs', HERE],
    ['./deeper/b.mjs', HERE],
    ['../a.mjs', DEEPER],
    ['./c.mjs', DEEPER],
  ]
  for (const [specifier, from] of TAKEN) {
    test(`${named(from)} may import ${specifier}`, () => {
      assert.equal(refusedSpecifier(specifier, from), null)
    })
  }

  /** @type {[string, string, string][]} */
  const REFUSED = [
    ['fs', HERE, 'a built-in without node:'],
    ['typescript', HERE, 'a package'],
    ['@types/node', HERE, 'a scoped package'],
    ['#internal', HERE, 'a name of the package itself'],
    ['node:nothing_of_the_kind', HERE, 'a node: name that is no built-in'],
    ['https://cdn.example.test/x.mjs', HERE, 'a URL'],
    ['file:///x.mjs', HERE, 'a file URL'],
    ['data:text/javascript,1', HERE, 'a data URL'],
    ['/x.mjs', HERE, 'an absolute path'],
    ['../package.json', HERE, 'a file outside src/'],
    ['../test/helpers/x.mjs', HERE, 'a module outside src/'],
    ['../../x.mjs', DEEPER, 'a module outside src/, from a folder of src/'],
    ['./deeper/../../x.mjs', HERE, 'a path that leaves src/ on its way'],
    ['./b.js', HERE, 'a file that is no .mjs'],
    ['./b', HERE, 'a file without its ending'],
    ['./b.json', HERE, 'a JSON file'],
    ['./b.mjs?v=1', HERE, 'a file with a query'],
    ['.\\b.mjs', HERE, 'a name written with a backslash'],
  ]
  for (const [specifier, from, title] of REFUSED) {
    test(`${named(from)} may not import ${title}: ${specifier}`, () => {
      assert.equal(typeof refusedSpecifier(specifier, from), 'string')
    })
  }

  for (const row of LEFT_ALONE) {
    test(`the check that ${row.title} sees each use in a sample`, () => {
      for (const sample of row.uses) assert.notDeepEqual(row.find(tokensOf(sample)), [], sample)
    })
    test(`the check that ${row.title} passes what is no use`, () => {
      for (const sample of row.clean) assert.deepEqual(row.find(tokensOf(sample)), [], sample)
    })
  }

  test('a name handed to a method is read where it is one string', () => {
    const source = "const a = core.input('retries')\ncore.output('ok', 'true')\n// core.input('in-a-comment')\nconst input = (name) => name"
    assert.deepEqual(namesHandedTo(tokensOf(source), 'input'), { names: ['retries'], unread: [] })
    assert.deepEqual(namesHandedTo(tokensOf(source), 'output'), { names: ['ok'], unread: [] })
  })

  test('a name handed to a method is reported where it is not one string', () => {
    const source = "core.input(name)\ncore.input('a' + 'b')\ncore.input(`c`)"
    assert.deepEqual(namesHandedTo(tokensOf(source), 'input'), { names: [], unread: [1, 2, 3] })
  })
})

describe('the checks themselves: reading action.yml', () => {
  const DOCUMENT = [
    '# a made-up document',
    'title: A thing   # said once',
    'parts:',
    '  first:',
    '    note: >-',
    '      Two lines that',
    '      fold into one.',
    "    flag: 'it''s set'",
    '  second:',
    '    note: "one: two"',
    '    lines: |',
    '      line one',
    '      line two',
    '',
    'tail:',
    '  size: 3',
    '  none:',
    '',
  ].join('\n')

  test('nested mappings and plain, quoted, folded and literal values are read as text', () => {
    assert.deepEqual(plain(readYaml(DOCUMENT)), {
      title: 'A thing',
      parts: {
        first: { note: 'Two lines that fold into one.', flag: "it's set" },
        second: { note: 'one: two', lines: 'line one\nline two\n' },
      },
      tail: { size: '3', none: '' },
    })
  })

  test('line breaks written as CR LF read the same', () => {
    assert.deepEqual(plain(readYaml(DOCUMENT.replaceAll('\n', '\r\n'))), plain(readYaml(DOCUMENT)))
  })

  test('an empty line in a folded value is a line break', () => {
    assert.deepEqual(plain(readYaml('note: >\n  one\n  two\n\n  three\n')), { note: 'one two\nthree\n' })
  })

  /** @type {[string, string[]][]} */
  const NOT_TAKEN = [
    ['a tab in the indentation', ['a:', '\tb: 1']],
    ['a list', ['a:', '  - b']],
    ['a key that stands twice', ['a: 1', 'a: 2']],
    ['a flow mapping', ['a: {b: 1}']],
    ['a flow list', ['a: [1, 2]']],
    ['an anchor', ['a: &x 1']],
    ['a mapping on one line', ['a: b: c']],
    ['a line deeper than the lines beside it', ['a: 1', '  b: 2']],
    ['a quoted value that does not end', ["a: 'b"]],
    ['a line that is no key and value', ['just words']],
  ]
  for (const [title, lines] of NOT_TAKEN) {
    test(`${title} is refused, not half read`, () => {
      assert.throws(() => readYaml(lines.join('\n')))
    })
  }
})

describe('the checks themselves: reading a workflow file', () => {
  const DOCUMENT = [
    '# a made-up workflow',
    'name: A thing   # said once',
    "'on':",
    '  push:',
    '    branches: [main, "v*"]',
    '  workflow_dispatch:',
    '',
    'permissions: {}',
    'jobs:',
    '  first:',
    '    runs-on: ${{ matrix.os }}',
    '    strategy:',
    '      matrix:',
    '        include:',
    '          - os: one',
    '            flag: true',
    '          # a comment between two items',
    '          - os: two',
    '    steps:',
    '    - name: A list beside its key',
    '      run: echo here # and a comment',
    '    - run: |',
    '        one line',
    '',
    '          a deeper line',
    '        # no comment: a line of the text',
    '      shell: bash',
    '    - uses: ./ # the root',
    '      with: { text: "a: b", size: 3 }',
    '  second:',
    '    needs:',
    '      - first',
    "    timeout-minutes: '5'   # in quotes",
    '    env:',
    '      NONE:',
    '',
  ].join('\n')

  /** @returns {Entry[]} The steps of the first job of the document. */
  const steps = () => under(readWorkflow(DOCUMENT), 'jobs', 'first', 'steps')?.list ?? []

  test('mappings, lists, values in brackets and braces, and plain, quoted and block values are read as text', () => {
    assert.deepEqual(plainOf(readWorkflow(DOCUMENT)), {
      name: 'A thing',
      on: { push: { branches: ['main', 'v*'] }, workflow_dispatch: '' },
      permissions: {},
      jobs: {
        first: {
          'runs-on': '${{ matrix.os }}',
          strategy: { matrix: { include: [{ os: 'one', flag: 'true' }, { os: 'two' }] } },
          steps: [
            { name: 'A list beside its key', run: 'echo here' },
            { run: 'one line\n\n  a deeper line\n# no comment: a line of the text', shell: 'bash' },
            { uses: './', with: { text: 'a: b', size: '3' } },
          ],
        },
        second: { needs: ['first'], 'timeout-minutes': '5', env: { NONE: '' } },
      },
    })
  })

  test('line breaks written as CR LF read the same', () => {
    assert.deepEqual(readWorkflow(DOCUMENT.replaceAll('\n', '\r\n')), readWorkflow(DOCUMENT))
  })

  test('a block that opens with > is folded as YAML folds it: a line break is a blank, an empty line a line break, and a deeper line keeps its own', () => {
    const folded = ['a: >', '  one', '  two', '', '  three', '    deeper', '  four', '', '', '  five', 'b: >-', '  one', '  two']
    const kept = ['c: |', '  one', '  two', '', '  three']
    assert.deepEqual(plainOf(readWorkflow([...folded, ...kept].join('\n'))), {
      a: 'one two\nthree\n  deeper\nfour\n\nfive',
      b: 'one two',
      c: 'one\ntwo\n\nthree',
    })
  })

  test('a tab behind the indentation of a block of text is a character of the text', () => {
    assert.deepEqual(plainOf(readWorkflow(['a: |', '  cat <<-END', '  \tone', '  \tEND', 'b: 1'].join('\n'))), { a: 'cat <<-END\n\tone\n\tEND', b: '1' })
  })

  test('a workflow reads the same whatever the width of its indentation, and with a list beside its key or deeper', () => {
    const expected = { jobs: { build: { steps: [{ name: 'one', run: 'make' }, { uses: './' }] } } }
    const narrow = ['jobs:', '  build:', '    steps:', '      - name: one', '        run: make', '      - uses: ./']
    const wide = ['jobs:', '    build:', '        steps:', '            - name: one', '              run: make', '            -   uses: ./']
    const beside = ['jobs:', '  build:', '    steps:', '    - name: one', '      run: make', '    - uses: ./']
    for (const lines of [narrow, wide, beside]) assert.deepEqual(plainOf(readWorkflow(lines.join('\n'))), expected, lines.join('\n'))
  })

  test('a comment behind a value is kept beside it, and is no part of the value', () => {
    assert.deepEqual(readWorkflow('a: [b, c] # two\nd: { e: f }   #   one\ng: []'), {
      line: 1,
      map: new Map([
        ['a', { line: 1, list: [{ line: 1, text: 'b' }, { line: 1, text: 'c' }], comment: 'two' }],
        ['d', { line: 2, map: new Map([['e', { line: 2, text: 'f' }]]), comment: 'one' }],
        ['g', { line: 3, list: [] }],
      ]),
    })
    const top = readWorkflow(DOCUMENT)
    assert.deepEqual(under(top, 'name'), { line: 2, text: 'A thing', comment: 'said once' })
    assert.deepEqual(under(steps()[0], 'run'), { line: 21, text: 'echo here', comment: 'and a comment' })
    assert.deepEqual(under(steps()[2], 'uses'), { line: 28, text: './', comment: 'the root' })
    assert.deepEqual(under(top, 'jobs', 'second', 'timeout-minutes'), { line: 33, text: '5', comment: 'in quotes' })
  })

  test('a value with no comment behind it has none, and a key with nothing behind it holds an empty text', () => {
    const top = readWorkflow(DOCUMENT)
    assert.deepEqual(under(top, 'permissions'), { line: 8, map: new Map() })
    assert.deepEqual(under(top, 'jobs', 'first', 'runs-on'), { line: 11, text: '${{ matrix.os }}' })
    assert.deepEqual(under(top, 'jobs', 'second', 'env', 'NONE'), { line: 35, text: '' })
    assert.deepEqual(under(top, 'on', 'workflow_dispatch'), { line: 6, text: '' })
  })

  test('a value is known by the line of its key, or of its dash', () => {
    const top = readWorkflow(DOCUMENT)
    assert.equal(top.line, 1)
    assert.equal(under(top, 'jobs')?.line, 9)
    assert.equal(under(top, 'jobs', 'first')?.line, 10)
    assert.equal(under(top, 'jobs', 'first', 'steps')?.line, 19)
    assert.deepEqual(
      steps().map((step) => step.line),
      [20, 22, 28],
    )
    assert.equal(under(steps()[1], 'run')?.line, 22)
    assert.equal(under(steps()[1], 'shell')?.line, 27)
    assert.deepEqual(
      under(top, 'on', 'push', 'branches')?.list?.map((branch) => branch.line),
      [5, 5],
    )
    assert.deepEqual(
      under(top, 'jobs', 'second', 'needs')?.list?.map((needed) => needed.line),
      [32],
    )
  })

  test('a value that is not there is not there, whichever key is missing', () => {
    const top = readWorkflow(DOCUMENT)
    assert.equal(under(top, 'jobs', 'third'), undefined)
    assert.equal(under(top, 'jobs', 'third', 'steps'), undefined)
    assert.equal(under(top, 'name', 'deeper'), undefined)
    assert.equal(under(undefined, 'jobs'), undefined)
  })

  test('a file with nothing in it, or with comments alone, is a mapping with nothing in it', () => {
    assert.deepEqual(readWorkflow(''), { line: 1, map: new Map() })
    assert.deepEqual(readWorkflow('# nothing yet\n\n'), { line: 1, map: new Map() })
  })

  /** @type {[string, string[], string][]} */
  const NOT_TAKEN = [
    ['a tab in the indentation', ['a:', '\tb: 1'], 'line 2: a tab in the indentation'],
    ['an anchor', ['a: &x 1'], 'line 1: a value this reader does not take'],
    ['an alias', ['a: 1', 'b: *x'], 'line 2: a value this reader does not take'],
    ['a tag', ['a: !!str 1'], 'line 1: a value this reader does not take'],
    ['a mapping on one line', ['a: b: c'], 'line 1: a value this reader does not take'],
    ['a key that stands twice', ['a: 1', 'a: 2'], 'line 2: the key a stands twice'],
    ['a key that stands twice, once in quotes', ['a: 1', "'a': 2"], 'line 2: the key a stands twice'],
    ['a key that stands twice between braces', ['a: { b: 1, b: 2 }'], 'line 1: a mapping in braces this reader does not take'],
    ['a key between braces with no value', ['a: { b }'], 'line 1: a mapping in braces this reader does not take'],
    ['an alias between brackets', ['a: [*x]'], 'line 1: a value in brackets or braces this reader does not take'],
    ['a list in brackets that does not close on its line', ['a: [b,', '  c]'], 'line 1: brackets or braces that do not close on their line'],
    ['a mapping in braces that does not close on its line', ['a: { b: 1'], 'line 1: brackets or braces that do not close on their line'],
    ['something behind a closing bracket', ['a: [b] c'], 'line 1: something behind a closing bracket or brace'],
    ['a line deeper than the lines beside it', ['a: 1', '  b: 2'], 'line 2: a line that stands deeper than the lines beside it'],
    ['a value that runs on over a second line', ['a:', '  - one', '    two'], 'line 3: a line that stands deeper than the lines beside it'],
    [
      'a quoted value that does not end on its line',
      ["a: 'b"],
      'line 1: a quoted value that does not end on its line, or holds an escape this reader does not take',
    ],
    [
      'an escape in double quotes that is neither of a quote nor of a backslash',
      ['a: "b\\n"'],
      'line 1: a quoted value that does not end on its line, or holds an escape this reader does not take',
    ],
    ['a block of text with a line left of its first line', ['a: |', '    one', '  two'], 'line 3: a line of a block that stands left of its first line'],
    ['a block of text that states its own indentation', ['a: |2', '  one'], 'line 1: a block of text whose first line this reader does not take'],
    ['a line that is no key and value', ['just words'], 'line 1: not a line of the form `key: value`'],
    ['a key on a line of its own', ['? a', ': b'], 'line 1: not a line of the form `key: value`'],
    ['a second document', ['a: 1', '---', 'b: 2'], 'line 2: not a line of the form `key: value`'],
    ['a first line that is indented', ['  a: 1'], 'line 1: a first line that is indented'],
    ['a list at the top', ['- a'], 'line 1: a line this reader does not take'],
    ['an item of a list where a key must stand', ['a: 1', '- b'], 'line 2: a line this reader does not take'],
  ]
  for (const [title, lines, message] of NOT_TAKEN) {
    test(`${title} is refused, not half read`, () => {
      assert.throws(() => readWorkflow(lines.join('\n')), { name: 'Error', message })
    })
  }

  test('a workflow that cannot be read is named, with the line', () => {
    assert.throws(() => sample(['on: push', 'jobs: &all']), { name: 'Error', message: 'a made-up workflow, line 2: a value this reader does not take' })
  })

  for (const row of WORKFLOW_RULES) {
    test(`the check that ${row.title} names what breaks it in each sample`, () => {
      for (const [lines, expected] of row.broken) {
        assert.deepEqual(
          row.breaks(sample(lines)).map((found) => found.what),
          expected,
          lines.join('\n'),
        )
      }
    })
    test(`the check that ${row.title} passes what keeps it`, () => {
      for (const lines of row.kept) assert.deepEqual(row.breaks(sample(lines)), [], lines.join('\n'))
    })
  }

  test('what breaks a rule is named by the line it stands on', () => {
    const workflow = sample([
      'on: pull_request_target',
      'permissions: read-all',
      'jobs:',
      '  build:',
      '    runs-on: ubuntu-latest',
      '    container: node:24',
      '    steps:',
      '      - name: Check out',
      '        uses: actions/checkout@v7',
      '      - run: echo ${{ github.sha }}',
      '      - with:',
      '          uses: actions/checkout@v7',
      '      - uses: ./.github/actions/prepare',
    ])
    assert.deepEqual(
      WORKFLOW_RULES.flatMap((row) => row.breaks(workflow)).map((found) => found.line),
      [2, 4, 4, 9, 12, 13, 9, 1, 10, 6],
    )
  })

  /** @type {[string, string[], string[]][]} */
  const SECRETS = [
    ['an input of a step', ofSteps('- uses: ./', '  with:', '    webhook: ${{ secrets.MADE_UP }}'), ['jobs.build.steps.with.webhook: ${{ secrets.MADE_UP }}']],
    [
      'a variable of a step',
      ofSteps('- env:', '    TOKEN: Bearer ${{ secrets.MADE_UP }}', '  run: make'),
      ['jobs.build.steps.env.TOKEN: Bearer ${{ secrets.MADE_UP }}'],
    ],
    [
      'a variable of the whole workflow, by a name in brackets',
      ['on: push', 'env:', "  TOKEN: ${{ secrets['MADE_UP'] }}"],
      ["env.TOKEN: ${{ secrets['MADE_UP'] }}"],
    ],
    ['every secret at once', ofSteps('- env:', '    ALL: ${{ toJSON(secrets) }}', '  run: make'), ['jobs.build.steps.env.ALL: ${{ toJSON(secrets) }}']],
    ['another letter case', ofSteps('- env:', '    TOKEN: ${{ SECRETS.MADE_UP }}', '  run: make'), ['jobs.build.steps.env.TOKEN: ${{ SECRETS.MADE_UP }}']],
    ['a script', ofSteps('- run: |', '    make', '    echo "${{ secrets.MADE_UP }}"'), ['jobs.build.steps.run: make\necho "${{ secrets.MADE_UP }}"']],
    ['a condition, which needs no braces', ofSteps("- if: secrets.MADE_UP != ''", '  run: make'), ["jobs.build.steps.if: secrets.MADE_UP != ''"]],
    [
      'a condition, between two texts in quotes',
      ofSteps("- if: github.ref_name == 'main' && secrets.MADE_UP != 'none'", '  run: make'),
      ["jobs.build.steps.if: github.ref_name == 'main' && secrets.MADE_UP != 'none'"],
    ],
    ['an expression that is cut off', ofSteps('- env:', '    TOKEN: ${{ secrets.MADE_UP', '  run: make'), ['jobs.build.steps.env.TOKEN: ${{ secrets.MADE_UP']],
    [
      'a job that hands every secret to the workflow it calls',
      ofJob('uses: ./.github/workflows/called.yml', 'secrets: inherit'),
      ['jobs.build.secrets: inherit'],
    ],
    [
      'a job that hands one secret to the workflow it calls',
      ofJob('uses: ./.github/workflows/called.yml', 'secrets:', '  token: ${{ secrets.MADE_UP }}'),
      ['jobs.build.secrets: {"token":"${{ secrets.MADE_UP }}"}', 'jobs.build.secrets.token: ${{ secrets.MADE_UP }}'],
    ],
  ]
  for (const [title, lines, expected] of SECRETS) {
    test(`a secret is seen where a workflow reads one: ${title}`, () => {
      assert.deepEqual(
        secretsRead(sample(lines)).map((found) => found.what),
        expected,
      )
    })
  }

  test('what reads no secret is passed: the word outside an expression or between quotes, the token of the run, and names that only hold the word', () => {
    const clean = [
      ofSteps('- name: No log holds one of the secrets', '  run: echo secrets'),
      ofSteps('- env:', '    GH_TOKEN: ${{ github.token }}', '    SENDER: ${{ vars.SECRETS }}', '  run: make'),
      ofSteps(
        '- id: secrets',
        '  run: make',
        '- env:',
        '    COUNT: ${{ steps.secrets.outputs.count }}',
        '    OTHER: ${{ vars.SECRETS_OF_NONE || env.no-secrets }}',
        '  run: make',
      ),
      ofSteps("- if: github.event_name == 'push'", '  run: make'),
      ofSteps("- if: contains(github.event.head_commit.message, 'secrets') || github.ref_name == 'it''s secrets'", '  run: make'),
      ofSteps('- env:', "    TITLE: ${{ format('no secrets in {0}', github.ref_name) }}", '  run: make'),
    ]
    for (const lines of clean) assert.deepEqual(secretsRead(sample(lines)), [], lines.join('\n'))
  })

  test('a secret that is read is named by its line', () => {
    assert.deepEqual(secretsRead(sample(['on: push', 'env:', '  TOKEN: ${{ secrets.MADE_UP }}'])), [{ line: 3, what: 'env.TOKEN: ${{ secrets.MADE_UP }}' }])
  })

  test('the jobs that are granted an access are the ones that state it, word for word', () => {
    const workflow = sample([
      'on: push',
      'permissions:',
      '  id-token: write',
      'jobs:',
      '  one:',
      '    permissions:',
      '      contents: read',
      '      id-token: write',
      '  two:',
      '    permissions: { contents: write, id-token: none }',
      '  three:',
      '    permissions: {}',
      '  four:',
      '    runs-on: ubuntu-latest',
    ])
    /**
     * @param {string} scope
     * @param {string} access
     */
    const ids = (scope, access) => grantedIn(workflow, scope, access).map(([id]) => id)
    assert.deepEqual(ids('id-token', 'write'), ['one'])
    assert.deepEqual(ids('contents', 'write'), ['two'])
    assert.deepEqual(ids('contents', 'read'), ['one'])
    assert.deepEqual(ids('actions', 'read'), [])
  })

  test('the environment of a job is read as a text and as the name of a mapping', () => {
    /** @param {...string} lines */
    const of = (...lines) => {
      const job = under(sample(ofJob(...lines)).top, 'jobs', 'build')
      assert.ok(job !== undefined)
      return environmentOf(job)
    }
    assert.deepEqual(of('environment: release'), { line: 5, text: 'release' })
    assert.deepEqual(of('environment:', '  name: probe', '  deployment: false'), { line: 6, text: 'probe' })
    assert.deepEqual(of('environment: { name: canary }'), { line: 5, text: 'canary' })
    assert.deepEqual(of('environment:', '  url: https://example.test'), { line: 5 })
    assert.equal(of('runs-on: ubuntu-latest'), undefined)
    assert.equal(of('environment:'), undefined)
  })

  test('a matrix gives a name the values of its own list and the ones its legs give it', () => {
    /**
     * @param {string} name
     * @param {...string} lines
     */
    const given = (name, ...lines) => {
      const job = under(sample(ofJob(...lines)).top, 'jobs', 'build')
      assert.ok(job !== undefined)
      return matrixValues(job, name)?.map((value) => value.text) ?? null
    }
    const matrix = [
      'strategy:',
      '  matrix:',
      '    os: [one, two]',
      '    node:',
      "      - '24.4.0'",
      "      - '24'",
      '    include:',
      '      - os: three',
      "        node: '26'",
      '      - os: four',
    ]
    assert.deepEqual(given('node', ...matrix), ['24.4.0', '24', '26'])
    assert.deepEqual(given('os', ...matrix), ['one', 'two', 'three', 'four'])
    assert.deepEqual(given('container', ...matrix), [])
    assert.deepEqual(given('node', 'runs-on: ubuntu-latest'), [])
    assert.equal(given('node', 'strategy:', '  matrix: ${{ fromJSON(needs.plan.outputs.matrix) }}'), null)
    assert.equal(given('node', 'strategy:', '  matrix:', '    node: ${{ fromJSON(needs.plan.outputs.nodes) }}'), null)
    assert.equal(given('node', 'strategy:', '  matrix:', '    include: ${{ fromJSON(needs.plan.outputs.legs) }}'), null)
    assert.equal(given('node', ...matrix, '    exclude:', "      - node: '24.4.0'"), null)
  })

  test('the jobs a job needs are read whichever way they are listed', () => {
    /** @param {...string} lines */
    const needed = (...lines) => {
      const job = under(sample(ofJob(...lines)).top, 'jobs', 'build')
      assert.ok(job !== undefined)
      return neededBy(job)
    }
    assert.deepEqual(needed('needs: one'), ['one'])
    assert.deepEqual(needed('needs: [one, two]'), ['one', 'two'])
    assert.deepEqual(needed('needs:', '  - one', "  - 'two'"), ['one', 'two'])
    assert.deepEqual(needed('needs:'), [])
    assert.deepEqual(needed('runs-on: ubuntu-latest'), [])
  })

  /**
   * The jobs that a made-up closing job, which needs `one` and `two`, does
   * not test.
   * @param {string[]} env The variables of its one step.
   * @param {string[]} script The lines of that step's script.
   * @param {string[]} [above] Lines of the job itself.
   * @param {string[]} [beside] Lines of the step itself.
   * @param {string[]} [top] Lines of the workflow itself.
   * @param {string} [opens] What opens the script: a block that keeps its lines, or one that folds them.
   * @returns {string[]}
   */
  const untested = (env, script, above = [], beside = [], top = [], opens = '|') => {
    const lines = [
      'needs: [one, two]',
      ...above,
      'steps:',
      '  - env:',
      ...env.map((line) => `      ${line}`),
      ...beside.map((line) => `    ${line}`),
      `    run: ${opens}`,
      ...script.map((line) => `      ${line}`),
    ]
    const workflow = sample([...top, ...ofJob(...lines)])
    const job = under(workflow.top, 'jobs', 'build')
    assert.ok(job !== undefined)
    return resultsNotTested(workflow, job)
  }
  const BOTH = ['ONE: ${{ needs.one.result }}', 'TWO: ${{ needs.two.result }}']
  /** The two tests that hold both results. */
  const HELD = ['[ "$ONE" = success ]', '[ "$TWO" = success ]']

  /** @type {[string, string[], string[], string[]][]} */
  const TESTED = [
    ['each on a line of its own', BOTH, ['set -euo pipefail', 'echo "one=$ONE two=$TWO"', ...HELD], []],
    ['one that may also be skipped', BOTH, ['[ "$ONE" = success ] || [ "$ONE" = skipped ]', '[ "$TWO" = skipped ] || [ "$TWO" = success ]'], []],
    [
      'one in the two ways of a condition, with a comment behind it',
      BOTH,
      ['if [ "$FORK" = true ]; then', '  [ "$ONE" = skipped ]', 'else', '  [ "$ONE" = success ] # the run has a token', 'fi', '[ "$TWO" = success ]'],
      [],
    ],
    [
      'one in every way of a condition inside a condition',
      BOTH,
      [
        'if [ "$FORK" = true ]; then',
        '  if [ "$DRAFT" = true ]; then',
        '    [ "$ONE" = skipped ]',
        '  else',
        '    [ "$ONE" = success ]',
        '  fi',
        'else',
        '  [ "$ONE" = success ]',
        'fi',
        '[ "$TWO" = success ]',
      ],
      [],
    ],
    [
      'one that a condition tests for skipped, and its other way holds to success',
      BOTH,
      ['if [ "$ONE" = skipped ]; then', '  echo "one was left out"', 'else', '  [ "$ONE" = success ]', 'fi', '[ "$TWO" = success ]'],
      [],
    ],
    ['the word of a test between quotes', BOTH, ['[ "$ONE" = "success" ]', "[ \"$TWO\" = 'success' ]"], []],
    [
      'the name of a variable between braces',
      BOTH,
      ['if [ "${FORK}" = true ]; then', '  [ "${ONE}" = skipped ]', 'else', '  [ "${ONE}" = success ]', 'fi', '[ "${TWO}" = success ]'],
      [],
    ],
    ['one that is tested twice: the second test narrows the first', BOTH, ['[ "$ONE" = success ] || [ "$ONE" = failure ]', ...HELD], []],
    [
      'beside a line for the summary of the job, and a text with a # in it',
      BOTH,
      ['echo "one=$ONE" >> "$GITHUB_STEP_SUMMARY"', "echo 'leg #2 of ${ONE}'", ...HELD],
      [],
    ],
    ['one that is printed and never tested', BOTH, ['echo "one=$ONE two=$TWO"', '[ "$ONE" = success ]'], ['two']],
    ['one that is held to another outcome only', BOTH, ['[ "$ONE" = skipped ]', '[ "$TWO" = success ]'], ['one']],
    ['one that may also have failed', BOTH, ['[ "$ONE" = success ] || [ "$ONE" = failure ]', '[ "$TWO" = success ]'], ['one']],
    ['one that may also have been cancelled', BOTH, ['[ "$ONE" = cancelled ] || [ "$ONE" = success ]', '[ "$TWO" = success ]'], ['one']],
    ['one that may be replaced by the other', BOTH, ['[ "$ONE" = success ] || [ "$TWO" = success ]', '[ "$TWO" = success ]'], ['one']],
    ['one whose test is a comment', BOTH, ['# [ "$ONE" = success ]', '[ "$TWO" = success ]'], ['one']],
    ['one that never reaches the script', ['TWO: ${{ needs.two.result }}'], HELD, ['one']],
    ['one whose variable holds something else', ['ONE: ${{ needs.one.outputs.result }}', 'TWO: ${{ needs.two.result }}'], HELD, ['one']],
    ['both under one name', ['ONE: ${{ needs.one.result }}${{ needs.two.result }}'], ['[ "$ONE" = success ]'], ['one', 'two']],
    [
      'one that is tested where a condition holds, and nowhere else',
      BOTH,
      ['if [ "$FORK" = true ]; then', '  [ "$ONE" = success ]', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    [
      'one that is tested in one way of a condition, and not in the other',
      BOTH,
      ['if [ "$FORK" = true ]; then', '  echo "left out"', 'else', '  [ "$ONE" = success ]', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    [
      'one that one way of a condition holds to a failure',
      BOTH,
      ['if [ "$FORK" = true ]; then', '  [ "$ONE" = failure ]', 'else', '  [ "$ONE" = success ]', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    [
      'one that is the test of a condition, and no line of its own',
      BOTH,
      ['if [ "$ONE" = success ]; then', '  echo "one passed"', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    [
      'one that a condition tests for a failure, and its other way holds to success',
      BOTH,
      ['if [ "$ONE" = failure ]; then', '  echo "one failed"', 'else', '  [ "$ONE" = success ]', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    [
      'one that a condition tests for success, with nothing held in its other way',
      BOTH,
      ['if [ "$ONE" = success ]; then', '  echo "one passed"', 'else', '  echo "one did not"', 'fi', '[ "$TWO" = success ]'],
      ['one'],
    ],
    ['none, where a test cannot fail', BOTH, ['[ "$ONE" = success ] || true', '[ "$TWO" = success ]'], ['one', 'two']],
    ['none, where the script ends before its tests', BOTH, ['exit 0', ...HELD], ['one', 'two']],
    ['none, where the script tells the shell to go on behind a line that fails', BOTH, ['set +e', ...HELD], ['one', 'two']],
    ['none, where the shell is told to read the script and to run none of it', BOTH, ['set -en', ...HELD], ['one', 'two']],
    ['none, where the tests stand in a function', BOTH, ['held() {', '  [ "$ONE" = success ]', '  [ "$TWO" = success ]', '}'], ['one', 'two']],
    ['none, where two tests are joined by &&', BOTH, ['[ "$ONE" = success ] && [ "$TWO" = success ]', 'echo "both passed"'], ['one', 'two']],
    ['none, where a test runs in the background', BOTH, ['[ "$ONE" = success ] &', '[ "$TWO" = success ]'], ['one', 'two']],
    ['none, where a variable is set in the script', BOTH, ['ONE=success', ...HELD], ['one', 'two']],
    ['none, where an echo runs a command', BOTH, ['echo "one=$(exit 0)"', ...HELD], ['one', 'two']],
    ['none, where an echo writes to another file than the summary', BOTH, ['echo "ONE=success" >> "$GITHUB_ENV"', ...HELD], ['one', 'two']],
    ['none, where a condition is not closed', BOTH, ['if [ "$FORK" = true ]; then', ...HELD], ['one', 'two']],
    ['none, where a condition has an else twice', BOTH, ['if [ "$FORK" = true ]; then', 'else', 'else', 'fi', ...HELD], ['one', 'two']],
    ['none, where an else stands in no condition', BOTH, ['else', ...HELD], ['one', 'two']],
    ['none, where a test is written in another way', BOTH, ['[[ "$ONE" == success ]]', '[ "$TWO" = success ]'], ['one', 'two']],
    ['none, where a test reads more than the variable', BOTH, ['[ "${ONE:-success}" = success ]', '[ "$TWO" = success ]'], ['one', 'two']],
    ['none, where the quotes of a word do not match', BOTH, ['[ "$ONE" = "success\' ]', '[ "$TWO" = success ]'], ['one', 'two']],
    [
      'none, where a test reads $_, under which a shell keeps the last word of the line before',
      ['_: ${{ needs.one.result }}', 'TWO: ${{ needs.two.result }}'],
      ['echo "success"', '[ "$_" = success ]', '[ "$TWO" = success ]'],
      ['one', 'two'],
    ],
    ['none at all', ['NOTHING: here'], ['exit 0'], ['one', 'two']],
  ]
  for (const [title, env, script, expected] of TESTED) {
    test(`the results a closing job does not test: ${title}`, () => {
      assert.deepEqual(untested(env, script), expected)
    })
  }

  test('a script whose lines are folded to one is no script of tests', () => {
    assert.deepEqual(untested(BOTH, HELD), [])
    assert.deepEqual(untested(BOTH, HELD, [], [], [], '>'), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, [], [], [], '>-'), ['one', 'two'])
  })

  test("a script tests a result in a shell that runs each line and stops at one that fails: a runner's own, bash or sh, and no shell named another way", () => {
    const another = ['defaults:', '  run:', '    shell: bash {0}']
    assert.deepEqual(untested(BOTH, HELD, [], ['shell: bash']), [])
    assert.deepEqual(untested(BOTH, HELD, [], ['shell: sh']), [])
    assert.deepEqual(untested(BOTH, HELD, [], ['shell: bash {0}']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, [], ['shell: pwsh']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, another), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, [], [], another), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, another, ['shell: bash']), [])
    assert.deepEqual(untested(BOTH, HELD, ['defaults:', '  run:', '    shell: sh'], [], another), [])
    // A shell may read a script and run none of it (bash -n): what a script says of itself makes no shell known.
    for (const shell of ['bash {0}', 'bash -n {0}', 'bash -e {0}', 'echo {0}', '${{ matrix.shell }}']) {
      assert.deepEqual(untested(BOTH, ['set -euo pipefail', ...HELD], [], [`shell: ${shell}`]), ['one', 'two'], shell)
    }
  })

  test('a line that makes the shell stricter is passed by wherever it stands, and a set that says anything else leaves the script unread', () => {
    const stricter = ['set -e', 'set -eu', 'set -xe', 'set -u', 'set -x', 'set -uo pipefail', 'set -o pipefail', 'set -euo pipefail', 'set -euxo pipefail']
    const others = ['set +e', 'set -en', 'set -euno pipefail', 'set -o errexit', 'set -e +e', 'set -e; set +e', 'set -e -n', 'set -o', 'set -eo', 'set']
    for (const line of stricter) {
      assert.deepEqual(untested(BOTH, [line, ...HELD]), [], line)
      assert.deepEqual(untested(BOTH, ['[ "$ONE" = success ]', line, '[ "$TWO" = success ]']), [], line)
    }
    for (const line of others) assert.deepEqual(untested(BOTH, [line, ...HELD]), ['one', 'two'], line)
  })

  test('a script that is followed tells what it holds each variable to, and one that is not tells its first line that is not known', () => {
    const condition = ['if [ "$FORK" = true ]; then', '  [ "$TWO" = skipped ]', 'else', '  [ "$TWO" = success ]', 'fi']
    assert.deepEqual(heldTo(['set -euo pipefail', '[ "$ONE" = success ] || [ "$ONE" = skipped ]', ...condition].join('\n')), {
      held: new Map([
        ['ONE', new Set(['success', 'skipped'])],
        ['TWO', new Set(['skipped', 'success'])],
      ]),
      unread: null,
    })
    assert.deepEqual(heldTo('[ "$ONE" = success ]\n[ "$ONE" = skipped ]'), { held: new Map([['ONE', new Set()]]), unread: null })
    assert.deepEqual(heldTo('[ "$ONE" = success ]\n  exit 0 # early\n[ "$TWO" = success ]'), { held: new Map(), unread: 'exit 0' })
    assert.deepEqual(heldTo('if [ "$ONE" = success ]; then\necho "passed"'), { held: new Map(), unread: 'an `if` that no `fi` closes' })
    assert.deepEqual(heldTo(''), { held: new Map(), unread: null })
  })

  test('the lines of the scripts of a job that are not known are told, the first of each script', () => {
    const steps = ['- run: date -u', '- uses: ./', '- run: |', '    set -e', '    [ "$ONE" = success ]', '- run: |', '    echo "x"', '    exit 0', '    exit 1']
    const job = under(sample(ofSteps(...steps)).top, 'jobs', 'build')
    assert.ok(job !== undefined)
    assert.deepEqual(linesNotKnown(job), ['date -u', 'exit 0'])
  })

  test('a result that the job takes in, and not the step, is tested all the same', () => {
    assert.deepEqual(
      untested(['TWO: ${{ needs.two.result }}'], ['[ "$ONE" = success ]', '[ "$TWO" = success ]'], ['env:', '  ONE: ${{ needs.one.result }}']),
      [],
    )
    assert.deepEqual(
      untested(['ONE: none'], ['[ "$ONE" = success ]', '[ "$TWO" = success ]'], ['env:', '  ONE: ${{ needs.one.result }}', '  TWO: ${{ needs.two.result }}']),
      ['one'],
    )
  })

  test('a step that may be left out, or whose failure is passed over, tests no result; nor does a step of a job whose failure is passed over', () => {
    assert.deepEqual(untested(BOTH, HELD), [])
    assert.deepEqual(untested(BOTH, HELD, [], ["if: github.event_name == 'push'"]), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, [], ['continue-on-error: true']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, ['continue-on-error: true']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, [], ['continue-on-error: ${{ matrix.new }}']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, ['continue-on-error: ${{ matrix.new }}']), ['one', 'two'])
    assert.deepEqual(untested(BOTH, HELD, ['if: always()', 'timeout-minutes: 2'], ['name: Every leg passed', 'shell: bash']), [])
  })

  test('a failure is passed over wherever continue-on-error is not left out and does not say false', () => {
    /** @param {...string} lines */
    const over = (...lines) => passedOver(under(sample(ofJob(...lines)).top, 'jobs', 'build'))
    assert.equal(over('runs-on: ubuntu-latest'), false)
    assert.equal(over('continue-on-error: false'), false)
    assert.equal(over('continue-on-error: false # a failure of this job fails the run'), false)
    assert.equal(over('continue-on-error: true'), true)
    assert.equal(over('continue-on-error: ${{ matrix.new }}'), true)
    assert.equal(passedOver(undefined), false)
    assert.deepEqual(untested(BOTH, HELD, ['continue-on-error: false'], ['continue-on-error: false']), [])
  })

  test('a document names a file where it holds the name as a word of its own, and not as a part of a longer name', () => {
    const text = [
      'Run `ci.yml` first, then `.github/workflows/release.yml`.',
      '',
      '```sh',
      'gh workflow run canary.yml',
      '```',
      '',
      'The last one is scorecard.yml. Not `pre-probe.yml`, not `selftest.yml.orig`, not `extra.yaml`, not `my_ci.yml`.',
    ].join('\n')
    for (const name of ['ci.yml', 'release.yml', 'canary.yml', 'scorecard.yml', 'pre-probe.yml']) assert.equal(namesFile(text, name), true, name)
    for (const name of ['probe.yml', 'selftest.yml', 'extra.yml', 'extra.ya', 'i.yml']) assert.equal(namesFile(text, name), false, name)
    assert.equal(namesFile('Not `pre-probe.yml`: `probe.yml`.', 'probe.yml'), true)
    assert.equal(namesFile('', 'ci.yml'), false)
  })

  test('what a document lists under a heading is the name each point begins with, up to the next heading', () => {
    const text = [
      '# A note',
      '',
      '### Environments',
      '',
      'Each is made before a workflow names it: `nowhere`.',
      '',
      '- [ ] **`release`:** two reviewers.',
      '- [x] **`canary`** (once it exists): kept to `main`. It holds',
      '      the secret `MADE_UP`.',
      '- **`probe`:** for a while.',
      '- A point that begins with no name, and names `another` later.',
      '',
      '## Something else',
      '',
      '- [ ] **`elsewhere`:** not under the heading.',
    ].join('\n')
    assert.deepEqual(listedUnder(text, 'Environments'), ['release', 'canary', 'probe'])
    assert.deepEqual(listedUnder(text.replaceAll('\n', '\r\n'), 'Environments'), ['release', 'canary', 'probe'])
    assert.deepEqual(listedUnder(text, 'Something else'), ['elsewhere'])
    assert.deepEqual(listedUnder(text, 'No such heading'), [])
  })

  test('versions are put in the order of their numbers, and one that is cut short behind the others of its line', () => {
    assert.deepEqual(['24', '24.10.0', '26.0.0', '24.4.0', '22', '24.4.10', '24.4.9', '24.4'].sort(byVersion), [
      '22',
      '24.4.0',
      '24.4.9',
      '24.4.10',
      '24.4',
      '24.10.0',
      '24',
      '26.0.0',
    ])
  })
})

describe('the checks themselves: reading how a file is written', () => {
  /** @type {[string, string | number[], Rule[]][]} */
  const WRITTEN = [
    ['lines that each end in a line break', 'one\ntwo\n', []],
    ['a file with nothing in it', '', []],
    ['a checkout with CR LF for every line break', 'one\r\ntwo\r\n', []],
    ['no line break at the end', 'one\ntwo', ['ending']],
    ['an empty line at the end', 'one\n\n', ['ending']],
    ['a blank at the end of a line', 'one \ntwo\n', ['trailing']],
    ['a tab', 'one\n\ttwo\n', ['tab']],
    ['a tab at the end of a line', 'one\t\n', ['tab', 'trailing']],
    ['a character outside ASCII', [0x6f, 0xc3, 0xa9, 0x0a], ['ascii']],
    ['a control character', [0x6f, 0x00, 0x0a], ['ascii']],
    ['the delete character', [0x6f, 0x7f, 0x0a], ['ascii']],
    ['a CR in a file whose other line breaks are LF', 'one\r\ntwo\n', ['ascii']],
  ]
  for (const [title, content, expected] of WRITTEN) {
    test(`${title}: ${expected.length === 0 ? 'no rule is broken' : `the rule broken is ${expected.join(' and ')}`}`, () => {
      const bytes = typeof content === 'string' ? Buffer.from(content, 'latin1') : Uint8Array.from(content)
      assert.deepEqual(
        writtenWrong(bytes).map((found) => found.rule),
        expected,
      )
    })
  }

  test('what is wrong is named by its line', () => {
    assert.deepEqual(writtenWrong(Buffer.from('one\ntwo \n\tthree\n', 'latin1')), [
      { rule: 'trailing', line: 2 },
      { rule: 'tab', line: 3 },
    ])
  })

  /** @type {[string, string, string[]][]} */
  const ADDRESSES = [
    ['an address in a sentence is found, without the full stop behind it', 'see https://docs.example.test/a/b.', ['https://docs.example.test/a/b']],
    ['a scheme with nothing behind it is no address', "the address must start with 'https://'", []],
    ['a pattern with a placeholder for its host is no address', 'https://<host>/api/hooks', []],
    ['an address put together when the code runs is none on the page', '`http://${value}` and `${scheme}://${host}`', []],
    ['an address of another scheme is found', "open('ws://127.0.0.1:4943/x')", ['ws://127.0.0.1:4943/x']],
    ['an address with an IPv6 host is found', 'http://[::1]:4943/', ['http://[::1]:4943/']],
    ['two addresses on a line are both found', 'http://a.example.test, https://b.example.test/', ['http://a.example.test', 'https://b.example.test/']],
    ['a longer address at the issuer is found whole, so it is another address', `${ISSUER}/made-up`, [`${ISSUER}/made-up`]],
  ]
  for (const [title, text, expected] of ADDRESSES) {
    test(`the address scan: ${title}`, () => {
      assert.deepEqual(urlsIn(text), expected)
    })
  }
})
