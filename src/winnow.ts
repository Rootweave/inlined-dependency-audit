// Code fingerprints that survive minification. Minifiers rename local variables, rewrite control flow and drop
// whitespace and comments, but keep property names (obj.prop, { key: ... }), string contents and numeric values in
// their order. The fingerprint of a file is the sequence of those anchors; k-grams of it are hashed and winnowed
// (Schleimer, Wilkerson, Aiken 2003: the minimum hash of each window), as plagiarism detectors do.
// Only k-grams with at least one property name count as code: a run of strings alone is data (a locale table, the HTML
// spec's DTD list) that two packages can share without sharing code.

const K = 6
const WINDOW = 4

type Kind = 'str' | 'id' | 'num' | 'p' | 're' | 'tmpl'

// Words after which a "/" starts a regular expression, not a division (not when they follow "." or "?.": a.return / 2).
const REGEX_AFTER = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await'])
// Statements whose (...) is followed by a statement, where a "/" starts a regular expression: if (x) /re/.test(y).
const CONTROL = new Set(['if', 'for', 'while', 'with'])
const NUMBER = /0[xX][\da-fA-F_]+n?|0[bB][01_]+n?|0[oO][0-7_]+n?|(?:\d[\d_]*\.?[\d_]*|\.\d[\d_]*)(?:[eE][+-]?\d+)?n?/y

/**
 * JavaScript tokens, passed to `emit` as they are scanned (nothing kept): strings, template literals (their `${...}`
 * expressions are scanned as code; the text of a template is a string only if it has no expressions), regular
 * expression literals (skipped; a "/" starts one after an operator, an opening bracket, a keyword, the ")" of if / for /
 * while, or at the start), comments (skipped), identifiers, numbers and punctuation. A scanner rather than one regular
 * expression: a quote inside a regex literal or a backtick inside a template expression must not shift what follows.
 */
function scan (code: string, emit: (kind: Kind, value: string) => void): void {
  const n = code.length
  let i = 0
  // The last significant token (for regex-or-division), and the one before it (a keyword after "." is a property).
  let lastKind = '' as Kind | ''
  let lastValue = ''
  let beforeLast = ''
  // For each open "(": was it the condition of if / for / while / with?
  const parens: boolean[] = []
  let closedControl = false
  // Template literals whose ${ expression is being scanned: the brace depth inside each.
  const templates: number[] = []
  const push = (kind: Kind, value: string): void => {
    closedControl = false
    beforeLast = lastValue
    lastKind = kind
    lastValue = value
    emit(kind, value)
  }
  const isIdStart = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || (c > 127 && c !== 0xa0 && c !== 0xfeff && c !== 0x2028 && c !== 0x2029 && c !== 0x1680 && !(c >= 0x2000 && c <= 0x200a) && c !== 0x202f && c !== 0x205f && c !== 0x3000)
  const isId = (c: number): boolean => isIdStart(c) || (c >= 48 && c <= 57)
  const isSpace = (c: number): boolean => c <= 32 || c === 0xa0 || c === 0xfeff || c === 0x2028 || c === 0x2029 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a) || c === 0x202f || c === 0x205f || c === 0x3000
  const regexAllowed = (): boolean => {
    if (lastKind === '') return true
    if (closedControl) return true
    if (lastKind === 'p') return lastValue !== ')' && lastValue !== ']' && lastValue !== '}' && lastValue !== '++' && lastValue !== '--'
    if (lastKind === 'id') return REGEX_AFTER.has(lastValue) && beforeLast !== '.' && beforeLast !== '?.'
    if (lastKind === 'tmpl') return lastValue === '${'
    return false
  }
  // A quoted string's text from i (after the quote): slices when there are no escapes.
  const quoted = (q: string): string => {
    let j = i
    let text = ''
    let from = i
    while (j < n) {
      const c = code[j]
      if (c === q) break
      if (c === '\n' || c === '\r') break
      if (c === '\\') {
        text += code.slice(from, j)
        const d = code[j + 1]
        // A line continuation (also with CRLF) adds nothing.
        if (d === '\r' && code[j + 2] === '\n') j += 3
        else { if (d !== '\n' && d !== undefined) text += d; j += 2 }
        from = j
        continue
      }
      j++
    }
    text += code.slice(from, j)
    i = j + 1
    return text
  }
  // Template text from i: pushes it when the template is whole (no expressions); stops after "`" or at "${".
  const templateText = (whole: boolean): void => {
    let text = ''
    let from = i
    while (i < n) {
      const c = code[i]
      if (c === '\\') { text += code.slice(from, i) + (code[i + 1] ?? ''); i += 2; from = i; continue }
      if (c === '`') { text += code.slice(from, i); i++; if (whole) push('str', text); else push('tmpl', '`'); return }
      if (c === '$' && code[i + 1] === '{') { i += 2; templates.push(0); push('tmpl', '${'); return }
      i++
    }
  }
  while (i < n) {
    const ch = code.charCodeAt(i)
    const c = code[i] as string
    if (isSpace(ch)) { i++; continue }
    if (c === '/' && code[i + 1] === '/') { while (i < n && code[i] !== '\n') i++; continue }
    if (c === '/' && code[i + 1] === '*') { const e = code.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue }
    if (c === '"' || c === "'") { i++; push('str', quoted(c)); continue }
    if (c === '`') { i++; templateText(true); continue }
    if (c === '/' && regexAllowed()) {
      // A regular expression literal: to the closing / outside a character class, then its flags.
      let j = i + 1
      let inClass = false
      while (j < n && code[j] !== '\n') {
        const d = code[j]
        if (d === '\\') { j += 2; continue }
        if (d === '[') inClass = true
        else if (d === ']') inClass = false
        else if (d === '/' && !inClass) break
        j++
      }
      j++
      while (j < n && isId(code.charCodeAt(j))) j++
      push('re', '')
      i = j
      continue
    }
    if (isIdStart(ch)) {
      let j = i + 1
      while (j < n && isId(code.charCodeAt(j))) j++
      push('id', code.slice(i, j))
      i = j
      continue
    }
    if ((ch >= 48 && ch <= 57) || (c === '.' && code.charCodeAt(i + 1) >= 48 && code.charCodeAt(i + 1) <= 57)) {
      NUMBER.lastIndex = i
      const m = NUMBER.exec(code)
      const tok = m !== null && m.index === i ? m[0] : c
      push('num', tok)
      i += tok.length
      continue
    }
    if (templates.length > 0) {
      // Inside a template expression: braces nest; the } that closes the expression resumes the template text.
      if (c === '{') templates[templates.length - 1] = (templates[templates.length - 1] as number) + 1
      else if (c === '}') {
        if (templates[templates.length - 1] === 0) { templates.pop(); i++; templateText(false); continue }
        templates[templates.length - 1] = (templates[templates.length - 1] as number) - 1
      }
    }
    if (c === '?' && code[i + 1] === '.' && !(code.charCodeAt(i + 2) >= 48 && code.charCodeAt(i + 2) <= 57)) { push('p', '?.'); i += 2; continue }
    if ((c === '+' || c === '-') && code[i + 1] === c) { push('p', c + c); i += 2; continue }
    if (c === '(') { parens.push((lastKind as Kind | '') === 'id' && CONTROL.has(lastValue) && beforeLast !== '.' && beforeLast !== '?.'); push('p', c); i++; continue }
    if (c === ')') { const control = parens.pop() === true; push('p', c); closedControl = control; i++; continue }
    push('p', c)
    i++
  }
}

/** The anchors of JavaScript code: property names ("p:name"), strings ("s:text") and numbers ("n:value"). */
export function anchors (code: string): string[] {
  const out: string[] = []
  let prev = ''
  let pendingKey: string | null = null
  scan(code, (kind, v) => {
    if (kind === 're' || kind === 'tmpl') { pendingKey = null; prev = v; return }
    if (kind === 'str') {
      // A quoted key ({ "a": 1 }) is a property name too; minifiers drop the quotes when they can.
      pendingKey = prev === '{' || prev === ',' ? v : null
      if (v.length >= 2) out.push(`s:${v}`)
      prev = 'str'
      return
    }
    if (kind === 'id') {
      if (prev === '.' || prev === '?.') out.push(`p:${v}`)
      else pendingKey = prev === '{' || prev === ',' ? v : null
      prev = 'id'
      return
    }
    if (kind === 'num') {
      const num = Number(v.replace(/_/g, '').replace(/n$/, ''))
      if (Number.isFinite(num) && !(num >= 0 && num <= 9 && Number.isInteger(num))) out.push(`n:${num}`)
      prev = 'num'
      return
    }
    if (v === ':' && pendingKey !== null) {
      // { key: value } (not a ternary's ":"; shorthand { key } is not seen, which minifiers keep rare).
      if (out[out.length - 1] === `s:${pendingKey}`) out.pop()
      out.push(`p:${pendingKey}`)
    }
    pendingKey = null
    prev = v
  })
  return out
}

// 32-bit FNV-1a.
function hash (s: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h
}

/** The winnowed fingerprints of a file's code: hashes of k-grams of anchors with at least one property name. */
export function fingerprints (code: string): Set<number> {
  const a = anchors(code)
  const grams: number[] = []
  for (let i = 0; i + K <= a.length; i++) {
    const gram = a.slice(i, i + K)
    // Code, not data: a property name among the anchors.
    grams.push(gram.some((t) => t.startsWith('p:')) ? hash(gram.join('\u0000')) : -1)
  }
  const out = new Set<number>()
  for (let i = 0; i + WINDOW <= grams.length; i++) {
    let min = -1
    for (let j = i; j < i + WINDOW; j++) { const g = grams[j] as number; if (g >= 0 && (min < 0 || g < min)) min = g }
    if (min >= 0) out.add(min)
  }
  return out
}

/** Share of `pkg`'s fingerprints found in `bundle` (0 if `pkg` has fewer than `minimum`). */
export function containment (pkg: Set<number>, bundle: Set<number>, minimum = 20): { share: number, matched: number, total: number } {
  if (pkg.size < minimum) return { share: 0, matched: 0, total: pkg.size }
  let matched = 0
  for (const h of pkg) if (bundle.has(h)) matched++
  return { share: matched / pkg.size, matched, total: pkg.size }
}
