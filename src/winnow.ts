// Code fingerprints that survive minification. Minifiers rename local variables, rewrite control flow and drop
// whitespace and comments, but keep property names (obj.prop, { key: ... }), string contents and numeric values in
// their order. The fingerprint of a file is the sequence of those anchors; k-grams of it are hashed and winnowed
// (Schleimer, Wilkerson, Aiken 2003: the minimum hash of each window), as plagiarism detectors do.
// Only k-grams with at least one property name count as code: a run of strings alone is data (a locale table, the HTML
// spec's DTD list) that two packages can share without sharing code.

const K = 6
const WINDOW = 4

type Token = { t: 'str' | 'id' | 'num' | 'p', v: string }

// Words after which a "/" starts a regular expression, not a division.
const REGEX_AFTER = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await'])

/**
 * JavaScript tokens, for anchors: strings, template literals (their `${...}` expressions are scanned as code; the text
 * of a template is a string only if it has no expressions), regular expression literals (skipped: a "/" starts one
 * after an operator, an opening bracket, a keyword or at the start), comments (skipped), identifiers, numbers and
 * punctuation. A scanner rather than one regular expression: a quote inside a regex literal or a backtick inside a
 * template expression must not shift what follows (a 5 MB bundle lost all its anchors that way).
 */
function tokenize (code: string): Token[] {
  const out: Token[] = []
  const n = code.length
  let i = 0
  // Stack of template literals whose ${ expression is being scanned (the brace depth inside each).
  const templates: number[] = []
  const isIdStart = (c: number): boolean => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || c > 127
  const isId = (c: number): boolean => isIdStart(c) || (c >= 48 && c <= 57)
  const regexAllowed = (): boolean => {
    const last = out[out.length - 1]
    if (last === undefined) return true
    if (last.t === 'p') return last.v !== ')' && last.v !== ']'
    if (last.t === 'id') return REGEX_AFTER.has(last.v)
    return false
  }
  // Scans template text from i (after ` or after the } closing an expression); pushes the text when the template has no
  // expressions; returns true if it stopped at ${ (expression follows).
  const templateText = (start: number, whole: boolean): boolean => {
    let text = ''
    while (i < n) {
      const c = code[i] as string
      if (c === '\\') { text += code[i + 1] ?? ''; i += 2; continue }
      if (c === '`') { i++; if (whole) out.push({ t: 'str', v: text }); return false }
      if (c === '$' && code[i + 1] === '{') { i += 2; templates.push(0); return true }
      text += c
      i++
    }
    void start
    return false
  }
  while (i < n) {
    const ch = code.charCodeAt(i)
    const c = code[i] as string
    if (ch <= 32) { i++; continue }
    if (c === '/' && code[i + 1] === '/') { while (i < n && code[i] !== '\n') i++; continue }
    if (c === '/' && code[i + 1] === '*') { const e = code.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; continue }
    if (c === '"' || c === "'") {
      let j = i + 1
      let text = ''
      while (j < n && code[j] !== c && code[j] !== '\n') {
        if (code[j] === '\\') { text += code[j + 1] ?? ''; j += 2; continue }
        text += code[j]
        j++
      }
      out.push({ t: 'str', v: text })
      i = j + 1
      continue
    }
    if (c === '`') { i++; templateText(i, true); continue }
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
      out.push({ t: 'p', v: 're' })
      i = j
      continue
    }
    if (isIdStart(ch)) {
      let j = i + 1
      while (j < n && isId(code.charCodeAt(j))) j++
      out.push({ t: 'id', v: code.slice(i, j) })
      i = j
      continue
    }
    if ((ch >= 48 && ch <= 57) || (c === '.' && /[0-9]/.test(code[i + 1] ?? ''))) {
      const m = /^(?:0x[\da-f]+|\d[\d_]*(?:\.\d+)?(?:e[+-]?\d+)?|\.\d+(?:e[+-]?\d+)?)n?/i.exec(code.slice(i, i + 64))
      const tok = m?.[0] ?? c
      out.push({ t: 'num', v: tok })
      i += tok.length
      continue
    }
    if (templates.length > 0) {
      // Inside a template expression: braces nest; the } that closes the expression resumes the template text.
      if (c === '{') templates[templates.length - 1] = (templates[templates.length - 1] as number) + 1
      else if (c === '}') {
        if (templates[templates.length - 1] === 0) { templates.pop(); i++; templateText(i, false); continue }
        templates[templates.length - 1] = (templates[templates.length - 1] as number) - 1
      }
    }
    if (c === '?' && code[i + 1] === '.' && !/[0-9]/.test(code[i + 2] ?? '')) { out.push({ t: 'p', v: '?.' }); i += 2; continue }
    out.push({ t: 'p', v: c })
    i++
  }
  return out
}

/** The anchors of JavaScript code: property names ("p:name"), strings ("s:text") and numbers ("n:value"). */
export function anchors (code: string): string[] {
  const out: string[] = []
  let prev = ''
  let pendingKey: string | null = null
  for (const tok of tokenize(code)) {
    if (tok.t === 'str') {
      const s = tok.v
      // A quoted key ({ "a": 1 }) is a property name too; minifiers drop the quotes when they can.
      pendingKey = prev === '{' || prev === ',' ? s : null
      if (s.length >= 2) out.push(`s:${s}`)
      prev = 'str'
      continue
    }
    if (tok.t === 'id') {
      if (prev === '.' || prev === '?.') out.push(`p:${tok.v}`)
      else pendingKey = prev === '{' || prev === ',' ? tok.v : null
      prev = 'id'
      continue
    }
    if (tok.t === 'num') {
      const v = Number(tok.v.replace(/_/g, '').replace(/n$/, ''))
      if (Number.isFinite(v) && !(v >= 0 && v <= 9 && Number.isInteger(v))) out.push(`n:${v}`)
      prev = 'num'
      continue
    }
    if (tok.v === ':' && pendingKey !== null) {
      // { key: value } (not a ternary's ":"; shorthand { key } is not seen, which minifiers keep rare).
      if (out[out.length - 1] === `s:${pendingKey}`) out.pop()
      out.push(`p:${pendingKey}`)
    }
    pendingKey = null
    prev = tok.v
  }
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
