// Code fingerprints that survive minification. Minifiers rename local variables, rewrite control flow and drop
// whitespace and comments, but keep property names (obj.prop, { key: ... }), string contents and numeric values in
// their order. The fingerprint of a file is the sequence of those anchors; k-grams of it are hashed and winnowed
// (Schleimer, Wilkerson, Aiken 2003: the minimum hash of each window), as plagiarism detectors do.
// Only k-grams with at least one property name count as code: a run of strings alone is data (a locale table, the HTML
// spec's DTD list) that two packages can share without sharing code.

const K = 6
const WINDOW = 4

/** The anchors of JavaScript code: property names ("p:name"), strings ("s:text") and numbers ("n:value"). */
export function anchors (code: string): string[] {
  const out: string[] = []
  const re = /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'|`((?:[^`\\]|\\.)*)`|([A-Za-z_$][\w$]*)|(\d[\d_]*(?:\.\d+)?(?:e[+-]?\d+)?|\.\d+(?:e[+-]?\d+)?|0x[\da-f]+)|([.?:{},])/gi
  let prev = ''
  let pendingKey: string | null = null
  for (const m of code.matchAll(re)) {
    const [tok, dq, sq, tq, ident, num, punct] = m
    if (tok.startsWith('/*') || tok.startsWith('//')) continue
    if (dq !== undefined || sq !== undefined || tq !== undefined) {
      const s = (dq ?? sq ?? tq ?? '').replace(/\\(['"`\\])/g, '$1')
      // A quoted key ({ "a": 1 }) is a property name too; minifiers drop the quotes when they can.
      pendingKey = prev === '{' || prev === ',' ? s : null
      if (s.length >= 2 && !/\$\{/.test(s)) out.push(`s:${s}`)
      prev = 'str'
      continue
    }
    if (ident !== undefined) {
      if (prev === '.' || prev === '?.') out.push(`p:${ident}`)
      else pendingKey = prev === '{' || prev === ',' ? ident : null
      prev = 'id'
      continue
    }
    if (num !== undefined) {
      const v = Number(num.replace(/_/g, ''))
      if (Number.isFinite(v) && !(v >= 0 && v <= 9 && Number.isInteger(v))) out.push(`n:${v}`)
      prev = 'num'
      continue
    }
    if (punct === ':' && pendingKey !== null) {
      // { key: value } (not a ternary's ":"; shorthand { key } is not seen, which minifiers keep rare).
      if (out[out.length - 1] === `s:${pendingKey}`) out.pop()
      out.push(`p:${pendingKey}`)
    }
    pendingKey = null
    prev = punct === '.' && code[(m.index as number) - 1] === '?' ? '?.' : (punct ?? '')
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
