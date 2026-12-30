// Which of several candidate versions of a package a bundle holds. esbuild and Bun name each inlined module's path
// ("// node_modules/minimatch/dist/esm/index.js"), and the code after that comment is the module, transformed but
// recognizable. For each candidate version (its npm tarball), each named module is compared with that version's
// file: a version without one of the files is out; among the others, the one whose files differ least from the
// bundle's code (token multiset difference) is chosen if it is closer than every other by at least 0.02. Otherwise the candidates remain
// (narrowed to those that have every file).
import type { BytesFetcher } from './fingerprint.js'
import { untar } from './fingerprint.js'
import type { Fetcher } from './osv.js'
import { isName, isVersion } from './detect.js'

/** Identifiers, numbers and string contents, the parts of code a bundler keeps (minus renamed locals). */
export function tokens (code: string): Map<string, number> {
  const out = new Map<string, number>()
  // Comments are not code (esbuild drops most of them).
  const text = code.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:"'`\\])\/\/[^\n]*/g, '$1')
  for (const m of text.matchAll(/[A-Za-z_$][\w$]*|\d[\d.]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g)) {
    let t = m[0]
    if (t[0] === '"' || t[0] === "'" || t[0] === '`') t = `s:${t.slice(1, -1)}`
    // Keywords and syntax that bundlers add or remove (module wrappers, var/let/const) carry no version signal.
    if (/^(?:var|let|const|function|return|exports|module|require|import|export|default|from|use|strict|__esModule|Object|defineProperty)$/.test(t)) continue
    out.set(t, (out.get(t) ?? 0) + 1)
  }
  return out
}

/** Multiset difference size between two token bags, relative to their sizes (0: same tokens). */
export function tokenDistance (a: Map<string, number>, b: Map<string, number>): number {
  let diff = 0
  let total = 0
  for (const [t, n] of a) { const m = b.get(t) ?? 0; diff += Math.abs(n - m); total += Math.max(n, m) }
  for (const [t, m] of b) if (!a.has(t)) { diff += m; total += m }
  return total === 0 ? 0 : diff / total
}

const MARGIN = 0.02

export interface VersionChoice {
  /** The chosen version, or null if the modules do not single one out. */
  version: string | null
  /** The candidates that remain (all files present; the closest, if tied). */
  remaining: string[]
  /** Per candidate: mean distance over the modules, or null if a module's file is missing in that version. */
  scores: Record<string, number | null>
}

/**
 * Chooses among `candidates` of package `name` by comparing `modules` (path inside the package -> the bundle's code
 * of that module) with each version's files. `fetcher` reads registry metadata, `bytes` the tarballs.
 */
export async function chooseVersion (name: string, candidates: string[], modules: Array<{ path: string, code: string }>, fetcher: Fetcher, bytes: BytesFetcher, notes: string[]): Promise<VersionChoice> {
  const scores: Record<string, number | null> = {}
  const usable = modules.filter((m) => m.code.trim().length >= 40)
  if (usable.length === 0) return { version: null, remaining: candidates, scores }
  if (!isName(name) || !candidates.every(isVersion)) return { version: null, remaining: candidates, scores }
  for (const v of candidates) {
    try {
      const res = await fetcher(`https://registry.npmjs.org/${name.replace('/', '%2F')}/${encodeURIComponent(v)}`)
      if (res.status !== 200) { notes.push(`${name}@${v}: registry metadata not read (HTTP ${res.status})`); return { version: null, remaining: candidates, scores } }
      const tarball = (JSON.parse(await res.text()) as { dist?: { tarball?: unknown } }).dist?.tarball
      if (typeof tarball !== 'string' || !tarball.startsWith('https://registry.npmjs.org/')) { notes.push(`${name}@${v}: no registry tarball`); return { version: null, remaining: candidates, scores } }
      const tgz = await bytes(tarball)
      if (tgz === null) { notes.push(`${name}@${v}: tarball not read`); return { version: null, remaining: candidates, scores } }
      const files = untar(tgz, 16 * 1024 * 1024)
      // Tarball entries are "package/<path>" (some packages use another top directory).
      const byPath = new Map<string, Uint8Array>()
      for (const [f, d] of files) byPath.set(f.replace(/^[^/]+\//, ''), d)
      let sum = 0
      let missing = false
      for (const m of usable) {
        const data = byPath.get(m.path)
        if (data === undefined) { missing = true; break }
        sum += tokenDistance(tokens(m.code), tokens(new TextDecoder().decode(data)))
      }
      scores[v] = missing ? null : sum / usable.length
    } catch (e) {
      notes.push(`${name}@${v}: ${e instanceof Error ? e.message : String(e)}`)
      return { version: null, remaining: candidates, scores }
    }
  }
  const present = candidates.filter((v) => scores[v] !== null && scores[v] !== undefined)
  if (present.length === 0) return { version: null, remaining: candidates, scores }
  const best = Math.min(...present.map((v) => scores[v] as number))
  // Within MARGIN of the best: not told apart (bundler transforms move distances by a few hundredths).
  const closest = present.filter((v) => (scores[v] as number) - best < MARGIN)
  // Closest by a margin, and close in absolute terms (a module that matches no version well proves nothing).
  if (closest.length === 1 && best <= 0.5) return { version: closest[0] as string, remaining: closest, scores }
  return { version: null, remaining: best <= 0.5 ? closest : present, scores }
}
