// Containment of winnowed fingerprints: inlined packages known from exact sources (positives) vs packages the
// upstream lockfile pins that the exact sources do not name and the package does not declare (negatives; some may be
// inlined without a trace, so "negatives" are an upper bound on false positives).
// Usage: node scripts/winnow-eval.mjs PROJECT_DIR PACKAGE... > out.jsonl
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../dist/cache.js'
import { cachedBytes, packageFiles, scanNodeModules, upstreamLock } from '../dist/index.js'
import { untar } from '../dist/fingerprint.js'
import { containment, fingerprints } from '../dist/winnow.js'

const [dir, ...only] = process.argv.slice(2)
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
const pkgPrints = async (name, version) => {
  const r = await fetcher(`https://registry.npmjs.org/${name.replaceAll('/', '%2F')}/${encodeURIComponent(version)}`)
  if (r.status !== 200) return null
  const t = JSON.parse(await r.text()).dist?.tarball
  const tgz = t ? await bytes(t) : null
  if (!tgz) return null
  const out = new Set()
  for (const [f, d] of untar(tgz, 16 << 20)) if (/\.(c|m)?js$/.test(f) && !/(^|\/)(test|tests|__tests__)\//.test(f) && !/\.min\.js$/.test(f)) for (const h of fingerprints(new TextDecoder().decode(d))) out.add(h)
  return out
}
for (const p of scanNodeModules(dir)) {
  if (!only.includes(p.name)) continue
  const bundle = new Set()
  for (const [f, t] of packageFiles(p.path)) if (/\.(c|m)?js$/.test(f)) for (const h of fingerprints(t)) bundle.add(h)
  const notes = []
  const lock = await upstreamLock(p.name, p.version, fetcher, notes)
  if (lock === null) { console.error(p.name, notes); continue }
  const named = new Set(p.inlined.map((i) => i.name))
  const pos = p.inlined.map((i) => [i.name, i.version ?? ((lock.versions.get(i.name)?.size === 1) ? [...lock.versions.get(i.name)][0] : null)]).filter(([, v]) => v)
  const negAll = [...lock.versions].filter(([n]) => !named.has(n) && n !== p.name).map(([n, vs]) => [n, [...vs].sort().at(-1)])
  // Deterministic sample of negatives.
  const neg = negAll.sort((a, b) => (a[0] < b[0] ? -1 : 1)).filter((_, k) => k % Math.max(1, Math.floor(negAll.length / 80)) === 0).slice(0, 80)
  for (const [label, list] of [['pos', pos.slice(0, 80)], ['neg', neg]]) {
    for (const [n, v] of list) {
      const prints = await pkgPrints(n, v)
      if (prints === null) continue
      const c = containment(prints, bundle, 1)
      console.log(JSON.stringify({ host: p.name, label, name: n, version: v, ...c }))
    }
  }
}
