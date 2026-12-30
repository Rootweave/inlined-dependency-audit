// The tool's default pipeline (exact sources, upstream lockfile, module comparison; not --deep) on the latest
// release of each package in a list, from its npm tarball: which inline packages with OSV advisories.
// Usage: node scripts/top-packages.mjs NAMES.txt OUT.jsonl
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../dist/cache.js'
import { cachedBytes, chooseVersion, detectInlined, osvAdvisories, upstreamLock } from '../dist/index.js'
import { untar } from '../dist/fingerprint.js'

const [namesFile, out] = process.argv.slice(2)
const done = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).name) : [])
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
for (const name of readFileSync(namesFile, 'utf8').split('\n').filter(Boolean)) {
  if (done.has(name)) continue
  const rec = { name }
  try {
    const latest = await (await fetch(`https://registry.npmjs.org/${name.replaceAll('/', '%2F')}/latest`)).json()
    rec.version = latest.version
    const tgz = await bytes(latest.dist.tarball)
    const files = new Map()
    for (const [f, d] of untar(tgz, 32 << 20)) { const rel = f.replace(/^[^/]+\//, ''); if (rel.includes('node_modules/')) continue; if (/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) files.set(rel, new TextDecoder().decode(d)) }
    const inlined = detectInlined(latest, files)
    rec.inlined = inlined.length
    const notes = []
    if (inlined.some((i) => i.version === null)) {
      const lock = await upstreamLock(name, latest.version, fetcher, notes)
      if (lock) {
        rec.lockfile = `${lock.refKind}:${lock.file}`
        for (const i of inlined.filter((x) => x.version === null)) {
          const vs = [...(lock.versions.get(i.name) ?? [])].sort()
          if (vs.length === 1) i.version = vs[0]
          else if (vs.length > 1) {
            const modules = (i.modules ?? []).map((m) => ({ path: m.path, code: (files.get(m.file) ?? '').slice(m.start, m.end) }))
            const c = await chooseVersion(i.name, vs, modules, fetcher, bytes, notes)
            if (c.version) i.version = c.version; else i.candidates = c.remaining
          }
        }
      }
    }
    rec.versioned = inlined.filter((i) => i.version).length
    rec.candidates = inlined.filter((i) => i.candidates).length
    const errors = []
    const adv = await osvAdvisories(inlined.filter((i) => i.version).map((i) => ({ name: i.name, version: i.version })), fetcher, errors)
    rec.vulnerable = inlined.filter((i) => i.version && (adv.get(`${i.name}@${i.version}`) ?? []).length).map((i) => ({ name: i.name, version: i.version, ids: adv.get(`${i.name}@${i.version}`) }))
    if (errors.length) rec.errors = errors
  } catch (e) { rec.error = String(e?.message ?? e).slice(0, 200) }
  appendFileSync(out, JSON.stringify(rec) + '\n')
}
