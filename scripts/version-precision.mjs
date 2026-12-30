// How often does chooseVersion pick the right version? Ground truth: inlined packages whose bundle comments carry the
// version (pnpm paths). The version is hidden, the candidates are the versions the bundling package's upstream
// lockfile pins (only names with several), and the choice is compared with the truth.
// Usage: node scripts/version-precision.mjs PROJECT_DIR [PACKAGE...]
import { readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../dist/cache.js'
import { cachedBytes, chooseVersion, scanNodeModules, upstreamLock } from '../dist/index.js'

const [dir, ...only] = process.argv.slice(2)
const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
const tally = { right: 0, wrong: 0, undecidedWithTruth: 0, undecidedWithoutTruth: 0, truthNotInLockfile: 0, single: 0 }
for (const p of scanNodeModules(dir)) {
  if (only.length && !only.includes(p.name)) continue
  const truthful = p.inlined.filter((i) => i.version !== null && i.evidence.some((e) => e.kind === 'versioned-path') && i.modules?.length)
  if (truthful.length === 0) continue
  const notes = []
  const lock = await upstreamLock(p.name, p.version, fetcher, notes)
  if (lock === null) { console.log(p.name, notes.join('; ')); continue }
  for (const i of truthful) {
    const versions = [...(lock.versions.get(i.name) ?? [])].sort()
    if (!versions.includes(i.version)) { tally.truthNotInLockfile++; continue }
    if (versions.length < 2) { tally.single++; continue }
    const modules = i.modules.map((m) => ({ path: m.path, code: readFileSync(join(p.path, m.file), 'utf8').slice(m.start, m.end) }))
    const c = await chooseVersion(i.name, versions, modules, fetcher, bytes, notes)
    const outcome = c.version === null ? (c.remaining.includes(i.version) ? 'undecidedWithTruth' : 'undecidedWithoutTruth') : (c.version === i.version ? 'right' : 'wrong')
    tally[outcome]++
    if (outcome !== 'right') console.log(`  ${p.name}: ${i.name} truth ${i.version} -> ${c.version ?? `{${c.remaining.join(' | ')}}`} ${JSON.stringify(c.scores)}`)
  }
}
console.log(JSON.stringify(tally))
