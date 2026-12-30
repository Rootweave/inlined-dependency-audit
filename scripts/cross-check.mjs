// Cross-check: for inlined packages that the default mode finds with a version (exact sources, lockfile, module
// comparison), is that version's code in the bundling package by code fingerprints (an independent method)?
// Usage: node scripts/cross-check.mjs PROJECT_DIR
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from '../dist/cache.js'
import { auditNodeModules, cachedBytes, containment, fingerprints, inBundleByFingerprints, packageFiles } from '../dist/index.js'
import { untar } from '../dist/fingerprint.js'

const cache = join(homedir(), '.cache', 'inlined-dependency-audit')
const fetcher = cachedFetcher(globalThis.fetch, cache)
const bytes = cachedBytes(join(cache, 'tarballs'))
const r = await auditNodeModules(process.argv[2], { fetch: fetcher, bytes, remedy: false })
const tally = { confirmed: 0, notConfirmed: 0, tooSmall: 0, unreadable: 0 }
const misses = []
for (const p of r.packages) {
  const versioned = p.inlined.filter((i) => i.version !== null && !i.evidence.some((e) => e.kind === 'vendored-package-json'))
  if (versioned.length === 0) continue
  const bundle = new Set()
  for (const [f, t] of packageFiles(p.path)) if (/\.(c|m)?js$/.test(f)) for (const h of fingerprints(t)) bundle.add(h)
  for (const i of versioned) {
    const meta = await fetcher(`https://registry.npmjs.org/${i.name.replaceAll('/', '%2F')}/${encodeURIComponent(i.version)}`)
    const tarball = meta.status === 200 ? JSON.parse(await meta.text()).dist?.tarball : null
    const tgz = tarball ? await bytes(tarball) : null
    if (!tgz) { tally.unreadable++; continue }
    const prints = new Set()
    for (const [f, d] of untar(tgz, 16 << 20)) if (/\.(c|m)?js$/.test(f) && !/\.min\.js$/.test(f) && !/(^|\/)(test|tests|__tests__)\//.test(f)) for (const h of fingerprints(new TextDecoder().decode(d))) prints.add(h)
    const c = containment(prints, bundle, 1)
    if (c.total < 20) { tally.tooSmall++; continue }
    if (inBundleByFingerprints(c)) tally.confirmed++
    else { tally.notConfirmed++; misses.push(`${p.name} > ${i.name}@${i.version} ${c.share.toFixed(3)} (${c.matched}/${c.total}) [${[...new Set(i.evidence.map((e) => e.kind))].join(',')}]`) }
  }
}
console.log(JSON.stringify(tally))
for (const m of misses.slice(0, 40)) console.log('  ', m)
