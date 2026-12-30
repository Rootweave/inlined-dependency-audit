// How often do published npm tarballs say exactly which third-party packages they inline? Per package (latest
// version): esbuild path comments ("// node_modules/<pkg>/..." in unminified output, with versions under pnpm's
// node_modules/.pnpm/<pkg>@<version>/), sourcemaps whose sources contain node_modules/<pkg>, and webpack module
// paths ("./node_modules/<pkg>/..."). Undeclared packages only (not in dependencies/optional/peer).
// Usage: node exact-sources.mjs NAMES.txt OUT.jsonl
import { readFileSync, appendFileSync, existsSync } from 'node:fs'
import { cachedBytes, untar } from '../dist/fingerprint.js'

const [namesFile, out] = process.argv.slice(2)
const names = readFileSync(namesFile, 'utf8').split('\n').filter(Boolean)
const done = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).name) : [])
const bytes = cachedBytes('/tmp/npm-bundled-cache')
const PKG = String.raw`((?:@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*)`
for (const name of names) {
  if (done.has(name)) continue
  const rec = { name }
  try {
    const meta = await (await fetch(`https://registry.npmjs.org/${name.replaceAll('/', '%2F')}/latest`)).json()
    rec.version = meta.version
    const declared = new Set(Object.keys({ ...meta.dependencies, ...meta.optionalDependencies, ...meta.peerDependencies }))
    rec.declared = declared.size
    const files = untar(await bytes(meta.dist.tarball), 64 * 1024 * 1024)
    const found = { esbuildComment: new Set(), pnpmVersioned: new Set(), sourcemap: new Set(), webpackPath: new Set(), shipped: new Set() }
    for (const [f, d] of files) {
      const sm = /node_modules\/((?:@[^/]+\/)?[^/]+)\/package\.json$/.exec(f)
      if (sm !== null) found.shipped.add(sm[1])
      if (!/\.(c|m)?js(\.map)?$/.test(f)) continue
      const t = new TextDecoder().decode(d)
      if (f.endsWith('.map')) {
        for (const m of t.matchAll(new RegExp(String.raw`node_modules/(?:\.pnpm/[^/"]+/node_modules/)?${PKG}/`, 'g'))) found.sourcemap.add(m[1])
        continue
      }
      for (const m of t.matchAll(new RegExp(String.raw`^// (?:\.\./)*node_modules/(?:\.pnpm/[^/\s]+/node_modules/)?${PKG}/`, 'gm'))) found.esbuildComment.add(m[1])
      for (const m of t.matchAll(new RegExp(String.raw`node_modules/\.pnpm/${PKG.replace('((?:', '(?:(?:').replace(')*)', ')*)')}@(\d+\.\d+\.\d+[^/_]*)`, 'g'))) found.pnpmVersioned.add(m[0].replace(/^node_modules\/\.pnpm\//, ''))
      for (const m of t.matchAll(new RegExp(String.raw`"\./node_modules/${PKG}/`, 'g'))) found.webpackPath.add(m[1])
    }
    for (const [k, set] of Object.entries(found)) {
      const list = [...set].filter((p) => k === 'pnpmVersioned' || (p !== name && !declared.has(p)))
      if (list.length) rec[k] = list.slice(0, 200)
    }
  } catch (e) {
    rec.error = String(e?.message ?? e).slice(0, 200)
  } finally {
    appendFileSync(out, JSON.stringify(rec) + '\n')
  }
}
