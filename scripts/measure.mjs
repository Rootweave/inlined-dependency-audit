// Measurement: npm packages that inline (bundle) third-party npm packages with OSV advisories into their published
// files, where npm audit / Dependabot / osv-scanner cannot see them (not declared as dependencies, no
// node_modules/<pkg>/package.json in the tarball).
// For each package (latest version): repository + gitHead from the registry -> the repository's lockfile at that
// commit -> locked registry packages that are not declared dependencies -> OSV -> for those with advisories, is the
// package's distinctive string literals in the published tarball's .js files (action-dependency-audit's confirm)?
// Usage: node measure.mjs NAMES.txt OUT.jsonl
import { readFileSync, appendFileSync, existsSync } from 'node:fs'
import { cachedBytes, inBundle, literals, untar } from '../dist/fingerprint.js'
import { parseYarnLock } from '../dist/yarn.js'

const [namesFile, out] = process.argv.slice(2)
const names = readFileSync(namesFile, 'utf8').split('\n').filter(Boolean)
const done = new Set(existsSync(out) ? readFileSync(out, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l).name) : [])
const bytes = cachedBytes('/tmp/npm-bundled-cache')
const UA = { 'user-agent': 'npm-bundled-measurement' }
const getText = async (url) => { try { const r = await fetch(url, { headers: UA }); return r.ok ? await r.text() : null } catch { return null } }
const getJson = async (url) => { const t = await getText(url); try { return t === null ? null : JSON.parse(t) } catch { return null } }
const enc = (n) => n.replaceAll('/', '%2F')

function lockedAll (file, text) {
  const out = new Map()
  const add = (n, v) => { if (typeof n === 'string' && typeof v === 'string' && /^\d+\.\d+\.\d+/.test(v)) out.set(`${n}@${v}`, [n, v]) }
  if (file.endsWith('package-lock.json')) {
    const lock = JSON.parse(text)
    for (const [k, v] of Object.entries(lock.packages ?? {})) {
      if (!k.includes('node_modules/') || v.link) continue
      add(v.name ?? k.slice(k.lastIndexOf('node_modules/') + 13), v.version)
    }
    const walk = (t) => { for (const [n, v] of Object.entries(t ?? {})) { add(n, v.version); walk(v.dependencies) } }
    if (lock.packages === undefined) walk(lock.dependencies)
  } else if (file.endsWith('yarn.lock')) {
    for (const e of parseYarnLock(text).values()) if (!e.local) add(e.name, e.version)
  } else if (file.endsWith('pnpm-lock.yaml')) {
    for (const m of text.matchAll(/^ {2}'?\/?((?:@[^@/\s']+\/)?[^@/\s':]+)[@/](\d+\.\d+\.\d+[^(:'_\s]*)/gm)) add(m[1], m[2])
  } else if (file.endsWith('bun.lock')) {
    for (const m of text.matchAll(/\[\s*"((?:@[^@"/]+\/)?[^@"]+)@(\d+\.\d+\.\d+[^"]*)"/g)) add(m[1], m[2])
  }
  return [...out.values()]
}

async function osv (pairs) {
  const res = []
  for (let i = 0; i < pairs.length; i += 500) {
    const chunk = pairs.slice(i, i + 500)
    const r = await fetch('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: chunk.map(([n, v]) => ({ package: { name: n, ecosystem: 'npm' }, version: v })) }) })
    const j = await r.json()
    j.results.forEach((x, k) => { if (x.vulns?.length) res.push({ name: chunk[k][0], version: chunk[k][1], ids: x.vulns.map((v) => v.id) }) })
  }
  return res
}

const repoOf = (u) => /github\.com[/:]([^/]+)\/([^/#.]+?)(?:\.git)?(?:[#/].*)?$/.exec(u ?? '')

for (const name of names) {
  if (done.has(name)) continue
  const rec = { name }
  try {
    const meta = await getJson(`https://registry.npmjs.org/${enc(name)}/latest`)
    if (meta === null) { rec.error = 'no metadata'; continue }
    rec.version = meta.version
    const declared = new Set(Object.keys({ ...meta.dependencies, ...meta.optionalDependencies, ...meta.peerDependencies }))
    const repoUrl = typeof meta.repository === 'string' ? meta.repository : meta.repository?.url
    const m = repoOf(repoUrl)
    if (m === null) { rec.error = 'no GitHub repository'; continue }
    rec.repo = `${m[1]}/${m[2]}`
    const dir = meta.repository?.directory ? meta.repository.directory.replace(/^\.?\/?/, '').replace(/\/?$/, '/') : ''
    const refs = [meta.gitHead, `v${meta.version}`, `${name}@${meta.version}`, meta.version].filter(Boolean)
    let lock = null
    for (const ref of refs) {
      for (const f of [`${dir}package-lock.json`, 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', `${dir}yarn.lock`]) {
        const t = await getText(`https://raw.githubusercontent.com/${rec.repo}/${encodeURIComponent(ref).replace(/%2F/g, '/')}/${f}`)
        if (t !== null) { lock = { ref, f, t }; break }
      }
      if (lock !== null) break
    }
    if (lock === null) { rec.error = 'no lockfile at gitHead or version tag'; continue }
    rec.ref = lock.ref === meta.gitHead ? 'gitHead' : lock.ref
    rec.lockfile = lock.f
    const all = lockedAll(lock.f, lock.t)
    rec.locked = all.length
    const candidates = all.filter(([n]) => n !== name && !declared.has(n))
    rec.candidates = candidates.length
    const vulnerable = await osv(candidates.slice(0, 5000))
    rec.vulnerableCandidates = vulnerable.length
    if (vulnerable.length === 0) continue
    const tgz = await bytes(meta.dist.tarball)
    if (tgz === null) { rec.error = 'tarball not read'; continue }
    const files = untar(tgz, 32 * 1024 * 1024)
    let bundle = ''
    for (const [f, d] of files) if (/\.(c|m)?js$/.test(f) && bundle.length < 200e6) bundle += new TextDecoder().decode(d) + '\n'
    rec.jsBytes = bundle.length
    rec.confirmed = []; rec.notFound = 0; rec.unknown = 0; rec.sameRepo = 0; rec.shippedNodeModules = 0
    // The most-advised first; at most 80 checked per package.
    for (const v of vulnerable.sort((a, b) => b.ids.length - a.ids.length).slice(0, 80)) {
      if ([...files.keys()].some((f) => f.includes(`node_modules/${v.name}/package.json`))) { rec.shippedNodeModules++; continue }
      const cm = await getJson(`https://registry.npmjs.org/${enc(v.name)}/${encodeURIComponent(v.version)}`)
      const cRepo = repoOf(typeof cm?.repository === 'string' ? cm.repository : cm?.repository?.url)
      if (cRepo !== null && `${cRepo[1]}/${cRepo[2]}`.toLowerCase() === rec.repo.toLowerCase()) { rec.sameRepo++; continue }
      const ct = cm?.dist?.tarball ? await bytes(cm.dist.tarball) : null
      if (ct === null) { rec.unknown++; continue }
      const present = inBundle(bundle, literals(untar(ct)))
      if (present === true) rec.confirmed.push(v)
      else if (present === false) rec.notFound++
      else rec.unknown++
    }
    rec.checked = Math.min(vulnerable.length, 80)
  } catch (e) {
    rec.error = String(e?.message ?? e).slice(0, 200)
  } finally {
    appendFileSync(out, JSON.stringify(rec) + '\n')
    console.log(name, rec.error ?? `${rec.locked ?? '-'} locked, ${rec.vulnerableCandidates ?? '-'} vulnerable candidates, ${rec.confirmed?.length ?? 0} confirmed`)
  }
}
