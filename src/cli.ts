#!/usr/bin/env node
// inlined-dependency-audit [DIR] [--json]: the npm packages that DIR/node_modules's packages have inlined into their
// own files, and their OSV advisories. Exit status: 2 if something could not be checked, else 1 if an inlined package
// has advisories, else 0.
import { homedir } from 'node:os'
import { join } from 'node:path'
import { cachedFetcher } from './cache.js'
import { accessSync, constants, mkdirSync, readFileSync, statSync } from 'node:fs'
import { auditNodeModules, cachedBytes, type Fetcher, toCycloneDX } from './index.js'

// Responses are read up to this size (lockfiles, registry documents and tarballs of real packages are far smaller;
// a repository named by an installed package could serve anything).
const MAX_BODY = 128 * 1024 * 1024
const boundedFetch: Fetcher = async (url, init) => {
  // A time limit per request: a stalled connection fails (the result is then incomplete) instead of hanging.
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(60_000) })
  return {
    status: res.status,
    text: async () => {
      const reader = res.body?.getReader()
      if (reader === undefined) return ''
      const chunks: Uint8Array[] = []
      let size = 0
      for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        size += value.length
        if (size > MAX_BODY) { await reader.cancel(); throw new Error(`${url}: larger than ${MAX_BODY} bytes`) }
        chunks.push(value)
      }
      return Buffer.concat(chunks).toString('utf8')
    }
  }
}

// The major line of a version: "2" for 2.x, "0.4" for 0.4.x.
const line = (v: string): string => { const [a = '', b = ''] = v.split('.'); return a === '0' ? `0.${b}` : a }

async function main (argv: string[]): Promise<number> {
  const dashes = argv.indexOf('--')
  const opts = dashes >= 0 ? argv.slice(0, dashes) : argv
  const usage = 'usage: inlined-dependency-audit [DIR] [--json | --cyclonedx] [--all] [--no-upstream] [--deep] [--no-remedy] [--no-cache]   (DIR: a project with node_modules; default: the current directory)'
  if (opts.some((a) => a === '-h' || a === '--help')) { console.log(usage); return 0 }
  const flags = ['--json', '--cyclonedx', '--all', '--no-upstream', '--deep', '--no-remedy', '--no-cache']
  const unknown = opts.find((a) => a.startsWith('-') && !flags.includes(a))
  if (unknown !== undefined) { console.error(`inlined-dependency-audit: unknown option ${unknown}\n${usage}`); return 2 }
  const args = [...opts.filter((a) => !flags.includes(a)), ...(dashes >= 0 ? argv.slice(dashes + 1) : [])]
  if (args.length > 1) { console.error(usage); return 2 }
  // Files at commits and npm version metadata are cached for good (XDG_CACHE_HOME or ~/.cache).
  const base = boundedFetch
  if (opts.includes('--json') && opts.includes('--cyclonedx')) { console.error(`inlined-dependency-audit: --json and --cyclonedx exclude each other\n${usage}`); return 2 }
  if (opts.includes('--deep') && opts.includes('--no-upstream')) { console.error('inlined-dependency-audit: --deep needs the upstream lockfiles (not with --no-upstream)'); return 2 }
  const dir = args[0] ?? '.'
  // A wrong directory must not pass as "nothing found".
  try { if (!statSync(join(dir, 'node_modules')).isDirectory()) throw new Error('not a directory') } catch {
    console.error(`inlined-dependency-audit: no node_modules directory in ${dir} (install the project's dependencies first)`)
    return 2
  }
  const cacheDir = join(process.env.XDG_CACHE_HOME ?? join(homedir(), '.cache'), 'inlined-dependency-audit')
  let noCache = opts.includes('--no-cache')
  if (!noCache) {
    try { mkdirSync(join(cacheDir, 'tarballs'), { recursive: true }); accessSync(cacheDir, constants.W_OK) } catch {
      console.error(`warning: cache directory ${cacheDir} not writable; running without the cache`)
      noCache = true
    }
  }
  const fetcher = noCache ? base : cachedFetcher(base, cacheDir)
  const bytes = cachedBytes(noCache ? null : join(cacheDir, 'tarballs'))
  const result = await auditNodeModules(dir, { fetch: fetcher, bytes, upstream: !opts.includes('--no-upstream'), deep: opts.includes('--deep'), remedy: !opts.includes('--no-remedy') })
  for (const w of result.warnings) console.error(`warning: ${w}`)
  if (opts.includes('--cyclonedx')) {
    let version = '0.0.0'
    try { version = String((JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: unknown }).version ?? version) } catch {}
    let root: { name: string, version?: string } = { name: 'project' }
    try {
      const pj = JSON.parse(readFileSync(join(args[0] ?? '.', 'package.json'), 'utf8')) as { name?: unknown, version?: unknown }
      root = { name: typeof pj.name === 'string' ? pj.name : 'project', ...(typeof pj.version === 'string' ? { version: pj.version } : {}) }
    } catch {}
    console.log(JSON.stringify(toCycloneDX(result, version, root), null, 1))
  } else if (opts.includes('--json')) {
    console.log(JSON.stringify(result, null, 1))
  } else {
    const inlining = result.packages.filter((p) => p.inlined.length > 0)
    for (const p of inlining) {
      const found = result.findings.filter((f) => f.package === p.name && f.version === p.version)
      if (found.length === 0 && !opts.includes('--all')) continue
      console.log(`${p.name}@${p.version} inlines ${p.inlined.length} package${p.inlined.length === 1 ? '' : 's'}`)
      const shown = opts.includes('--all') ? p.inlined : p.inlined.filter((i) => found.some((f) => f.inlined === i.name && (f.inlinedVersion === i.version || i.candidates?.includes(f.inlinedVersion))))
      for (const i of shown) {
        const fs = found.filter((x) => x.inlined === i.name && (x.inlinedVersion === i.version || i.candidates?.includes(x.inlinedVersion)))
        const ver = i.version ?? (i.candidates !== undefined ? `{${i.candidates.join(' | ')}}` : '?')
        const adv = fs.map((x) => (i.candidates !== undefined ? `${x.inlinedVersion}: ${x.advisories.join(', ')}` : x.advisories.join(', '))).join('; ')
        console.log(`  ${i.name}@${ver}${adv ? `: ${adv}` : ''}  [${[...new Set(i.evidence.map((e) => e.kind))].join(', ')}]${i.candidates !== undefined ? ' (one of the versions the lockfile pins)' : ''}${i.inEntryFiles === false ? ' (only in files the entry points do not load)' : ''}`)
        const remedy = fs[0]?.remedy
        if (remedy !== undefined && remedy !== null) {
          console.log(remedy.fixedIn !== null
            ? `    -> fixed in ${p.name}@${remedy.fixedIn}${remedy.fixedIn !== remedy.latest ? ` (latest ${remedy.latest})` : ''}${remedy.fixedInSameMajor !== undefined ? (remedy.fixedInSameMajor !== null ? `; in ${line(p.version)}.x: ${remedy.fixedInSameMajor}` : `; no fixed ${line(p.version)}.x release`) : ''}`
            : remedy.latest === p.version
              ? `    -> no fixed release yet (${p.name}@${p.version} is the latest)`
              : `    -> no fixed release yet: ${p.name}@${remedy.latest} (latest) inlines ${remedy.latestInlines === null ? 'a version that could not be told' : remedy.latestInlines.map((v) => `${i.name}@${v}`).join(', ')}`)
        }
      }
    }
    console.log(`${result.packages.length} packages; ${inlining.length} inline other packages (${inlining.reduce((n, p) => n + p.inlined.length, 0)}, ${result.versionUnknown.length} without a version); ${new Set(result.findings.map((f) => `${f.package}@${f.version}`)).size} inline packages with advisories (${result.findings.length}).`)
  }
  if (result.packages.length === 0) console.error(`warning: no installed packages found in ${join(dir, 'node_modules')}`)
  if (result.notes.length > 0) console.error(`inlined-dependency-audit: ${result.notes.length} note${result.notes.length === 1 ? '' : 's'} (versions or remedies that could not be determined; see "notes" in --json)`)
  if (result.incomplete) { console.error('inlined-dependency-audit: incomplete: some OSV, registry, GitHub or tarball answers could not be read (see the warnings)'); return 2 }
  return result.findings.length > 0 ? 1 : 0
}

main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (e) => { console.error(`inlined-dependency-audit: ${e instanceof Error ? e.message : String(e)}`); process.exitCode = 2 })
