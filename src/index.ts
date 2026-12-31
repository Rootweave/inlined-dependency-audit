// @rootweave/inlined-dependency-audit: the npm packages that installed packages have inlined into their own files
// (bundled with esbuild, Rollup, webpack, ncc...), invisible to npm audit and other scanners that read declared
// dependencies, and their OSV advisories. Not released yet; see README.md.
import { osvAdvisories, type Fetcher } from './osv.js'
import { type InstalledPackage, scanNodeModules, type ScanLimits } from './scan.js'
import { upstreamLock } from './upstream.js'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { type BytesFetcher, cachedBytes } from './fingerprint.js'
import { chooseVersion } from './versions.js'
import { packageFiles } from './scan.js'
import { fingerprints } from './winnow.js'
import { fingerprintVersions, packagePrints } from './deep.js'
import { type UpstreamLock } from './upstream.js'
import { compareVersions, findRemedy, type Remedy } from './remedy.js'

import { type InlinedPackage } from './detect.js'
export { detectInlined, packageOfPath, type Evidence, type EvidenceKind, type InlinedPackage, type PackageManifest } from './detect.js'
export { osvAdvisories, type Fetcher } from './osv.js'
export { packageFiles, packageRoots, scanNodeModules, type InstalledPackage, type ScanLimits } from './scan.js'
export { lockedPaths, lockedVersions } from './lockfile.js'
export { githubRepository, lockAtRefs, repositoryLocation, upstreamLock, type UpstreamLock } from './upstream.js'
export { chooseVersion, tokenDistance, tokens, type VersionChoice } from './versions.js'
export { cachedBytes, type BytesFetcher } from './fingerprint.js'
export { anchors, containment, fingerprints } from './winnow.js'
export { compareVersions, findRemedy, inlinedVersions, inlinedVersionsByPrints, type Remedy } from './remedy.js'
export { purl, toCycloneDX } from './cyclonedx.js'
export { entrySpecifiers, reachableFiles } from './reach.js'

export { fingerprintVersions, inBundleByFingerprints, packagePrints, type PackagePrints } from './deep.js'

export interface Finding {
  /** The installed package that inlines another. */
  package: string
  version: string
  path: string
  inlined: string
  inlinedVersion: string
  advisories: string[]
  evidence: Array<{ kind: string, file: string }>
  /**
   * Set when the version is one of several that the bundling package's lockfile pins: the advisories apply to
   * `inlinedVersion`, which may or may not be the inlined one.
   */
  candidates?: string[]
  /** False if the copy is only in files the bundling package's entry points do not load (see reach.ts). */
  inEntryFiles?: boolean
  /** The first later release of the bundling package whose copy is fixed (see remedy.ts); null if unknown. */
  remedy?: Remedy | null
}

export interface AuditResult {
  packages: InstalledPackage[]
  findings: Finding[]
  /** Inlined packages whose version neither the files nor the upstream lockfile say (not checked against OSV). */
  versionUnknown: Array<{ package: string, version: string, inlined: string }>
  /** Why the upstream lockfile of a bundling package could not be used. */
  notes: string[]
  warnings: string[]
  /** Something could not be checked (an OSV answer): the result is incomplete. */
  incomplete: boolean
}

/**
 * Scans DIR/node_modules and queries OSV for the inlined packages whose versions are known: from the files, else (unless
 * `upstream` is false) from the bundling package's repository lockfile at the commit it was published from.
 */
export async function auditNodeModules (dir: string, options: { fetch?: Fetcher, bytes?: BytesFetcher, limits?: ScanLimits, upstream?: boolean, deep?: boolean, remedy?: boolean } = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
  const warnings: string[] = []
  const notes: string[] = []
  const packages = scanNodeModules(dir, options.limits, warnings)
  const bytes = options.bytes ?? cachedBytes(null)
  // Errors (a registry, GitHub or OSV answer that could not be read) make the result incomplete; notes do not.
  const errors: string[] = []
  const locks = new Map<InstalledPackage, Promise<UpstreamLock | null>>()
  const lockOf = async (p: InstalledPackage): Promise<UpstreamLock | null> => {
    let pending = locks.get(p)
    if (pending === undefined) {
      pending = upstreamLock(p.name, p.version, fetcher, notes, errors).catch((e: unknown) => { errors.push(`${p.name}@${p.version}: ${e instanceof Error ? e.message : String(e)}`); return null })
      locks.set(p, pending)
    }
    return await pending
  }
  if (options.upstream !== false) {
    // The lockfiles first, eight packages at a time.
    await inPool(packages.filter((p) => p.inlined.some((i) => i.version === null)), 8, lockOf)
    for (const p of packages) {
      const unversioned = p.inlined.filter((i) => i.version === null)
      if (unversioned.length === 0) continue
      const lock = await lockOf(p)
      if (lock === null) continue
      const where = `${lock.repository}@${lock.refKind === 'gitHead' ? lock.ref.slice(0, 12) : lock.ref}:${lock.file}`
      for (const i of unversioned) {
        const versions = [...(lock.versions.get(i.name) ?? [])].sort()
        if (versions.length === 0) continue
        i.evidence.push({ kind: 'upstream-lockfile', file: where })
        // An npm lockfile has the copy's install path, at the repository root or in the package's workspace (the bundler
        // may have read either): that copy's version, or both as candidates if they differ.
        const key = `${i.copy ?? ''}node_modules/${i.name}`
        const atPath = [...new Set([lock.paths?.get(key), lock.directory !== '' ? lock.paths?.get(`${lock.directory}/${key}`) : undefined].filter((v): v is string => v !== undefined))]
        if (versions.length === 1) i.version = versions[0] as string
        else if (atPath.length === 1) { i.version = atPath[0] as string; i.versionBy = `the lockfile's entry for ${key}` }
        else if (atPath.length > 1) { i.candidates = atPath.sort(); i.versionBy = `the lockfile's entries for ${key} (root and workspace)` }
        else i.candidates = versions
      }
      // Several candidates: the bundle's modules of the package compared with each version's files, per bundle file
      // first (two files can hold different copies at the same path, built at different times), else together.
      for (const i of [...unversioned]) {
        if (i.candidates === undefined || i.modules === undefined) continue
        const byFile = new Map<string, Array<{ path: string, code: string }>>()
        for (const m of i.modules) {
          try {
            const list = byFile.get(m.file) ?? []
            list.push({ path: m.path, code: readFileSync(join(p.path, m.file), 'utf8').slice(m.start, m.end) })
            byFile.set(m.file, list)
          } catch {}
        }
        const describe = (sc: Record<string, number | null>): string => Object.entries(sc).map(([v, d]) => `${v}=${d === null ? 'missing' : d.toFixed(3)}`).join(' ')
        // Per file: decided versions (with the files that decided them) and the files that decide nothing.
        const decided = new Map<string, { files: string[], scores: string }>()
        const undecided: string[] = []
        let remaining = new Set<string>()
        if (byFile.size > 1) {
          for (const [file, modules] of byFile) {
            const c = await chooseVersion(i.name, i.candidates, modules, fetcher, bytes, notes)
            if (c.version !== null) {
              const d = decided.get(c.version) ?? { files: [], scores: describe(c.scores) }
              d.files.push(file)
              decided.set(c.version, d)
            } else { undecided.push(file); for (const v of c.remaining) remaining.add(v) }
          }
        }
        // Files that show the package without modules (sourcemaps, webpack ids) decide nothing either.
        const shownIn = [...new Set(i.evidence.filter((e) => e.kind !== 'upstream-lockfile').map((e) => e.file))]
        for (const f of shownIn) if (!byFile.has(f) && !undecided.includes(f)) undecided.push(f)
        // Files that decide differently, or some that decide and some that do not: separate entries.
        if (decided.size > 1 || (decided.size === 1 && undecided.length > 0)) {
          const own = (files: string[]): InlinedPackage['evidence'] => i.evidence.filter((e) => e.kind === 'upstream-lockfile' || files.includes(e.file))
          const idx = p.inlined.indexOf(i)
          const split: InlinedPackage[] = [...decided].map(([version, d]) => ({
            ...i,
            version,
            modules: i.modules?.filter((m) => d.files.includes(m.file)),
            versionBy: `closest of the lockfile's versions to the modules in ${d.files.join(', ')} (${d.scores})`,
            evidence: [...own(d.files), { kind: 'module-comparison', file: d.files[0] as string }]
          }))
          for (const e of split) delete e.candidates
          if (undecided.length > 0) {
            if (remaining.size === 0) remaining = new Set(i.candidates)
            split.push({ ...i, candidates: [...remaining].sort(), evidence: own(undecided), modules: i.modules?.filter((m) => undecided.includes(m.file)), versionBy: `not decided by the modules in ${undecided.join(', ')}` })
          }
          p.inlined.splice(idx, 1, ...split)
          continue
        }
        const choice = await chooseVersion(i.name, i.candidates, [...byFile.values()].flat(), fetcher, bytes, notes)
        const scores = describe(choice.scores)
        if (choice.version !== null) {
          i.version = choice.version
          delete i.candidates
          i.versionBy = `closest of the lockfile's versions to the bundled modules (${scores})`
          i.evidence.push({ kind: 'module-comparison', file: i.modules[0]?.file ?? '' })
        } else if (choice.remaining.length < i.candidates.length) {
          i.candidates = choice.remaining
          i.versionBy = `narrowed by the bundled modules (${scores})`
        }
      }
    }
  }
  // Copies that turned out to be the same version: one entry (loaded if either is).
  for (const p of packages) {
    const byKey = new Map<string, InlinedPackage>()
    p.inlined = p.inlined.filter((i) => {
      if (i.version === null) return true
      const key = `${i.name}@${i.version}`
      const first = byKey.get(key)
      if (first === undefined) { byKey.set(key, i); return true }
      for (const e of i.evidence) if (!first.evidence.some((x) => x.kind === e.kind && x.file === e.file) && first.evidence.length < 40) first.evidence.push(e)
      if (i.inEntryFiles !== false) first.inEntryFiles = i.inEntryFiles ?? true
      delete first.copy
      return false
    })
  }
  if (options.deep === true && options.upstream !== false) await fingerprintStep(packages, lockOf, fetcher, bytes, notes, errors, options.limits?.maxFile)
  const pairs = packages.flatMap((p) => p.inlined.flatMap((i) => (i.version !== null ? [i.version] : i.candidates ?? []).map((version) => ({ name: i.name, version }))))
  const advisories = await osvAdvisories(pairs, fetcher, errors)
  const findings: Finding[] = []
  const versionUnknown: AuditResult['versionUnknown'] = []
  for (const p of packages) {
    for (const i of p.inlined) {
      if (i.version === null && i.candidates === undefined) { versionUnknown.push({ package: p.name, version: p.version, inlined: i.name }); continue }
      for (const v of i.version !== null ? [i.version] : i.candidates ?? []) {
        const ids = advisories.get(`${i.name}@${v}`)
        // Two copies that turned out to be the same version: one finding (loaded if either is, exact if either is).
        const same = findings.find((f) => f.path === p.path && f.inlined === i.name && f.inlinedVersion === v)
        if (same !== undefined) {
          if (i.inEntryFiles !== false) delete same.inEntryFiles
          if (i.candidates === undefined) delete same.candidates
          for (const e of i.evidence) if (!same.evidence.some((x) => x.kind === e.kind && x.file === e.file) && same.evidence.length < 40) same.evidence.push(e)
          continue
        }
        if (ids !== null && ids !== undefined && ids.length > 0) findings.push({ package: p.name, version: p.version, path: p.path, inlined: i.name, inlinedVersion: v, advisories: ids, evidence: i.evidence, ...(i.inEntryFiles === false ? { inEntryFiles: false } : {}), ...(i.candidates !== undefined ? { candidates: i.candidates } : {}) })
      }
    }
  }
  // Remedies: per bundling package and inlined package (all its versions' advisories together).
  if (options.remedy !== false && options.upstream !== false) {
    const done = new Map<string, Remedy | null>()
    for (const f of findings) {
      const key = `${f.package}@${f.version}>${f.inlined}`
      // Fingerprint findings: later releases are fingerprinted too.
      const byPrints = f.evidence.some((e) => e.kind === 'fingerprint')
      if (!done.has(key)) {
        const ids = [...new Set(findings.filter((g) => `${g.package}@${g.version}>${g.inlined}` === key).flatMap((g) => g.advisories))]
        let r: Remedy | null = null
        try { r = await findRemedy(f.package, f.version, f.inlined, ids, fetcher, bytes, notes, byPrints ? packagePrints(fetcher, bytes, notes) : undefined) } catch (e) { notes.push(`${key}: ${e instanceof Error ? e.message : String(e)}`) }
        done.set(key, r)
      }
      f.remedy = done.get(key) ?? null
    }
  }
  return { packages, findings, versionUnknown, notes, warnings: [...warnings, ...errors], incomplete: errors.length > 0 }
}

/**
 * Bundles that name nothing (minified, Rollup output): for each package with at least 100 kB of JavaScript, the
 * packages its upstream lockfile pins that it neither declares nor already names, with OSV advisories, are looked for
 * by code fingerprints (winnow.ts). Only packages with advisories are fingerprinted (each needs its npm tarball).
 */
async function fingerprintStep (packages: InstalledPackage[], lockOf: (p: InstalledPackage) => Promise<UpstreamLock | null>, fetcher: Fetcher, bytes: BytesFetcher, notes: string[], errors: string[], maxFile?: number): Promise<void> {
  await inPool(packages.filter((p) => p.jsBytes >= 100 * 1024), 8, lockOf)
  // A tarball that cannot be read is a package not looked for: an error (the result is incomplete).
  const printsOf = packagePrints(fetcher, bytes, notes, errors)
  const MAX_CANDIDATES = 150
  for (const p of packages) {
    if (p.jsBytes < 100 * 1024) continue
    const lock = await lockOf(p)
    if (lock === null) continue
    const skip = new Set([p.name, ...p.declared, ...p.inlined.map((i) => i.name)])
    const pairs = [...lock.versions].filter(([n]) => !skip.has(n)).flatMap(([name, vs]) => [...vs].map((version) => ({ name, version })))
    if (pairs.length === 0) continue
    const advisories = await osvAdvisories(pairs, fetcher, errors)
    const vulnerable = new Map<string, string[]>()
    for (const { name, version } of pairs) if ((advisories.get(`${name}@${version}`) ?? []).length > 0) vulnerable.set(name, [...(vulnerable.get(name) ?? []), version])
    if (vulnerable.size === 0) continue
    if (vulnerable.size > MAX_CANDIDATES) notes.push(`${p.name}@${p.version}: ${vulnerable.size} packages with advisories in its lockfile; only ${MAX_CANDIDATES} are looked for by fingerprints`)
    const names = [...vulnerable.keys()].sort().slice(0, MAX_CANDIDATES)
    // Tarballs of every version of every candidate, eight at a time.
    // At most 12 versions per package (the newest); a lockfile listing more is noted.
    const versionsOf = (name: string): string[] => {
      const all = [...(lock.versions.get(name) ?? [])].sort(compareVersions)
      if (all.length > 12) notes.push(`${p.name}@${p.version}: ${name}: ${all.length} versions in the lockfile; the newest 12 are looked for`)
      return all.slice(-12)
    }
    const wanted = names.flatMap((name) => versionsOf(name).map((v): [string, string] => [name, v]))
    for (let k = 0; k < wanted.length; k += 8) await Promise.all(wanted.slice(k, k + 8).map(async ([n, v]) => await printsOf(n, v)))
    const bundle = new Set<number>()
    for (const [f, t] of packageFiles(p.path, maxFile)) if (/\.(c|m)?js$/.test(f)) for (const h of fingerprints(t)) bundle.add(h)
    for (const name of names) {
      // All the lockfile's versions of the package compete (a fixed one may be the inlined one).
      const all = [...(lock.versions.get(name) ?? [])].sort(compareVersions).slice(-12)
      const { passing, scored, isBundle } = await fingerprintVersions(bundle, name, all, printsOf)
      if (isBundle) { notes.push(`${p.name}@${p.version}: ${name} is itself a bundle of other packages; not looked for by fingerprints`); continue }
      if (passing.length === 0) continue
      const best = passing[0] as (typeof passing)[number]
      const close = passing.filter((x) => best.share - x.share < 0.02)
      const where = `${lock.repository}@${lock.refKind === 'gitHead' ? lock.ref.slice(0, 12) : lock.ref}:${lock.file}`
      const detail = scored.map((x) => `${x.version}=${x.share.toFixed(3)}`).join(' ')
      p.inlined.push({
        name,
        version: close.length === 1 ? best.version : null,
        evidence: [{ kind: 'upstream-lockfile', file: where }, { kind: 'fingerprint', file: `${best.matched} of ${best.total} fingerprints` }],
        ...(close.length > 1 ? { candidates: close.map((x) => x.version).sort() } : {}),
        versionBy: `code fingerprints (share found per version: ${detail})`
      })
    }
    p.inlined.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  }
}

/** Runs `fn` over `items`, at most `n` at a time. */
async function inPool<T> (items: T[], n: number, fn: (item: T) => Promise<unknown>): Promise<void> {
  let next = 0
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) await fn(items[next++] as T)
  }))
}
