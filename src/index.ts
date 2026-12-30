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

export { detectInlined, packageOfPath, type Evidence, type EvidenceKind, type InlinedPackage, type PackageManifest } from './detect.js'
export { osvAdvisories, type Fetcher } from './osv.js'
export { packageFiles, packageRoots, scanNodeModules, type InstalledPackage, type ScanLimits } from './scan.js'
export { lockedVersions } from './lockfile.js'
export { githubRepository, upstreamLock, type UpstreamLock } from './upstream.js'
export { chooseVersion, tokenDistance, tokens, type VersionChoice } from './versions.js'
export { cachedBytes, type BytesFetcher } from './fingerprint.js'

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
export async function auditNodeModules (dir: string, options: { fetch?: Fetcher, bytes?: BytesFetcher, limits?: ScanLimits, upstream?: boolean } = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
  const warnings: string[] = []
  const notes: string[] = []
  const packages = scanNodeModules(dir, options.limits, warnings)
  if (options.upstream !== false) {
    for (const p of packages) {
      const unversioned = p.inlined.filter((i) => i.version === null)
      if (unversioned.length === 0) continue
      let lock = null
      try { lock = await upstreamLock(p.name, p.version, fetcher, notes) } catch (e) { notes.push(`${p.name}@${p.version}: ${e instanceof Error ? e.message : String(e)}`) }
      if (lock === null) continue
      const where = `${lock.repository}@${lock.refKind === 'gitHead' ? lock.ref.slice(0, 12) : lock.ref}:${lock.file}`
      for (const i of unversioned) {
        const versions = [...(lock.versions.get(i.name) ?? [])].sort()
        if (versions.length === 0) continue
        i.evidence.push({ kind: 'upstream-lockfile', file: where })
        if (versions.length === 1) i.version = versions[0] as string
        else i.candidates = versions
      }
      // Several candidates: the bundle's modules of the package compared with each version's files.
      for (const i of unversioned) {
        if (i.candidates === undefined || i.modules === undefined) continue
        const modules: Array<{ path: string, code: string }> = []
        for (const m of i.modules) {
          try { modules.push({ path: m.path, code: readFileSync(join(p.path, m.file), 'utf8').slice(m.start, m.end) }) } catch {}
        }
        const choice = await chooseVersion(i.name, i.candidates, modules, fetcher, options.bytes ?? cachedBytes(null), notes)
        const scores = Object.entries(choice.scores).map(([v, d]) => `${v}=${d === null ? 'missing' : d.toFixed(3)}`).join(' ')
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
  const pairs = packages.flatMap((p) => p.inlined.flatMap((i) => (i.version !== null ? [i.version] : i.candidates ?? []).map((version) => ({ name: i.name, version }))))
  const errors: string[] = []
  const advisories = await osvAdvisories(pairs, fetcher, errors)
  const findings: Finding[] = []
  const versionUnknown: AuditResult['versionUnknown'] = []
  for (const p of packages) {
    for (const i of p.inlined) {
      if (i.version === null && i.candidates === undefined) { versionUnknown.push({ package: p.name, version: p.version, inlined: i.name }); continue }
      for (const v of i.version !== null ? [i.version] : i.candidates ?? []) {
        const ids = advisories.get(`${i.name}@${v}`)
        if (ids !== null && ids !== undefined && ids.length > 0) findings.push({ package: p.name, version: p.version, path: p.path, inlined: i.name, inlinedVersion: v, advisories: ids, evidence: i.evidence, ...(i.candidates !== undefined ? { candidates: i.candidates } : {}) })
      }
    }
  }
  return { packages, findings, versionUnknown, notes, warnings: [...warnings, ...errors], incomplete: errors.length > 0 }
}
