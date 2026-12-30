// @rootweave/inlined-dependency-audit: the npm packages that installed packages have inlined into their own files
// (bundled with esbuild, Rollup, webpack, ncc...), invisible to npm audit and other scanners that read declared
// dependencies, and their OSV advisories. Not released yet; see README.md.
import { osvAdvisories, type Fetcher } from './osv.js'
import { type InstalledPackage, scanNodeModules, type ScanLimits } from './scan.js'

export { detectInlined, packageOfPath, type Evidence, type EvidenceKind, type InlinedPackage, type PackageManifest } from './detect.js'
export { osvAdvisories, type Fetcher } from './osv.js'
export { packageFiles, packageRoots, scanNodeModules, type InstalledPackage, type ScanLimits } from './scan.js'

export interface Finding {
  /** The installed package that inlines another. */
  package: string
  version: string
  path: string
  inlined: string
  inlinedVersion: string
  advisories: string[]
  evidence: Array<{ kind: string, file: string }>
}

export interface AuditResult {
  packages: InstalledPackage[]
  findings: Finding[]
  /** Inlined packages whose version the files do not say (not checked against OSV). */
  versionUnknown: Array<{ package: string, version: string, inlined: string }>
  warnings: string[]
  /** Something could not be checked (an OSV answer): the result is incomplete. */
  incomplete: boolean
}

/** Scans DIR/node_modules and queries OSV for the inlined packages whose versions are known. */
export async function auditNodeModules (dir: string, options: { fetch?: Fetcher, limits?: ScanLimits } = {}): Promise<AuditResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as Fetcher)
  const warnings: string[] = []
  const packages = scanNodeModules(dir, options.limits, warnings)
  const pairs = packages.flatMap((p) => p.inlined.filter((i) => i.version !== null).map((i) => ({ name: i.name, version: i.version as string })))
  const errors: string[] = []
  const advisories = await osvAdvisories(pairs, fetcher, errors)
  const findings: Finding[] = []
  const versionUnknown: AuditResult['versionUnknown'] = []
  for (const p of packages) {
    for (const i of p.inlined) {
      if (i.version === null) { versionUnknown.push({ package: p.name, version: p.version, inlined: i.name }); continue }
      const ids = advisories.get(`${i.name}@${i.version}`)
      if (ids !== null && ids !== undefined && ids.length > 0) findings.push({ package: p.name, version: p.version, path: p.path, inlined: i.name, inlinedVersion: i.version, advisories: ids, evidence: i.evidence })
    }
  }
  return { packages, findings, versionUnknown, warnings: [...warnings, ...errors], incomplete: errors.length > 0 }
}
