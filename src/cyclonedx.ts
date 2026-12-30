// CycloneDX 1.6 SBOM: every installed package, and inside each the packages it has inlined as nested components
// (with purls), so that SBOM consumers (Dependency-Track, Grype, osv-scanner) match them against advisories too.
// Each inlined component carries its evidence (CycloneDX evidence.identity with a confidence per method). A package
// whose version is one of several candidates is listed without a version (property ida:candidates): a guessed
// version would make consumers report advisories that may not apply.
import { randomUUID } from 'node:crypto'
import type { InlinedPackage } from './detect.js'
import type { AuditResult } from './index.js'

export const purl = (name: string, version: string | null): string =>
  `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}${version !== null ? `@${encodeURIComponent(version)}` : ''}`

// How sure each kind of evidence makes us of name and version.
const CONFIDENCE: Record<string, [number, string]> = {
  'versioned-path': [1, 'source-code-analysis'],
  'vendored-package-json': [1, 'manifest-analysis'],
  sourcemap: [0.9, 'source-code-analysis'],
  'bundler-comment': [0.9, 'source-code-analysis'],
  'license-banner': [0.8, 'source-code-analysis'],
  'upstream-lockfile': [0.8, 'manifest-analysis'],
  'module-comparison': [0.8, 'hash-comparison'],
  fingerprint: [0.7, 'hash-comparison']
}

function inlinedComponent (host: string, i: InlinedPackage, used: Set<string>): object {
  // Two copies of one package (same version, or both unversioned) get distinct refs.
  const base = `${host}#inlined:${purl(i.name, i.version)}`
  let ref = base
  for (let n = 2; used.has(ref); n++) ref = `${base}:${n}`
  used.add(ref)
  const methods = [...new Map(i.evidence.map((e) => [e.kind, e])).values()].map((e) => ({
    technique: CONFIDENCE[e.kind]?.[1] ?? 'other',
    confidence: CONFIDENCE[e.kind]?.[0] ?? 0.5,
    value: `${e.kind}: ${e.file}`
  }))
  return {
    type: 'library',
    'bom-ref': ref,
    name: i.name,
    ...(i.version !== null ? { version: i.version } : {}),
    purl: purl(i.name, i.version),
    evidence: { identity: [{ field: 'purl', confidence: Math.max(...methods.map((m) => m.confidence), 0), methods }] },
    properties: [
      { name: 'ida:inlined-into', value: host },
      ...(i.candidates !== undefined ? [{ name: 'ida:candidates', value: i.candidates.join(' ') }] : []),
      ...(i.versionBy !== undefined ? [{ name: 'ida:version-by', value: i.versionBy }] : []),
      ...(i.inEntryFiles === false ? [{ name: 'ida:in-entry-files', value: 'false' }] : [])
    ]
  }
}

export function toCycloneDX (result: AuditResult, toolVersion: string, root: { name: string, version?: string }): object {
  const vulnerabilities = new Map<string, { id: string, affects: Set<string> }>()
  // The same name@version can be installed at several paths: bom-refs stay unique.
  const used = new Map<string, number>()
  const refs = new Set<string>()
  const components = result.packages.map((p) => {
    const base = purl(p.name, p.version)
    const n = used.get(base) ?? 0
    used.set(base, n + 1)
    const host = n === 0 ? base : `${base}?path=${n}`
    for (const f of result.findings.filter((x) => x.path === p.path)) {
      const ref = `${host}#inlined:${purl(f.inlined, f.candidates !== undefined ? null : f.inlinedVersion)}`
      for (const id of f.advisories) {
        const v = vulnerabilities.get(id) ?? { id, affects: new Set<string>() }
        v.affects.add(ref)
        vulnerabilities.set(id, v)
      }
    }
    return {
      type: 'library',
      'bom-ref': host,
      name: p.name,
      version: p.version,
      purl: base,
      ...(p.inlined.length > 0 ? { components: p.inlined.map((i) => inlinedComponent(host, i, refs)) } : {})
    }
  })
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'inlined-dependency-audit', version: toolVersion, externalReferences: [{ type: 'website', url: 'https://github.com/Rootweave/inlined-dependency-audit' }] }] },
      component: { type: 'application', 'bom-ref': 'root', name: root.name, ...(root.version !== undefined ? { version: root.version } : {}) }
    },
    components,
    // The advisories found for inlined packages (OSV ids), as CycloneDX vulnerabilities; consumers may add their own.
    ...(vulnerabilities.size > 0
      ? { vulnerabilities: [...vulnerabilities.values()].map((v) => ({ id: v.id, source: { name: 'OSV', url: `https://osv.dev/vulnerability/${v.id}` }, affects: [...v.affects].map((ref) => ({ ref })) })) }
      : {})
  }
}
