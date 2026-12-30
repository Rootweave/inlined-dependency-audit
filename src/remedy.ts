// For a finding (B@v inlines X@w, which has advisories A): the first later release of B whose inlined copy of X is
// not affected by A, or that inlines X no more. Later releases are checked newest first (is any fixed?), then by
// binary search over the releases after v, assuming that once B ships a fixed copy its later releases do too; the
// release found is checked itself, so the answer is right for it even if that assumption fails in between.
import { detectInlined, isName, isVersion, type PackageManifest } from './detect.js'
import { reachableFiles } from './reach.js'
import { type BytesFetcher, untar } from './fingerprint.js'
import { osvAdvisories, type Fetcher } from './osv.js'
import { upstreamLock } from './upstream.js'
import { chooseVersion } from './versions.js'
import { fingerprintVersions, type PackagePrints } from './deep.js'

export interface Remedy {
  /** The first release of the bundling package after the installed one whose copy is fixed; null if none is. */
  fixedIn: string | null
  /** If `fixedIn` is in a later major version: the first fixed release in the installed major line (null: none). */
  fixedInSameMajor?: string | null
  /** The newest release and the versions of the package it inlines ([] = not inlined; null: the installed release is
   * the latest, or not known). */
  latest: string
  latestInlines: string[] | null
}

/** Numeric x.y.z comparison (pre-releases sort before their release). */
export function compareVersions (a: string, b: string): number {
  const [ca = '', pra] = a.split('+')[0]?.split(/-(.*)/s) ?? []
  const [cb = '', prb] = b.split('+')[0]?.split(/-(.*)/s) ?? []
  const pa = ca.split('.').map(Number)
  const pb = cb.split('.').map(Number)
  for (let i = 0; i < 3; i++) { const d = (pa[i] ?? 0) - (pb[i] ?? 0); if (d !== 0) return d }
  if (pra === undefined || prb === undefined) return pra === prb ? 0 : pra === undefined ? 1 : -1
  // Pre-release identifiers: numeric ones numerically (canary.10 after canary.9), others as text (semver).
  const xa = pra.split('.'); const xb = prb.split('.')
  for (let i = 0; i < Math.max(xa.length, xb.length); i++) {
    const u = xa[i]; const v = xb[i]
    if (u === undefined || v === undefined) return u === undefined ? -1 : 1
    const nu = /^\d+$/.test(u); const nv = /^\d+$/.test(v)
    if (nu && nv) { const d = Number(u) - Number(v); if (d !== 0) return d; continue }
    if (nu !== nv) return nu ? -1 : 1
    if (u !== v) return u < v ? -1 : 1
  }
  return 0
}

/** The versions of `inlined` that `name@version` inlines: [] if none, null if that cannot be told. */
export async function inlinedVersions (name: string, version: string, inlined: string, fetcher: Fetcher, bytes: BytesFetcher, notes: string[]): Promise<string[] | null> {
  if (!isName(name) || !isVersion(version)) return null
  const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`)
  if (res.status !== 200) { notes.push(`${name}@${version}: registry metadata not read (HTTP ${res.status})`); return null }
  const manifest = JSON.parse(await res.text()) as PackageManifest & { dist?: { tarball?: unknown } }
  const tarball = manifest.dist?.tarball
  const tgz = typeof tarball === 'string' && tarball.startsWith('https://registry.npmjs.org/') ? await bytes(tarball) : null
  if (tgz === null) { notes.push(`${name}@${version}: tarball not read`); return null }
  const files = new Map<string, string>()
  for (const [f, d] of untar(tgz, 32 * 1024 * 1024)) {
    const rel = f.replace(/^[^/]+\//, '')
    if (/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) files.set(rel, new TextDecoder().decode(d))
  }
  const all = detectInlined(manifest, files, reachableFiles(manifest, files))
  const found = all.filter((i) => i.name === inlined)
  // Not named: no longer inlined only if the release's files still name what they inline (a release that moved to
  // minified output names nothing, which says nothing).
  if (found.length === 0) return all.length > 0 ? [] : null
  // Every copy counts: versioned ones as they are, the others through the upstream lockfile (and their modules).
  const out = new Set(found.filter((i) => i.version !== null).map((i) => i.version as string))
  const unversioned = found.filter((i) => i.version === null)
  if (unversioned.length > 0) {
    const lock = await upstreamLock(name, version, fetcher, notes)
    const candidates = [...(lock?.versions.get(inlined) ?? [])].sort(compareVersions)
    if (candidates.length === 0) return null
    for (const i of unversioned) {
      if (candidates.length === 1) { out.add(candidates[0] as string); continue }
      const modules = (i.modules ?? []).map((m) => ({ path: m.path, code: (files.get(m.file) ?? '').slice(m.start, m.end) }))
      const choice = await chooseVersion(inlined, candidates, modules, fetcher, bytes, notes)
      // Undecided: all remaining candidates count (fixed only if none of them is affected).
      for (const v of choice.version !== null ? [choice.version] : choice.remaining) out.add(v)
    }
  }
  return [...out].sort(compareVersions)
}

/**
 * The versions of `inlined` that `name@version` contains by code fingerprints (for findings of --deep): among the
 * versions its upstream lockfile pins, those found (the closest within 0.02). Null if none is found: absence is not
 * proven by fingerprints (they find about 80% of inlined packages).
 */
export async function inlinedVersionsByPrints (name: string, version: string, inlined: string, fetcher: Fetcher, printsOf: (name: string, version: string) => Promise<PackagePrints | null>, notes: string[]): Promise<string[] | null> {
  if (!isName(name) || !isVersion(version)) return null
  const host = await printsOf(name, version)
  if (host === null) return null
  const lock = await upstreamLock(name, version, fetcher, notes)
  const versions = [...(lock?.versions.get(inlined) ?? [])].sort(compareVersions)
  if (versions.length === 0) return null
  const { passing } = await fingerprintVersions(host.prints, inlined, versions, printsOf)
  const best = passing[0]
  if (best === undefined) return null
  return passing.filter((x) => best.share - x.share < 0.02).map((x) => x.version).sort(compareVersions)
}

/**
 * The remedy for `name@version` inlining `inlined` with advisories `advisories`: the first fixed later release, and
 * what the latest release inlines. Null if the releases could not be read.
 */
export async function findRemedy (name: string, version: string, inlined: string, advisories: string[], fetcher: Fetcher, bytes: BytesFetcher, notes: string[], printsOf?: (name: string, version: string) => Promise<PackagePrints | null>): Promise<Remedy | null> {
  if (!isName(name) || !isVersion(version)) return null
  // The abbreviated document (versions and dist-tags only; the full one of a package such as next is tens of MB).
  const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
  if (res.status !== 200) { notes.push(`${name}: registry versions not read (HTTP ${res.status})`); return null }
  const doc = JSON.parse(await res.text()) as { versions?: Record<string, unknown>, 'dist-tags'?: Record<string, unknown> }
  const latestTag = doc['dist-tags']?.latest
  const later = Object.keys(doc.versions ?? {}).filter((v) => isVersion(v) && !v.includes('-') && compareVersions(v, version) > 0).sort(compareVersions)
  // The release to recommend: dist-tags.latest if it is newer than the installed one, else the newest later release
  // (an installed canary or backport line can be newer than "latest").
  const tag = typeof latestTag === 'string' && isVersion(latestTag) && compareVersions(latestTag, version) > 0 ? latestTag : null
  const latest = tag ?? later[later.length - 1] ?? version
  const errors: string[] = []
  // Fixed: no inlined copy, or no copy whose version any of the advisories affects.
  const fixedAt = async (v: string): Promise<{ fixed: boolean | null, versions: string[] | null }> => {
    const versions = printsOf !== undefined ? await inlinedVersionsByPrints(name, v, inlined, fetcher, printsOf, notes) : await inlinedVersions(name, v, inlined, fetcher, bytes, notes)
    if (versions === null) return { fixed: null, versions }
    if (versions.length === 0) return { fixed: true, versions }
    const adv = await osvAdvisories(versions.map((x) => ({ name: inlined, version: x })), fetcher, errors)
    let fixed = true
    for (const x of versions) {
      const ids = adv.get(`${inlined}@${x}`)
      if (ids === null || ids === undefined) return { fixed: null, versions }
      if (ids.some((id) => advisories.includes(id))) fixed = false
    }
    return { fixed, versions }
  }
  // The installed release is the latest: nothing to update to.
  if (compareVersions(latest, version) <= 0) return { fixedIn: null, latest, latestInlines: null }
  const atLatest = await fixedAt(latest)
  notes.push(...errors.map((e) => `${name}: ${e}`))
  const reported = errors.length
  if (atLatest.fixed !== true) return { fixedIn: null, latest, latestInlines: atLatest.versions }
  // The first fixed release among `range` (sorted), given that `top` (after them) is fixed: binary search.
  const firstFixed = async (range: string[], top: string): Promise<string> => {
    let lo = 0
    let hi = range.length // range[hi] (or top) is fixed
    let probes = 0
    while (lo < hi && probes < 12) {
      probes++
      const mid = Math.floor((lo + hi) / 2)
      const r = await fixedAt(range[mid] as string)
      if (r.fixed === true) hi = mid
      else if (r.fixed === false) lo = mid + 1
      else break // unknown: range[hi] (or top) is the answer we can vouch for
    }
    return range[hi] ?? top
  }
  const fixedIn = await firstFixed(later.filter((v) => compareVersions(v, latest) < 0), latest)
  // In a later major version: is there a fixed release in the installed major line too?
  // The major line: 2 for 2.x, 0.4 for 0.4.x (semver: below 1.0 the minor version is the breaking one).
  const major = (v: string): string => { const [a = '', b = ''] = v.split('.'); return a === '0' ? `0.${b}` : a }
  let fixedInSameMajor: string | null | undefined
  if (major(fixedIn) !== major(version)) {
    const same = later.filter((v) => major(v) === major(version))
    const top = same[same.length - 1]
    fixedInSameMajor = top === undefined || (await fixedAt(top)).fixed !== true ? null : await firstFixed(same.slice(0, -1), top)
  }
  notes.push(...errors.slice(reported).map((e) => `${name}: ${e}`))
  return { fixedIn, latest, latestInlines: atLatest.versions, ...(fixedInSameMajor !== undefined ? { fixedInSameMajor } : {}) }
}
