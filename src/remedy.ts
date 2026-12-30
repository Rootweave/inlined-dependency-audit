// For a finding (B@v inlines X@w, which has advisories A): the first later release of B whose inlined copy of X is
// not affected by A, or that inlines X no more. Later releases are checked newest first (is any fixed?), then by
// binary search over the releases after v, assuming that once B ships a fixed copy its later releases do too; the
// release found is checked itself, so the answer is right for it even if that assumption fails in between.
import { detectInlined, isName, isVersion, type PackageManifest } from './detect.js'
import { type BytesFetcher, untar } from './fingerprint.js'
import { osvAdvisories, type Fetcher } from './osv.js'
import { upstreamLock } from './upstream.js'
import { chooseVersion } from './versions.js'

export interface Remedy {
  /** The first release of the bundling package after the installed one whose copy is fixed; null if none is. */
  fixedIn: string | null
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
  const res = await fetcher(`https://registry.npmjs.org/${name.replace('/', '%2F')}/${encodeURIComponent(version)}`)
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
  const all = detectInlined(manifest, files)
  const found = all.filter((i) => i.name === inlined)
  // Not named: no longer inlined only if the release's files still name what they inline (a release that moved to
  // minified output names nothing, which says nothing).
  if (found.length === 0) return all.length > 0 ? [] : null
  const versioned = found.filter((i) => i.version !== null).map((i) => i.version as string)
  if (versioned.length > 0) return [...new Set(versioned)].sort(compareVersions)
  const lock = await upstreamLock(name, version, fetcher, notes)
  const candidates = [...(lock?.versions.get(inlined) ?? [])].sort(compareVersions)
  if (candidates.length === 0) return null
  if (candidates.length === 1) return candidates
  const modules = found.flatMap((i) => (i.modules ?? []).map((m) => ({ path: m.path, code: (files.get(m.file) ?? '').slice(m.start, m.end) })))
  const choice = await chooseVersion(inlined, candidates, modules, fetcher, bytes, notes)
  return choice.version !== null ? [choice.version] : choice.remaining
}

/**
 * The remedy for `name@version` inlining `inlined` with advisories `advisories`: the first fixed later release, and
 * what the latest release inlines. Null if the releases could not be read.
 */
export async function findRemedy (name: string, version: string, inlined: string, advisories: string[], fetcher: Fetcher, bytes: BytesFetcher, notes: string[]): Promise<Remedy | null> {
  if (!isName(name) || !isVersion(version)) return null
  // The abbreviated document (versions and dist-tags only; the full one of a package such as next is tens of MB).
  const res = await fetcher(`https://registry.npmjs.org/${name.replace('/', '%2F')}`, { headers: { accept: 'application/vnd.npm.install-v1+json' } })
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
    const versions = await inlinedVersions(name, v, inlined, fetcher, bytes, notes)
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
  if (atLatest.fixed !== true) return { fixedIn: null, latest, latestInlines: atLatest.versions }
  // Binary search for the first fixed release among those before the latest.
  const range = later.filter((v) => compareVersions(v, latest) < 0)
  let lo = 0
  let hi = range.length // range[hi] (or latest) is fixed
  let probes = 0
  while (lo < hi && probes < 12) {
    probes++
    const mid = Math.floor((lo + hi) / 2)
    const r = await fixedAt(range[mid] as string)
    if (r.fixed === true) hi = mid
    else if (r.fixed === false) lo = mid + 1
    else break // unknown: the latest release is the answer we can vouch for
  }
  // range[hi] (or the latest, if hi is past the end) was checked and is fixed, also when the search stopped early.
  const fixedIn = range[hi] ?? latest
  return { fixedIn, latest, latestInlines: atLatest.versions }
}
