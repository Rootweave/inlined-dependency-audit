// Code fingerprints of npm packages (from their tarballs), shared by --deep and by remedies of --deep findings.
import { detectInlined, isName, isVersion, type PackageManifest } from './detect.js'
import { reachableFiles } from './reach.js'
import { type BytesFetcher, untar } from './fingerprint.js'
import type { Fetcher } from './osv.js'
import { containment, fingerprints } from './winnow.js'

/**
 * Whether a package's fingerprints say it is in a bundle: at least 20 fingerprints, and 30% of them found, or 50 found
 * and 15% (large packages that bundlers tree-shake). Measured in docs/why.md.
 */
export const inBundleByFingerprints = (c: { share: number, matched: number, total: number }): boolean =>
  c.total >= 20 && (c.share >= 0.3 || (c.matched >= 50 && c.share >= 0.15))

export interface PackagePrints {
  prints: Set<number>
  /** The package is itself a bundle (it inlines 10 or more packages). */
  isBundle: boolean
}

/** A cached reader of packages' fingerprints (null: the tarball could not be read). */
export function packagePrints (fetcher: Fetcher, bytes: BytesFetcher, notes: string[], errors?: string[]): (name: string, version: string) => Promise<PackagePrints | null> {
  const cache = new Map<string, Promise<PackagePrints | null>>()
  const read = async (name: string, version: string): Promise<PackagePrints | null> => {
    const key = `${name}@${version}`
    if (!isName(name) || !isVersion(version)) return null
    try {
      const res = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`)
      const tarball = res.status === 200 ? (JSON.parse(await res.text()) as { dist?: { tarball?: unknown } }).dist?.tarball : undefined
      const tgz = typeof tarball === 'string' && tarball.startsWith('https://registry.npmjs.org/') ? await bytes(tarball) : null
      if (tgz === null) { (errors ?? notes).push(`${key}: tarball not read`); return null }
      const prints = new Set<number>()
      const texts = new Map<string, string>()
      for (const [f, d] of untar(tgz, 16 * 1024 * 1024)) {
        const rel = f.replace(/^[^/]+\//, '')
        if (rel.includes('node_modules/') || !/\.(c|m)?js(\.map)?$|(^|\/)package\.json$/.test(rel)) continue
        const text = new TextDecoder().decode(d)
        texts.set(rel, text)
        if (!/\.(c|m)?js$/.test(rel) || /\.min\.js$/.test(rel) || /(^|\/)(test|tests|__tests__)\//.test(rel)) continue
        for (const h of fingerprints(text)) prints.add(h)
      }
      let manifest: PackageManifest = { name }
      try { const m = JSON.parse(texts.get('package.json') ?? '{}') as unknown; if (typeof m === 'object' && m !== null) manifest = m as PackageManifest } catch {}
      return { prints, isBundle: detectInlined(manifest, texts, reachableFiles(manifest, texts)).length >= 10 }
    } catch (e) { (errors ?? notes).push(`${key}: ${e instanceof Error ? e.message : String(e)}`); return null }
  }
  return async (name, version) => {
    const key = `${name}@${version}`
    let p = cache.get(key)
    if (p === undefined) { p = read(name, version); cache.set(key, p) }
    return await p
  }
}

/** Which of `versions` of a package are in `bundle` by fingerprints, best share first. */
export async function fingerprintVersions (bundle: Set<number>, name: string, versions: string[], printsOf: (name: string, version: string) => Promise<PackagePrints | null>): Promise<{ passing: Array<{ version: string, share: number, matched: number, total: number }>, scored: Array<{ version: string, share: number }>, isBundle: boolean }> {
  const scored: Array<{ version: string, share: number, matched: number, total: number }> = []
  let isBundle = false
  for (const v of versions) {
    const pp = await printsOf(name, v)
    if (pp === null) continue
    if (pp.isBundle) isBundle = true
    scored.push({ version: v, ...containment(pp.prints, bundle, 1) })
  }
  return { passing: scored.filter(inBundleByFingerprints).sort((a, b) => b.share - a.share), scored, isBundle }
}
