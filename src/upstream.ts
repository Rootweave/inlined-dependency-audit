// Versions for inlined packages whose files name them without a version: the bundling package's repository lockfile
// at the commit it was published from (npm's `gitHead`; else the tag v<version>, <version> or <name>@<version>). A name the
// lockfile pins once gets that version; a name pinned in several versions gets all of them as candidates (which one
// was inlined is not known from the lockfile).
import { lockedVersions } from './lockfile.js'
import type { Fetcher } from './osv.js'

export interface UpstreamLock { repository: string, ref: string, refKind: 'gitHead' | 'tag', file: string, versions: Map<string, Set<string>> }

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']

/** "github:o/r", "git+https://github.com/o/r.git", "https://github.com/o/r/tree/main/x" -> "o/r". */
export function githubRepository (repository: unknown): string | null {
  const url = typeof repository === 'string' ? repository : (typeof repository === 'object' && repository !== null ? (repository as { url?: unknown }).url : undefined)
  if (typeof url !== 'string') return null
  const m = /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(url) ?? /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[#/?].*)?$/.exec(url)
  if (m === null) return null
  return `${m[1] as string}/${(m[2] as string).replace(/\.git$/, '')}`
}

/** The upstream lockfile of `name@version`, or null with the reason in `notes`. */
export async function upstreamLock (name: string, version: string, fetcher: Fetcher, notes: string[]): Promise<UpstreamLock | null> {
  const metaRes = await fetcher(`https://registry.npmjs.org/${name.replace('/', '%2F')}/${encodeURIComponent(version)}`)
  if (metaRes.status !== 200) { notes.push(`${name}@${version}: registry metadata not read (HTTP ${metaRes.status})`); return null }
  let meta: { gitHead?: unknown, repository?: unknown }
  try { meta = JSON.parse(await metaRes.text()) } catch { notes.push(`${name}@${version}: registry metadata not JSON`); return null }
  const repository = githubRepository(meta.repository)
  if (repository === null) { notes.push(`${name}@${version}: no GitHub repository in its metadata`); return null }
  const dirField = typeof meta.repository === 'object' && meta.repository !== null ? (meta.repository as { directory?: unknown }).directory : undefined
  const dir = typeof dirField === 'string' && !dirField.split(/[\\/]/).includes('..') ? dirField.replace(/^\.?\/+/, '').replace(/\/+$/, '') : ''
  const refs: Array<[string, 'gitHead' | 'tag']> = []
  if (typeof meta.gitHead === 'string' && /^[0-9a-f]{40}$/.test(meta.gitHead)) refs.push([meta.gitHead, 'gitHead'])
  refs.push([`v${version}`, 'tag'], [version, 'tag'], [`${name}@${version}`, 'tag'])
  for (const [ref, refKind] of refs) {
    for (const base of [...new Set([dir === '' ? '' : `${dir}/`, ''])]) {
      for (const lf of LOCKFILES) {
        const file = `${base}${lf}`
        const res = await fetcher(`https://raw.githubusercontent.com/${repository}/${encodeURIComponent(ref).replace(/%2F/g, '/').replace(/%40/g, '@')}/${file}`)
        if (res.status !== 200) continue
        const versions = lockedVersions(file, await res.text())
        if (versions !== null) return { repository, ref, refKind, file, versions }
      }
    }
  }
  notes.push(`${name}@${version}: no lockfile in ${repository} at its gitHead or version tag`)
  return null
}
