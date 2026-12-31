// Versions for inlined packages whose files name them without a version: the bundling package's repository lockfile
// at the commit it was published from (npm's `gitHead`; else the tag v<version>, <version> or <name>@<version>). A name the
// lockfile pins once gets that version; a name pinned in several versions gets all of them as candidates (which one
// was inlined is not known from the lockfile).
import { isName, isVersion } from './detect.js'
import { lockedPaths, lockedVersions } from './lockfile.js'
import type { Fetcher } from './osv.js'

export interface UpstreamLock {
  repository: string
  ref: string
  refKind: 'gitHead' | 'tag'
  file: string
  versions: Map<string, Set<string>>
  /** npm lockfiles: install path (the lockfile's key) -> version. */
  paths?: Map<string, string>
  /** The bundling package's directory in the repository (`repository.directory`), '' at the root. */
  directory: string
}

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock']

/** "github:o/r", "git+https://github.com/o/r.git", "https://github.com/o/r/tree/main/x" -> "o/r". */
export function githubRepository (repository: unknown): string | null {
  const url = typeof repository === 'string' ? repository : (typeof repository === 'object' && repository !== null ? (repository as { url?: unknown }).url : undefined)
  if (typeof url !== 'string') return null
  const m = /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(url) ?? /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[#/?].*)?$/.exec(url)
  if (m === null) return null
  return `${m[1] as string}/${(m[2] as string).replace(/\.git$/, '')}`
}

/**
 * Where a repository field points, for reading files at a ref: GitHub ("owner/name") or gitlab.com ("gitlab.com/group/
 * [subgroups/]name"). Null for other hosts.
 */
export function repositoryLocation (repository: unknown): { repository: string, raw: (ref: string, file: string) => string } | null {
  const gh = githubRepository(repository)
  const encodeRef = (ref: string): string => encodeURIComponent(ref).replace(/%2F/g, '/').replace(/%40/g, '@')
  if (gh !== null) return { repository: gh, raw: (ref, file) => `https://raw.githubusercontent.com/${gh}/${encodeRef(ref)}/${file}` }
  const url = typeof repository === 'string' ? repository : (typeof repository === 'object' && repository !== null ? (repository as { url?: unknown }).url : undefined)
  if (typeof url !== 'string') return null
  const m = /^(?:git\+)?(?:https?:\/\/|ssh:\/\/git@|git@)gitlab\.com[/:]((?:[\w.-]+\/){1,5}[\w.-]+?)(?:\.git)?\/?(?:[#?].*)?$/.exec(url) ?? /^gitlab:((?:[\w.-]+\/){1,5}[\w.-]+)$/.exec(url)
  if (m === null) return null
  const path = m[1] as string
  if (path.split('/').some((seg) => seg === '.' || seg === '..' || seg === '-')) return null
  return { repository: `gitlab.com/${path}`, raw: (ref, file) => `https://gitlab.com/${path}/-/raw/${encodeRef(ref)}/${file}` }
}

/** The upstream lockfile of `name@version`, or null with the reason in `notes`. */
export async function upstreamLock (name: string, version: string, fetcher: Fetcher, notes: string[], errors?: string[]): Promise<UpstreamLock | null> {
  if (!isName(name) || !isVersion(version)) { notes.push(`${name}@${version}: not a registry package name and version`); return null }
  const metaRes = await fetcher(`https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`)
  if (metaRes.status !== 200) {
    // 404: not on the registry (a private or local package); anything else is an error (the result is incomplete).
    ;(metaRes.status === 404 ? notes : errors ?? notes).push(`${name}@${version}: registry metadata not read (HTTP ${metaRes.status})`)
    return null
  }
  let meta: { gitHead?: unknown, repository?: unknown }
  try { meta = JSON.parse(await metaRes.text()) } catch { (errors ?? notes).push(`${name}@${version}: registry metadata not JSON`); return null }
  if (typeof meta !== 'object' || meta === null) { (errors ?? notes).push(`${name}@${version}: registry metadata not an object`); return null }
  const refs: Array<[string, 'gitHead' | 'tag']> = []
  if (typeof meta.gitHead === 'string' && /^[0-9a-f]{40}$/.test(meta.gitHead)) refs.push([meta.gitHead, 'gitHead'])
  refs.push([`v${version}`, 'tag'], [version, 'tag'], [`${name}@${version}`, 'tag'])
  return await lockAtRefs(`${name}@${version}`, meta.repository, refs, fetcher, notes, errors)
}

/**
 * The lockfile of a GitHub repository (an npm `repository` field: URL string or { url, directory }) at the first of
 * `refs` that has one, next to `directory` or at the root - for packages that are not on npm with a gitHead (editor
 * extensions: their package.json repository and version tags). `label` names the package in notes.
 */
export async function lockAtRefs (label: string, repositoryField: unknown, refs: Array<[string, 'gitHead' | 'tag']>, fetcher: Fetcher, notes: string[], errors?: string[]): Promise<UpstreamLock | null> {
  const location = repositoryLocation(repositoryField)
  if (location === null) { notes.push(`${label}: no GitHub or GitLab repository in its metadata`); return null }
  const { repository } = location
  const dirField = typeof repositoryField === 'object' && repositoryField !== null ? (repositoryField as { directory?: unknown }).directory : undefined
  const dir = typeof dirField === 'string' && /^[\w./@+-]{1,300}$/.test(dirField) && !dirField.split('/').includes('..') ? dirField.replace(/^\.?\/+/, '').replace(/\/+$/, '') : ''
  // Refs as tag or branch names: no empty, "." or ".." segments.
  const valid = refs.filter(([ref]) => /^[\w.@/+-]{1,200}$/.test(ref) && ref.split('/').every((seg) => seg !== '' && seg !== '.' && seg !== '..'))
  for (const [ref, refKind] of valid) {
    for (const base of [...new Set([dir === '' ? '' : `${dir}/`, ''])]) {
      for (const lf of LOCKFILES) {
        const file = `${base}${lf}`
        let res
        // A failed request (network, DNS, timeout) is an error like a failed HTTP answer: the result is incomplete.
        try { res = await fetcher(location.raw(ref, file)) } catch (e) { (errors ?? notes).push(`${label}: ${repository} ${file} at ${ref} not read (${e instanceof Error ? e.message : String(e)})`); return null }
        if (res.status === 404) continue
        if (res.status !== 200) { (errors ?? notes).push(`${label}: ${repository} ${file} at ${ref} not read (HTTP ${res.status})`); return null }
        const text = await res.text()
        const versions = lockedVersions(file, text)
        const paths = lockedPaths(file, text)
        if (versions !== null) return { repository, ref, refKind, file, versions, directory: dir, ...(paths !== null ? { paths } : {}) }
      }
    }
  }
  notes.push(`${label}: no lockfile in ${repository} at ${valid.map(([r]) => r).join(', ') || 'any valid ref'}`)
  return null
}
