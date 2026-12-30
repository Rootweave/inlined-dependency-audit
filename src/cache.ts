// A file cache around a Fetcher: files at a commit (raw.githubusercontent.com/OWNER/REPO/<40 hex>/...) never change and
// are kept; GitHub API answers (a ref's commit) are kept for `ttlMs`, OSV advisory records (/v1/vulns/ID) for a day;
// OSV queries are not cached (new advisories appear).
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Fetcher } from './osv.js'

export function cachedFetcher (fetcher: Fetcher, dir: string, ttlMs = 3600_000): Fetcher {
  try { mkdirSync(dir, { recursive: true }) } catch {}
  return async (url, init) => {
    // Files at a commit, and npm package versions' metadata, do not change.
    const immutable = /^https:\/\/raw\.githubusercontent\.com\/[^/]+\/[^/]+\/[0-9a-f]{40}\//.test(url) || /^https:\/\/registry\.npmjs\.org\/[^/]+\/\d[^/]*$/.test(url)
    // Raw files at a tag or branch (lockfiles looked up by version tag): kept for a day.
    const api = url.startsWith('https://api.github.com/') || url.startsWith('https://api.osv.dev/v1/vulns/') || url.startsWith('https://raw.githubusercontent.com/')
    if ((init?.method ?? 'GET') !== 'GET' || (!immutable && !api)) return await fetcher(url, init)
    const file = join(dir, createHash('sha256').update(url).digest('hex'))
    try {
      const st = statSync(file)
      const ttl = url.startsWith('https://api.osv.dev/') || url.startsWith('https://raw.githubusercontent.com/') ? 24 * 3600_000 : ttlMs
      const { status, body } = JSON.parse(readFileSync(file, 'utf8')) as { status: number, body: string }
      // "Not found" can change (a version still replicating): kept a day even for otherwise immutable URLs.
      const fresh = Date.now() - st.mtimeMs < (status === 404 ? 24 * 3600_000 : ttl)
      if ((immutable && status === 200) || fresh) return { status, text: async () => body }
    } catch {}
    const res = await fetcher(url, init)
    const body = await res.text()
    // Answers worth keeping: found, or not found (a missing lockfile at a commit stays missing).
    if (res.status === 200 || res.status === 404) {
      // Written atomically; a cache that cannot be written is skipped, not an error.
      try { writeFileSync(`${file}.tmp`, JSON.stringify({ status: res.status, body })); renameSync(`${file}.tmp`, file) } catch {}
    }
    return { status: res.status, text: async () => body }
  }
}
