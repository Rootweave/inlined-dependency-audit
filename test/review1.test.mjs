import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { auditNodeModules, compareVersions, findRemedy } from '../dist/index.js'
import { untar } from '../dist/fingerprint.js'

test('untar: negative, non-octal and oversized sizes end the archive instead of looping', () => {
  const h = Buffer.alloc(1024)
  h.write('package/a.js', 0); h.write('-0001750\0', 124); h.write('0', 156)
  assert.equal(untar(new Uint8Array(gzipSync(h))).size, 0)
  const h2 = Buffer.alloc(1024)
  h2.write('package/a.js', 0); h2.write('77777777777\0', 124); h2.write('0', 156)
  assert.equal(untar(new Uint8Array(gzipSync(h2))).size, 0)
})

test('compareVersions: numeric pre-release identifiers', () => {
  assert.ok(compareVersions('15.0.0-canary.10', '15.0.0-canary.9') > 0)
  assert.ok(compareVersions('1.0.0-alpha', '1.0.0-alpha.1') < 0)
})

const tree = (files) => {
  const root = mkdtempSync(join(tmpdir(), 'ida-'))
  for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), t) }
  return root
}

test('upstream: a 429 from GitHub is an error (incomplete), not "no lockfile"', async () => {
  const root = tree({ 'node_modules/h/package.json': JSON.stringify({ name: 'h', version: '1.0.0' }), 'node_modules/h/d.js': '// node_modules/qs/index.js\n' })
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map(() => ({})) }) }
    : url.startsWith('https://registry.npmjs.org/h/') ? { status: 200, text: async () => JSON.stringify({ gitHead: 'a'.repeat(40), repository: 'github:o/h' }) }
      : { status: 429, text: async () => '' }
  const r = await auditNodeModules(root, { fetch })
  assert.equal(r.incomplete, true)
})

test('two copies of one package in different node_modules paths stay apart and are versioned separately', async () => {
  const root = tree({
    'node_modules/h/package.json': JSON.stringify({ name: 'h', version: '1.0.0' }),
    'node_modules/h/d.js': '// node_modules/debug/src/index.js\nmodule.exports = 1\n// node_modules/send/node_modules/debug/src/index.js\nmodule.exports = 2\n'
  })
  const SHA = 'b'.repeat(40)
  const files = {
    'https://registry.npmjs.org/h/1.0.0': JSON.stringify({ gitHead: SHA, repository: 'github:o/h' }),
    [`https://raw.githubusercontent.com/o/h/${SHA}/package-lock.json`]: JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/debug': { version: '4.3.4' }, 'node_modules/send/node_modules/debug': { version: '2.6.9' }, 'node_modules/send': { version: '0.17.1' } } })
  }
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map(() => ({})) }) }
    : (url in files ? { status: 200, text: async () => files[url] } : { status: 404, text: async () => '' })
  const r = await auditNodeModules(root, { fetch })
  const debug = r.packages[0].inlined.filter((i) => i.name === 'debug')
  assert.equal(debug.length, 2)
  assert.deepEqual(debug.map((d) => [d.copy ?? '', d.version]), [['', '4.3.4'], ['node_modules/send/', '2.6.9']])
})

test('remedy: a later release whose files name nothing is not "fixed"', async () => {
  const tgzOf = (text) => { const data = Buffer.from(text); const h = Buffer.alloc(512); h.write('package/i.js', 0); h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('0', 156); return gzipSync(Buffer.concat([h, data, Buffer.alloc((512 - data.length % 512) % 512), Buffer.alloc(1024)])) }
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map(() => ({ vulns: [{ id: 'GHSA-x' }] })) }) }
    if (url === 'https://registry.npmjs.org/h') return { status: 200, text: async () => JSON.stringify({ 'dist-tags': { latest: '1.0.1' }, versions: { '1.0.0': {}, '1.0.1': {} } }) }
    const m = /registry\.npmjs\.org\/h\/(.+)$/.exec(url)
    if (m) return { status: 200, text: async () => JSON.stringify({ name: 'h', version: m[1], dist: { tarball: `https://registry.npmjs.org/h/-/h-${m[1]}.tgz` } }) }
    return { status: 404, text: async () => '' }
  }
  const r = await findRemedy('h', '1.0.0', 'ws', ['GHSA-x'], fetch, async () => new Uint8Array(tgzOf('!function(){var a=1}()')), [])
  assert.deepEqual(r, { fixedIn: null, latest: '1.0.1', latestInlines: null })
})
