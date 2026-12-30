import { test } from 'node:test'
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'
import { compareVersions, findRemedy } from '../dist/index.js'

// A minimal tar.gz with the given files under package/.
const tgz = (files) => {
  const blocks = []
  for (const [name, text] of Object.entries(files)) {
    const data = Buffer.from(text)
    const h = Buffer.alloc(512)
    h.write(`package/${name}`, 0)
    h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116)
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124)
    h.write('00000000000\0', 136); h.write('        ', 148); h.write('0', 156); h.write('ustar\0', 257); h.write('00', 263)
    let sum = 0; for (const b of h) sum += b
    h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148)
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512))
  }
  blocks.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(blocks))
}


test('compareVersions', () => {
  assert.ok(compareVersions('1.10.0', '1.9.9') > 0)
  assert.ok(compareVersions('2.0.0-rc.1', '2.0.0') < 0)
  assert.equal(compareVersions('1.2.3', '1.2.3'), 0)
})

// Releases of "host": 1.0.0 to 1.0.9; from 1.0.6 on it inlines ws 8.17.1 (fixed), before ws 8.0.0 (GHSA-ws).
const releases = Array.from({ length: 10 }, (_, k) => `1.0.${k}`)
const wsOf = (v) => (compareVersions(v, '1.0.6') >= 0 ? '8.17.1' : '8.0.0')
const makeFetch = (latest, probes) => async (url, init) => {
  if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.version === '8.0.0' ? { vulns: [{ id: 'GHSA-ws' }] } : {})) }) }
  if (url === 'https://registry.npmjs.org/host') return { status: 200, text: async () => JSON.stringify({ 'dist-tags': { latest }, versions: Object.fromEntries([...releases, '2.0.0-beta.1'].map((v) => [v, {}])) }) }
  const m = /registry\.npmjs\.org\/host\/(.+)$/.exec(url)
  if (m) { probes.push(m[1]); return { status: 200, text: async () => JSON.stringify({ name: 'host', version: m[1], dist: { tarball: `https://registry.npmjs.org/host/-/host-${m[1]}.tgz` } }) } }
  return { status: 404, text: async () => '' }
}
const bytes = async (url) => { const v = /host-(.+)\.tgz$/.exec(url)[1]; return new Uint8Array(tgz({ 'dist/index.js': `// node_modules/.pnpm/ws@${wsOf(v)}/node_modules/ws/index.js\nmodule.exports = 1\n` })) }

test('findRemedy: binary search for the first fixed release; none if the latest is still affected; nothing newer', async () => {
  const probes = []
  const r = await findRemedy('host', '1.0.1', 'ws', ['GHSA-ws'], makeFetch('1.0.9', probes), bytes, [])
  assert.deepEqual(r, { fixedIn: '1.0.6', latest: '1.0.9', latestInlines: ['8.17.1'] })
  assert.ok(probes.length <= 5, probes.join(' '))
  const r2 = await findRemedy('host', '1.0.1', 'ws', ['GHSA-ws'], makeFetch('1.0.4', []), bytes, [])
  assert.deepEqual(r2, { fixedIn: null, latest: '1.0.4', latestInlines: ['8.0.0'] })
  const r3 = await findRemedy('host', '1.0.9', 'ws', ['GHSA-ws'], makeFetch('1.0.9', []), bytes, [])
  assert.deepEqual(r3, { fixedIn: null, latest: '1.0.9', latestInlines: null })
})

test('findRemedy: a fix in a later major version, and in the installed major line', async () => {
  // Releases 1.0.0-1.0.9 and 2.0.0-2.0.3; fixed copies from 1.0.6 and in all 2.x.
  const rel = [...Array.from({ length: 10 }, (_, k) => `1.0.${k}`), ...Array.from({ length: 4 }, (_, k) => `2.0.${k}`)]
  const ws = (v) => (v.startsWith('2.') || compareVersions(v, '1.0.6') >= 0 ? '8.17.1' : '8.0.0')
  const fetch = async (url, init) => {
    if (url.endsWith('querybatch')) return { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.version === '8.0.0' ? { vulns: [{ id: 'GHSA-ws' }] } : {})) }) }
    if (url === 'https://registry.npmjs.org/host') return { status: 200, text: async () => JSON.stringify({ 'dist-tags': { latest: '2.0.3' }, versions: Object.fromEntries(rel.map((v) => [v, {}])) }) }
    const m = /registry\.npmjs\.org\/host\/(.+)$/.exec(url)
    if (m) return { status: 200, text: async () => JSON.stringify({ name: 'host', version: m[1], dist: { tarball: `https://registry.npmjs.org/host/-/host-${m[1]}.tgz` } }) }
    return { status: 404, text: async () => '' }
  }
  const b = async (url) => { const v = /host-(.+)\.tgz$/.exec(url)[1]; return new Uint8Array(tgz({ 'dist/index.js': `// node_modules/.pnpm/ws@${ws(v)}/node_modules/ws/index.js\nmodule.exports = 1\n` })) }
  // Installed 1.0.1: the first later fixed release is 1.0.6 (same major): no extra field.
  assert.deepEqual(await findRemedy('host', '1.0.1', 'ws', ['GHSA-ws'], fetch, b, []), { fixedIn: '1.0.6', latest: '2.0.3', latestInlines: ['8.17.1'] })
  // Only 2.x has a fixed copy: fixed in 2.0.0, and no fixed 1.x release.
  const b2 = async (url) => { const v = /host-(.+)\.tgz$/.exec(url)[1]; return new Uint8Array(tgz({ 'dist/index.js': `// node_modules/.pnpm/ws@${v.startsWith('2.') ? '8.17.1' : '8.0.0'}/node_modules/ws/index.js\nmodule.exports = 1\n` })) }
  assert.deepEqual(await findRemedy('host', '1.0.1', 'ws', ['GHSA-ws'], fetch, b2, []), { fixedIn: '2.0.0', latest: '2.0.3', latestInlines: ['8.17.1'], fixedInSameMajor: null })
})
