import { test } from 'node:test'
import assert from 'node:assert/strict'
import { gzipSync } from 'node:zlib'
import { chooseVersion, tokenDistance, tokens } from '../dist/index.js'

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

test('tokens and distance: comments and module syntax ignored, renamed code still close', () => {
  assert.equal(tokenDistance(tokens('const a = foo("x") // c\n/* d */'), tokens('var a = foo("x")')), 0)
  assert.ok(tokenDistance(tokens('function parse(s) { return s.split(",") }'), tokens('function parse(s) { return s.split(";").map(Number) }')) > 0)
})

test('chooseVersion: missing files eliminate, the closest wins by a margin, ties remain', async () => {
  const v1 = 'export function match(p, s) { if (p === "*") return true; return p === s }\n'
  const v2 = 'export function match(p, s, opts = {}) { if (opts.nocase) { p = p.toLowerCase(); s = s.toLowerCase() } if (p === "*" || p === "**") return true; return globstar(p, s) }\n'
  const pkgs = { '1.0.0': { 'lib/index.js': v1 }, '2.0.0': { 'lib/index.js': v2 }, '2.0.1': { 'lib/index.js': v2 }, '3.0.0': { 'dist/index.js': v2 } }
  const fetcher = async (url) => {
    const v = url.slice(url.lastIndexOf('/') + 1)
    return pkgs[v] ? { status: 200, text: async () => JSON.stringify({ dist: { tarball: `https://registry.npmjs.org/m/-/m-${v}.tgz` } }) } : { status: 404, text: async () => '' }
  }
  const bytes = async (url) => { const v = /m-(.+)\.tgz$/.exec(url)[1]; return new Uint8Array(tgz(pkgs[v])) }
  const bundled = [{ path: 'lib/index.js', code: 'function match(p, s, opts = {}) {\n  if (opts.nocase) {\n    p = p.toLowerCase();\n    s = s.toLowerCase();\n  }\n  if (p === "*" || p === "**") return true;\n  return globstar(p, s);\n}\n' }]
  const notes = []
  const c1 = await chooseVersion('m', ['1.0.0', '2.0.0', '3.0.0'], bundled, fetcher, bytes, notes)
  assert.equal(c1.version, '2.0.0')
  assert.equal(c1.scores['3.0.0'], null)
  // 2.0.0 and 2.0.1 have the same file: not told apart.
  const c2 = await chooseVersion('m', ['1.0.0', '2.0.0', '2.0.1'], bundled, fetcher, bytes, notes)
  assert.equal(c2.version, null)
  assert.deepEqual(c2.remaining, ['2.0.0', '2.0.1'])
  // No usable module code: unchanged.
  assert.deepEqual((await chooseVersion('m', ['1.0.0', '2.0.0'], [{ path: 'lib/index.js', code: 'x' }], fetcher, bytes, notes)).remaining, ['1.0.0', '2.0.0'])
  assert.deepEqual(notes, [])
})
