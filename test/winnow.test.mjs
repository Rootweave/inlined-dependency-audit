import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { anchors, auditNodeModules, containment, fingerprints, inBundleByFingerprints } from '../dist/index.js'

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


const libCore = `
function Parser(options) { this.options = options || {}; this.position = 0; this.tokens = [] }
Parser.prototype.parse = function (input) {
  if (typeof input !== "string") throw new TypeError("Expected a string to parse");
  this.position = 0; this.tokens = input.split(/\\s+/);
  while (this.position < this.tokens.length) { this.consume(this.tokens[this.position]); this.position += 1 }
  return { tokens: this.tokens, length: this.tokens.length, strict: this.options.strict === true }
};
Parser.prototype.consume = function (token) { if (token === "(") this.depth++; else if (token === ")") this.depth--; return this.options.onToken ? this.options.onToken(token) : null };
module.exports = { Parser: Parser, parse: function (s, o) { return new Parser(o).parse(s) }, version: "2.4.1" };
`
// The same code minified: locals renamed, whitespace gone, control flow rewritten.
const minifiedCore = 'function a(t){this.options=t||{},this.position=0,this.tokens=[]}a.prototype.parse=function(t){if("string"!=typeof t)throw new TypeError("Expected a string to parse");for(this.position=0,this.tokens=t.split(/\\s+/);this.position<this.tokens.length;)this.consume(this.tokens[this.position]),this.position+=1;return{tokens:this.tokens,length:this.tokens.length,strict:!0===this.options.strict}},a.prototype.consume=function(t){return"("===t?this.depth++:")"===t&&this.depth--,this.options.onToken?this.options.onToken(t):null};var b={Parser:a,parse:function(t,e){return new a(e).parse(t)},version:"2.4.1"};'

// More methods, so that the package has enough fingerprints (at least 20 count).
const extra = Array.from({ length: 8 }, (_, k) => [
  `Parser.prototype.m${k} = function (x) { return this.options.opt${k} ? x.value${k} + "${k}a" : this.cache${k}.lookup${k}(x, ${(k + 1) * 1000}) };`,
  `a.prototype.m${k}=function(t){return this.options.opt${k}?t.value${k}+"${k}a":this.cache${k}.lookup${k}(t,${(k + 1) * 1e3})};`
])
const lib = libCore + extra.map((e) => e[0]).join('\n')
const minified = minifiedCore + extra.map((e) => e[1]).join('')

test('anchors: property names, strings, numbers; quoted keys are property names', () => {
  assert.deepEqual(anchors('a.b({ "c": 1, d: "x y", e: 1000 }) // f.g\n'), ['p:b', 'p:c', 'p:d', 's:x y', 'p:e', 'n:1000'])
  assert.deepEqual(anchors('x ? y : z'), [])
})

test('minified copies keep most fingerprints; unrelated code and data tables do not match', () => {
  const p = fingerprints(lib)
  const c = containment(p, fingerprints(`var other=1;${minified};other++`), 1)
  assert.ok(c.share >= 0.5, JSON.stringify(c))
  assert.equal(containment(p, fingerprints('function q(){return Math.max(1,2)}'), 1).matched, 0)
  // A table of strings only is data: no fingerprints at all.
  assert.equal(fingerprints('var months = ["January", "February", "March", "April", "May", "June", "July", "August"]').size, 0)
})

test('inBundleByFingerprints thresholds', () => {
  assert.equal(inBundleByFingerprints({ share: 0.3, matched: 6, total: 20 }), true)
  assert.equal(inBundleByFingerprints({ share: 0.9, matched: 18, total: 19 }), false)
  assert.equal(inBundleByFingerprints({ share: 0.16, matched: 50, total: 312 }), true)
  assert.equal(inBundleByFingerprints({ share: 0.13, matched: 695, total: 5324 }), false)
})

test('deep: a minified bundle without traces; vulnerable packages found by fingerprints, the closest version chosen', async () => {
  const root = mkdtempSync(join(tmpdir(), 'ida-'))
  const put = (p, s) => { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), s) }
  put('node_modules/host/package.json', JSON.stringify({ name: 'host', version: '1.0.0' }))
  put('node_modules/host/dist/index.js', `${minified}\n${'/* padding */'.repeat(9000)}`)
  const SHA = 'c'.repeat(40)
  const older = lib.replace('Expected a string to parse', 'Expected input').replace('strict: this.options.strict === true', 'loose: true')
  const tars = { 'parser-lib-2.4.1': { 'index.js': lib }, 'parser-lib-1.0.0': { 'index.js': older }, 'unrelated-9.9.9': { 'index.js': 'exports.x = function () { return Math.random().toFixed(4) + "unrelated thing" }'.repeat(30) } }
  const files = {
    'https://registry.npmjs.org/host/1.0.0': JSON.stringify({ gitHead: SHA, repository: 'github:o/host' }),
    [`https://raw.githubusercontent.com/o/host/${SHA}/package-lock.json`]: JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/parser-lib': { version: '2.4.1', dev: true }, 'node_modules/x/node_modules/parser-lib': { version: '1.0.0', dev: true }, 'node_modules/unrelated': { version: '9.9.9', dev: true } } })
  }
  for (const k of Object.keys(tars)) { const [n, v] = [k.slice(0, k.lastIndexOf('-')), k.slice(k.lastIndexOf('-') + 1)]; files[`https://registry.npmjs.org/${n}/${v}`] = JSON.stringify({ dist: { tarball: `https://registry.npmjs.org/${n}/-/${k}.tgz` } }) }
  const fetch = async (url, init) => url.endsWith('querybatch')
    ? { status: 200, text: async () => JSON.stringify({ results: JSON.parse(init.body).queries.map((q) => (q.package.name !== 'host' ? { vulns: [{ id: `GHSA-${q.package.name}-${q.version}` }] } : {})) }) }
    : (url in files ? { status: 200, text: async () => files[url] } : { status: 404, text: async () => '' })
  const bytes = async (url) => { const k = /\/-\/(.+)\.tgz$/.exec(url)[1]; return new Uint8Array(tgz(tars[k])) }
  const r = await auditNodeModules(root, { fetch, bytes, deep: true })
  assert.equal(r.incomplete, false, r.warnings.join('; '))
  assert.deepEqual(r.findings.map((f) => `${f.inlined}@${f.inlinedVersion}`), ['parser-lib@2.4.1'])
  assert.ok(r.findings[0].evidence.some((e) => e.kind === 'fingerprint'))
  // Not deep: nothing.
  assert.equal((await auditNodeModules(root, { fetch, bytes })).findings.length, 0)
})
