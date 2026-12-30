import { test } from 'node:test'
import assert from 'node:assert/strict'
import { detectInlined, entrySpecifiers, reachableFiles } from '../dist/index.js'

test('entrySpecifiers: main (default index.js), module, browser, bin, exports (nested, no patterns)', () => {
  assert.deepEqual(entrySpecifiers({ exports: { '.': { import: './esm/i.mjs', require: './cjs/i.js' }, './x/*': './x/*.js' }, bin: { t: 'bin/t.js' } }), ['index.js', 'bin/t.js', './esm/i.mjs', './cjs/i.js', './x/*.js'])
})

test('reachableFiles follows relative requires and imports; the .min.js build is not reached', () => {
  const files = new Map([
    ['package.json', '{}'],
    ['dist/index.js', 'const a = require("./a"); import("../lib/b.mjs"); export * from "./c/index.js"'],
    ['dist/a.js', 'module.exports = require("ws")'],
    ['lib/b.mjs', 'import x from "./d"'], ['lib/d.js', ''],
    ['dist/c/index.js', ''],
    ['dist/index.min.js', '// node_modules/lodash/lodash.js\nvar x']
  ])
  const r = reachableFiles({ main: 'dist/index.js' }, files)
  assert.deepEqual([...r].sort(), ['dist/a.js', 'dist/c/index.js', 'dist/index.js', 'lib/b.mjs', 'lib/d.js'])
  assert.equal(detectInlined({ name: 'h' }, files)[0].name, 'lodash')
})

test('test, fixture and template directories are not searched; private and stub sub-manifests are not vendored copies', () => {
  const files = new Map([
    ['test/fixtures/node_modules/x/index.js', '// node_modules/made-up/index.js\n'],
    ['templates/a.js', '/*! jquery v3.0.0 */'],
    ['docs/assets/highlight.pack.js', '/*! highlight.js v9.9.0 | BSD3 License */'],
    ['dist/plugins/p/package.json', JSON.stringify({ name: 'p', version: '1.0.0', private: true })],
    ['bin/package.json', JSON.stringify({ name: 'bin', version: '1.0.0' })]
  ])
  assert.deepEqual(detectInlined({ name: 'h' }, files), [])
})

test('reachableFiles: subpath patterns and the package own name', () => {
  const files = new Map([['dist/internal/a.js', ''], ['dist/main.js', 'require("host/dist/compiled/og/index.js")'], ['dist/compiled/og/index.js', ''], ['dist/other.js', '']])
  const r = reachableFiles({ name: 'host', main: 'dist/main.js', exports: { './internal/*': './dist/internal/*.js' } }, files)
  assert.deepEqual([...r].sort(), ['dist/compiled/og/index.js', 'dist/internal/a.js', 'dist/main.js'])
})

test('documentation folders are skipped only at the package root (dist/doc/ is runtime code in yaml@2)', () => {
  const files = new Map([['dist/doc/parser.js', '// node_modules/ws/index.js\nvar a\n'], ['docs/a.js', '// node_modules/qs/index.js\nvar b\n']])
  assert.deepEqual(detectInlined({ name: 'h' }, files).map((i) => i.name), ['ws'])
})
