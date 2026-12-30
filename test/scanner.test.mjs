import { test } from 'node:test'
import assert from 'node:assert/strict'
import { anchors } from '../dist/index.js'

// After each tricky construct, a tail whose anchors must survive (no desync).
const TAIL = ';obj.marker = { key: "tail string" }'
const survives = (code) => {
  const a = anchors(code + TAIL)
  return a.includes('p:marker') && a.includes('p:key') && a.includes('s:tail string')
}

test('scanner: regex vs division in the cases a token-only rule gets wrong', () => {
  for (const code of [
    'x=a++/2,b="x/y"',
    'x=a--/2,b="x/y"',
    'for(;n<9;n++)/`/.exec(r[n])',
    'if (a) /"/.test(b)',
    'while(x)/\'/.exec(y)',
    'var s = `${a}-${/\'/.test(b)}`',
    'var t = tag`x${/`/.test(c)}y`',
    'a.return/2;x="q\'"',
    'x.in/2/3;y="a\'b"',
    'var r = /[/"]/g, s = "z"',
    'f(/a/, /"/)',
    'x = "a\\\r\nb\'"',
    '{ return /"/}',
    'n = 0b1010 + 0o17 + 0xFF + 1_000 + .5e3 + 10n'
  ]) assert.ok(survives(code), code)
})

test('scanner: large inputs in linear time', () => {
  const chunk = 'a.b(c, "d e", /x\\/y/g, `t${u}v`, 1.5) / 2;\n'
  const big = chunk.repeat(200000) // ~9 MB
  const t0 = Date.now()
  const a = anchors(big)
  assert.ok(a.length > 200000)
  assert.ok(Date.now() - t0 < 10000, `${Date.now() - t0} ms`)
})
