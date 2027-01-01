// Run after ./script/lima-build, using the same lowered kernel as the bundler.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { Reader } from '../build/unkernel/js/core/kpatch.ts'
import { moduleSections } from '../build/unkernel/js/core/kremap.ts'
import { instrument } from '../script/wasm-probes.mjs'

const input = readFileSync('dist/vmlinux32.wasm')
const output = instrument(input)

function bodies(wasm) {
  const [, , start, end] = moduleSections(wasm).find(([id]) => id === 10)
  const r = new Reader(wasm.subarray(start, end))
  return Array.from({ length: r.uleb() }, () => r.take(r.uleb()))
}

test('only the three pairs of bodies and the build-only exports change', () => {
  const before = new WebAssembly.Module(input)
  const after = new WebAssembly.Module(output)
  const exports = WebAssembly.Module.exports(before)
  const keep = exports.filter(e => !e.name.startsWith('unspin_wrap_'))
  assert.equal(exports.length - keep.length, 3)
  assert.deepEqual(WebAssembly.Module.exports(after), keep)
  const unchanged = wasm => moduleSections(wasm)
    .filter(([id]) => id !== 7 && id !== 10)
    .map(([, start, , end]) => wasm.subarray(start, end))
  assert.deepEqual(unchanged(output), unchanged(input))

  const old = bodies(input), current = bodies(output)
  assert.equal(current.length, old.length)
  const changed = old.map((_, i) => i).filter(i => !current[i].equals(old[i]))
  assert.equal(changed.length, 6)
  // Each original function body survives byte-for-byte at the wrapper index.
  const moved = changed.filter(i => changed.some(j => old[i].equals(current[j])))
  assert.equal(moved.length, 3)
})

test('reject a second transformation', () => {
  assert.throws(() => instrument(output), /rebuild the kernel with function probes/)
})
