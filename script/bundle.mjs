// Reuse just the matching release's userland and data template.
// The SMP patch is a binary delta against the old kernel and must be omitted.
import { readFileSync, writeFileSync, renameSync } from 'node:fs'
import assert from 'node:assert/strict'
import { instrument } from './wasm-probes.mjs'
import {
  bundle, kernelInfo, INITRD_SECTION, DATADISK_SECTION, CMDLINE_SECTION, SMP_PATCH_SECTION
} from '../build/unkernel/kernel/tools/bundle.mjs'

const released = readFileSync(process.argv[2])
const kernel = instrument(readFileSync('dist/vmlinux32.wasm'))
const base = new WebAssembly.Module(released)
const info = kernelInfo(kernel)
assert.equal(info.smp, false)
assert.equal(info.memory64, false)
assert.ok(info.abi && info.abi === kernelInfo(released).abi, 'kwemu ABI mismatch')

function payload(module, name) {
  const sections = WebAssembly.Module.customSections(module, name)
  assert.equal(sections.length, 1, name)
  return Buffer.from(sections[0])
}

const { bytes } = bundle(kernel, payload(base, INITRD_SECTION), {
  cmdline: payload(base, CMDLINE_SECTION).toString(),
  datadisk: payload(base, DATADISK_SECTION),
  gzip: false
})
const result = new WebAssembly.Module(bytes)
for (const name of [INITRD_SECTION, CMDLINE_SECTION, DATADISK_SECTION]) {
  assert.deepEqual(payload(result, name), payload(base, name), name)
}
assert.equal(WebAssembly.Module.customSections(result, SMP_PATCH_SECTION).length, 0)
const imports = module => WebAssembly.Module.imports(module).map(i => [i.module, i.name, i.kind].join('.')).sort()
assert.deepEqual(imports(result), imports(base), 'kernel host imports changed')
assert.deepEqual(WebAssembly.Module.exports(result), WebAssembly.Module.exports(base), 'kernel host exports changed')
writeFileSync('dist/unkernel.wasm.tmp', bytes)
renameSync('dist/unkernel.wasm.tmp', 'dist/unkernel.wasm')
console.log(info.banner)
console.log('dist/unkernel.wasm', bytes.length, 'bytes')
