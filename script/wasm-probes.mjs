// Install the kernel's typed C wrappers after wasm-opt. Swapping bodies keeps
// all callers, including indirect calls through the TCP protocol table, intact.
import assert from 'node:assert/strict'
import { Reader } from '../build/unkernel/js/core/kpatch.ts'
import { moduleSections, walkBody } from '../build/unkernel/js/core/kremap.ts'

const targets = ['vfs_read', 'vfs_write', 'tcp_v4_connect']
const prefix = 'unspin_wrap_'

function uleb(n) {
  const bytes = []
  while (n >= 128) {
    bytes.push((n & 127) | 128)
    n >>>= 7
  }
  return Buffer.from([...bytes, n])
}

function sized(data) {
  return Buffer.concat([uleb(data.length), data])
}

function vector(items) {
  return Buffer.concat([uleb(items.length), ...items])
}

function functionNames(module) {
  const names = WebAssembly.Module.customSections(module, 'name')
  assert.equal(names.length, 1, 'expected wasm-opt -g function names')
  const r = new Reader(Buffer.from(names[0]))
  const found = new Map()
  while (r.p < r.u8.length) {
    const kind = r.take(1)[0]
    const data = r.take(r.uleb())
    if (kind !== 1) continue
    const list = new Reader(data)
    for (let n = list.uleb(); n; n--) {
      const index = list.uleb()
      const name = list.take(list.uleb()).toString()
      if (!targets.includes(name)) continue
      assert(!found.has(name), `ambiguous kernel function: ${name}`)
      found.set(name, index)
    }
  }
  return found
}

// Rewrite just the call inside the wrapper. A byte search could match a
// constant, a local declaration or a different instruction's immediate.
function redirect(body, target, wrapper, name) {
  const calls = []
  walkBody(body, 0, body.length, (kind, index, start, end) => {
    if (kind === 'func' && index === target && body[start - 1] === 0x10)
      calls.push([start, end])
  })
  assert.equal(calls.length, 1, `expected one direct call to ${name} in its wrapper`)
  const [start, end] = calls[0]
  return Buffer.concat([body.subarray(0, start), uleb(wrapper), body.subarray(end)])
}

export function instrument(kernel) {
  const module = new WebAssembly.Module(kernel)
  const imports = WebAssembly.Module.imports(module).filter(i => i.kind === 'function').length
  const names = functionNames(module)
  const sections = moduleSections(kernel)
  function reader(id) {
    const [, , start, end] = sections.find(s => s[0] === id)
    return new Reader(kernel.subarray(start, end))
  }

  const functions = reader(3)
  const types = Array.from({ length: functions.uleb() }, () => functions.uleb())
  const code = reader(10)
  const bodies = Array.from({ length: code.uleb() }, () => code.take(code.uleb()))

  // export_name retains otherwise unreferenced wrappers through linking and
  // optimization. These exports are build inputs, never part of the host ABI.
  const exports = reader(7)
  const keep = []
  const wrappers = new Map()
  for (let n = exports.uleb(); n; n--) {
    const start = exports.p
    const name = exports.take(exports.uleb()).toString()
    const kind = exports.take(1)[0]
    const index = exports.uleb()
    if (name.startsWith(prefix)) {
      assert.equal(kind, 0, name)
      wrappers.set(name.slice(prefix.length), index)
    } else {
      keep.push(exports.u8.subarray(start, exports.p))
    }
  }

  assert.deepEqual([...wrappers.keys()].sort(), [...targets].sort(), 'rebuild the kernel with function probes')
  const used = new Set()
  for (const [name, wrapper] of wrappers) {
    const target = names.get(name)
    for (const index of [target, wrapper]) {
      assert(bodies[index - imports] && !used.has(index), `missing or aliased function: ${name}`)
      used.add(index)
    }
    const a = target - imports, b = wrapper - imports
    assert.equal(types[a], types[b], `wrapper type mismatch: ${name}`)
    const wrapped = redirect(bodies[b], target, wrapper, name)
    bodies[b] = bodies[a]
    bodies[a] = wrapped
  }

  const chunks = [kernel.subarray(0, 8)]
  for (const [id, start, , end] of sections) {
    if (id === 7) chunks.push(Buffer.from([id]), sized(vector(keep)))
    else if (id === 10) chunks.push(Buffer.from([id]), sized(vector(bodies.map(sized))))
    else chunks.push(kernel.subarray(start, end))
  }
  return Buffer.concat(chunks)
}
