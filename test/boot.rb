# frozen_string_literal: true

require "socket"
require "tmpdir"
require File.expand_path("lib/wardite/unkernel", ENV.fetch("WARDITE_UNKERNEL_DIR",
  "../unspin/vendor/packages/wardite-unkernel-0.4.0"))

def check(result, expected = 0)
  print result.stdout
  warn result.stderr unless result.stderr.empty?
  abort "Unexpected BPF test result: #{result.inspect}" unless result.exitstatus == expected
end

binary, wasm, alpine, expected = ARGV
log = File.expand_path("build/#{expected == '0' ? 'ebpf' : 'stock'}.log")
system(binary, "--version", exception: true)
puts "Boot log: #{log}"
Dir.mktmpdir("verify-", "build") do |dir|
  wmir = File.join(dir, "unkernel.wmir")
  system(binary, "--compile-wmir", wasm, wmir, exception: true)
  # Keep the regular unspin installation, cache, project and disks untouched.
  Wardite::Unkernel.boot(host_command: [binary, wmir, alpine], log: log, timeout: 180) do |vm|
    result = vm.exec("/bin/sh", "-ec", <<~SH, user: "0", stdin: File.binread("dist/bpf-check"))
      uname -srvmo
      cat /etc/alpine-release
      test "$(id -u)" = 0
      cat > /tmp/bpf-check
      chmod 700 /tmp/bpf-check
      exec /tmp/bpf-check
    SH
    check(result, Integer(expected))
    check(vm.exec("/bin/sh", "-s", user: "0", stdin: File.binread("test/bpf-demo"))) if expected == "0"
  end
end
puts "PASS: #{wasm} (VM stopped)"
