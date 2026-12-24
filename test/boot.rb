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

def upload(vm, path, dest)
  check(vm.exec("/bin/sh", "-ec", 'cat > "$1" && chmod 755 "$1"', "upload", dest,
                user: "0", stdin: File.binread(path)))
end

binary, wasm, alpine, variant, mode = ARGV
stock = variant == "stock"
interactive = mode == "console"
require_relative "console" if interactive
log = interactive ? STDERR : File.expand_path("build/#{variant}.log")
STDOUT.sync = true
system(binary, "--version", exception: true)
puts "Boot log: #{log}" unless interactive
Dir.mktmpdir("verify-", "build") do |dir|
  wmir = File.join(dir, "unkernel.wmir")
  system(binary, "--compile-wmir", wasm, wmir, exception: true)
  # Keep the regular unspin installation, cache, project and disks untouched.
  host, serial = UNIXSocket.pair if interactive
  Wardite::Unkernel.boot(host_command: [binary, wmir, alpine], log: log, console_io: serial,
                         timeout: 180) do |vm|
    serial&.close
    upload(vm, "dist/bpf-check", "/tmp/bpf-check")
    upload(vm, "test/bpf-demo", "/tmp/bpf-demo") unless stock
    if interactive
      guest_console(host, stock: stock)
      next
    end

    result = vm.exec("/bin/sh", "-ec", <<~SH, user: "0")
      uname -srvmo
      cat /etc/alpine-release
      test "$(id -u)" = 0
      exec /tmp/bpf-check
    SH
    check(result, stock ? 38 : 0) # ENOSYS on stock
    check(vm.exec("/tmp/bpf-demo", user: "0")) unless stock
  end
ensure
  host&.close
  serial&.close
end
puts interactive ? "VM stopped" : "PASS: #{wasm} (VM stopped)"
