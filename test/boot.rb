# frozen_string_literal: true

require "json"
require "socket"
require "tmpdir"
package = ENV.fetch("WARDITE_UNKERNEL_DIR") do
  %w[0.4.1 0.4.0].map { |version| "../unspin/vendor/packages/wardite-unkernel-#{version}" }
                 .find { |dir| File.file?("#{dir}/lib/wardite/unkernel.rb") }
end
abort "Set WARDITE_UNKERNEL_DIR or run spin vendor in ../unspin" unless package
require File.expand_path("lib/wardite/unkernel", package)

def check(result, expected = 0)
  print result.stdout
  warn result.stderr unless result.stderr.empty?
  abort "Unexpected guest test result: #{result.inspect}" unless result.exitstatus == expected
end

def check_charts(result, count)
  check(result)
  ["read(2)", "write(2)", "block read", "block write"].each do |label|
    bars = result.stdout.scan(/^  #{Regexp.escape(label)} +\|[# ]+\| +\d+ B\r?$/)
    abort "Expected #{count} bars for #{label}" unless bars.size == count
  end
  abort "Missing chart or block errors" unless result.stdout.scan(/^  block errors +0\r?$/).size == count
end

def check_watch(vm)
  # Trigger a single write as soon as the first interval is printed. No sleep
  # race against guest startup. The last interval must not include it again.
  result = vm.exec("/bin/sh", "-ec", <<~'SH', user: "0")
    set -o pipefail
    /tmp/io-view --watch 3 | {
      IFS= read -r header
      printf '%s\n' "$header"
      dd if=/dev/zero of=/dev/null bs=262144 count=1 status=none
      cat
    }
  SH
  check_charts(result, 3)
  writes = result.stdout.scan(/^  write\(2\) +\|[# ]+\| +(\d+) B/).flatten.map(&:to_i)
  abort "Expected one 256 KiB spike, got #{writes.inspect}" unless writes[1] >= 262144 && writes[2] < 262144
end

def check_ports(vm)
  # No network adapter is attached. Both wildcard and loopback binds still work.
  check(vm.exec("/bin/sh", "-ec", <<~'SH', user: "user"))
    nc -lk -p 18080 -e /bin/cat </dev/null >/dev/null 2>&1 &
    nc -lk -s 127.0.0.1 -p 18081 -e /bin/cat </dev/null >/dev/null 2>&1 &
  SH
  expected = [{"address" => "0.0.0.0", "port" => 18080},
              {"address" => "127.0.0.1", "port" => 18081}]
  10.times do
    result = vm.exec("/tmp/unspin-agent", "ports", user: "user")
    check(result)
    row = JSON.parse(result.stdout)
    return if row["version"] == 1 && (expected - row.fetch("listeners")).empty?
    sleep 0.1
  end
  abort "Missing TCP listeners"
end

def check_network(vm)
  # The controller's integration test supplies the host vsock services.
  # Here exercise the standalone agent and verify the startup/stop barrier.
  agent = "/tmp/unspin-agent"
  ctl = "/tmp/relay-test/control"
  check(vm.exec("mkdir", "-m", "700", "/tmp/relay-test", user: "0"))
  check(vm.exec("ip", "addr", "add", "10.0.2.32/32", "dev", "lo", user: "0"))
  check(vm.exec(agent, "network", ctl, "127.0.0.1", "80", user: "0"), 1)
  check(vm.exec(agent, "network", ctl, user: "user"), 1)
  2.times do
    check(vm.exec(agent, "network", ctl, "10.0.2.32", "443", user: "0"))
    listeners = vm.exec("netstat", "-lnut").stdout
    abort "missing DNS sockets" unless listeners.scan("127.0.0.53:53 ").length == 2
    abort "missing TCP relay" unless listeners.include?("10.0.2.32:443 ")
    check(vm.exec(agent, "network-stop", ctl, user: "0"))
    listeners = vm.exec("netstat", "-lnut").stdout
    abort "stale relay" if listeners.include?("10.0.2.32:443 ") || listeners.include?("127.0.0.53:53 ")
  end
end

def upload(vm, path, dest)
  check(vm.exec("/bin/sh", "-ec", 'cat > "$1" && chmod 755 "$1"', "upload", dest,
                user: "0", stdin: File.binread(path)))
end

binary, wasm, alpine, variant, mode = ARGV
stock = variant == "stock"
io = variant == "io"
vfs_trace = variant == "vfs-trace"
interactive = mode == "console"
require_relative "console" if interactive
log = interactive ? STDERR : File.expand_path("build/#{variant}.log")
STDOUT.sync = true
system(binary, "--version", exception: true)
puts "Boot log: #{log}" unless interactive
Dir.mktmpdir("verify-", "build") do |dir|
  wmir = File.join(dir, "unkernel.wmir")
  system(binary, "--compile-wmir", wasm, wmir, exception: true)
  disk = File.join(dir, "io.ext4") if io
  # Keep the regular unspin installation, cache, project and disks untouched.
  host, serial = UNIXSocket.pair if interactive
  Wardite::Unkernel.boot(host_command: [binary, wmir, alpine], log: log, data: disk, console_io: serial,
                         timeout: 180) do |vm|
    serial&.close
    if mode == "agent"
      upload(vm, "build/unspin-agent", "/tmp/unspin-agent")
      samples = 2.times.map do
        result = vm.exec("/tmp/unspin-agent", "stats", user: "user")
        check(result)
        row = JSON.parse(result.stdout)
        abort "Invalid guest sample" unless row["version"] == 1 && row["interfaces"] == 0 &&
          row.fetch("processes").positive? && row.fetch("memory_total_bytes") >= row.fetch("memory_available_bytes") &&
          row.fetch("cpu_total_ticks") >= row.fetch("cpu_busy_ticks") && row.fetch("block_read_bytes").positive?
        row
      end
      abort "Guest clock did not advance" unless samples.last.fetch("time_ns") > samples.first.fetch("time_ns")
      check_ports(vm)
      check_network(vm)
      require_relative "resident"
      check_resident(vm)
      next
    end
    if io
      upload(vm, "dist/io-check", "/tmp/io-check")
      upload(vm, "test/io-demo", "/tmp/io-demo")
      upload(vm, "build/io-view", "/tmp/io-view")
    else
      upload(vm, "dist/bpf-check", "/tmp/bpf-check")
      upload(vm, "test/bpf-demo", "/tmp/bpf-demo") unless stock
    end
    if vfs_trace
      upload(vm, "dist/vfs-trace", "/tmp/vfs-trace")
      upload(vm, "dist/vfs-trace-workload", "/tmp/vfs-trace-workload") unless interactive
    end
    if interactive
      guest_console(host, variant: variant)
      next
    end

    if io
      check(vm.exec("/bin/sh", "-ec", 'test -c /dev/unspin-io && ! test -r /dev/unspin-io', user: "user"))
      check(vm.exec("/tmp/io-check", user: "0"))
      check_charts(vm.exec("/tmp/io-demo", user: "0"), 4)
      puts "\nGuest I/O over 1 second"
      check_charts(vm.exec("/tmp/io-view", "1", user: "0"), 1)
      check_watch(vm)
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
    if !stock && (path = ENV["RINGBUF_LIBBPF_CHECK"])
      upload(vm, path, "/tmp/ringbuf-libbpf")
      check(vm.exec("/tmp/ringbuf-libbpf", user: "0"))
    end
    if vfs_trace
      require_relative "vfs_trace"
      check_vfs_trace(vm)
    end
  end
ensure
  host&.close
  serial&.close
end
puts interactive ? "VM stopped" : "PASS: #{wasm} (VM stopped)"
