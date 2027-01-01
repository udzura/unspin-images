# frozen_string_literal: true

def check_vfs_events(result, expected)
  lines = result.stderr.lines(chomp: true)
  summary = lines.pop
  unless lines.length == expected.length && summary == "vfs-trace received=#{expected.length} dropped=0"
    abort "Expected #{expected.length} VFS events, got #{lines.length} (#{summary})"
  end
  return if lines.empty?

  tid = lines.first[/\Avfs-trace tid=([1-9]\d*) /, 1]
  actual = lines.map do |line|
    row = line.match(/\Avfs-trace tid=#{tid} op=(read|write) pos=(-?\d+|-) requested=(\d+) result=(-?\d+) duration_ns=\d+(.*)\z/)
    abort "Unexpected VFS event: #{line}" unless tid && row
    op, pos, count, rc, preview = row.captures
    [op, pos, count.to_i, rc.to_i, preview]
  end
  abort "Unexpected VFS events: #{actual.inspect}" unless actual == expected
end

def check_vfs_trace(vm)
  tracer = "/tmp/vfs-trace"
  expected = [
    ["write", "7", 36, 36, ' data="0123456789abcdefghijklmnopqrstuv"...'],
    ["read", "40", 16, 3, ' data="xyz"'],
    ["read", "43", 16, 0, ""],
    ["write", "0", 6, -9, ""],
    ["write", "-", 4, 4, ' data="a\x00\x0ab"'],
    ["read", "-", 16, 4, ' data="a\x00\x0ab"']
  ]
  [[], ["--preview"]].each do |opts|
    result = vm.exec(tracer, *opts, "--", "/tmp/vfs-trace-workload", user: "0")
    check(result, 23)
    abort "Tracer wrote to stdout" unless result.stdout.empty?
    rows = opts.empty? ? expected.map { |row| [*row.take(4), ""] } : expected
    check_vfs_events(result, rows)
  end

  quiet = vm.exec(tracer, "--", "true", user: "0")
  check(quiet)
  check_vfs_events(quiet, [])

  # A real BusyBox command with stdout connected to the guest agent's pipe.
  release = vm.exec("cat", "/etc/alpine-release", user: "0")
  check(release)
  result = vm.exec(tracer, "--", "dd", "if=/etc/alpine-release", "bs=4", "status=none", user: "0")
  check(result)
  abort "Tracer changed dd output" unless result.stdout == release.stdout
  size = release.stdout.bytesize
  rows = (0...size).step(4).flat_map do |pos|
    n = [size - pos, 4].min
    [["read", pos.to_s, 4, n, ""], ["write", "-", n, n, ""]]
  end
  check_vfs_events(result, rows << ["read", size.to_s, 4, 0, ""])
end
