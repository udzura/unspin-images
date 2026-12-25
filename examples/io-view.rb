# frozen_string_literal: true

# Run in the guest. With "-", visualize a snapshot captured around a command.
def bar(label, bytes, peak)
  filled = (bytes * 24 + peak - 1) / peak
  graph = "#" * filled + " " * (24 - filled)
  puts "  #{label} |#{graph}| #{bytes.to_s.rjust(10)} B"
end

def parse(report)
  counts = {}
  report.each_line do |line|
    pair = line.split
    value = pair.fetch(1).to_i
    abort "invalid counter" unless value >= 0 && value.to_s == pair.fetch(1)
    counts[pair.fetch(0)] = value
  end
  counts
end

def show(counts)
  read = counts.fetch("read_bytes")
  write = counts.fetch("write_bytes")
  disk_read = counts.fetch("block_read_bytes")
  disk_write = counts.fetch("block_write_bytes")
  peak = [read, write, disk_read, disk_write, 1].max
  bar("read(2)    ", read, peak)
  bar("block read ", disk_read, peak)
  bar("write(2)   ", write, peak)
  bar("block write", disk_write, peak)
  puts "  block errors  #{counts.fetch('block_error_events')}"
end

# An open starts at zero. Read the five counters at offset zero every time.
# pread(2) keeps the FD position and is not counted by the read(2) probe.
def watch(io, count)
  previous = {}
  number = 0
  sampled_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  while count == 0 || number < count
    wait = sampled_at + 1.0 - Process.clock_gettime(Process::CLOCK_MONOTONIC)
    sleep wait if wait > 0
    sampled_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    current = parse(io.pread(4096, 0))
    delta = {}
    current.each do |key, value|
      delta[key] = value - previous.fetch(key, 0)
    end
    previous = current
    number += 1
    puts "I/O delta ##{number} (1s)"
    show(delta)
    STDOUT.flush
  end
end

usage = "usage: io-view [1..60 | - | --watch [COUNT]]"
arg = ARGV[0] || "1"
if arg == "--watch"
  limit = ARGV[1]
  count = limit ? limit.to_i : 0
  abort usage if ARGV.length > 2 || (limit && (count <= 0 || count.to_s != limit))
  begin
    File.open("/dev/unspin-io", "r") { |io| watch(io, count) }
  rescue Interrupt
    exit 130
  end
elsif arg == "-"
  abort usage if ARGV.length > 1
  show(parse(STDIN.read))
else
  seconds = arg.to_i
  abort usage unless ARGV.length <= 1 && seconds.between?(1, 60) && seconds.to_s == arg
  report = +""
  File.open("/dev/unspin-io", "r") do |io|
    sleep seconds
    io.each_line { |line| report << line }
  end
  show(parse(report))
end
