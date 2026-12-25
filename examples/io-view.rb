# frozen_string_literal: true

# Run in the guest. With "-", visualize a snapshot captured around a command.
def bar(label, bytes, peak)
  filled = (bytes * 24 + peak - 1) / peak
  graph = "#" * filled + " " * (24 - filled)
  puts "  #{label} |#{graph}| #{bytes.to_s.rjust(10)} B"
end

def show(report)
  counters = {}
  report.each_line do |line|
    pair = line.split
    value = pair.fetch(1).to_i
    abort "invalid counter" unless value >= 0 && value.to_s == pair.fetch(1)
    counters[pair.fetch(0)] = value
  end
  read = counters.fetch("read_bytes")
  write = counters.fetch("write_bytes")
  disk_read = counters.fetch("block_read_bytes")
  disk_write = counters.fetch("block_write_bytes")
  peak = [read, write, disk_read, disk_write, 1].max
  bar("read(2)    ", read, peak)
  bar("block read ", disk_read, peak)
  bar("write(2)   ", write, peak)
  bar("block write", disk_write, peak)
  puts "  block errors  #{counters.fetch('block_error_events')}"
end

report = +""
if ARGV[0] == "-"
  STDIN.each_line { |line| report << line }
else
  arg = ARGV[0] || "1"
  seconds = arg.to_i
  abort "usage: io-view [1..60 | -]" unless seconds.between?(1, 60) && seconds.to_s == arg
  File.open("/dev/unspin-io", "r") do |io|
    sleep seconds
    io.each_line { |line| report << line }
  end
end
show(report)
