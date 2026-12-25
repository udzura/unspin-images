# frozen_string_literal: true

require "tmpdir"
require_relative "../agent/stats"

Dir.mktmpdir do |root|
  Dir.chdir(root) do
    File.write("stat", "cpu  100 5 25 200 10 3 4 9 60 2\ncpu0 1 2 3\n")
    File.write("meminfo", "MemTotal: 128000 kB\nMemFree: 7 kB\nMemAvailable: 64000 kB\n")
    ["0", "01x", "self", Process.pid.to_s, "net"].each { |dir| Dir.mkdir(dir) }
    File.write("net/dev", <<~TEXT)
      Inter-| Receive | Transmit
       lo: 900 1 2 3 4 5 6 7 999 9
       eth0: 100 1 2 3 4 5 6 7 200 9
       eth1: 5000000000 1 2 3 4 5 6 7 2 9
    TEXT
    File.write("diskstats", <<~TEXT)
      254 0 wda 1 2 300 4 5 6 8 9
      254 1 wda1 1 2 300 4 5 6 8 9
      254 16 wdb 1 2 5 4 5 6 6 9
      253 0 zram0 1 2 500 4 5 6 500 9
    TEXT
    row = GuestStats.sample(root)
    raise row.inspect unless row.delete("time_ns").positive?
    expected = {
      "version" => 1, "cpu_busy_ticks" => 137, "cpu_total_ticks" => 356,
      "memory_total_bytes" => 128000 * 1024, "memory_available_bytes" => 64000 * 1024,
      "processes" => 1, "interfaces" => 2, "rx_bytes" => 5000000100, "tx_bytes" => 202,
      "block_read_bytes" => 305 * 512, "block_write_bytes" => 14 * 512
    }
    raise row.inspect unless row == expected

    File.write("net/dev", " lo: 100 1 2 3 4 5 6 7 2 9\n")
    File.write("diskstats", "253 0 zram0 1 2 500 4 5 6 500 9\n")
    row = GuestStats.sample(root)
    raise row.inspect unless row.fetch("interfaces").zero? && !row.key?("block_read_bytes")
    File.unlink("net/dev")
    raise "missing network counters" if GuestStats.sample(root).key?("interfaces")
  end
end
puts "Guest procfs counters OK"
