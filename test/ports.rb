# frozen_string_literal: true

require "tmpdir"
require_relative "../agent/ports"

Dir.mktmpdir do |root|
  Dir.mkdir("#{root}/net")
  path = "#{root}/net/tcp"
  header = "  sl  local_address rem_address   st tx_queue rx_queue\n"
  File.write(path, header)
  raise "expected no listeners" unless GuestPorts.listeners(root).empty?

  File.write(path, header + <<~ROWS)
     0: 00000000:1F90 00000000:0000 0A 00000000:00000000
     1: 0100007F:1538 00000000:0000 0A 00000000:00000000
     2: 0F02000A:0050 00000000:0000 0A 00000000:00000000
     3: 0F02000A:0050 0202000A:AABC 01 00000000:00000000
     4: 0100007F:DEAD 0100007F:1538 06 00000000:00000000
     5: FE01A8C0:FFFF 00000000:0000 0A 00000000:00000000
  ROWS
  rows = GuestPorts.listeners(root)
  raise rows.inspect unless rows == [
    {"address" => "0.0.0.0", "port" => 8080},
    {"address" => "127.0.0.1", "port" => 5432},
    {"address" => "10.0.2.15", "port" => 80},
    {"address" => "192.168.1.254", "port" => 65535}
  ]

  # A missing or corrupt table must not look like a guest without listeners.
  [nil, "bad header\n", header + "0: ??? - 0A\n", header + "0: 00000000:0000 - 0A\n"].each do |input|
    input ? File.write(path, input) : File.unlink(path)
    begin
      GuestPorts.listeners(root)
    rescue Errno::ENOENT, RuntimeError
      next
    end
    raise "accepted #{input.inspect}"
  end
end
puts "Guest TCP listeners OK"
