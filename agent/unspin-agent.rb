# frozen_string_literal: true

require "json"
require_relative "ports"
require_relative "stats"

if ARGV.length == 1 && ARGV[0] == "stats"
  puts JSON.generate(GuestStats.sample("/proc"))
elsif ARGV.length == 1 && ARGV[0] == "ports"
  puts JSON.generate({"version" => 1, "listeners" => GuestPorts.listeners("/proc")})
else
  abort "usage: unspin-agent stats|ports"
end
