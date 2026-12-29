# frozen_string_literal: true

require "json"
require_relative "network"
require_relative "ports"
require_relative "stats"

module Resident
  ffi_func :agent_start, [], :int
  ffi_func :agent_next, [], :int
  ffi_func :agent_reply, [:str], :void
end

def sample(command)
  if command == "stats"
    JSON.generate(GuestStats.sample("/proc"))
  else
    JSON.generate({"version" => 1, "listeners" => GuestPorts.listeners("/proc")})
  end
end

if ARGV.length >= 1 && (ARGV[0] == "network" || ARGV[0] == "network-stop")
  Network.run
elsif ARGV.length == 1 && ARGV[0] == "serve"
  abort "cannot start unspin-agent" unless Resident.agent_start == 0
  loop do
    op = Resident.agent_next
    break if op < 0
    Resident.agent_reply(sample(op == 1 ? "stats" : "ports"))
  end
elsif ARGV.length == 1 && (ARGV[0] == "stats" || ARGV[0] == "ports")
  puts sample(ARGV[0])
else
  abort "usage: unspin-agent stats|ports|serve|network|network-stop"
end
