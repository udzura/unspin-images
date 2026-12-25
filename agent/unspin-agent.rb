# frozen_string_literal: true

require "json"
require_relative "stats"

abort "usage: unspin-agent stats" unless ARGV.length == 1 && ARGV[0] == "stats"
puts JSON.generate(GuestStats.sample("/proc"))
