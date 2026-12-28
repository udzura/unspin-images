# frozen_string_literal: true

# Only the launch arguments and socket lifecycle live here. DNS messages
# and TCP payloads pass through unchanged to the host controller.
module Network
  ffi_func :net_dns, [], :int
  ffi_func :net_forward, [:str, :int], :int
  ffi_func :net_start, [:str], :int
  ffi_func :net_step, [], :int
  ffi_func :net_stop, [:str], :int

  def self.run
    abort "expected a control socket and address/port pairs" unless ARGV.length >= 2 && ARGV.length.even?
    if ARGV[0] == "network-stop"
      abort "cannot stop network relay" unless ARGV.length == 2 && Network.net_stop(ARGV[1]) == 0
      return
    end
    abort "cannot bind local DNS" unless Network.net_dns == 0
    i = 2
    while i < ARGV.length
      port = ARGV[i + 1].to_i
      unless port.to_s == ARGV[i + 1] && port.between?(1, 65_535) && Network.net_forward(ARGV[i], port) == 0
        abort "cannot bind network relay"
      end
      i += 2
    end
    abort "cannot start network relay" unless Network.net_start(ARGV[1]) == 0
    loop do
      break if Network.net_step != 0
    end
  end
end
