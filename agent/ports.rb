# frozen_string_literal: true

module GuestPorts
  # Only TCPv4 is forwarded by kwnet. Read the guest's socket table without
  # connecting to services or requiring access to other processes' FDs.
  def self.listeners(root)
    rows = []
    File.open("#{root}/net/tcp") do |file|
      header = file.readline.split
      raise "invalid /proc/net/tcp header" unless header[1] == "local_address" && header[3] == "st"

      file.each_line do |line|
        fields = line.split
        state = fields.fetch(3)
        raise "invalid TCP state" unless state.match?(/\A[0-9A-Fa-f]{2}\z/)
        next unless state.upcase == "0A" # TCP_LISTEN

        endpoint = fields.fetch(1)
        raise "invalid TCP endpoint" unless endpoint.match?(/\A[0-9A-Fa-f]{8}:[0-9A-Fa-f]{4}\z/)
        # The little-endian guest prints the address in native byte order.
        ip = endpoint[0, 8].to_i(16)
        address = "#{ip & 255}.#{(ip >> 8) & 255}.#{(ip >> 16) & 255}.#{ip >> 24}"
        port = endpoint[9, 4].to_i(16)
        raise "invalid TCP port" if port.zero?
        rows << {"address" => address, "port" => port}
      end
    end
    rows
  end
end
