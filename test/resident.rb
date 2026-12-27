# frozen_string_literal: true

# A small wire peer for script/smoke. Exercise the actual AArch64 guest.
class AgentProbe
  def initialize(vm)
    @mux = vm.instance_variable_get(:@vsock)
    @token = Random.urandom(16).unpack1("H*")
    result = vm.exec("/tmp/unspin-agent", "serve", user: "user", stdin: @token)
    raise result.stderr unless result.success?
    @port = Integer(result.stdout)
  end

  def call(request)
    @input, @output, @done = request, +"".b, Queue.new
    stream = @mux.connect(@port, self)
    raise "agent timeout" unless @done.pop(timeout: 10)
    raise "missing handshake" if @input
    @output
  ensure
    @mux.cancel(stream) if stream
  end

  def open = "".b
  def close(_reason) = @done << true

  def feed(bytes)
    @output << bytes
    return "".b unless @input && @output.bytesize >= 36
    raise "unexpected agent" unless @output.slice!(0, 36) == "USA1#{@token}"
    request = @input
    @input = nil
    request
  end

  def sample(op)
    reply = call(op)
    raise "bad sample" unless reply.unpack("aV") == ["J", reply.bytesize - 5]
    JSON.parse(reply.byteslice(5..))
  end
end

def check_resident(vm)
  probe = AgentProbe.new(vm)
  first = probe.sample("S")
  raise "unknown request" unless probe.call("?").empty?
  raise "missing ports" unless probe.sample("P").fetch("listeners").any? { |row| row["port"] == 18080 }
  raise "stale sample" unless probe.sample("S").fetch("time_ns") > first.fetch("time_ns")
end
