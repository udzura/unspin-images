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

  def exec(argv, stdin = "".b)
    args = argv.join("\0").b << "\0"
    reply = call("E".b << [args.bytesize, stdin.bytesize].pack("V2") << args << stdin)
    streams = {"O" => +"".b, "R" => +"".b}
    until reply.empty?
      tag, size = reply.slice!(0, 5).unpack("aV")
      data = reply.slice!(0, size)
      raise "truncated response" unless data.bytesize == size
      if tag == "X" && reply.empty? && size == 2
        return [streams["O"], streams["R"], *data.unpack("CC")]
      end
      streams.fetch(tag) << data
    end
    raise "missing exit"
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
  input = (0..255).to_a.pack("C*") * 16
  cmd = ["sh", "-c", 'cat; printf "%s" "$1" >&2; exit 17', "test", "literal $HOME"]
  raise "binary pipes or exit" unless probe.exec(cmd, input) == [input, "literal $HOME", 0, 17]
  raise "user" unless probe.exec(["id", "-u"]) == ["1000\n", "", 0, 0]
  raise "signal" unless probe.exec(["sh", "-c", "kill -TERM $$"]) == ["", "", 1, 15]
  # Invalid lengths and a missing NUL must fail before spawning any program.
  ["E" + [2, 4097].pack("V2"), "E" + [2, 0].pack("V2") + "id"].each do |bad|
    raise "invalid exec" unless probe.call(bad).start_with?("!")
  end
  raise "failed to recover" unless probe.sample("S").fetch("version") == 1
end
