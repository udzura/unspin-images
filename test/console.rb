# frozen_string_literal: true

require "io/console"

def guest_console(host, stock:)
  STDIN.raw do
    # Keep the shell prompt below the usage hints, after the guest's boot log.
    boot = +"".b
    while (part = host.read_nonblock(16_384, exception: false)).is_a?(String)
      boot << part
    end
    lines, newline, prompt = boot.rpartition("\n")
    STDOUT.write(lines, newline)
    puts "\r\n#{stock ? '配布版' : 'eBPF 版'}の一時 VM です。Ctrl+] で停止します。\r"
    puts "  sudo /tmp/bpf-check#{stock ? '    # ENOSYS' : ''}\r"
    puts "  sudo /tmp/bpf-demo     # map と cgroup/connect4 を検証\r" unless stock
    STDOUT.write("\r\n", prompt)

    loop do
      ready = IO.select([host, STDIN]).first
      STDOUT.write(host.readpartial(16_384)) if ready.include?(host)
      next unless ready.include?(STDIN)

      bytes = STDIN.readpartial(4096)
      break if bytes.include?("\x1d") # Ctrl+]

      host.write(bytes)
    end
  rescue EOFError, Errno::EPIPE, Errno::ECONNRESET
    # The guest may have been powered off from the shell.
  end
  puts "\nStopping VM..."
end
