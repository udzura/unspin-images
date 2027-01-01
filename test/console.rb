# frozen_string_literal: true

require "io/console"

def guest_console(host, variant:)
  STDIN.raw do
    # Keep the shell prompt below the usage hints, after the guest's boot log.
    boot = +"".b
    while (part = host.read_nonblock(16_384, exception: false)).is_a?(String)
      boot << part
    end
    lines, newline, prompt = boot.rpartition("\n")
    STDOUT.write(lines, newline)
    label = {"stock" => "配布版", "ebpf" => "eBPF 版", "vfs-trace" => "VFS トレース版", "io" => "I/O 計測版"}.fetch(variant)
    puts "\r\n#{label}の一時 VM です。Ctrl+] で停止します。\r"
    if variant == "io"
      puts "  sudo /tmp/io-demo      # read/write とブロック I/O を比較\r"
      puts "  sudo /tmp/io-view 3    # ゲスト全体の I/O を 3 秒間計測\r"
      puts "  sudo /tmp/io-view --watch   # 毎秒の差分を表示（Ctrl+C で終了）\r"
    elsif variant == "vfs-trace"
      puts "  sudo /tmp/vfs-trace --preview -- dd if=/etc/alpine-release of=/tmp/copy bs=4 status=none\r"
    else
      stock = variant == "stock"
      puts "  sudo /tmp/bpf-check#{stock ? '    # ENOSYS' : ''}\r"
      puts "  sudo /tmp/bpf-demo     # map、cgroup/connect4、raw tracepoint、kprobe.multi、probe_read を検証\r" unless stock
    end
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
