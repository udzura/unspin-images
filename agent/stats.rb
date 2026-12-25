# frozen_string_literal: true

# Return cumulative counters. The controller chooses the sampling interval.
module GuestStats
  def self.sample(root)
    stats = {"version" => 1, "time_ns" => Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)}
    File.open("#{root}/stat") do |file|
      cpu = file.readline.split
      raise "invalid /proc/stat" unless cpu.first == "cpu" && cpu.size >= 9
      # guest and guest_nice are already included in user and nice.
      busy = cpu[1].to_i + cpu[2].to_i + cpu[3].to_i + cpu[6].to_i + cpu[7].to_i
      stats["cpu_busy_ticks"] = busy
      stats["cpu_total_ticks"] = busy + cpu[4].to_i + cpu[5].to_i + cpu[8].to_i
    end
    File.open("#{root}/meminfo") do |file|
      file.each_line do |line|
        if line.start_with?("MemTotal:")
          stats["memory_total_bytes"] = line.split.fetch(1).to_i * 1024
        elsif line.start_with?("MemAvailable:")
          stats["memory_available_bytes"] = line.split.fetch(1).to_i * 1024
        end
      end
    end
    processes = 0
    own_pid = Process.pid.to_s
    Dir.children(root).each do |entry|
      processes += 1 if entry != own_pid && entry.match?(/\A[0-9]+\z/)
    end
    stats["processes"] = processes

    if File.readable?("#{root}/net/dev")
      rx = 0
      tx = 0
      interfaces = 0
      File.open("#{root}/net/dev") do |file|
        file.each_line do |line|
          name, sep, values = line.rpartition(":")
          next if sep.empty? || name.strip == "lo"
          fields = values.split
          rx += fields.fetch(0).to_i
          tx += fields.fetch(8).to_i
          interfaces += 1
        end
      end
      stats["interfaces"] = interfaces
      stats["rx_bytes"] = rx
      stats["tx_bytes"] = tx
    end

    if File.readable?("#{root}/diskstats")
      read = 0
      written = 0
      disks = 0
      File.open("#{root}/diskstats") do |file|
        file.each_line do |line|
          fields = line.split
          # kwblk names whole disks wda, wdb, ... . Skip partitions and zram.
          next unless fields.fetch(2).match?(/\Awd[a-z]\z/)
          read += fields.fetch(5).to_i
          written += fields.fetch(9).to_i
          disks += 1
        end
      end
      if disks > 0
        stats["block_read_bytes"] = read * 512
        stats["block_write_bytes"] = written * 512
      end
    end
    stats
  end
end
