# frozen_string_literal: true

Dir.chdir(File.expand_path("..", __dir__))
file = "build/distro.cpio"
original = File.binread(file)
system("script/build-distro", exception: true)
raise "non-reproducible archive" unless File.binread(file) == original

# Inspect the records independently of the writer and the host's cpio tools.
records = {}
File.open(file, "rb") do |io|
  loop do
    raise "bad magic" unless io.read(6) == "070701"
    fields = 13.times.map { Integer(io.read(8), 16) }
    raise "unexpected owner or time" unless fields.values_at(2, 3, 5) == [0, 0, 0]
    name = io.read(fields[11]).delete_suffix("\0")
    io.read(-io.pos % 4)
    data = io.read(fields[6])
    io.read(-io.pos % 4)
    break if name == "TRAILER!!!"
    raise "duplicate #{name}" if records.key?(name)
    records[name] = [fields[1], data]
  end
  raise "unexpected trailing data" unless io.eof?
end
sbin = "kw/layer/usr/local/sbin"
expected = {
  "kw/layer/etc/inittab" => [0o100644, File.binread("guest/distro/inittab")],
  sbin => [0o40755, ""],
  "#{sbin}/kw-init" => [0o100755, File.binread("guest/distro/kw-init")],
  "#{sbin}/poweroff" => [0o120777, "/run/kw-lower/bin/poweroff"]
}
raise "unexpected distro layer" unless records == expected
puts "Reproducible guest init, inittab and poweroff link OK"
