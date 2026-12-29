# frozen_string_literal: true

# Deterministic newc records for unkernel's read-only /kw/layer.
# Fix the inode sequence, uid, gid and mtime independently of the host.
module Newc
  def self.archive
    bytes = +"".b
    ino = 0
    entry = lambda do |name, mode, data = ""|
      ino += 1
      fields = [ino, mode, 0, 0, 1, 0, data.bytesize, 0, 0, 0, 0, name.bytesize + 1, 0]
      bytes << "070701" << ("%08x" * 13 % fields) << name << "\0"
      bytes << "\0" * (-bytes.bytesize % 4)
      bytes << data << "\0" * (-data.bytesize % 4)
    end
    yield entry
    entry.call("TRAILER!!!", 0)
    bytes
  end
end
