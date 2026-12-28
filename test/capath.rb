# frozen_string_literal: true

Dir.chdir(File.expand_path("..", __dir__))
load "script/build-capath"

# This hash is from /etc/ssl/cert.pem on the actual pinned alpine.erofs.
pem = CAPath.bundle
expected = "5961c0a3c65459931c023e0075c09733f09aea4ca439cb85bc4a08bb4f3f568b"
raise "guest bundle mismatch" unless Digest::SHA256.hexdigest(pem) == expected
roots = CAPath.roots(pem)
raise "missing roots" unless roots.size == 118
raise "changed roots" unless roots.values.join == pem.gsub("\n\n", "\n")
roots.each do |name, data|
  hash = OpenSSL::X509::Certificate.new(data).subject.hash
  raise name unless name.start_with?("%08x." % hash)
end
first = roots.keys.first
collision = CAPath.roots(roots.fetch(first) * 2)
raise "hash collision" unless collision.keys == [first, first.sub(/\.0$/, ".1")]
raise "archive mismatch" unless File.binread("build/capath.cpio") == CAPath.archive(pem)
begin
  CAPath.verify("guest/ssl_client")
  raise "accepted an unverified tarball"
rescue RuntimeError => e
  raise unless e.message.include?("SHA-256 mismatch")
end
puts "Verified all #{roots.size} Alpine roots, hash collisions and reproducible guest archive"
