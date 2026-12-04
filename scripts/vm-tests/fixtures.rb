#!/usr/bin/ruby
# Loopback peers with synthetic DNS data and a fixed proxy destination.

require_relative 'guard'
require_guest

require 'base64'
require 'json'
require 'openssl'
require 'fileutils'
require 'socket'
require 'stringio'
require 'uri'

HOST = 'vm-proxy.example'.freeze
ADDRESS = '203.0.113.31'.freeze
MARKER = 'alwaysconnect-guest-origin'.freeze
PRIMARY_DNS = '192.0.2.53'.freeze
BACKUP_DNS = '198.51.100.53'.freeze
DOH_PRIMARY = 'vm-dns-primary.example'.freeze
DOH_BACKUP = 'vm-dns-backup.example'.freeze

def answer(packet, records)
  return nil if packet.nil? || packet.bytesize < 17 || packet.bytesize > 4096 || packet.byteslice(4, 2).unpack1('n') != 1

  cursor = 12
  labels = []
  loop do
    count = packet.getbyte(cursor)
    return nil unless count && count <= 63 && cursor + count < packet.bytesize

    cursor += 1
    break if count.zero?

    labels << packet.byteslice(cursor, count)
    cursor += count
  end
  question = packet.byteslice(12, cursor + 4 - 12)
  return nil unless packet.bytesize >= cursor + 4

  address = records[labels.join('.').downcase]
  a_record = address && packet.byteslice(cursor, 4).unpack('nn') == [1, 1]
  flags = address ? 0x8180 : 0x8183
  header = packet.byteslice(0, 2) + [flags, 1, a_record ? 1 : 0, 0, 0].pack('n5')
  return header + question unless a_record

  resource = [0xc00c, 1, 1, 600, 4].pack('nnnNn') + address.split('.').map(&:to_i).pack('C4')
  header + question + resource
end

PROXY_RECORDS = { HOST => ADDRESS, 'example.com' => ADDRESS,
                  'vm-hysteria.example' => '127.0.0.1' }.freeze

def start_dns(server, records)
  Thread.new do
    loop do
      packet, sender = server.recvfrom(4096)
      response = answer(packet, records)
      server.send(response, 0, sender[3], sender[1]) if response
    end
  end
end

def certificate_context(directory)
  staged = File.expand_path('../../fixture-cert.pem', __dir__)
  key_path = File.expand_path('../../fixture-key.pem', __dir__)
  if File.file?(staged) && File.file?(key_path)
    FileUtils.cp(staged, File.join(directory, 'fixture-cert.pem'))
    context = OpenSSL::SSL::SSLContext.new
    context.key = OpenSSL::PKey::RSA.new(File.read(key_path))
    context.cert = OpenSSL::X509::Certificate.new(File.read(staged))
    return context
  end

  key = OpenSSL::PKey::RSA.new(2048)
  certificate = OpenSSL::X509::Certificate.new
  certificate.version = 2
  certificate.serial = 1
  certificate.subject = certificate.issuer = OpenSSL::X509::Name.parse("/CN=#{HOST}")
  certificate.public_key = key.public_key
  certificate.not_before = Time.now - 60
  certificate.not_after = Time.now + 3600
  extension = OpenSSL::X509::ExtensionFactory.new
  extension.subject_certificate = certificate
  extension.issuer_certificate = certificate
  certificate.add_extension(extension.create_extension('subjectAltName', "DNS:#{HOST},DNS:example.com,IP:127.0.0.1"))
  certificate.sign(key, OpenSSL::Digest.new('SHA256'))
  File.write(File.join(directory, 'fixture-cert.pem'), certificate.to_pem)
  context = OpenSSL::SSL::SSLContext.new
  context.key = key
  context.cert = certificate
  context
end

def http_response(peer)
  while request = peer.gets("\n", 4096)
    method, path, version = request.split(' ', 3)
    break unless %w[GET POST].include?(method) && path && version

    headers = {}
    40.times do
      line = peer.gets("\n", 4096)
      break if line.nil? || line == "\r\n"
      name, value = line.split(':', 2)
      headers[name.downcase] = value.strip if value
    end
    if path.start_with?('/dns-query')
      size = headers.fetch('content-length', '0').to_i
      break unless (0..4096).cover?(size)
      dns = method == 'POST' ? peer.read(size) : Base64.urlsafe_decode64(URI.decode_www_form(path.split('?', 2).last).to_h.fetch('dns'))
      data = answer(dns, PROXY_RECORDS)
      break unless data
      content_type = 'application/dns-message'
    else
      data = path == '/cdn-cgi/trace' ? "loc=ZZ\nip=#{ADDRESS}\n" : "#{MARKER}\n"
      content_type = 'text/plain'
    end
    peer.write("HTTP/1.1 200 OK\r\nContent-Type: #{content_type}\r\nContent-Length: #{data.bytesize}\r\n\r\n")
    peer.write(data)
  end
end

def read_exact(peer, count)
  data = peer.read(count)
  raise EOFError unless data && data.bytesize == count

  data
end

def destination(peer, address_type)
  host = case address_type
         when 1 then read_exact(peer, 4).unpack('C4').join('.')
         when 3 then read_exact(peer, read_exact(peer, 1).unpack1('C'))
         else raise ArgumentError, 'Unsupported fixture address type'
         end
  [host, read_exact(peer, 2).unpack1('n')]
end

def socks_reply(peer, port)
  peer.write([5, 0, 0, 1, 127, 0, 0, 1, port].pack('C8n'))
end

def relay_udp(peer)
  udp = UDPSocket.new
  udp.bind('127.0.0.1', 0)
  socks_reply(peer, udp.addr[1])
  worker = Thread.new do
    loop do
      packet, sender = udp.recvfrom(4096)
      next unless packet.start_with?("\0\0\0")

      request = StringIO.new(packet)
      request.pos = 3
      begin
        address, port = destination(request, read_exact(request, 1).unpack1('C'))
      rescue EOFError, ArgumentError
        next
      end
      offset = request.pos
      if [HOST, ADDRESS, 'example.com'].include?(address) && port == 8443
        payload = MARKER
      end
      udp.send(packet.byteslice(0, offset) + payload, 0, sender[3], sender[1]) if payload
      payload = nil
    end
  end
  peer.read
ensure
  worker&.kill
  worker&.join
  udp&.close
end

def relay_dns(peer, directory, hostname)
  socks_reply(peer, 0)
  label = hostname == PRIMARY_DNS ? 'primary' : 'backup'
  File.open(File.join(directory, 'dns-events'), 'a') { |log| log.puts(label) }
  length = read_exact(peer, 2).unpack1('n')
  return if length > 4096 || File.exist?(File.join(directory, "dns-#{label}-down"))

  data = answer(read_exact(peer, length), PROXY_RECORDS)
  peer.write([data.bytesize].pack('n') + data) if data
end

def socks_request(peer, tls_port, directory)
  return if File.exist?(File.join(directory, 'proxy-down'))

  version, count = read_exact(peer, 2).unpack('CC')
  return unless version == 5 && read_exact(peer, count).bytes.include?(0)

  peer.write([5, 0].pack('CC'))
  version, operation, _, address_type = read_exact(peer, 4).unpack('C4')
  return unless version == 5

  host, port = destination(peer, address_type)
  return relay_udp(peer) if operation == 3
  return relay_dns(peer, directory, host) if operation == 1 && port == 53 && [PRIMARY_DNS, BACKUP_DNS].include?(host)
  return unless operation == 1 && port == 443

  if [DOH_PRIMARY, DOH_BACKUP].include?(host)
    label = host == DOH_PRIMARY ? 'primary' : 'backup'
    File.open(File.join(directory, 'dns-events'), 'a') { |log| log.puts(label) }
    return if File.exist?(File.join(directory, "dns-#{label}-down"))
  elsif ![HOST, ADDRESS, 'example.com'].include?(host)
    return
  end

  TCPSocket.open('127.0.0.1', tls_port) do |origin|
    socks_reply(peer, 0)
    outgoing = Thread.new { IO.copy_stream(peer, origin) }
    begin
      IO.copy_stream(origin, peer)
    ensure
      outgoing.kill
      outgoing.join
    end
  end
end

def serve(listener, &handler)
  Thread.new do
    loop do
      client = listener.accept
      Thread.new(client) do |peer|
        begin
          handler.call(peer)
        rescue IOError, SystemCallError, OpenSSL::SSL::SSLError, ArgumentError, KeyError
          # Fault injection and truncated mock clients close the stream.
        ensure
          peer.close
        end
      end
    end
  end
end

if ARGV.first == 'system-dns'
  require 'fiddle/import'
  require 'ipaddr'

  module Launchd
    extend Fiddle::Importer
    dlload '/usr/lib/libSystem.B.dylib'
    extern 'int launch_activate_socket(const char *, void *, void *)'
    extern 'void free(void *)'
  end

  # launchd owns the privileged listener. This process runs as the guest
  # test user and receives only the one socket allocated to this job.
  descriptors = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
  count = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
  code = Launchd.launch_activate_socket('TestDNS', descriptors, count)
  abort "Cannot activate test DNS: #{code}" unless code.zero?
  sockets = Fiddle::Pointer.new(descriptors[0, Fiddle::SIZEOF_VOIDP].unpack1('J'))
  abort 'Expected one test DNS socket' unless count[0, Fiddle::SIZEOF_SIZE_T].unpack1('J') == 1
  server = UDPSocket.for_fd(sockets[0, Fiddle::SIZEOF_INT].unpack1('i!'))
  Launchd.free(sockets)
  baseline = JSON.parse(ARGV.fetch(1))
  allowed = %w[www.apple.com example.org]
  abort 'Expected IPv4 HTTPS baselines' unless baseline.keys.all? { |host| allowed.include?(host) } &&
                                                baseline.values.all? { |address| IPAddr.new(address).ipv4? }
  start_dns(server, baseline.merge('example.com' => '203.0.113.32',
                                   'vm-hysteria.example' => '127.0.0.1')).join
  exit
end

directory = ARGV.fetch(0)
dns = UDPSocket.new
dns.bind('127.0.0.1', 0)
http = TCPServer.new('127.0.0.1', 0)
tls = TCPServer.new('127.0.0.1', 0)
proxy = TCPServer.new('127.0.0.1', 0)
context = certificate_context(directory)
workers = [start_dns(dns, PROXY_RECORDS), serve(http) { |peer| http_response(peer) },
           serve(tls) do |peer|
             secure = OpenSSL::SSL::SSLSocket.new(peer, context)
             secure.accept
             http_response(secure)
           end,
           serve(proxy) { |peer| socks_request(peer, tls.addr[1], directory) }]
File.write(File.join(directory, 'fixture.json'), JSON.generate(dns: dns.addr[1], proxy: proxy.addr[1],
                                                               http: http.addr[1], tls: tls.addr[1]))
workers.each(&:join)
