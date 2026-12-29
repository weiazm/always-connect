#!/usr/bin/ruby
# Guest peers with synthetic DNS, proxy, and HTTPS responses.

require 'base64'
require 'json'
require 'openssl'
require 'fileutils'
require 'ipaddr'
require 'socket'
require 'stringio'
require 'timeout'
require 'uri'
require_relative 'tcp'

HOST = 'vm-proxy.example'.freeze
EGRESS_OTHER_HOST = 'vm-egress-other.example'.freeze
ADDRESS = '203.0.113.31'.freeze
MARKER = 'alwaysconnect-guest-origin'.freeze
DIRECT_MARKER = 'alwaysconnect-guest-direct-origin'.freeze
DIRECT_EGRESS_DIR = '/Volumes/My Shared Files/output/EGR-04'.freeze
EGRESS_PAUSE_DIR = '/Volumes/My Shared Files/output/EGR-06'.freeze
EGRESS_UDP_DIR = '/Volumes/My Shared Files/output/EGR-08'.freeze
# Cases that count every connection to the site's real address, one line each.
DIRECT_COUNTERS = %w[EGR-22 PRX-22 PRX-23 PRX-24 PRX-25 CFG-13].map do |id|
  "/Volumes/My Shared Files/output/#{id}/direct-connections"
end.freeze
TRACE_CONTROL = 'smoke-trace-country'.freeze
TRACE_DELAY = 'smoke-trace-delay'.freeze
TRACE_SILENT = 'silent'.freeze
PRIMARY_DNS = '192.0.2.53'.freeze
BACKUP_DNS = '198.51.100.53'.freeze
DOH_PRIMARY = 'vm-dns-primary.example'.freeze
DOH_BACKUP = 'vm-dns-backup.example'.freeze
STAGED_CERTIFICATE = File.expand_path('../../fixture-cert.pem', __dir__).freeze
STAGED_KEY = File.expand_path('../../fixture-key.pem', __dir__).freeze

# The only real internet sites the public-net guest cases may reach (DESIGN §109).
# Maintainer rule (2026-12-12): use fixed, generic addresses meant for testing,
# never a service used for daily work (no AI service APIs, no company or work
# systems). example.com and example.org are reserved by IANA for documentation;
# one.one.one.one is Cloudflare's public resolver site and serves /cdn-cgi/trace.
# Add an endpoint only with the maintainer's agreement.
PUBLIC_TEST_ENDPOINTS = {
  proxied: 'example.com',
  direct: 'example.org',
  trace: 'one.one.one.one'
}.freeze
# The case writes {host => IPv4} here, resolved before any proxy rule exists.
PUBLIC_FORWARD = 'public-forward.json'.freeze
# With a custom proxy DNS the relay connects to the answered address, not the
# name (DESIGN §八十三). A case using one writes {host => [IPv4, ...]} here: the
# A records the same DNS server returned before any proxy rule existed.
PUBLIC_FORWARD_ADDRESSES = 'public-forward-addresses.json'.freeze
PUBLIC_FORWARD_EVENTS = 'public-forward.jsonl'.freeze
# A public forward must leave the guest: never loopback, private, link-local,
# shared, benchmark (includes the proxy's synthetic range), documentation or
# multicast addresses.
NON_PUBLIC_IPV4 = %w[
  0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
  192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3
].map { |network| IPAddr.new(network) }.freeze

def dns_question(packet)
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
  return nil unless packet.bytesize >= cursor + 4

  type, klass = packet.byteslice(cursor, 4).unpack('nn')
  [labels.join('.').downcase, type, klass, packet.byteslice(12, cursor + 4 - 12)]
end

def dns_name(name)
  name.split('.').map { |label| [label.bytesize].pack('C') + label }.join.b + "\0"
end

PROXY_RECORDS = { HOST => ADDRESS, EGRESS_OTHER_HOST => ADDRESS, 'example.com' => ADDRESS,
                  'vm-hysteria.example' => '127.0.0.1' }.freeze

LARGE_TXT = %w[a b c].map { |letter| [220].pack('C') + letter * 220 }.join.b.freeze
HTTPS_ALPN = [1, 0, 1, 3, 2].pack('nCnnC') + 'h2'
CASE_RECORDS = {
  'vm-local.example' => '203.0.113.32',
  'vm-records.example' => {
    1 => IPAddr.new('203.0.113.33').hton,
    12 => dns_name('vm-local.example'),
    15 => [10].pack('n') + dns_name('mail.example'),
    16 => "\x07vm-test".b,
    33 => [0, 1, 443].pack('n3') + dns_name('vm-local.example'),
    65 => HTTPS_ALPN
  },
  'vm-hinted.example' => {
    1 => IPAddr.new(ADDRESS).hton,
    28 => IPAddr.new('2001:db8::31').hton,
    65 => HTTPS_ALPN + [4, 4].pack('n2') + IPAddr.new(ADDRESS).hton +
          [6, 16].pack('n2') + IPAddr.new('2001:db8::31').hton
  },
  'vm-large.example' => { 16 => LARGE_TXT },
  'xn--bcher-kva.example' => '203.0.113.34',
  'vm-slow.example' => '203.0.113.35'
}.freeze

# Optional per-peer controls in dns-<peer>.json. Publish each update by
# renaming a completed file. A canonical query name overrides peer defaults.
# Example: {"mode":"normal","names":{"vm-slow.example":{"mode":"delay","seconds":10}}}
# dns-queries.jsonl records queries before delay or drop so tests can correlate
# a client result with the exact name, peer and transport that were exercised.
class FixtureDNS
  def initialize(records, directory: nil, label: 'local')
    @records = records
    @directory = directory
    @label = label
  end

  def response(packet, transport)
    parsed = dns_question(packet)
    return [nil, 0] unless parsed

    name, type, klass, question = parsed
    control = controls(name)
    mode = control.fetch('mode', 'normal')
    delay = mode == 'delay' ? Float(control.fetch('seconds')).clamp(0, 15) : 0
    data = build_reply(packet, name, type, klass, question, mode, transport)
    if @directory
      event = { peer: @label, transport: transport, name: name, type: type, mode: mode,
                delay_ms: (delay * 1000).round, reply_bytes: data&.bytesize || 0,
                truncated: mode == 'truncate' && transport == 'udp' }
      File.open(File.join(@directory, 'dns-queries.jsonl'), 'a') { |log| log.write(JSON.generate(event) + "\n") }
    end
    [data, delay]
  end

  private

  def controls(name)
    return {} unless @directory

    path = File.join(@directory, "dns-#{@label}.json")
    return {} unless File.file?(path)

    control = JSON.parse(File.read(path))
    control.merge(control.fetch('names', {}).fetch(name, {}))
  end

  def build_reply(packet, name, type, klass, question, mode, transport)
    case mode
    when 'down' then return nil
    when 'bad-packet' then return "\xA5\xC3\x7E".b
    when 'short-header' then return packet.byteslice(0, 2) + [0x8180, 1].pack('n2')
    when 'cyclic-name'
      # One answer whose owner points to itself. The packet stays on the
      # disposable guest's fixture link.
      owner = 0xc000 | (12 + question.bytesize)
      return packet.byteslice(0, 2) + [0x8180, 1, 1, 0, 0].pack('n5') + question +
             [owner, 1, 1, 600, 4].pack('nnnNn') + IPAddr.new('203.0.113.39').hton
    when 'normal', 'delay', 'wrong-id', 'truncate' then nil
    else raise ArgumentError, "Unknown DNS fixture mode: #{mode}"
    end

    data = @records[name]
    if !data && @directory
      data = CASE_RECORDS[name]
      data ||= '203.0.113.36' if name.match?(/\Avm-(?:fast|burst)-\d+\.example\z/)
    end
    flags = data ? 0x8180 : 0x8183
    if mode == 'truncate' && transport == 'udp'
      flags |= 0x0200
      data = nil
    end
    rdata = if klass == 1
              case data
              when String then IPAddr.new(data).hton if type == 1
              when Hash then data[type]
              end
            end
    id = packet.unpack1('n')
    id ^= 1 if mode == 'wrong-id'
    header = [id, flags, 1, rdata ? 1 : 0, 0, 0].pack('n6')
    return header + question unless rdata

    header + question + [0xc00c, type, 1, 600, rdata.bytesize].pack('nnnNn') + rdata
  end
end

def start_dns(server, resolver)
  Thread.new do
    loop do
      packet, sender = server.recvfrom(4096)
      response, delay = resolver.response(packet, 'udp')
      next unless response

      if delay.positive?
        Thread.new(response, delay, sender) do |data, seconds, peer|
          sleep seconds
          server.send(data, 0, peer[3], peer[1])
        rescue IOError, SystemCallError
          # The sender or fixture can be gone by the time the delay expires.
        end
      else
        server.send(response, 0, sender[3], sender[1])
      end
    end
  end
end

def framed_dns(peer, resolver, transport, down: false, persistent: false)
  loop do
    length = read_exact(peer, 2).unpack1('n')
    break if length > 4096 || down

    data, delay = resolver.response(read_exact(peer, length), transport)
    break unless data

    sleep delay if delay.positive?
    peer.write([data.bytesize].pack('n') + data)
    break unless persistent
  end
end

def staged_certificate_context
  context = OpenSSL::SSL::SSLContext.new
  context.key = OpenSSL::PKey::RSA.new(File.read(STAGED_KEY))
  context.cert = OpenSSL::X509::Certificate.new(File.read(STAGED_CERTIFICATE))
  context
end

def certificate_context(directory)
  if File.file?(STAGED_CERTIFICATE) && File.file?(STAGED_KEY)
    context = staged_certificate_context
    FileUtils.cp(STAGED_CERTIFICATE, File.join(directory, 'fixture-cert.pem'))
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
  hosts = [HOST, EGRESS_OTHER_HOST, 'example.com', DOH_PRIMARY, DOH_BACKUP].map { |host| "DNS:#{host}" }
  certificate.add_extension(extension.create_extension('subjectAltName', (hosts + ['IP:127.0.0.1']).join(',')))
  certificate.sign(key, OpenSSL::Digest.new('SHA256'))
  File.write(File.join(directory, 'fixture-cert.pem'), certificate.to_pem)
  context = OpenSSL::SSL::SSLContext.new
  context.key = key
  context.cert = certificate
  context
end

def http_response(peer, directory, marker: MARKER)
  while request = peer.gets("\n", 4096)
    method, path, version = request.split(' ', 3)
    break unless %w[GET HEAD POST].include?(method) && path && version

    headers = {}
    40.times do
      line = peer.gets("\n", 4096)
      break if line.nil? || line == "\r\n"
      name, value = line.split(':', 2)
      headers[name.downcase] = value.strip if value
    end
    if directory && path == '/speed' && File.file?(File.join(directory, 'serve-speed'))
      size = 50 * 1024 * 1024
      peer.write("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: #{size}\r\n\r\n")
      if method == 'GET'
        chunk = 's' * (64 * 1024)
        (size / chunk.bytesize).times { peer.write(chunk) }
      end
      next
    elsif directory && path.start_with?('/dns-query')
      size = headers.fetch('content-length', '0').to_i
      break unless (0..4096).cover?(size)
      dns = method == 'POST' ? peer.read(size) : Base64.urlsafe_decode64(URI.decode_www_form(path.split('?', 2).last).to_h.fetch('dns'))
      # Check on each request, even when the TLS connection is reused.
      host = headers.fetch('host', '').split(':', 2).first.to_s.downcase
      label = { DOH_PRIMARY => 'primary', DOH_BACKUP => 'backup' }.fetch(host, 'local')
      break if label != 'local' && File.exist?(File.join(directory, "dns-#{label}-down"))

      data, delay = FixtureDNS.new(PROXY_RECORDS, directory: directory, label: label).response(dns, 'doh')
      break unless data

      sleep delay if delay.positive?
      content_type = 'application/dns-message'
    else
      data = directory && path == '/cdn-cgi/trace' ? "loc=CA\nip=#{ADDRESS}\n" : "#{marker}\n"
      content_type = 'text/plain'
    end
    peer.write("HTTP/1.1 200 OK\r\nContent-Type: #{content_type}\r\nContent-Length: #{data.bytesize}\r\n\r\n")
    peer.write(data) unless method == 'HEAD'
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
         # sing-box asks for a UDP association with the unspecified IPv6 address.
         when 4 then IPAddr.new_ntoh(read_exact(peer, 16)).to_s
         else raise ArgumentError, 'Unsupported fixture address type'
         end
  [host, read_exact(peer, 2).unpack1('n')]
end

def socks_reply(peer, port)
  peer.write([5, 0, 0, 1, 127, 0, 0, 1, port].pack('C8n'))
end

def fixture_udp_exchange(payload, port, host: '127.0.0.1')
  UDPSocket.open do |origin|
    origin.connect(host, port)
    origin.send(payload, 0)
    origin.recv(4096) if IO.select([origin], nil, nil, 3)
  end
rescue SystemCallError
  nil
end

def relay_udp(peer, directory, egress_udp_origin: nil)
  port_file = File.join(directory, 'hysteria-udp-origin-port')
  origin_port = Integer(File.read(port_file), 10) if File.file?(port_file)
  echo_fixture = File.file?(File.join(directory, 'socks-udp-echo'))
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
      payload = if address == 'vm-hysteria.example' && port == origin_port
                  File.write(File.join(directory, 'hysteria-udp-forward-attempt'), '')
                  fixture_udp_exchange(packet.byteslice(offset..-1), port)
                elsif egress_udp_origin && [HOST, ADDRESS].include?(address) && port == 443
                  fixture_udp_exchange(packet.byteslice(offset..-1), egress_udp_origin.ip_port,
                                       host: egress_udp_origin.ip_address)
                elsif [HOST, ADDRESS, 'example.com'].include?(address) && port == 8443
                  if echo_fixture && address == HOST
                    record_proxy_request(directory, 'socks5-udp', address, port)
                    packet.byteslice(offset..-1)
                  else
                    MARKER
                  end
                end
      udp.send(packet.byteslice(0, offset) + payload, 0, sender[3], sender[1]) if payload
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
  resolver = FixtureDNS.new(PROXY_RECORDS, directory: directory, label: label)
  framed_dns(peer, resolver, 'socks-tcp', down: File.exist?(File.join(directory, "dns-#{label}-down")))
end

def proxy_auth_outcome(directory, transport, credentials, auth)
  outcome = case credentials
            when [auth.fetch('username'), auth.fetch('valid_password')] then 'accepted'
            when [auth.fetch('username'), auth.fetch('wrong_password')] then 'wrong-password'
            else 'other'
            end
  File.open(File.join(directory, 'proxy-auth-events.jsonl'), 'a') do |events|
    events.write(JSON.generate(transport: transport, outcome: outcome) + "\n")
  end
  outcome == 'accepted'
end

def socks_proxy_auth(peer, methods, directory, auth)
  unless methods.include?(2)
    peer.write([5, 255].pack('CC'))
    return false
  end

  peer.write([5, 2].pack('CC'))
  version, length = read_exact(peer, 2).unpack('CC')
  return false unless version == 1

  username = read_exact(peer, length)
  password = read_exact(peer, read_exact(peer, 1).unpack1('C'))
  accepted = proxy_auth_outcome(directory, 'socks5', [username, password], auth)
  peer.write([1, accepted ? 0 : 1].pack('CC'))
  accepted
end

def socks_request(peer, tls_port, directory, auth: nil, egress_udp_origin: nil)
  return record_proxy_refusal(directory) if File.exist?(File.join(directory, 'proxy-down'))

  version, count = read_exact(peer, 2).unpack('CC')
  return unless version == 5

  methods = read_exact(peer, count).bytes
  if auth
    return unless socks_proxy_auth(peer, methods, directory, auth)
  else
    return unless methods.include?(0)

    peer.write([5, 0].pack('CC'))
  end
  version, operation, _, address_type = read_exact(peer, 4).unpack('C4')
  return unless version == 5

  host, port = destination(peer, address_type)
  return relay_udp(peer, directory, egress_udp_origin: egress_udp_origin) if operation == 3
  return relay_dns(peer, directory, host) if operation == 1 && port == 53 && [PRIMARY_DNS, BACKUP_DNS].include?(host)
  return unless operation == 1 && port == 443

  record_proxy_request(directory, 'socks5', host, port)
  public_address = public_forward_address(directory, host)
  return relay_public(peer, directory, host, public_address) if public_address

  answered_name = public_forward_name(directory, host)
  return relay_public(peer, directory, answered_name, host) if answered_name

  if [DOH_PRIMARY, DOH_BACKUP].include?(host)
    label = host == DOH_PRIMARY ? 'primary' : 'backup'
    File.open(File.join(directory, 'dns-events'), 'a') { |log| log.puts(label) }
    return if File.exist?(File.join(directory, "dns-#{label}-down"))
  elsif ![HOST, EGRESS_OTHER_HOST, ADDRESS, 'example.com'].include?(host)
    return
  end

  relay_origin(peer, tls_port) { socks_reply(peer, 0) }
end

def record_proxy_request(directory, transport, host, port, silent_since: nil)
  record = { transport: transport, host: host, port: port, at: Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  record[:silent_since] = silent_since if silent_since
  File.open(File.join(directory, 'proxy-requests.jsonl'), 'a') do |events|
    events.write(JSON.generate(record) + "\n")
  end
end

# A stopped proxy hangs up without a word. Its log still shows that it was asked.
def record_proxy_refusal(directory)
  File.open(File.join(directory, 'proxy-refusals.jsonl'), 'a') do |events|
    events.write(JSON.generate(at: Process.clock_gettime(Process::CLOCK_MONOTONIC)) + "\n")
  end
end

def basic_proxy_credentials(header)
  match = /\ABasic ([A-Za-z0-9+\/=]+)\z/i.match(header.to_s)
  match ? Base64.strict_decode64(match[1]).split(':', 2) : []
rescue ArgumentError
  []
end

def http_connect(peer, tls_port, directory, auth: nil)
  request = peer.gets("\n", 4096)
  target = request && /\ACONNECT ([0-9A-Za-z.-]+):([0-9]+) HTTP\/1\.[01]\r\n\z/.match(request)
  return unless target

  host = target[1]
  port = target[2].to_i
  return unless port == 443 && [HOST, EGRESS_OTHER_HOST, ADDRESS, 'example.com'].include?(host)

  authorization = nil
  40.times do
    header = peer.gets("\n", 4096)
    return unless header && header.end_with?("\r\n")
    if header == "\r\n"
      if auth && !proxy_auth_outcome(directory, 'http', basic_proxy_credentials(authorization), auth)
        peer.write("HTTP/1.1 407 Proxy Authentication Required\r\n" \
                   "Proxy-Authenticate: Basic realm=\"VM fixture\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return
      end
      if File.file?(File.join(directory, 'http-proxy-silent'))
        record_proxy_request(directory, 'http', host, port, silent_since: Process.clock_gettime(Process::CLOCK_MONOTONIC))
        # Remain connected past the case's client timeout without sending a byte.
        sleep 18
        return
      end
      record_proxy_request(directory, 'http', host, port)
      relay_origin(peer, tls_port) { peer.write("HTTP/1.1 200 Connection established\r\n\r\n") }
      return
    end
    if auth
      name, value = header.split(':', 2)
      authorization = value.strip if value && name.casecmp('Proxy-Authorization').zero?
    end
  end
end

def public_ipv4?(address)
  ip = IPAddr.new(address.to_s)
  ip.ipv4? && NON_PUBLIC_IPV4.none? { |network| network.include?(ip) }
rescue IPAddr::InvalidAddressError
  false
end

# Forward only listed public names, and only when the case opted in. The
# fixture never resolves the name itself: with the rule active, the system
# resolver would answer with the proxy's synthetic address and loop back here.
def public_forward_address(directory, host)
  return nil unless PUBLIC_TEST_ENDPOINTS.value?(host)

  path = File.join(directory, PUBLIC_FORWARD)
  return nil unless File.file?(path)

  targets = JSON.parse(File.read(path))
  address = targets[host] if targets.is_a?(Hash)
  public_ipv4?(address) ? address : nil
end

# A CONNECT by address is forwarded only to a public address the case listed
# for a public test name. Returns that name so the evidence stays by name.
def public_forward_name(directory, address)
  return nil unless public_ipv4?(address)

  path = File.join(directory, PUBLIC_FORWARD_ADDRESSES)
  return nil unless File.file?(path)

  targets = JSON.parse(File.read(path))
  return nil unless targets.is_a?(Hash)

  targets.find do |name, addresses|
    PUBLIC_TEST_ENDPOINTS.value?(name) && addresses.is_a?(Array) && addresses.include?(address)
  end&.first
end

def record_public_forward(directory, host, event)
  # Names only. The forwarded address stays out of the evidence.
  File.open(File.join(directory, PUBLIC_FORWARD_EVENTS), 'a') do |events|
    events.write(JSON.generate(host: host, event: event) + "\n")
  end
end

def relay_public(peer, directory, host, address)
  origin = begin
    guest_tcp(address, 443, 6)
  rescue SystemCallError, SocketError
    record_public_forward(directory, host, 'unreachable')
    # SOCKS5 reply 4: host unreachable.
    peer.write([5, 4, 0, 1, 0, 0, 0, 0, 0].pack('C8n'))
    return
  end
  begin
    record_public_forward(directory, host, 'connected')
    socks_reply(peer, 0)
    outgoing = Thread.new { IO.copy_stream(peer, origin) }
    begin
      IO.copy_stream(origin, peer)
    ensure
      outgoing.kill
      outgoing.join
    end
  ensure
    origin.close
  end
end

def relay_origin(peer, tls_port)
  TCPSocket.open('127.0.0.1', tls_port) do |origin|
    yield
    outgoing = Thread.new { IO.copy_stream(peer, origin) }
    begin
      IO.copy_stream(origin, peer)
    ensure
      outgoing.kill
      outgoing.join
    end
  end
end

def serve(listener, on_accept: nil, &handler)
  Thread.new do
    loop do
      client = listener.accept
      on_accept&.call
      Thread.new(client) do |peer|
        begin
          handler.call(peer)
        rescue IOError, SystemCallError, OpenSSL::SSL::SSLError, ArgumentError, KeyError, JSON::ParserError
          # Fault injection and truncated mock clients close the stream.
        ensure
          peer.close
        end
      end
    end
  end
end

def serve_https(listener, context, directory: nil, marker: MARKER, connections: nil)
  serve(listener) do |peer|
    File.open(connections, 'a') { |file| file.puts('accept') } if connections
    secure = OpenSSL::SSL::SSLSocket.new(peer, context)
    secure.accept
    http_response(secure, directory, marker: marker)
  end
end

def record_origin_event(directory, kind:, **details)
  event = { host: HOST, kind: kind }.merge(details)
  File.open(File.join(directory, 'origin-events.jsonl'), 'a') { |file| file.write(JSON.generate(event) + "\n") }
end

def counted_trace_country(directory, default_country)
  country = File.read(File.join(directory, TRACE_CONTROL)).strip
  return nil if country == TRACE_SILENT

  raise ArgumentError, 'Expected a two-letter synthetic country' unless country.match?(/\A[A-Z]{2}\z/)

  country
rescue Errno::ENOENT
  raise unless default_country

  default_country
end

def counted_origin_reply(tls, directory, marker:, default_country: nil)
  method, path, = tls.gets("\n", 4096).to_s.split(' ', 3)
  return unless method == 'GET' && ['/', '/cdn-cgi/trace'].include?(path)

  hostname = nil
  complete = 40.times.any? do
    line = tls.gets("\n", 4096)
    hostname = line[/\AHost: ([^:\r\n]+)(?::443)?\r\n\z/i, 1] || hostname if line
    line == "\r\n"
  end
  hosts = [HOST, EGRESS_OTHER_HOST]
  hosts << 'example.com' if File.file?(File.join(directory, 'quality-egress-control'))
  return unless complete && hosts.include?(hostname)

  trace = path == '/cdn-cgi/trace'
  event = { host: hostname, kind: trace ? 'trace' : 'business' }
  if trace
    event[:loc] = counted_trace_country(directory, default_country)
    delay_file = File.join(directory, TRACE_DELAY)
    event[:delay_seconds] = 5 if File.file?(delay_file) && File.read(delay_file).strip == "5"
    event[:received_at] = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
  record_origin_event(directory, **event)
  sleep event[:delay_seconds] if event[:delay_seconds]
  if trace && event[:loc].nil?
    # Hold the trace open past the four-second case deadline without sending any response.
    sleep 6
    return
  end

  body = trace ? "loc=#{event.fetch(:loc)}\nip=#{ADDRESS}\n" : "#{marker}\n"
  tls.write("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
end

def serve_direct_egress_origin(listener, context, directory)
  # Count in accept order before the TLS workers start so even an incomplete
  # business connection cannot go unnoticed between phases.
  accepted = -> { record_origin_event(directory, kind: 'accept') }
  serve(listener, on_accept: accepted) do |peer|
    secure = OpenSSL::SSL::SSLSocket.new(peer, context)
    Timeout.timeout(8) do
      secure.accept
      counted_origin_reply(secure, directory, marker: DIRECT_MARKER)
    end
  rescue Timeout::Error
    # A stalled connection has already been counted.
  ensure
    secure&.close
  end
end

def activate_fixture_socket(klass, name)
  descriptors = Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
  count = Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE)
  code = Launchd.launch_activate_socket(name, descriptors, count)
  abort "Cannot activate #{name}: #{code}" unless code.zero?

  sockets = Fiddle::Pointer.new(descriptors[0, Fiddle::SIZEOF_VOIDP].unpack1('J'))
  abort "Expected one #{name} socket" unless count[0, Fiddle::SIZEOF_SIZE_T].unpack1('J') == 1

  klass.for_fd(sockets[0, Fiddle::SIZEOF_INT].unpack1('i!'))
ensure
  Launchd.free(sockets) if sockets
end

def run_system_dns
  # launchd owns the privileged listener. This process runs as the guest
  # test user. The optional control directory enables case records and takes
  # a second launchd socket (TestDNSTCP, stream, on the same address and port).
  server = activate_fixture_socket(UDPSocket, 'TestDNS')
  directory = ARGV[2]
  baseline = JSON.parse(ARGV.fetch(1))
  allowed = %w[www.apple.com example.org vm-cstp.example vm-cstp-b.example]
  abort 'Expected IPv4 HTTPS baselines' unless baseline.keys.all? { |host| allowed.include?(host) } &&
                                                baseline.values.all? { |address| IPAddr.new(address).ipv4? }
  records = baseline.merge(HOST => ADDRESS, EGRESS_OTHER_HOST => ADDRESS, 'example.com' => '203.0.113.32', 'vm-hysteria.example' => '127.0.0.1')
  resolver = FixtureDNS.new(records, directory: directory, label: 'system')
  if directory
    tcp = activate_fixture_socket(TCPServer, 'TestDNSTCP')
    serve(tcp) { |peer| framed_dns(peer, resolver, 'tcp', persistent: true) }
  end
  start_dns(server, resolver).join
end

def serve_egress_udp(socket, directory)
  loop do
    payload, sender = socket.recvfrom(4096)
    record_origin_event(directory, kind: 'udp')
    socket.send(payload, 0, sender[3], sender[1])
  end
end

def run_direct_origin
  listener = activate_fixture_socket(TCPServer, 'VMDirectOrigin')
  endpoint = listener.local_address
  abort "Expected VMDirectOrigin on #{ADDRESS}:443" unless endpoint.ip_address == ADDRESS && endpoint.ip_port == 443

  if [DIRECT_EGRESS_DIR, EGRESS_PAUSE_DIR].include?(ARGV[1])
    serve_direct_egress_origin(listener, staged_certificate_context, ARGV[1]).join
    return
  end

  if ARGV[1] == EGRESS_UDP_DIR
    udp = activate_fixture_socket(UDPSocket, 'VMDirectUDP')
    endpoint = udp.local_address
    abort "Expected VMDirectUDP on #{ADDRESS}:443" unless endpoint.ip_address == ADDRESS && endpoint.ip_port == 443

    serve_https(listener, staged_certificate_context, marker: DIRECT_MARKER)
    return serve_egress_udp(udp, EGRESS_UDP_DIR)
  end

  connections = ARGV[1]
  if connections
    abort 'Expected a dedicated direct-origin counter' unless DIRECT_COUNTERS.include?(connections)
    File.write(connections, '')
  end
  serve_https(listener, staged_certificate_context, marker: DIRECT_MARKER, connections: connections).join
end

def raise_fixture_nofile_limit(desired = 4096)
  soft, hard = Process.getrlimit(Process::RLIMIT_NOFILE)
  cap = hard == Process::RLIM_INFINITY ? desired : [desired, hard].min
  Process.setrlimit(Process::RLIMIT_NOFILE, cap, hard) if soft < cap
  Process.getrlimit(Process::RLIMIT_NOFILE)
rescue SystemCallError
  Process.getrlimit(Process::RLIMIT_NOFILE) rescue nil
end

def run_proxy_fixtures(directory)
  nofile_limit = raise_fixture_nofile_limit(4096)
  auth_path = File.join(directory, 'proxy-auth.json')
  auth = JSON.parse(File.read(auth_path)) if File.file?(auth_path)
  dns_tcp = TCPServer.new('127.0.0.1', 0)
  dns = UDPSocket.new
  dns.bind('127.0.0.1', dns_tcp.addr[1])
  http = TCPServer.new('127.0.0.1', 0)
  tls = TCPServer.new('127.0.0.1', 0)
  proxy = TCPServer.new('127.0.0.1', Integer(ENV.fetch('ALWAYSCONNECT_VM_SOCKS_PORT', '0'), 10))
  http_proxy = TCPServer.new('127.0.0.1', 0)
  context = certificate_context(directory)
  resolver = FixtureDNS.new(PROXY_RECORDS, directory: directory)
  connections = File.join(directory, 'origin-connections')
  connections = nil unless File.file?(connections)
  workers = [start_dns(dns, resolver), serve(dns_tcp) { |peer| framed_dns(peer, resolver, 'tcp', persistent: true) },
             serve(http) { |peer| http_response(peer, directory) },
             serve_https(tls, context, directory: directory, connections: connections),
             serve(proxy) { |peer| socks_request(peer, tls.addr[1], directory, auth: auth) },
             serve(http_proxy) { |peer| http_connect(peer, tls.addr[1], directory, auth: auth) }]
  ports = { dns: dns.addr[1], proxy: proxy.addr[1], http: http.addr[1], tls: tls.addr[1],
            http_proxy: http_proxy.addr[1], pid: Process.pid, nofile_limit: nofile_limit }
  second_directory = File.join(directory, 'second-socks')
  if File.directory?(second_directory)
    second = TCPServer.new('127.0.0.1', 0)
    workers << serve(second) { |peer| socks_request(peer, tls.addr[1], second_directory) }
    ports[:second_proxy] = second.addr[1]
  end
  ready = File.join(directory, 'fixture.json')
  File.write(ready + '.partial', JSON.generate(ports))
  File.rename(ready + '.partial', ready)
  workers.each(&:join)
end

if $PROGRAM_NAME == __FILE__
  require_relative 'guard'
  require_guest

  if %w[system-dns direct-origin].include?(ARGV.first)
    require 'fiddle/import'

    module Launchd
      extend Fiddle::Importer
      dlload '/usr/lib/libSystem.B.dylib'
      extern 'int launch_activate_socket(const char *, void *, void *)'
      extern 'void free(void *)'
    end

    ARGV.first == 'system-dns' ? run_system_dns : run_direct_origin
  else
    run_proxy_fixtures(ARGV.fetch(0))
  end
end
