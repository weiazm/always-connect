require 'ipaddr'
require 'openssl'
require 'securerandom'
require 'socket'
require 'timeout'

PROXY_NAME = 'VM SOCKS5'.freeze
HYSTERIA_TEST_ROUTE = '0DD514B3-29AD-4E93-8311-C9AC50CAB3E7'.freeze
HYSTERIA_TARGET = 'vm-hysteria.example'.freeze
PROXY_HOST = 'vm-proxy.example'.freeze
PROXY_RULE = "full:#{PROXY_HOST}".freeze
PROXY_ORIGIN = 'alwaysconnect-guest-origin'.freeze
SYNTHETIC = IPAddr.new('198.19.128.0/17')

def proxy_config(key, value)
  cli('config', 'set', key, JSON.generate(name: PROXY_NAME, value: value))
end

def proxy_running?
  cli_json('status').dig('split', 'proxy_running') == true
end

def system_ipv4(host)
  command('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', host)
    .scan(/^ip_address: (\S+)/).flatten.map { |address| IPAddr.new(address) }
end

def address_after_rule_change(host, synthetic:)
  # DESIGN §93.1 coalesces closely spaced writes for up to one second,
  # then sends the system refresh. Allow a second for macOS to reply.
  Timeout.timeout(2) do
    wait_until(2, 'System DNS kept the previous route') do
      system_ipv4(host).find { |ip| SYNTHETIC.include?(ip) == synthetic }
    end
  end
rescue Timeout::Error
  raise 'System DNS did not adopt the route change within two seconds'
end

def proxy_curl(scratch, *args, host: PROXY_HOST, port: 443)
  Open3.capture3('/usr/bin/curl', '--disable', '--silent', '--fail', '--max-time', '7',
                 '--noproxy', '*', '--cacert', File.join(scratch, 'fixture-cert.pem'),
                 *args, "https://#{host}:#{port}/")
end

def proxy_checkup
  cli_json('checkup').dig('result', 'items').to_h { |item| [item.fetch('id'), item] }
end

def with_proxy_fixture(scratch, sites: [PROXY_RULE], hysteria_port: nil, kind: 'socks5')
  log = File.join(scratch, 'fixture.log')
  child = Process.spawn(RUBY, File.join(__dir__, 'fixtures.rb'), scratch, out: log, err: log)
  settings = File.join(scratch, 'proxy-fixture-snapshot.json')
  begin
    ready = File.join(scratch, 'fixture.json')
    wait_until(8, 'The SOCKS5 and DNS peers did not start') do
      failure = Process.waitpid(child, Process::WNOHANG)
      if failure
        child = nil
        raise "Fixture exited during startup. #{safe_error(File.read(log))}"
      end
      File.size?(ready)
    end
    ports = JSON.parse(File.read(ready))
    cli('config', 'export', settings, '--snapshot')
    snapshot = JSON.parse(File.read(settings))
    port = ports.fetch(kind == 'http' ? 'http_proxy' : 'proxy')
    route = { id: SecureRandom.uuid, name: PROXY_NAME, kind: kind, host: '127.0.0.1',
              port: port, sites: sites, enabled: true }
    if hysteria_port
      cert = OpenSSL::X509::Certificate.new(File.read(File.join(scratch, 'fixture-cert.pem')))
      route.merge!(kind: 'hysteria2', port: hysteria_port, sni: PROXY_HOST,
                   id: HYSTERIA_TEST_ROUTE, passwordStamp: 'vm-fixture',
                   pinSHA256: Digest::SHA256.hexdigest(cert.to_der))
    end
    snapshot.fetch('settings')['proxyRoutes'] = [route]
    snapshot.fetch('settings')['proxiesPaused'] = true
    if hysteria_port
      # Seed the synthetic credential-backed entry before launching the App.
      # Sharing and snapshots intentionally cannot attach a new password.
      reopen_app do
        command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'appSettings', '-data',
                JSON.generate(snapshot.fetch('settings')).unpack1('H*'))
      end
    else
      File.write(settings, JSON.generate(snapshot))
      cli('config', 'import', settings, '--snapshot')
    end
    yield ports
  ensure
    begin
      if Open3.capture3(CLI, 'version').last.success?
        cli('split', 'proxy', 'off')
        wait_until(10, 'Only-proxy mode did not stop') { !proxy_running? }
      end
    ensure
      if child
        begin
          Process.kill('TERM', child)
        rescue Errno::ESRCH
          # The fixture exited on its own.
        end
        Process.wait(child)
      end
    end
  end
end

def check_proxy_path(scratch)
  direct = system_ipv4(PROBE_HOST).find(&:ipv4?)
  resolvers = command('/usr/sbin/scutil', '--dns').scan(/nameserver\[\d+\]\s*:\s*([\d.]+)\s*$/).flatten.uniq
  initial_dns = resolvers.map { |server| dns_probe(server) }
  with_proxy_fixture(scratch) do
    proxy_config('proxy.dns', { primary: '192.0.2.53', backup: '198.51.100.53' })
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    addresses = system_ipv4(PROXY_HOST)
    check(addresses.any? { |address| SYNTHETIC.include?(address) }, 'System DNS did not return a synthetic address')
    body, _error, status = proxy_curl(scratch)
    check(status.success? && body.strip == PROXY_ORIGIN, 'A matching HTTPS request did not reach the SOCKS5 origin')
    primary = File.join(scratch, 'dns-events')
    check(File.file?(primary) && File.readlines(primary, chomp: true).include?('primary'),
          'SOCKS5 did not carry the primary DNS query')
    rows = proxy_checkup
    check(rows.fetch('helper.version')['passed'], 'Checkup did not recognize the matching service')
    %w[connection.local dns.forwarder proxy.anchor].each do |id|
      check(rows.dig(id, 'passed'), "Only-proxy checkup did not pass #{id}")
    end
    _, _, ordinary = https_probe
    if !ordinary.success?
      fixed = direct && https_probe('--resolve', "#{PROBE_HOST}:443:#{direct}").last.exitstatus
      forwarder = dns_probe('127.0.0.1')
      direct_dns = resolvers.map { |server| dns_probe(server) }
      raise "Ordinary HTTPS failed (curl #{ordinary.exitstatus}, fixed IP #{fixed || 'unavailable'}, " \
            "forwarder #{forwarder}, upstreams before #{initial_dns.join(',')}, now #{direct_dns.join(',')})"
    end
    fault = File.join(scratch, 'proxy-down')
    File.write(fault, '')
    synthetic = addresses.find { |ip| SYNTHETIC.include?(ip) }
    cached = ['--resolve', "#{PROXY_HOST}:443:#{synthetic}"]
    check(!proxy_curl(scratch, *cached).last.success?, 'The matching site remained reachable after the proxy refused it')
    row = proxy_checkup.fetch('proxy.health')
    check(!row['passed'] && !row['informational'], 'Checkup did not classify the proxy failure')
    File.unlink(fault)
    check(proxy_curl(scratch, *cached).last.success?, 'HTTPS did not return when the proxy peer came back')
    check(proxy_checkup.fetch('proxy.health')['passed'], 'Checkup retained the old failure after a successful connection')
  end
end

def dns_probe(server)
  stdout, _, status = Open3.capture3('/usr/bin/dig', '+time=2', '+tries=1', '+noall', '+answer',
                                     "@#{server}", PROBE_HOST, 'A')
  status.success? ? (stdout.match?(/\sIN\s+A\s+/) ? 'answered' : 'empty') : "exit-#{status.exitstatus}"
end

def check_proxy_dns(scratch, doh: false)
  with_proxy_fixture(scratch) do
    peers = if doh
              { primary: 'https://vm-dns-primary.example/dns-query',
                backup: 'https://vm-dns-backup.example/dns-query', doh: true }
            else
              { primary: '192.0.2.53', backup: '198.51.100.53' }
            end
    proxy_config('proxy.dns', peers)
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    row = proxy_checkup.fetch('dns.custom')
    check(row['passed'] && !row['warning'], 'Primary DNS did not pass the checkup')

    primary = File.join(scratch, 'dns-primary-down')
    backup = File.join(scratch, 'dns-backup-down')
    File.write(primary, '')
    row = proxy_checkup.fetch('dns.custom')
    check(!row['passed'] && row['warning'], 'Checkup did not distinguish a responding backup')
    File.write(backup, '')
    row = proxy_checkup.fetch('dns.custom')
    check(!row['passed'] && !row['warning'] && !row['informational'], 'Checkup did not report both peers failing')
    File.unlink(primary)
    row = proxy_checkup.fetch('dns.custom')
    check(row['passed'] && !row['warning'], 'Checkup retained the primary DNS failure after recovery')
    events = File.readlines(File.join(scratch, 'dns-events'), chomp: true)
    check(%w[primary backup].all? { |peer| events.include?(peer) }, 'The fixture did not receive queries on both peers')
  end
end

def proxy_dns_query
  answer = command('/usr/bin/dig', '+time=3', '+tries=1', '+short', '@127.0.0.1', PROXY_HOST, 'A').strip
  !answer.empty? && SYNTHETIC.include?(IPAddr.new(answer))
end

def proxy_dns_report(scratch)
  path = File.join(scratch, "dns-#{SecureRandom.hex(4)}.txt")
  cli('diag', 'export', path)
  text = File.read(path)
  check([PROXY_NAME, PROXY_HOST, '192.0.2.53', '198.51.100.53'].none? { |value| text.include?(value) },
        'DNS diagnostics included fixture details')
  text.lines.find { |line| line.start_with?('- 代理 1：自定义') }.to_s
ensure
  File.unlink(path) if path && File.exist?(path)
end

def check_proxy_dns_health(scratch)
  with_proxy_fixture(scratch) do
    config = { primary: '192.0.2.53', backup: '198.51.100.53' }
    proxy_config('proxy.dns', config)
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    check(proxy_dns_query, 'The primary DNS peer did not answer a production query')
    check(proxy_dns_report(scratch).include?('当前：首选'), 'Diagnostics did not identify primary DNS')

    primary = File.join(scratch, 'dns-primary-down')
    backup = File.join(scratch, 'dns-backup-down')
    File.write(primary, '')
    check(proxy_dns_query, 'The backup DNS peer did not answer after primary failed')
    check(proxy_dns_report(scratch).include?('当前：备用'), 'Diagnostics did not identify use of backup DNS')
    File.write(backup, '')
    check(!proxy_dns_query, 'The resolver produced an address with both configured peers down')
    row = proxy_dns_report(scratch)
    check(row.match?(/首选成功\/失败：\d+\/[1-9]\d*，备用成功\/失败：\d+\/[1-9]\d*/),
          'Diagnostics did not record failures for both DNS peers')

    proxy_config('proxy.dns', config.merge(fallback: { target: 'routeDefault' }))
    wait_until(3, 'Route-default DNS fallback did not become active') { proxy_dns_query }
    row = proxy_dns_report(scratch)
    check(row.include?('近期全失败：是') && row.match?(/回落：[1-9][0-9]* 次/),
          'Diagnostics did not record both peers down and DNS fallback in the new policy')
    File.unlink(primary)
    wait_until(3, 'The recovered primary did not replace fallback') do
      proxy_dns_query && proxy_dns_report(scratch).include?('近期全失败：否')
    end
  end
end

def fixture_stream(scratch, host, address)
  context = OpenSSL::SSL::SSLContext.new
  context.set_params(ca_file: File.join(scratch, 'fixture-cert.pem'))
  tcp = Socket.tcp(address.to_s, 443, connect_timeout: 5)
  tls = OpenSSL::SSL::SSLSocket.new(tcp, context)
  tls.sync_close = true
  tls.hostname = host
  Timeout.timeout(6) { tls.connect }
  tls
rescue StandardError
  tcp&.close
  raise
end

def fixture_request(stream)
  Timeout.timeout(5) do
    stream.write("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n")
    response = stream.gets
    check(response && response.start_with?('HTTP/1.1 200'), 'Fixture stream did not return HTTP 200')
    length = nil
    while (header = stream.gets) && header != "\r\n"
      length = Integer(header.split(':', 2).last) if header.downcase.start_with?('content-length:')
    end
    check(length && stream.read(length).strip == PROXY_ORIGIN, 'Fixture stream returned the wrong body')
  end
end

def stream_ended?(stream)
  Timeout.timeout(5) { stream.read(1).nil? }
rescue EOFError, Errno::ECONNRESET, OpenSSL::SSL::SSLError
  true
rescue Timeout::Error
  false
end

def check_proxy_switch(scratch)
  direct = system_ipv4('example.com')
  check(direct.any? && direct.none? { |ip| SYNTHETIC.include?(ip) }, 'Missing ordinary DNS answer before proxy startup')
  with_proxy_fixture(scratch, sites: [PROXY_RULE, 'full:example.com']) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    first = system_ipv4('example.com').find { |ip| SYNTHETIC.include?(ip) }
    check(first, 'The previously cached ordinary DNS answer survived proxy startup')
    affected = fixture_stream(scratch, 'example.com', first)
    control_address = system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    check(control_address, 'No synthetic address for the control connection')
    unchanged = fixture_stream(scratch, PROXY_HOST, control_address)
    fixture_request(affected)
    fixture_request(unchanged)
    proxy_config('proxy.exceptions', ['full:example.com'])
    address_after_rule_change('example.com', synthetic: false)
    check(stream_ended?(affected), 'The old TCP connection survived the route change')
    fixture_request(unchanged)
    proxy_config('proxy.exceptions', [])
    after = address_after_rule_change('example.com', synthetic: true)
    check(after == first, 'The restored proxy rule did not retain the synthetic address')
    reopened = fixture_stream(scratch, 'example.com', after)
    fixture_request(reopened)
  ensure
    [affected, unchanged, reopened].compact.each(&:close)
  end
end

def proxied_datagram(address)
  socket = UDPSocket.new
  socket.connect(address.to_s, 8443)
  socket.send('fixture-datagram', 0)
  check(IO.select([socket], nil, nil, 5) && socket.recv(64) == PROXY_ORIGIN,
        'Connected UDP did not reach the SOCKS5 fixture')
  socket
rescue StandardError
  socket&.close
  raise
end

def check_proxy_toggle(scratch)
  with_proxy_fixture(scratch, sites: ['full:example.com']) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    first = system_ipv4('example.com').find { |ip| SYNTHETIC.include?(ip) }
    check(first, 'Expected a synthetic address')
    tcp = fixture_stream(scratch, 'example.com', first)
    udp = proxied_datagram(first)
    fixture_request(tcp)
    cli('split', 'proxy', 'off')
    wait_until(12, 'Only-proxy mode did not stop') { !proxy_running? }
    address_after_rule_change('example.com', synthetic: false)
    check(stream_ended?(tcp), 'An established proxy TCP connection stayed open after disabling it')
    send_ended = begin
      udp.send('closed-route', 0)
      !IO.select([udp], nil, nil, 1) || udp.recv_nonblock(64, exception: false) != PROXY_ORIGIN
    rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH, Errno::EADDRNOTAVAIL
      true
    end
    check(send_ended, 'The stopped proxy still carried UDP')
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not restart') { proxy_running? }
    after = address_after_rule_change('example.com', synthetic: true)
    check(after == first, 'The switch reused neither the proper name nor its synthetic address')
    new_tcp = fixture_stream(scratch, 'example.com', after)
    new_udp = proxied_datagram(after)
    fixture_request(new_tcp)
  ensure
    [tcp, udp, new_tcp, new_udp].compact.each(&:close)
  end
end

def check_proxy_startup(scratch, control)
  with_proxy_fixture(scratch) do
    cli('split', 'proxy', 'on')
    wait_until(25, 'The conflicting DNS socket was not released') do
      File.file?(File.join(control, 'startup-dns-released'))
    end
    check(!proxy_running?, 'Only-proxy mode started with an occupied DNS port')
    cli('split', 'proxy', 'off')
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not recover when the DNS port was released') { proxy_running? }
    body, _, status = proxy_curl(scratch)
    check(status.success? && body.strip == PROXY_ORIGIN, 'HTTPS did not recover after proxy startup')
  end
end

def check_egress_switch(scratch)
  with_proxy_fixture(scratch, sites: [PROXY_RULE, 'full:example.com']) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    destination = address_after_rule_change('example.com', synthetic: true)
    control = address_after_rule_change(PROXY_HOST, synthetic: true)
    protected_stream = fixture_stream(scratch, 'example.com', destination)
    unchanged = fixture_stream(scratch, PROXY_HOST, control)
    fixture_request(protected_stream)
    fixture_request(unchanged)

    cli('drop-protection', 'on')
    rule = { name: 'VM exit rule', rules: ['full:example.com'], countries: ['US'],
             enabled: true, when_unverified: 'block' }
    cli('config', 'set', 'egress.rule', JSON.generate([rule]))
    check(cli_json('status').dig('egress', 'on'), 'Egress protection did not arm for the target')
    check(stream_ended?(protected_stream), 'The connection stayed open after the new egress restriction')
    fixture_request(unchanged)

    denied = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent',
                            '--fail', '--max-time', '6', '--cacert', File.join(scratch, 'fixture-cert.pem'),
                            '--resolve', "example.com:443:#{destination}", 'https://example.com/').last
    check(!denied.success?, 'The protected route allowed a new connection without verified egress')
    cli('config', 'set', 'egress.rule', '[]')
    reopened = fixture_stream(scratch, 'example.com', destination)
    fixture_request(reopened)
    fixture_request(unchanged)
  ensure
    [protected_stream, unchanged, reopened].compact.each(&:close)
    cli('config', 'set', 'egress.rule', '[]')
  end
end

def check_authorized_recovery(scratch, control)
  with_proxy_fixture(scratch, sites: [PROXY_RULE, 'full:example.com']) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    cli('drop-protection', 'on')
    rule = { name: 'VM recovery rule', rules: ['full:example.com'], countries: ['US'],
             enabled: true, when_unverified: 'block' }
    cli('config', 'set', 'egress.rule', JSON.generate([rule]))
    wait_until(12, 'The service did not start enforcing exit protection') do
      cli_json('status').dig('egress', 'active')
    end
    File.write(File.join(control, 'recover-ready'), "ready\n")
    wait_until(65, 'The host did not restart the background service') do
      File.file?(File.join(control, 'recover-restarted'))
    end
    body, _, status = proxy_curl(scratch)
    check(status.success? && body.strip == PROXY_ORIGIN, 'The unaffected proxy route stayed down after restart')
    File.write(File.join(control, 'recover-restart-verified'), "ready\n")
    wait_until(100, 'The host did not confirm authorized recovery') do
      File.file?(File.join(control, 'recover-observed'))
    end

    cli('split', 'proxy', 'on')
    cli('config', 'set', 'local.egress_enabled', 'on')
    wait_until(15, 'Exit protection did not resume after enabling it') do
      cli_json('status').dig('egress', 'active')
    end
    destination = address_after_rule_change('example.com', synthetic: true)
    denied = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent',
                            '--fail', '--max-time', '6', '--cacert', File.join(scratch, 'fixture-cert.pem'),
                            '--resolve', "example.com:443:#{destination}", 'https://example.com/').last
    check(!denied.success?, 'The resumed rule allowed a request without verified egress')
  ensure
    cli('config', 'set', 'egress.rule', '[]')
  end
end

def check_hysteria_recovery(scratch)
  port = UDPSocket.open do |endpoint|
    endpoint.bind('127.0.0.1', 0)
    endpoint.addr[1]
  end
  with_proxy_fixture(scratch, sites: ["full:#{HYSTERIA_TARGET}"], hysteria_port: port) do |fixture|
    cli('run', '--timeout', '100', '--max-offline', '25', '--',
        RUBY, File.join(__dir__, 'guest.rb'), 'hysteria-path', scratch, port.to_s,
        fixture.fetch('tls').to_s, fixture.fetch('dns').to_s)
  end
end

def check_hysteria_path(scratch, port, origin_port, dns_port)
  request = lambda do |address|
    proxy_curl(scratch, '--resolve', "#{HYSTERIA_TARGET}:#{origin_port}:#{address}",
               host: HYSTERIA_TARGET, port: origin_port)
  end
  body, _, status = request.call('127.0.0.1')
  check(status.success? && body.strip == PROXY_ORIGIN, 'The local Hysteria2 HTTPS origin is unavailable')
  cli('split', 'proxy', 'on')
  wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
  synthetic = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
  check(!request.call(synthetic).last.success?, 'Traffic passed while the Hysteria2 server was absent')

  certificate = File.expand_path('../../fixture-cert.pem', __dir__)
  key_path = File.expand_path('../../fixture-key.pem', __dir__)
  config = File.join(scratch, 'hysteria.json')
  File.write(config, JSON.generate(listen: "127.0.0.1:#{port}",
                                  tls: { cert: certificate, key: key_path },
                                  auth: { type: 'password', password: 'vm-fixture-auth' },
                                  resolver: { type: 'udp', udp: { addr: "127.0.0.1:#{dns_port}", timeout: '2s' } }))
  log = File.join(scratch, 'hysteria.log')
  binary = File.join(APP, 'Contents/Resources/hysteria/bin/hysteria')
  server = Process.spawn(binary, 'server', '-c', config, '--disable-update-check', '--log-format', 'json',
                         out: log, err: log)
  wait_until(8, 'The local Hysteria2 server did not start') { File.read(log).include?('server up and running') }
  cli('split', 'proxy', 'off')
  wait_until(10, 'Only-proxy mode did not turn off') { !proxy_running? }
  cli('split', 'proxy', 'on')
  wait_until(12, 'Only-proxy mode did not turn on') { proxy_running? }
  after = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
  wait_until(24, 'HTTPS through the local Hysteria2 server did not recover') do
    body, _, status = request.call(after)
    status.success? && body.strip == PROXY_ORIGIN
  end
  check(File.read(log).include?('client connected'), 'The Hysteria2 server recorded no client')
ensure
  begin
    cli('split', 'proxy', 'off')
    wait_until(10, 'Only-proxy mode did not stop') { !proxy_running? }
  ensure
    if server
      begin
        Process.kill('TERM', server)
      rescue Errno::ESRCH
        # The process already exited.
      end
      Process.wait(server)
    end
  end
end
