# Signed-guest cases on the real internet (DESIGN §109). They reach only
# PUBLIC_TEST_ENDPOINTS from fixtures.rb, through real guest DNS and the
# userspace network. The proxy is still the in-guest SOCKS5 fixture, which
# forwards the listed names to their real servers. An unreachable internet is
# an environment block, never a product failure. Evidence keeps names, route
# interfaces and the trace country, never the trace's ip= value.

require 'ipaddr'
require_relative 'fixtures'

# Countries that no public exit reports, so a rule listing only one of them must block.
PUBLIC_NET_OTHER_COUNTRIES = %w[AQ BV].freeze
PUBLIC_NET_PROXY_NAME = '代理 #1'.freeze
PUBLIC_NET_WRITE_OUT = "\n%{http_code} %{ssl_verify_result} %{time_connect} %{remote_ip}".freeze

def public_net_blocked(message, observed = {})
  raise VMFaults::Error.new('blocked', message, observed)
end

# Without --cacert or --insecure the system trust store validates the real
# certificate; ssl_verify_result 0 confirms it.
def public_net_https(host, *args, path: '/', max_time: 10)
  output, _, status = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent', '--fail',
                                     '--ipv4', '--max-time', max_time.to_s, '--write-out', PUBLIC_NET_WRITE_OUT,
                                     *args, "https://#{host}#{path}")
  body, _, tail = output.scrub.rpartition("\n")
  code, verify, connect, remote = tail.split(' ', 4)
  { ok: status.success? && code == '200' && verify == '0', exit: status.exitstatus, http_code: code.to_i,
    verify_result: verify.to_i, time_connect: connect.to_f, remote_ip: remote.to_s.strip, body: body }
end

def public_net_country(body, host)
  country = body.lines.map(&:strip).find { |line| line.start_with?('loc=') }.to_s.sub('loc=', '')
  unless country.match?(/\A[A-Z]{2}\z/) && !%w[XX T1].include?(country) &&
         !PUBLIC_NET_OTHER_COUNTRIES.include?(country)
    public_net_blocked("The public trace on #{host} did not report a usable country")
  end
  country
end

def public_net_addresses(host)
  addresses = system_ipv4(host).select(&:ipv4?)
  if addresses.empty? || !addresses.all? { |address| public_ipv4?(address) }
    # A guest DNS fixture or a captive resolver answers with non-public addresses.
    public_net_blocked("Guest DNS did not return public IPv4 addresses for #{host}",
                       host: host, answers: addresses.size)
  end
  addresses
end

def public_net_direct_country
  host = PUBLIC_TEST_ENDPOINTS.fetch(:trace)
  reply = public_net_https(host, path: '/cdn-cgi/trace')
  unless reply[:ok]
    public_net_blocked("The direct public trace on #{host} failed",
                       host: host, curl_exit: reply[:exit], http_code: reply[:http_code])
  end
  public_net_country(reply[:body], host)
end

# guest.rb runs this before the guarded run, so a guest without internet
# reports blocked instead of failing the run's own probe.
def public_net_preflight
  PUBLIC_TEST_ENDPOINTS.each do |role, host|
    public_net_addresses(host)
    next public_net_direct_country if role == :trace

    reply = public_net_https(host)
    next if reply[:ok]

    public_net_blocked("Public preflight for #{host} failed",
                       host: host, curl_exit: reply[:exit], http_code: reply[:http_code])
  end
end

def public_net_case
  yield
rescue VMFaults::Error
  raise
rescue StandardError => error
  raise if online?

  public_net_blocked('The public internet became unavailable during the case',
                     error_type: error.class.name)
end

def public_net_forward(scratch, host)
  # Resolve before the rule exists. Afterwards the system answers with the proxy's synthetic address.
  address = public_net_addresses(host).first.to_s
  path = File.join(scratch, PUBLIC_FORWARD)
  targets = File.file?(path) ? JSON.parse(File.read(path)) : {}
  File.write(path + '.partial', JSON.generate(targets.merge(host => address)))
  File.rename(path + '.partial', path)
end

def public_net_events(scratch, name, host)
  path = File.join(scratch, name)
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
      .select { |event| event['host'] == host }
end

def public_net_forwards(scratch, host)
  public_net_events(scratch, PUBLIC_FORWARD_EVENTS, host).count { |event| event['event'] == 'connected' }
end

def public_net_route_interface(address)
  route, _, status = Open3.capture3('/sbin/route', '-n', 'get', '-inet', address.to_s)
  status.success? ? route[/^\s*interface:\s*(\S+)\s*$/, 1] : nil
end

def public_net_start_proxy
  cli('split', 'proxy', 'on')
  wait_until(12, 'Only-proxy mode did not start') do
    status = cli_json('status')
    status.dig('connection', 'state') == 'disconnected' && status.dig('split', 'proxy_running') == true
  end
end

def case_pub_01(scratch)
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    public_net_forward(scratch, host)
    with_proxy_fixture(scratch, sites: ["full:#{host}"]) do
      public_net_start_proxy
      synthetic = address_after_rule_change(host, synthetic: true)
      interface = vm_proxy_route_tun(synthetic)
      check(interface, 'The proxied public address did not route through the proxy network interface')
      reply = public_net_https(host)
      check(reply[:ok], "HTTPS through the proxy did not return a verified 200 " \
                        "(curl #{reply[:exit]}, HTTP #{reply[:http_code]}, verify #{reply[:verify_result]})")
      check(SYNTHETIC.include?(IPAddr.new(reply[:remote_ip])), 'curl did not connect to the synthetic address')
      check(!reply[:body].include?(MARKER), 'The reply came from the local fixture origin')
      requests = public_net_events(scratch, 'proxy-requests.jsonl', host)
      check(requests.any? { |event| event['transport'] == 'socks5' && event['port'] == 443 },
            'The SOCKS5 fixture did not receive the site name')
      seen = File.readlines(File.join(scratch, 'proxy-requests.jsonl')).map { |line| JSON.parse(line)['host'] }
      check(seen.none? { |name| public_ipv4?(name) }, 'The SOCKS5 fixture received a public address instead of a name')
      forwards = public_net_forwards(scratch, host)
      check(forwards.positive?, 'The SOCKS5 fixture did not reach the real site')
      { proxy_interface: interface, synthetic_ipv4: synthetic.to_s, http_code: reply[:http_code],
        certificate_verified: true, socks_requests_by_name: requests.size, public_forwards: forwards }
    end
  end
end

def case_pub_02(scratch)
  public_net_case do
    proxied = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    host = PUBLIC_TEST_ENDPOINTS.fetch(:direct)
    with_proxy_fixture(scratch, sites: ["full:#{proxied}"]) do
      public_net_start_proxy
      synthetic = address_after_rule_change(proxied, synthetic: true)
      check(vm_proxy_route_tun(synthetic), 'The proxy network interface did not carry the rule')
      addresses = public_net_addresses(host)
      default = public_net_route_interface('default')
      check(default.to_s.start_with?('en'), 'The default route did not use a physical interface')
      routes = addresses.map { |address| public_net_route_interface(address) }.uniq
      check(routes == [default], 'The unmatched public site did not route through the physical interface')
      reply = public_net_https(host)
      check(reply[:ok], "Direct HTTPS did not return a verified 200 " \
                        "(curl #{reply[:exit]}, HTTP #{reply[:http_code]}, verify #{reply[:verify_result]})")
      remote = IPAddr.new(reply[:remote_ip])
      check(public_ipv4?(remote) && public_net_route_interface(remote) == default,
            'Direct HTTPS did not use a public address on the physical interface')
      check(public_net_events(scratch, 'proxy-requests.jsonl', host).empty?,
            'The SOCKS5 fixture received the unmatched site')
      { physical_interface: default, public_addresses: addresses.size, http_code: reply[:http_code],
        certificate_verified: true, proxied_rule_synthetic_ipv4: synthetic.to_s, socks_requests: 0 }
    end
  end
end

def public_net_egress_rule(host, countries)
  JSON.generate([{ name: 'VM public exit rule', rules: ["full:#{host}"], countries: countries,
                   enabled: true, when_unverified: 'block' }])
end

def public_net_egress_path(state)
  result = cli_json('egress', 'status').fetch('result')
  return nil unless result['on'] == true && result['active'] == true

  path = result.fetch('paths').find { |item| item['name'] == PUBLIC_NET_PROXY_NAME }
  path.slice('rule', 'name', 'state', 'country') if path && path['state'] == state
end

def public_net_expect_country(path, country)
  return if path['country'] == country

  # The guest's exit can change with the host network. Only a stable exit
  # makes a different country a product failure.
  if public_net_direct_country != country
    public_net_blocked('The public exit country changed during the case')
  end
  raise 'Exit protection reported a different country than the direct trace'
end

def public_net_expect_denied(host, limit)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  reply = public_net_https(host, path: '/cdn-cgi/trace', max_time: limit)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  check(!reply[:ok] && [35, 52, 55, 56].include?(reply[:exit]) && reply[:http_code].zero? &&
        reply[:time_connect].positive? && elapsed <= limit + 0.5,
        "Expected a blocked HTTPS connection within #{limit}s " \
        "(curl #{reply[:exit]}, #{(elapsed * 1000).round} ms)")
  { curl_exit: reply[:exit], elapsed_ms: (elapsed * 1000).round }
end

def case_pub_03(scratch)
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:trace)
    country = public_net_direct_country
    other = PUBLIC_NET_OTHER_COUNTRIES.first
    public_net_forward(scratch, host)
    with_proxy_fixture(scratch, sites: ["full:#{host}"]) do
      cli('drop-protection', 'on')
      cli('config', 'set', 'egress.rule', public_net_egress_rule(host, [country]))
      public_net_start_proxy
      cli('egress', 'set', 'on')
      wait_until(12, 'Exit protection did not activate') { cli_json('status').dig('egress', 'active') == true }
      synthetic = address_after_rule_change(host, synthetic: true)
      check(vm_proxy_route_tun(synthetic), 'The protected site did not route through the proxy network interface')

      allowed = public_net_https(host, path: '/cdn-cgi/trace')
      check(allowed[:ok], "The allowed exit did not open the site (curl #{allowed[:exit]}, HTTP #{allowed[:http_code]})")
      check(public_net_country(allowed[:body], host) == country, 'The proxied trace reported another country')
      ok = wait_until(10, 'Exit protection did not report the allowed exit') { public_net_egress_path('ok') }
      public_net_expect_country(ok, country)
      allowed_forwards = public_net_forwards(scratch, host)
      check(allowed_forwards >= 2, 'The product trace and the request did not both reach the real site')

      cli('config', 'set', 'egress.rule', public_net_egress_rule(host, [other]))
      denied = public_net_expect_denied(host, 7)
      blocked = wait_until(10, 'Exit protection did not report the blocked exit') { public_net_egress_path('blocked') }
      public_net_expect_country(blocked, country)
      denied_forwards = public_net_forwards(scratch, host) - allowed_forwards

      cli('config', 'set', 'egress.rule', public_net_egress_rule(host, [country]))
      restored = public_net_https(host, path: '/cdn-cgi/trace')
      check(restored[:ok], "Restoring the allowed country did not reopen the site (curl #{restored[:exit]})")
      recovered = wait_until(10, 'Exit protection did not return to normal') { public_net_egress_path('ok') }
      public_net_expect_country(recovered, country)
      { trace_country: country, restricted_to: other, synthetic_ipv4: synthetic.to_s,
        allowed: { http_code: allowed[:http_code], certificate_verified: true, path: ok },
        denied: denied.merge(path: blocked, real_site_connections: denied_forwards),
        restored: { http_code: restored[:http_code], path: recovered },
        real_site_connections_while_allowed: allowed_forwards }
    ensure
      cli('config', 'set', 'egress.rule', '[]')
    end
  end
end

# Second batch (DESIGN §109.5). Every other DNS case pins a static resolver
# with networksetup (the Setup key) and answers from a fixture. On a real
# network the servers come from DHCP (the State key and DHCP option 6, which
# the service reads only when no Setup key exists), and real answers carry
# several records, signatures and HTTPS address hints.

# A name that does not exist inside a listed zone. DNS only, never connected.
PUBLIC_NET_MISSING_LABEL = 'vm-missing'.freeze
# Record types the forwarder passes through unchanged.
PUBLIC_NET_PASSTHROUGH_TYPES = %w[TXT NS MX].freeze
# The trace host is also Cloudflare's public resolver and answers RFC 8484
# DoH over HTTP/1.1 on this path, so it adds no new endpoint.
PUBLIC_NET_DOH = "https://#{PUBLIC_TEST_ENDPOINTS.fetch(:trace)}/dns-query".freeze

def public_net_service(interface)
  rows = command('/usr/sbin/networksetup', '-listnetworkserviceorder')
  services = rows.scan(/^\(\d+\) (.+)\n\(Hardware Port: .+, Device: #{Regexp.escape(interface)}\)\s*$/).flatten
  check(services.size == 1, 'The default interface must have one enabled network service')
  services.first
end

def public_net_dhcp_server(interface)
  output, _, status = Open3.capture3('/usr/sbin/ipconfig', 'getoption', interface, 'domain_name_server')
  return nil unless status.success?

  address = IPAddr.new(output.strip)
  address.ipv4? ? address.to_s : nil
rescue IPAddr::InvalidAddressError
  nil
end

def public_net_static_dns?(interface)
  !command('/usr/sbin/networksetup', '-getdnsservers', public_net_service(interface)).start_with?("There aren't any ")
end

# The guest must use the DNS server DHCP handed out, not a static one.
def public_net_dhcp_dns
  interface = public_net_route_interface('default').to_s
  check(interface.start_with?('en'), 'The default route did not use a physical interface')
  public_net_blocked('The guest has static DNS servers instead of DHCP') if public_net_static_dns?(interface)
  server = public_net_dhcp_server(interface)
  public_net_blocked('DHCP did not supply an IPv4 DNS server') unless server
  { interface: interface, server: server }
end

def public_net_forwarder_in_resolver?
  command('/usr/sbin/scutil', '--dns').match?(/^\s*nameserver\[\d+\]\s*:\s*127\.0\.0\.1\s*$/)
end

def public_net_rrset(reply)
  reply[:answers].map { |owner, type, value| [owner, type, value.split.join(' ')] }.sort
end

def public_net_types(reply)
  reply[:answers].map { |_, type, _| type }.uniq.sort
end

def public_net_https_records(reply)
  reply[:answers].select { |_, type, _| %w[HTTPS TYPE65].include?(type) }
end

def public_net_hints(records)
  records.map { |_, _, value| vm_dns_https_hints(value).size }.inject(0, :+)
end

# The forwarder has to keep every real HTTPS record and drop its address hints.
def public_net_https_answers(name, server)
  direct, forwarded = public_net_compare(name, 'TYPE65', server) do |d, f|
    d[:rcode] == f[:rcode] && public_net_https_records(d).size == public_net_https_records(f).size
  end.map { |reply| public_net_https_records(reply) }
  check(public_net_hints(forwarded).zero?, "The forwarded HTTPS record of #{name} kept its address hints (DESIGN §42)")
  { records: forwarded.size, real_hints: public_net_hints(direct), forwarded_hints: 0 }
end

# A cached answer can expire between the two queries, so compare up to three times.
# The real server failing for a moment leaves nothing to compare with.
def public_net_compare(name, type, server, options: [])
  pair = nil
  failures = 0
  3.times do |attempt|
    sleep 1 if attempt.positive?
    direct = vm_dns_dig(name, type, server: server, options: options)
    while direct[:rcode] == 'SERVFAIL'
      failures += 1
      public_net_blocked("The real DNS server kept failing for #{name} #{type}") if failures > 10
      sleep 2
      direct = vm_dns_dig(name, type, server: server, options: options)
    end
    pair = [direct, vm_dns_dig(name, type, options: options)]
    return pair if yield(*pair)
  end
  raise "The forwarder changed the real #{type} answer for #{name} (#{pair[0][:rcode]} direct, #{pair[1][:rcode]} forwarded)"
end

def public_net_same(direct, forwarded)
  direct[:rcode] == forwarded[:rcode] && public_net_rrset(direct) == public_net_rrset(forwarded)
end

def public_net_public_a(reply)
  addresses = vm_dns_a(reply)
  !addresses.empty? && addresses.all? { |address| public_ipv4?(address) } ? addresses : nil
end

def case_pub_04(scratch)
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:direct)
    missing = "#{PUBLIC_NET_MISSING_LABEL}.#{host}"
    server = public_net_dhcp_dns.fetch(:server)
    with_proxy_fixture(scratch, sites: ["full:#{PUBLIC_TEST_ENDPOINTS.fetch(:proxied)}"]) do
      public_net_start_proxy
      check(public_net_forwarder_in_resolver?, 'The system resolver did not list the local DNS forwarder')

      _, a = public_net_compare(host, 'A', server) { |d, f| public_net_public_a(d) && public_net_same(d, f) }
      addresses = vm_dns_a(a)
      tcp = public_net_public_a(vm_dns_dig(host, 'A', options: ['+tcp']))
      check(tcp && !(tcp & addresses).empty?, 'The forwarder did not answer the same name over TCP')
      _, signed = public_net_compare(host, 'A', server, options: ['+dnssec']) do |d, f|
        d[:rcode] == 'NOERROR' && d[:rcode] == f[:rcode] && public_net_types(d) == public_net_types(f)
      end

      aaaa_direct = vm_dns_dig(host, 'AAAA', server: server)
      aaaa = vm_dns_dig(host, 'AAAA')
      check(aaaa[:rcode] == 'NOERROR' && aaaa[:answers].empty?, 'The forwarder returned AAAA records (DESIGN §28.3)')

      https = [PUBLIC_TEST_ENDPOINTS.fetch(:trace), host].map { |name| [name, public_net_https_answers(name, server)] }.to_h

      passthrough = PUBLIC_NET_PASSTHROUGH_TYPES.map do |type|
        _, forwarded = public_net_compare(host, type, server) { |d, f| public_net_same(d, f) }
        [type, forwarded[:answers].size]
      end.to_h

      absent = vm_dns_dig(missing, 'A', server: server)
      public_net_blocked('The DHCP resolver did not report a missing name as NXDOMAIN') unless absent[:rcode] == 'NXDOMAIN'
      check(vm_dns_dig(missing, 'A')[:rcode] == 'NXDOMAIN', 'The forwarder did not keep NXDOMAIN for a real missing name')

      system = system_ipv4(host)
      check(!system.empty? && system.all? { |address| public_ipv4?(address) },
            'The system resolver did not return public addresses for the unmatched name')
      observed = {
        dns_from_dhcp: true, forwarder_in_system_resolver: true, a_records: addresses.size, tcp_a_records: tcp.size,
        dnssec_types: public_net_types(signed),
        aaaa: { real_records: aaaa_direct[:answers].size, forwarded_records: 0 },
        https: https, passthrough_records: passthrough, missing_name: 'NXDOMAIN', system_ipv4: system.size
      }
      # The host's resolver can drop the hints before they get here, as
      # AlwaysConnect does. DNS-12 proves their removal with its own record.
      offered = https.fetch(PUBLIC_TEST_ENDPOINTS.fetch(:trace))[:real_hints].positive?
      observed.merge(https_hints: offered ? 'removed' : 'none offered here, see DNS-12')
    end
  end
end

# Counts address hints in the real HTTPS record, read straight from the
# public resolver before any rule exists, as the positive control.
def public_net_real_hints(host)
  reply = public_net_https(PUBLIC_TEST_ENDPOINTS.fetch(:trace), '-H', 'accept: application/dns-json',
                           path: "/dns-query?name=#{host}&type=HTTPS")
  public_net_blocked("The public resolver did not answer the HTTPS record of #{host}") unless reply[:ok]
  rows = JSON.parse(reply[:body]).fetch('Answer', [])
  rows.select { |row| row['type'] == 65 }.map { |row| row['data'].to_s.scan(/\b(?:ipv4hint|ipv6hint)=/).size }.inject(0, :+)
rescue JSON::ParserError, TypeError
  public_net_blocked("The public resolver returned an unreadable HTTPS record for #{host}")
end

# The A records the DoH server itself returns, read before any rule exists.
# With a custom proxy DNS the relay connects to one of these addresses
# instead of sending the name (DESIGN §八十三), so they are what the
# SOCKS5 fixture may forward by address.
def public_net_doh_ipv4(host)
  reply = public_net_https(PUBLIC_TEST_ENDPOINTS.fetch(:trace), '-H', 'accept: application/dns-json',
                           path: "/dns-query?name=#{host}&type=A")
  public_net_blocked("The public resolver did not answer the A record of #{host}") unless reply[:ok]
  addresses = JSON.parse(reply[:body]).fetch('Answer', []).select { |row| row['type'] == 1 }.map { |row| row['data'].to_s }
  unless !addresses.empty? && addresses.all? { |address| public_ipv4?(address) }
    public_net_blocked("The public resolver did not return public IPv4 addresses for #{host}")
  end
  addresses
rescue JSON::ParserError, TypeError
  public_net_blocked("The public resolver returned an unreadable A record for #{host}")
end

def public_net_forward_addresses(scratch, host, addresses)
  path = File.join(scratch, PUBLIC_FORWARD_ADDRESSES)
  targets = File.file?(path) ? JSON.parse(File.read(path)) : {}
  File.write(path + '.partial', JSON.generate(targets.merge(host => addresses)))
  File.rename(path + '.partial', path)
end

def public_net_synthetic?(address)
  SYNTHETIC.include?(IPAddr.new(address.to_s))
rescue IPAddr::InvalidAddressError
  false
end

# SOCKS5 port-443 requests for the site, split by how the proxy was asked.
# Counts only: the evidence never keeps the addresses.
def public_net_site_requests(scratch, host, addresses)
  path = File.join(scratch, 'proxy-requests.jsonl')
  rows = File.file?(path) ? File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) } : []
  rows = rows.select { |row| row['transport'] == 'socks5' && row['port'] == 443 }
  { by_name: rows.count { |row| row['host'] == host },
    by_answer: rows.count { |row| addresses.include?(row['host']) },
    by_other_address: rows.count { |row| public_ipv4?(row['host']) && !addresses.include?(row['host']) } }
end

def case_pub_05(scratch)
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    resolver = PUBLIC_TEST_ENDPOINTS.fetch(:trace)
    real_hints = public_net_real_hints(host)
    # The DoH server is asked by name. The site is not: with a custom proxy
    # DNS the relay connects to the answered address (DESIGN §八十三), so the
    # fixture forwards only the addresses this DoH server returns for it.
    public_net_forward(scratch, resolver)
    answered = public_net_doh_ipv4(host)
    public_net_forward_addresses(scratch, host, answered)
    with_proxy_fixture(scratch, sites: ["full:#{host}"]) do
      vm_dns_start(primary: PUBLIC_NET_DOH, doh: true)
      # The first query opens TLS to the real server through the relay. Allow
      # a retry inside ten seconds and report how many queries it took.
      attempts = 0
      synthetic = wait_until(10, 'The proxied name did not resolve through the real DoH server') do
        attempts += 1
        reply = vm_dns_dig(host, options: ['+time=3'])
        vm_dns_synthetic(reply) unless vm_dns_a(reply).empty?
      end
      check(vm_proxy_route_tun(synthetic), 'The proxied public address did not route through the proxy network interface')
      requests = public_net_events(scratch, 'proxy-requests.jsonl', resolver)
      check(requests.any? { |event| event['transport'] == 'socks5' && event['port'] == 443 },
            'The DoH query did not go through the proxy by name')
      check(public_net_forwards(scratch, resolver).positive?, 'The SOCKS5 fixture did not reach the real DoH server')
      diag = vm_dns_diag(scratch)
      check(diag[:protocol] == 'doh' && diag[:using] == 'primary' && diag[:primary_ok].positive? &&
            !diag[:all_failing] && diag[:fallback].zero?, 'Diagnostics did not confirm a healthy real DoH primary')
      checkup = vm_dns_checkup(:primary)

      aaaa = vm_dns_dig(host, 'AAAA')
      check(aaaa[:rcode] == 'NOERROR' && aaaa[:answers].empty?, 'The proxied name returned AAAA records')
      https = vm_dns_dig(host, 'TYPE65')
      check(https[:rcode] == 'NOERROR' && public_net_hints(public_net_https_records(https)).zero?,
            'The proxied name kept the real HTTPS address hints')

      reply = public_net_https(host)
      site = public_net_site_requests(scratch, host, answered)
      unless reply[:ok]
        relayed = public_net_events(scratch, PUBLIC_FORWARD_EVENTS, host).map { |event| event['event'] }
        # Counts, not a list: the note is cut at 250 characters.
        check(false, "HTTPS via the proxy failed (curl #{reply[:exit]}, HTTP #{reply[:http_code]}, " \
                     "verify #{reply[:verify_result]}, synthetic #{public_net_synthetic?(reply[:remote_ip])}, " \
                     "site requests #{site.values_at(:by_name, :by_answer, :by_other_address).join('/')} " \
                     "name/answer/other, relay #{relayed.inspect})")
      end
      check(SYNTHETIC.include?(IPAddr.new(reply[:remote_ip])), 'curl did not connect to the synthetic address')
      check(site[:by_answer].positive? && site[:by_name].zero? && site[:by_other_address].zero?,
            'The proxy was not asked for an address from the custom DoH answer')
      check(public_net_forwards(scratch, host).positive?, 'The SOCKS5 fixture did not reach the real site')
      { doh_server: resolver, doh_requests_by_name: requests.size, doh_forwards: public_net_forwards(scratch, resolver),
        diagnostics: diag.slice(:protocol, :using, :primary_ok, :primary_fail, :fallback), checkup: checkup,
        synthetic_ipv4: synthetic, a_queries: attempts, aaaa_records: 0, real_https_hints: real_hints,
        forwarded_https_records: public_net_https_records(https).size, forwarded_https_hints: 0,
        doh_a_records: answered.size, site_requests_by_answer: site[:by_answer], site_requests_by_name: 0,
        http_code: reply[:http_code], certificate_verified: true }
    end
  end
end

def case_pub_06(scratch)
  public_net_case do
    proxied = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    host = PUBLIC_TEST_ENDPOINTS.fetch(:direct)
    dhcp = public_net_dhcp_dns
    interface = dhcp.fetch(:interface)
    public_net_forward(scratch, proxied)
    with_proxy_fixture(scratch, sites: ["full:#{proxied}"]) do
      public_net_start_proxy
      address_after_rule_change(proxied, synthetic: true)
      public_net_compare(host, 'A', dhcp.fetch(:server)) { |d, f| public_net_public_a(d) && public_net_same(d, f) }
      forwards = public_net_forwards(scratch, proxied)

      restored = VMFaults.with_fault('link-down', seconds: 10) do |lease|
        check(lease.applied.values_at('interface_up', 'physical_default_present') == [false, false],
              'The ten-second link-down was not observed')
        lease.wait
      end
      check(restored.values_at('trigger', 'interface_up', 'same_default_route', 'ipv4_present') ==
            ['deadline', true, true, true], 'The guest did not restore the same physical route')
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      server = wait_until(20, 'DHCP did not hand out a DNS server again') { public_net_dhcp_server(interface) }
      check(!public_net_static_dns?(interface), 'The guest DNS became static after the link returned')
      answer = wait_until(20, 'The forwarder did not answer an unmatched name after the link returned') do
        begin
          public_net_public_a(vm_dns_dig(host, 'A', options: ['+time=2']))
        rescue RuntimeError
          nil
        end
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      check(elapsed <= 20, 'The forwarder took more than 20 seconds to use the DHCP server again')
      check(public_net_forwarder_in_resolver? && proxy_running?, 'Only-proxy mode lost its DNS entry or stopped')
      public_net_compare(host, 'A', server) { |d, f| public_net_public_a(d) && public_net_same(d, f) }

      synthetic = wait_until(5, 'The proxied name did not resolve to a synthetic address again') do
        system_ipv4(proxied).find { |address| SYNTHETIC.include?(address) }
      end
      proxied_reply = public_net_https(proxied)
      check(proxied_reply[:ok] && public_net_forwards(scratch, proxied) > forwards,
            "HTTPS through the proxy did not recover (curl #{proxied_reply[:exit]}, HTTP #{proxied_reply[:http_code]})")
      direct_reply = public_net_https(host)
      check(direct_reply[:ok] && public_net_route_interface(direct_reply[:remote_ip]) == interface,
            "Direct HTTPS did not recover on the physical interface (curl #{direct_reply[:exit]})")
      { dns_from_dhcp: true, same_dhcp_server: server == dhcp.fetch(:server), link_fault: restored,
        unmatched_answer_ms: (elapsed * 1000).round, unmatched_a_records: answer.size,
        proxied_synthetic: SYNTHETIC.include?(synthetic), proxied_http_code: proxied_reply[:http_code],
        direct_http_code: direct_reply[:http_code], certificate_verified: true }
    end
  end
end

# Third batch (DESIGN §109.7): connections opened before a route change, to
# real servers over the physical interface. The in-guest origins all live on
# lo0, and DESIGN §93.2 leaves loopback connections to the proxy relay, so
# only a real server shows an application's own direct connection being
# reset. Plain HTTP on port 80 of the listed names keeps the stream simple;
# the TLS path is already covered by PUB-01 and PUB-02.
PUBLIC_NET_STREAM_PORT = 80

# Sends one keep-alive HEAD request and reads the reply headers. Any HTTP
# status will do: the case only needs a live connection to a real server.
def public_net_stream_request(socket, host)
  Timeout.timeout(6) do
    socket.write("HEAD / HTTP/1.1\r\nHost: #{host}\r\nConnection: keep-alive\r\n\r\n")
    return false unless socket.gets.to_s.start_with?('HTTP/1.1 ')

    while (line = socket.gets)
      return true if line == "\r\n"
    end
    false
  end
rescue Timeout::Error, SystemCallError, IOError
  false
end

def public_net_stream(host, address)
  socket = guest_tcp(address.to_s, PUBLIC_NET_STREAM_PORT, 5)
  return socket if public_net_stream_request(socket, host)

  socket.close
  public_net_blocked("The real server for #{host} did not answer a keep-alive request")
rescue SystemCallError, IOError => error
  socket&.close
  public_net_blocked("A plain HTTP connection to #{host} failed", error_type: error.class.name)
end

# :reset when a TCP reset arrived, :eof when the peer closed, :open otherwise.
def public_net_stream_state(socket, seconds)
  return :open unless IO.select([socket], nil, nil, seconds)

  socket.read_nonblock(1)
  :data
rescue IO::WaitReadable
  :open
rescue EOFError
  :eof
rescue Errno::ECONNRESET
  :reset
end

# The product ends an affected connection with a TCP reset (DESIGN §93.2). A
# real server that closes an idle keep-alive sends a FIN instead, which says
# nothing about the product, so it counts as an environment block.
def public_net_expect_reset(socket, host, message)
  state = public_net_stream_state(socket, 4)
  public_net_blocked("The real server for #{host} closed the idle connection first") if state == :eof
  check(state == :reset, message)
  state
end

def public_net_expect_kept(socket, host)
  state = public_net_stream_state(socket, 0)
  public_net_blocked("The real server for #{host} closed the idle control connection") if state == :eof
  check(state == :open && public_net_stream_request(socket, host),
        'The connection to the unmatched public site did not stay usable')
end

def public_net_direct_streams(host, other)
  address = public_net_addresses(host).first
  interface = public_net_route_interface(address).to_s
  check(interface.start_with?('en'), 'The proxied site did not route through the physical interface before the change')
  affected = public_net_stream(host, address)
  control = public_net_stream(other, public_net_addresses(other).first)
  [affected, control, interface]
end

def case_pub_07(scratch)
  affected = control = nil
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    other = PUBLIC_TEST_ENDPOINTS.fetch(:direct)
    public_net_forward(scratch, host)
    with_proxy_fixture(scratch, sites: ["full:#{host}"]) do
      check(!proxy_running?, 'Only-proxy mode was already running before the case opened its connections')
      affected, control, interface = public_net_direct_streams(host, other)
      public_net_start_proxy
      synthetic = address_after_rule_change(host, synthetic: true)
      public_net_expect_reset(affected, host, 'The direct connection opened before the proxy started survived it')
      public_net_expect_kept(control, other)
      reply = public_net_https(host)
      check(reply[:ok] && SYNTHETIC.include?(IPAddr.new(reply[:remote_ip])),
            "The next HTTPS request did not go through the proxy (curl #{reply[:exit]}, HTTP #{reply[:http_code]})")
      { physical_interface: interface, synthetic_ipv4: synthetic.to_s, old_tcp: 'reset',
        control_tcp: 'kept', proxied_http_code: reply[:http_code], certificate_verified: true }
    end
  ensure
    affected&.close
    control&.close
  end
end

def case_pub_08(scratch)
  affected = control = nil
  step = 'resolve public origin'
  public_net_case do
    host = PUBLIC_TEST_ENDPOINTS.fetch(:proxied)
    other = PUBLIC_TEST_ENDPOINTS.fetch(:direct)
    unrelated = ['full:vm-unmatched.example']
    public_net_forward(scratch, host)
    step = 'prepare proxy fixture'
    with_proxy_fixture(scratch, sites: unrelated) do
      step = 'start proxy with unrelated rule'
      public_net_start_proxy
      check(public_net_forwarder_in_resolver?, 'The system resolver did not list the local DNS forwarder')
      # The forwarder answers both names with their real addresses now.
      step = 'open direct and control connections'
      affected, control, interface = public_net_direct_streams(host, other)
      step = 'add proxy rule'
      proxy_config('proxy.rules', unrelated + ["full:#{host}"])
      step = 'verify new DNS and old TCP reset'
      synthetic = address_after_rule_change(host, synthetic: true)
      public_net_expect_reset(affected, host, 'The direct connection survived adding its site to the proxy rules')
      step = 'verify control connection and proxied HTTPS'
      public_net_expect_kept(control, other)
      reply = public_net_https(host)
      check(reply[:ok] && SYNTHETIC.include?(IPAddr.new(reply[:remote_ip])),
            "The next HTTPS request did not go through the proxy (curl #{reply[:exit]}, HTTP #{reply[:http_code]})")

      step = 'remove proxy rule and verify public DNS'
      proxy_config('proxy.rules', unrelated)
      real = address_after_rule_change(host, synthetic: false)
      check(public_ipv4?(real), 'Removing the rule did not restore the real address')
      { physical_interface: interface, synthetic_ipv4: synthetic.to_s, old_tcp: 'reset', control_tcp: 'kept',
        proxied_http_code: reply[:http_code], certificate_verified: true, restored_public_address: true }
    end
  ensure
    affected&.close
    control&.close
  end
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, error.message, (error.observed || {}).merge(step: step))
rescue StandardError => error
  # Keep the phase and fixture frames in batch evidence without command
  # arguments, stderr, public addresses, credentials or absolute guest paths.
  frames = error.backtrace_locations.map do |frame|
    next unless frame.absolute_path&.start_with?("#{__dir__}/")

    "#{File.basename(frame.path)}:#{frame.lineno}"
  end.compact.first(6)
  observed = { step: step, error_type: error.class.name, fixture_frames: frames }
  observed[:command_exit_code] = error.command_exit_code if error.is_a?(GuestCommandFailed)
  raise VMFaults::Error.new('fail', "Public rule transition failed at #{step}", observed)
end
