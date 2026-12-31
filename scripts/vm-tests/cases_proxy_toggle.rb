# PRX-41: turning the proxy on inside a live VPN with drop protection on
# (CHAOS-01 seeds 20270101 and 20270103, DESIGN §178). The proxied name got our
# address before its route existed; a connection made in between went into the
# VPN and hung until its program gave up.

PROXY_TOGGLE_ROUNDS = 5

# The forwarder itself is asked, so the system's DNS cache cannot hide the gap.
def proxy_toggle_answer(host)
  out, = Open3.capture3('/usr/bin/dig', '+short', '+time=3', '+tries=1', '@127.0.0.1', host, 'A')
  out.scan(/^\d+(?:\.\d+){3}$/).map { |ip| IPAddr.new(ip) }.find { |ip| SYNTHETIC.include?(ip) }
end

def proxy_toggle_round(scratch, session)
  vm_proxy_off
  wait_until(8, 'The proxy interface did not go away') { !vm_proxy_tun_present? }
  check(proxy_toggle_answer(PROXY_HOST).nil?, 'The name still had our address with the proxy off')
  stray = -> { own_tun_events(session.directory, 'proxied-address-in-tunnel').size }
  before = stray.call
  started = lifecycle_now
  switch = Thread.new { cli('split', 'proxy', 'on') }
  switch.report_on_exception = false
  address = nil
  until address
    raise 'The proxied name never got our address' if lifecycle_now - started > 8

    address = proxy_toggle_answer(PROXY_HOST) || (sleep(0.01) && nil)
  end
  answered = lifecycle_now
  # At once, before anything has time to settle.
  _, _, status = proxy_curl(scratch, '--max-time', '2', '--resolve', "#{PROXY_HOST}:443:#{address}")
  connected = lifecycle_now
  route = vm_proxy_route_tun(address)
  switch.value
  { answered_s: (answered - started).round(3), connect_s: (connected - answered).round(3),
    curl_exit: status.exitstatus, proxy_route: !route.nil?, packets_in_vpn: stray.call - before }
ensure
  switch&.join(12)
end

def case_prx_41(scratch)
  with_proxy_fixture(scratch) do
    connected_case(scratch, 'PRX-41') do |session|
      rounds = Array.new(PROXY_TOGGLE_ROUNDS) { proxy_toggle_round(scratch, session) }
      bad = rounds.reject { |round| round[:curl_exit].zero? }
      check(bad.empty?, "The first connection after turning the proxy on hung (#{bad.size}/#{rounds.size}): #{rounds.inspect}")
      check(rounds.sum { |round| round[:packets_in_vpn] }.zero?,
            "A connection to a proxied site went into the VPN: #{rounds.inspect}")
      check(cli_json('status').dig('drop_protection', 'on') == true, 'Drop protection did not stay on')
      { rounds: rounds }
    ensure
      vm_proxy_off rescue nil
    end
  end
end

public :case_prx_41
