# Guest-only. guest.rb runs these cases inside the bounded alwaysconnect run.

VM_TUN_RESERVED = IPAddr.new('198.19.255.248/29')
VM_TUN_UDP_PORT = 8443

def vm_tun_data_path(scratch)
  observed = {}
  vm_case_proxy_fixture(scratch) do
    vm_proxy_settings(scratch) do |settings|
      # Use the same product settings path without triggering a separate
      # proxy health CONNECT or allowing exit protection to intercept the probe.
      settings['proxiesPaused'] = false
      settings.delete('egressProtection')
    end
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    observed[:synthetic_address] = address.to_s
    check(!VM_TUN_RESERVED.include?(address), 'System DNS returned a reserved proxy interface address')

    interface = vm_proxy_route_tun(address)
    observed[:route_interface] = interface
    check(interface, 'The synthetic address is not routed through the product proxy utun')

    yield address.to_s, observed
  end
  observed
rescue VMFaults::Error
  raise
rescue StandardError => error
  raise VMFaults::Error.new('fail', error.message, observed)
end

def vm_tun_data_requests(scratch, before, transport, port)
  vm_proxy_routing_new_requests(scratch, before).count do |request|
    request.values_at('transport', 'host', 'port') == [transport, PROXY_HOST, port]
  end
end

def case_tun_01(scratch)
  vm_tun_data_path(scratch) do |address, observed|
    before = vm_proxy_routing_requests(scratch)
    output, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{PROXY_HOST}:443:#{address}",
                                  '--write-out', "%{remote_ip}\n%{http_code}\n")
    body, connected_address, http_status = output.lines(chomp: true)
    observed[:curl_exit] = status.exitstatus
    observed[:socks5_connects] = vm_tun_data_requests(scratch, before, 'socks5', 443)
    check(status.success? && http_status == '200' && connected_address == address && body == PROXY_ORIGIN,
          'HTTPS did not return the fixture response over the synthetic address')
    check(observed[:socks5_connects] == 1, 'The SOCKS5 fixture did not observe one CONNECT for the target hostname')
    checkup = proxy_checkup
    check(checkup.dig('proxy.tun', 'passed') == true && !checkup.key?('proxy.anchor'),
          'The running utun candidate must pass the proxy.tun checkup row')
    observed.merge!(connected_address: connected_address, http_status: 200, origin_body_matched: true,
                    checkup_id: 'proxy.tun')
    yield observed if block_given?
  end
end

def case_tun_02(scratch)
  File.write(File.join(scratch, 'socks-udp-echo'), '')
  vm_tun_data_path(scratch) do |address, observed|
    before = vm_proxy_routing_requests(scratch)
    payload = SecureRandom.random_bytes(32)
    UDPSocket.open(Socket::AF_INET) do |socket|
      socket.connect(address, VM_TUN_UDP_PORT)
      socket.send(payload, 0)
      reply, sender = socket.recvfrom(4096) if IO.select([socket], nil, nil, 5)
      observed[:socks5_datagrams] = vm_tun_data_requests(scratch, before, 'socks5-udp', VM_TUN_UDP_PORT)
      check(reply == payload, 'UDP did not echo the sent payload')
      check(sender.values_at(3, 1) == [address, VM_TUN_UDP_PORT],
            'UDP reply did not come from the synthetic address and port')
      check(observed[:socks5_datagrams] == 1, 'The SOCKS5 fixture did not observe one datagram for the target hostname')
      observed.merge!(reply_address: sender[3], reply_port: sender[1], echoed_bytes: reply.bytesize)
    end
  end
end

def case_tun_09(scratch)
  # The host runner installs the old route before starting this case.
  case_tun_01(scratch) do |observed|
    covers = vm_tun_pool_routes.select do |row|
      row.first.match?(%r{\A198\.19\.(128|192)(\.0)?/(17|18)\z})
    end
    check(covers.length == 1 &&
          %w[198.19.128/17 198.19.128.0/17].include?(covers.first[0]) &&
          covers.first[3] == observed.fetch(:route_interface),
          'Expected only one synthetic /17 on the active proxy utun after migration')
    observed[:synthetic_cover] = covers.first
  end
end
