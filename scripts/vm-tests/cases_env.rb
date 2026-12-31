# Guest-only end-to-end tests for C-08 network environments (DESIGN §148).
# Each case runs strictly inside the disposable guest and gvproxy userspace
# network — never touching the host Mac's network state — and checks login,
# fail-closed drop protection, direct-network recovery on disconnect, split
# proxy & DNS availability, and accurate user-facing notices.

def env_verify_disconnect_restores(session, id, seq, dns_down: false)
  result = chaos_disconnect_within_limit(session, id, seq, dns_down: dns_down)
  check(result[:ok], "Disconnect did not restore direct network within #{CHAOS_DISCONNECT_LIMIT_SECONDS}s: #{result.inspect}")
  result
end

def env_verify_split_proxy_and_dns(scratch, label:)
  vm_proxy_on
  begin
    proxy_ip = wait_until(12, "Split proxy did not answer synthetic IP under #{label}") do
      system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    end
    https_exit = vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s)
    check(https_exit.zero?, "Proxied HTTPS failed under #{label} (exit=#{https_exit})")
    { proxy_ip: proxy_ip.to_s, https_exit: https_exit }
  ensure
    vm_proxy_off rescue nil
  end
end

def env_with_target_server
  orig_user, _, user_st = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
  had_user = user_st.success?
  cli('config', 'set', 'general.auto_connect_on_launch', 'off')
  cli('config', 'set', 'local.on_demand_enabled', 'off')
  cli('config', 'set', 'general.auto_lan', 'on')
  cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: PROTECTION_TARGET }]))
  cli('server', 'select', 'VPN-A')
  command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
  yield
ensure
  if had_user
    Open3.capture3('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', orig_user.strip)
  else
    Open3.capture3('/usr/bin/defaults', 'delete', 'group.com.alwaysconnect.app', 'username')
  end
end

def env_helper_paused_line(keyword)
  lines = cli_json('logs', '--source', 'helper', '--since', '90s').dig('result', 'lines') || []
  lines.reverse.find { |line| line.include?('proxy only: paused (') && line.include?(keyword) }
rescue StandardError
  nil
end

def env_helper_holding_line(keyword)
  lines = cli_json('logs', '--source', 'helper', '--since', '90s').dig('result', 'lines') || []
  lines.reverse.find do |line|
    (line.include?('proxy only: engaged for exit protection (') ||
      line.include?('proxy only: holding exit protection (')) &&
      line.include?(keyword) && line.include?('出口保护')
  end
rescue StandardError
  nil
end

def env_checkup_item(item_id)
  items = cli_json('checkup').dig('result', 'items') || []
  items.find { |item| item['id'] == item_id }
rescue StandardError
  nil
end

# ENV-01 (C-08, vm-approx): IPv6-only network (no IPv4 address or IPv4 DNS on en0).
# Verifies: proxy-only pauses with accurate NoIpv4Dns notice (and holds closed
# when egress protection is active); protected login attempt never leaks IPv6
# and reports clear status; disconnect + IPv4 restoration recovers direct + proxy.
def case_env_01(scratch)
  id = 'ENV-01'
  lifecycle_require_host(id)
  protection_message(id, 'observer')
  observed = {}
  receipt = vm_fault_run(scratch, seconds: 200, offline: 60) do |finish|
    with_proxy_fixture(scratch) do
      env_with_target_server do
        begin
          egress_rule = vm_egress_fixture_rule('VM ENV-01 rule', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS, enabled: false)
          vm_egress_set_rules(egress_rule)
          vm_proxy_on
        baseline_ip = wait_until(10, 'Baseline proxy did not answer before ipv6-only') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        observed[:baseline_proxy_ip] = baseline_ip.to_s

        VMFaults.with_fault('ipv6-only', seconds: 100) do |fault|
          observed[:ipv6_only] = fault.applied
          paused_line = wait_until(22, 'Proxy-only did not pause with NoIpv4Dns notice on IPv6-only network') do
            st = cli_json('status')
            line = env_helper_paused_line('IPv4 DNS')
            line if st.dig('split', 'proxy_running') == false && line
          end
          observed[:paused_notice] = paused_line

          # Turning egress protection on must fail closed instead of dropping DNS/proxy guard.
          cli('drop-protection', 'on')
          cli('egress', 'set', 'on')
          holding_notice = wait_until(22, 'Active egress did not report fail-closed notice on IPv6-only network') do
            line = env_helper_holding_line('IPv4 DNS')
            next unless line
            item = env_checkup_item('proxy.dns')
            { item: item, helper_line: line } if item && item['passed'] == false
          end
          observed[:egress_holding_notice] = holding_notice
          cli('egress', 'set', 'off')

          # Protected connection attempt on IPv6-only must hold closed and block outbound IPv6.
          cli('connect')
          st_conn = wait_until(15, 'Drop protection did not enter holding on IPv6-only network') do
            st = cli_json('status')
            st if st.dig('drop_protection', 'holding') == true
          end
          anchor = protection_anchor(id, 'sample-1')
          observed[:protected_attempt] = {
            state: st_conn.dig('connection', 'state'),
            holding: st_conn.dig('drop_protection', 'holding'),
            last_error: st_conn['last_error'],
            block_rules: anchor['block_rules']
          }
          check(anchor.fetch('block_rules').positive?,
                "Drop protection did not keep blocking rules active on IPv6-only network: #{anchor.inspect}")
          cli('disconnect')
          cli('wait', '--until', 'disconnected', '--timeout', '12')
          observed[:released_on_ipv6] = protection_anchor(id, 'released-1')
        end

        # After IPv4 returns, direct network and split proxy must recover cleanly.
        wait_until(25, 'Direct network did not recover after leaving IPv6-only') { online? }
        recovered_ip = wait_until(25, 'Split proxy did not resume after IPv4 returned') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        check(vm_proxy_https(scratch, PROXY_HOST, recovered_ip.to_s).zero?,
              'Proxied HTTPS did not recover after IPv4 returned')
        observed[:recovered_proxy_ip] = recovered_ip.to_s
      ensure
        cli('egress', 'set', 'off') rescue nil
        vm_egress_set_rules rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'disconnected', '--timeout', '10') rescue nil
        vm_proxy_off rescue nil
      end
      end
    end
    finish.call
  end
  observed.merge(guarded_run_exit: receipt.fetch(:exit))
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-02 (C-08, vm): Quietly dropped large packets / small MTU (1280 physical, 1200 tunnel).
def case_env_02(scratch)
  id = 'ENV-02'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    VMFaults.with_fault('mtu-cap', seconds: 170, parameters: ['1280']) do |mtu_fault|
      observed[:physical_mtu] = mtu_fault.applied
      before_connect = ->(session) { File.write(File.join(session.directory, 'mtu-cap'), "1200\n") }
      connected_case(scratch, id, before_connect: before_connect) do |session|
        begin
          tun = own_tun_interface
          check(tun, 'No VPN utun interface after login under small MTU')
          tun_mtu = command('/sbin/ifconfig', tun)[/\bmtu (\d+)\b/, 1]&.to_i
          observed[:tunnel_mtu] = tun_mtu
          check(tun_mtu == 1200, "Expected tunnel MTU 1200 from gateway, got #{tun_mtu.inspect}")

          own_tun_dns(session.directory, session.options)
          large = connected_timed_capture(
            '/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--fail',
            '--max-time', '8', '--cacert', File.join(session.directory, 'ca.pem'),
            '--resolve', "www.gstatic.com:443:#{OWN_TUN_ANSWER}",
            'https://www.gstatic.com/large',
            limit: 10
          )
          check(large[:ok] && large[:out].bytesize >= 8192,
                "Large HTTPS response through 1200-MTU tunnel failed (ok=#{large[:ok]}, bytes=#{large[:out].bytesize})")
          observed[:large_response_bytes] = large[:out].bytesize
          observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'ENV-02 small MTU')

          # Drop tunnel and confirm fail-closed protection + reconnect still work.
          before = connected_counts(session.directory)
          observed[:reconnect_leak_check] = connected_without_leaks(session) do
            FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
            wait_until(12, 'Staged gateway did not drop tunnel under small MTU') do
              own_tun_events(session.directory, 'tunnel-dropped').any?
            end
            FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
            connected_wait_for_hold
            { reconnected_s: connected_again(session, before) }
          end
          observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
          observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
          observed
        ensure
          FileUtils.rm_f(File.join(session.directory, 'drop-tunnel')) rescue nil
          FileUtils.rm_f(File.join(session.directory, 'mtu-cap')) rescue nil
        end
      end
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

def env_dns_diag(directory)
  {
    scutil_dns: (command('/usr/sbin/scutil', '--dns').lines.first(45).join rescue ''),
    corp_ips: (system_ipv4(OWN_TUN_NAME).map(&:to_s) rescue []),
    gateway_dns_events: (own_tun_events(directory, 'dns').last(6) rescue [])
  }
end

def env_verify_tunnel_dns(session, observed, label, seen_before: nil)
  if seen_before.nil?
    own_tun_dns(session.directory, session.options)
  else
    wait_until(10, 'The system resolver did not use the tunnel DNS') do
      system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER) &&
        own_tun_events(session.directory, 'dns').count { |event| event['name'] == OWN_TUN_NAME } > seen_before
    end
    check(vm_dns_events(session.options.fetch('physical_dns'), OWN_TUN_NAME).empty?,
          'The physical DNS peer received a tunnel-only lookup')
  end
rescue StandardError
  observed[:"dns_diag_#{label}"] = env_dns_diag(session.directory)
  raise
end

# ENV-03 (C-08, vm): Same network, new local IPv4 (DHCP lease IP change on same router).
# Exercises 3 consecutive same-network IP changes (.2 -> .10 -> .2 -> .11) with drop protection ON.
def case_env_03(scratch)
  id = 'ENV-03'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      vm_proxy_on
      begin
        baseline_proxy_ip = wait_until(10, 'Proxy did not answer before DHCP IP change') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        check(vm_proxy_https(scratch, PROXY_HOST, baseline_proxy_ip.to_s).zero?, 'Baseline proxy HTTPS failed')
        observed[:baseline_proxy_ip] = baseline_proxy_ip.to_s

        # Change 1: .2 -> .10 -> .2 (with zero-leak packet capture + settle after rollback)
        observed[:change_1_leak_check] = connected_without_leaks(session) do
          step1 = VMFaults.with_fault('dhcp-renew-ip', seconds: 85, parameters: ['10']) do |lease|
            seen1 = own_tun_events(session.directory, 'dns').count { |e| e['name'] == OWN_TUN_NAME }
            settled_s = connected_settled(session, seconds: 45)
            env_verify_tunnel_dns(session, observed, 'change1', seen_before: seen1)
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after 1st same-network IP change')
            after_ip = wait_until(15, 'Proxy DNS failed after 1st same-network IP change') do
              system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
            end
            check(vm_proxy_https(scratch, PROXY_HOST, after_ip.to_s).zero?,
                  'Proxied HTTPS failed after 1st same-network IP change')
            st = cli_json('status')
            check(st.dig('connection', 'state') == 'connected' && st['last_error'].nil?,
                  "Unexpected status after 1st IP change: #{st.slice('connection', 'last_error').inspect}")
            { step: 1, dhcp_change: lease.applied, settled_s: settled_s, proxy_ip: after_ip.to_s }
          end
          # Change 2: .10 -> .2 (DHCP restore) must settle before positive-control ping
          seen2 = own_tun_events(session.directory, 'dns').count { |e| e['name'] == OWN_TUN_NAME }
          settled_restore_s = connected_settled(session, seconds: 45)
          env_verify_tunnel_dns(session, observed, 'change2', seen_before: seen2)
          check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after 2nd IP change (DHCP restore)')
          step1.merge(restore_settled_s: settled_restore_s)
        end

        # Change 3: .2 -> .11 -> .2 (second independent zero-leak packet capture + settle after rollback)
        observed[:change_3_leak_check] = connected_without_leaks(session) do
          step3 = VMFaults.with_fault('dhcp-renew-ip', seconds: 85, parameters: ['11']) do |lease|
            seen3 = own_tun_events(session.directory, 'dns').count { |e| e['name'] == OWN_TUN_NAME }
            settled_s = connected_settled(session, seconds: 45)
            env_verify_tunnel_dns(session, observed, 'change3', seen_before: seen3)
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after 3rd same-network IP change')
            after_ip = wait_until(15, 'Proxy DNS failed after 3rd same-network IP change') do
              system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
            end
            check(vm_proxy_https(scratch, PROXY_HOST, after_ip.to_s).zero?,
                  'Proxied HTTPS failed after 3rd same-network IP change')
            st = cli_json('status')
            check(st.dig('connection', 'state') == 'connected' && st['last_error'].nil?,
                  "Unexpected status after 3rd IP change: #{st.slice('connection', 'last_error').inspect}")
            { step: 3, dhcp_change: lease.applied, settled_s: settled_s, proxy_ip: after_ip.to_s }
          end
          step3.merge(restore_settled_s: connected_settled(session, seconds: 45))
        end
      ensure
        vm_proxy_off rescue nil
      end
      observed[:settled_after_restore_s] = connected_settled(session, seconds: 45)
      observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
      observed
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-04 (C-08, vm-approx): Personal-hotspot-like /28 narrow subnet where router is DNS.
def case_env_04(scratch)
  id = 'ENV-04'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
      connected_case(scratch, id) do |session|
        begin
          VMFaults.with_fault('second-interface', seconds: 170, parameters: ['hotspot', 'auto', 'primary']) do |hotspot|
            observed[:hotspot] = hotspot.applied
            mask_check = command('/sbin/ifconfig', hotspot.applied.fetch('interface'))
            check(mask_check.include?('0xfffffff0'), "Hotspot bridge netmask is not /28: #{mask_check.lines.grep(/inet /).inspect}")

            seen_before_hotspot = own_tun_events(session.directory, 'dns').count { |e| e['name'] == OWN_TUN_NAME }
            observed[:settled_on_hotspot_s] = connected_settled(session, seconds: 45)
            env_verify_tunnel_dns(session, observed, 'hotspot', seen_before: seen_before_hotspot)
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed on hotspot-like /28 network')
            observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'ENV-04 hotspot /28')

            before = connected_counts(session.directory)
            observed[:reconnect_leak_check] = connected_without_leaks(session) do
              FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
              wait_until(12, 'Staged gateway did not drop tunnel on hotspot network') do
                own_tun_events(session.directory, 'tunnel-dropped').any?
              end
              FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
              connected_wait_for_hold
              { reconnected_s: connected_again(session, before) }
            end
            observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
            # gvproxy's SECOND_ROUTER (192.168.127.253) forwards IP/HTTPS but does not
            # serve DNS on port 53, so verify direct HTTPS recovery by IP while hotspot
            # is active, then confirm full DNS+HTTPS recovery once back on en0.
            observed[:disconnect] = env_verify_disconnect_restores(session, id, seq, dns_down: true)
          end
          wait_until(12, 'Direct DNS+HTTPS did not recover after leaving hotspot') { online? }
          observed
        ensure
          FileUtils.rm_f(File.join(session.directory, 'drop-tunnel')) rescue nil
        end
      end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-05 (C-08, vm): Another VPN active simultaneously (real secondary utun taking
# default route and DNS). Verifies proxy-only pause/egress fail-closed notices,
# neighbor warning, drop-protection hold without leaking over the foreign utun,
# and automatic recovery once the competing utun is removed.
def case_env_05(scratch)
  id = 'ENV-05'
  lifecycle_require_host(id)
  protection_message(id, 'observer')
  observed = {}
  receipt = vm_fault_run(scratch, seconds: 210, offline: 60) do |finish|
    with_proxy_fixture(scratch) do
      env_with_target_server do
        begin
          egress_rule = vm_egress_fixture_rule('VM ENV-05 rule', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS, enabled: false)
          vm_egress_set_rules(egress_rule)
          vm_proxy_on
        baseline_ip = wait_until(10, 'Baseline proxy did not answer before other-vpn') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        observed[:baseline_proxy_ip] = baseline_ip.to_s

        VMFaults.with_fault('other-vpn', seconds: 120) do |vpn|
          observed[:other_vpn] = vpn.applied
          paused_line = wait_until(22, 'Proxy-only did not pause when another VPN took default route') do
            st = cli_json('status')
            line = env_helper_paused_line('别的 VPN')
            line if st.dig('split', 'proxy_running') == false && line
          end
          observed[:paused_notice] = paused_line

          neighbor = env_checkup_item('connection.neighbors')
          observed[:checkup_neighbors] = neighbor
          check(neighbor && neighbor['warning'] == true,
                "Checkup did not warn about competing VPN utun: #{neighbor.inspect}")

          # Egress protection active under competing VPN must hold closed with notice.
          cli('drop-protection', 'on')
          cli('egress', 'set', 'on')
          holding_notice = wait_until(22, 'Active egress did not keep holding notice under competing VPN') do
            line = env_helper_holding_line('别的 VPN')
            next unless line
            item = env_checkup_item('proxy.dns')
            { item: item, helper_line: line } if item && item['passed'] == false
          end
          observed[:egress_holding_notice] = holding_notice
          cli('egress', 'set', 'off')

          # Drop protection during connection attempt must block public traffic (including over foreign utun).
          cli('connect')
          wait_until(15, 'Drop protection did not enter holding under competing VPN') do
            cli_json('status').dig('drop_protection', 'holding') == true
          end
          anchor = protection_anchor(id, 'sample-1')
          probe_exit = protection_https('203.0.113.1', seconds: 3)
          observed[:protected_under_other_vpn] = { block_rules: anchor['block_rules'], probe_exit: probe_exit }
          check(anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit),
                "Traffic leaked while drop protection was active with another VPN: #{observed[:protected_under_other_vpn].inspect}")
          cli('disconnect')
          cli('wait', '--until', 'disconnected', '--timeout', '12')
          observed[:released_under_other_vpn] = protection_anchor(id, 'released-1')
        end

        # Once the competing VPN leaves, direct network and proxy-only must auto-recover.
        wait_until(20, 'Direct network did not recover after competing VPN closed') { online? }
        recovered_ip = wait_until(25, 'Proxy-only did not auto-resume after competing VPN closed') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        check(vm_proxy_https(scratch, PROXY_HOST, recovered_ip.to_s).zero?,
              'Proxied HTTPS did not recover after competing VPN closed')
        observed[:recovered_proxy_ip] = recovered_ip.to_s
      ensure
        cli('egress', 'set', 'off') rescue nil
        vm_egress_set_rules rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'disconnected', '--timeout', '10') rescue nil
        vm_proxy_off rescue nil
      end
      end
    end
    finish.call
  end
  observed.merge(guarded_run_exit: receipt.fetch(:exit))
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-06 (C-08, vm): System proxy configured via PAC auto-configuration script.
def case_env_06(scratch)
  id = 'ENV-06'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  pac_server = TCPServer.new('127.0.0.1', 0)
  pac_port = pac_server.addr.fetch(1)
  pac_running = true
  pac_body = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"
  pac_thread = Thread.new do
    while pac_running
      begin
        next unless IO.select([pac_server], nil, nil, 0.2)

        client = pac_server.accept_nonblock
        client.readpartial(2048) rescue nil
        client.write("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n" \
                     "Content-Length: #{pac_body.bytesize}\r\nConnection: close\r\n\r\n#{pac_body}")
        client.close rescue nil
      rescue IOError, Errno::EBADF, Errno::EAGAIN
        break unless pac_running
      end
    end
  end

  begin
    observed[:pac_port] = pac_port
    with_proxy_fixture(scratch) do
      VMFaults.with_fault('system-pac', seconds: 190, parameters: [pac_port.to_s]) do |pac_fault|
        observed[:system_pac] = pac_fault.applied

        # Phase 1: Full Cisco login, fail-closed protection, split proxy/DNS, and disconnect recovery.
        connected_case(scratch, id) do |session|
          own_tun_dns(session.directory, session.options)
          check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed with PAC enabled')
          observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'ENV-06 PAC connected')
          before = connected_counts(session.directory)
          observed[:reconnect_leak_check] = connected_without_leaks(session) do
            FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
            begin
              wait_until(12, 'Staged gateway did not drop tunnel with PAC enabled') do
                own_tun_events(session.directory, 'tunnel-dropped').any?
              end
            ensure
              FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
            end
            connected_wait_for_hold
            { reconnected_s: connected_again(session, before) }
          end
          observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
          observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
          observed
        end

        # Phase 2: Disconnected + proxy-only mode: verify PAC notice for live vs dead local PAC.
        # CLI `checkup` exposes passed/informational/warning without detail text:
        # live PAC -> informational notice (passed=false, informational=true, warning=false),
        # dead local PAC -> warning notice (passed=false, warning=true).
        vm_proxy_on
        begin
          live_neighbor = wait_until(10, 'Checkup did not report active PAC informational notice') do
            item = env_checkup_item('connection.neighbors')
            item if item && item['passed'] == false && item['informational'] == true && item['warning'] == false
          end
          observed[:live_pac_neighbor] = live_neighbor

          pac_running = false
          pac_server.close rescue nil
          pac_thread.join(2)

          dead_neighbor = wait_until(12, 'Checkup did not warn after local PAC server stopped') do
            item = env_checkup_item('connection.neighbors')
            item if item && item['passed'] == false && item['warning'] == true
          end
          observed[:dead_pac_neighbor] = dead_neighbor
        ensure
          vm_proxy_off rescue nil
        end
      end
    end
    observed
  ensure
    pac_running = false
    pac_server.close rescue nil
    pac_thread.join(2) rescue nil
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-07 (C-08, vm-approx): Internet Sharing style (guest bridge100 + guest ip.forwarding=1).
def case_env_07(scratch)
  id = 'ENV-07'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    VMFaults.with_fault('internet-sharing', seconds: 170) do |sharing|
      observed[:internet_sharing] = sharing.applied
      connected_case(scratch, id) do |session|
        own_tun_dns(session.directory, session.options)
        check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed with guest internet-sharing fixture')
        observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'ENV-07 internet-sharing')

        before = connected_counts(session.directory)
        observed[:reconnect_leak_check] = connected_without_leaks(session) do
          FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
          begin
            wait_until(12, 'Staged gateway did not drop tunnel with internet-sharing fixture') do
              own_tun_events(session.directory, 'tunnel-dropped').any?
            end
          ensure
            FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
          end
          connected_wait_for_hold
          { reconnected_s: connected_again(session, before) }
        end
        observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
        observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
        observed
      end
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-08 (C-08, vm): All outbound UDP blocked on physical interface (except DHCP 67/68).
# Verifies TCP/TLS login succeeds without DTLS stall, drop protection holds closed,
# split proxy (TCP SOCKS5) and tunnel/DoH DNS work over TCP, and disconnect restores direct.
def case_env_08(scratch)
  id = 'ENV-08'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    VMFaults.with_fault('block-udp', seconds: 170) do |udp_fault|
      observed[:block_udp] = udp_fault.applied
      before_connect = ->(session) { FileUtils.touch(File.join(session.directory, 'serve-doh')) }
      connected_case(scratch, id, before_connect: before_connect) do |session|
        begin
          own_tun_dns(session.directory, session.options)
          check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed with physical UDP blocked')
          observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'ENV-08 UDP blocked')

          before = connected_counts(session.directory)
          observed[:reconnect_leak_check] = connected_without_leaks(session) do
            FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
            begin
              wait_until(12, 'Staged gateway did not drop tunnel with UDP blocked') do
                own_tun_events(session.directory, 'tunnel-dropped').any?
              end
            ensure
              FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
            end
            connected_wait_for_hold
            { reconnected_s: connected_again(session, before) }
          end
          observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
          observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
          observed
        ensure
          FileUtils.rm_f(File.join(session.directory, 'drop-tunnel')) rescue nil
          FileUtils.rm_f(File.join(session.directory, 'serve-doh')) rescue nil
        end
      end
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# ENV-10 (DESIGN §148.6, regression, vm): Same-network IPv4 change matrix across
# proxy-only, connected with drop-protection OFF, reconnecting, awaiting approval,
# and offline 25s -> return with new IP.
def case_env_10(scratch)
  id = 'ENV-10'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    # 1. Proxy-only mode (disconnected): same-network IP change keeps proxy DNS + HTTPS working.
    vm_proxy_on
    begin
      baseline_ip = wait_until(10, 'Proxy-only did not answer before IP change') do
        system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
      end
      check(vm_proxy_https(scratch, PROXY_HOST, baseline_ip.to_s).zero?, 'Proxy-only baseline HTTPS failed')
      VMFaults.with_fault('dhcp-renew-ip', seconds: 60, parameters: ['13']) do |lease|
        after_ip = wait_until(15, 'Proxy-only DNS failed after same-network IP change') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        check(vm_proxy_https(scratch, PROXY_HOST, after_ip.to_s).zero?,
              'Proxy-only HTTPS failed after same-network IP change')
        observed[:proxy_only] = { dhcp_change: lease.applied, proxy_ip: after_ip.to_s }
      end
    ensure
      vm_proxy_off rescue nil
    end

    # 2. Awaiting phone approval / login-prep: hold approval, change IP, then release approval.
    before_connect = ->(session) { FileUtils.touch(File.join(session.directory, 'hold-approval')) }
    during_login = lambda do |session|
      wait_until(30, 'Gateway did not enter approval-pending before IP change') do
        own_tun_events(session.directory, 'approval-pending').any?
      end
      VMFaults.with_fault('dhcp-renew-ip', seconds: 70, parameters: ['14']) do |lease|
        FileUtils.rm_f(File.join(session.directory, 'hold-approval'))
        cli('wait', '--until', 'connected', '--timeout', '35')
        observed[:awaiting_approval] = { dhcp_change: lease.applied }
      end
      connected_settled(session, seconds: 45)
    end
    connected_case(scratch, id, before_connect: before_connect, during_login: during_login) do |session|
      begin
        settled_s = connected_settled(session, seconds: 45)
        own_tun_dns(session.directory, session.options)
        check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after approval-time IP change')
        observed[:awaiting_approval] = (observed[:awaiting_approval] || {}).merge(settled_s: settled_s)

        # 3. Connected with drop-protection OFF: same-network IP change recovers without engaging PF hold.
        cli('drop-protection', 'off')
        VMFaults.with_fault('dhcp-renew-ip', seconds: 70, parameters: ['15']) do |lease|
          settled_s = connected_settled(session, seconds: 45)
          env_verify_tunnel_dns(session, observed, 'dp_off')
          check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed with drop-protection OFF after IP change')
          st = cli_json('status')
          check(st.dig('drop_protection', 'holding') == false,
                "Drop-protection OFF unexpectedly engaged holding: #{st['drop_protection'].inspect}")
          observed[:drop_protection_off] = { dhcp_change: lease.applied, settled_s: settled_s }
          # Re-enable drop protection before rolling back DHCP so rollback stays protected.
          cli('drop-protection', 'on')
        end
        connected_settled(session, seconds: 45)

        # 4. Reconnecting state: drop tunnel -> change IP while retrying -> release drop -> zero-leak reconnect.
        before = connected_counts(session.directory)
        observed[:reconnecting] = connected_without_leaks(session) do
          FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
          wait_until(12, 'Gateway did not drop tunnel for reconnecting IP change') do
            own_tun_events(session.directory, 'tunnel-dropped').any?
          end
          connected_wait_for_hold
          step4 = VMFaults.with_fault('dhcp-renew-ip', seconds: 75, parameters: ['16']) do |lease|
            FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
            reconnected_s = begin
              connected_again(session, before)
            rescue StandardError
              observed[:dns_diag_reconnecting_again] = env_dns_diag(session.directory)
              raise
            end
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after reconnecting IP change')
            { dhcp_change: lease.applied, reconnected_s: reconnected_s }
          end
          step4.merge(restore_settled_s: connected_settled(session, seconds: 45))
        end

        # 5. Offline ~22s then return with new IP on same router: zero-leak & automatic recovery.
        observed[:offline_then_new_ip] = connected_without_leaks(session) do
          VMFaults.with_fault('no-address', seconds: 45) do
            sleep(22)
          end
          step5 = VMFaults.with_fault('dhcp-renew-ip', seconds: 75, parameters: ['17']) do |lease|
            settled_s = connected_settled(session, seconds: 45)
            env_verify_tunnel_dns(session, observed, 'offline_new_ip')
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed after offline return with new IP')
            { dhcp_change: lease.applied, settled_s: settled_s }
          end
          step5.merge(restore_settled_s: connected_settled(session, seconds: 45))
        end

        observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
        observed
      ensure
        FileUtils.rm_f(File.join(session.directory, 'hold-approval')) rescue nil
        FileUtils.rm_f(File.join(session.directory, 'drop-tunnel')) rescue nil
        cli('drop-protection', 'on') rescue nil
      end
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

def env_11_subnet_addr_present?(ifconfig_out, subnet_prefix)
  ifconfig_out.match?(/^\s*inet #{Regexp.escape(subnet_prefix)}\.\d+\b/)
end

def env_11_lan_route_present?(netstat_out, iface, subnet_prefix)
  netstat_out.lines.any? do |line|
    cols = line.split
    cols.length >= 4 &&
      (cols[0] == subnet_prefix || cols[0] == "#{subnet_prefix}.0/24") &&
      cols[1].start_with?('link#') &&
      cols[3] == iface
  end
end

# Sample kernel LAN subnet route alongside whether `iface` holds an IPv4
# address in `subnet_prefix` both BEFORE and AFTER reading the route table.
# During `networksetup -setmanual` / `-setdhcp`, macOS removes the old IPv4
# address first (naturally removing the interface subnet route for ~0.5-1 s
# until the new address is added). Only a missing subnet route while `iface`
# has a subnet address both before and after counts as an illegal deletion.
def env_11_sample_lan_route(iface, subnet_prefix)
  if_before, _, st_b = Open3.capture3('/sbin/ifconfig', iface)
  return { status: :error, table: 'ifconfig-before-failed' } unless st_b.success?

  netstat_out, _, st_n = Open3.capture3('/usr/sbin/netstat', '-rn', '-f', 'inet')
  return { status: :error, table: 'netstat-failed' } unless st_n.success?

  if_after, _, st_a = Open3.capture3('/sbin/ifconfig', iface)
  return { status: :error, table: 'ifconfig-after-failed' } unless st_a.success?

  addr_before = env_11_subnet_addr_present?(if_before, subnet_prefix)
  addr_after = env_11_subnet_addr_present?(if_after, subnet_prefix)
  route_ok = env_11_lan_route_present?(netstat_out, iface, subnet_prefix)
  if route_ok
    { status: :ok, addr_before: addr_before, addr_after: addr_after }
  elsif !addr_before || !addr_after
    { status: :no_addr, addr_before: addr_before, addr_after: addr_after }
  else
    { status: :missing_with_addr, addr_before: addr_before, addr_after: addr_after,
      table: netstat_out.lines.first(25).join }
  end
end

# ENV-11 (DESIGN §148.6, regression, vm): Router is also local DNS; during a
# same-network IPv4 change (.2 -> .12 -> .2), continuously sample kernel IPv4
# routes and prove the system LAN subnet route (192.168.127 link# en0) NEVER
# disappears while en0 holds an address in that subnet, and the router stays
# reachable throughout.
def case_env_11(scratch)
  id = 'ENV-11'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }

  connected_case(scratch, id) do |session|
    router = session.options.fetch('router', '192.168.127.1')
    iface = session.options.fetch('physical_interface', 'en0')
    subnet_prefix = router.split('.')[0, 3].join('.')
    baseline = env_11_sample_lan_route(iface, subnet_prefix)
    check(baseline[:status] == :ok, "Baseline LAN subnet route missing on #{iface} before ENV-11: #{baseline.inspect}")
    observed[:router_as_dns] = router
    observed[:subnet_prefix] = subnet_prefix
    # Enable a direct split rule so manages_split_dns() is true and the engine
    # actually collects physical local_dns (containing the router) into critical_paths().
    cli('config', 'set', 'split.direct.rules', JSON.generate(['full:direct-dns-trigger.example']))
    cli('split', 'direct', 'on')

    VMFaults.with_fault('dns-servers', seconds: 130, parameters: [router]) do |dns_fault|
      observed[:dns_fault] = dns_fault.applied
      observed[:leak_check] = connected_without_leaks(session) do
        # Start high-frequency LAN route sampling BEFORE dhcp-renew-ip so BOTH the
        # .2 -> .12 transition and the .12 -> .2 rollback are continuously covered.
        sampling = true
        sample_lock = Mutex.new
        samples = 0
        ok_samples = 0
        no_addr_samples = 0
        missing = []
        record_sample = lambda do
          res = env_11_sample_lan_route(iface, subnet_prefix)
          sample_lock.synchronize do
            samples += 1
            case res[:status]
            when :ok
              ok_samples += 1
            when :no_addr
              no_addr_samples += 1
            else
              missing << res.merge(sample: samples) if missing.length < 3
            end
          end
        end
        record_sample.call
        sampler = Thread.new do
          while sampling
            record_sample.call
            sleep 0.1
          end
        end
        step = nil
        restore_settled_s = nil
        begin
          step = VMFaults.with_fault('dhcp-renew-ip', seconds: 85, parameters: ['12']) do |lease|
            seen_before = own_tun_events(session.directory, 'dns').count { |e| e['name'] == OWN_TUN_NAME }
            settled_s = connected_settled(session, seconds: 45)
            env_verify_tunnel_dns(session, observed, 'router_as_dns', seen_before: seen_before)
            check(chaos_tunnel_web_ok?(session), 'Tunnel web check failed when router is DNS after IP change')
            ping = connected_timed_capture('/sbin/ping', '-c', '1', '-t', '2', router, limit: 4)
            check(ping[:ok], "Router #{router} became unreachable after IP change (LAN route lost?)")
            record_sample.call
            {
              dhcp_change: lease.applied,
              settled_s: settled_s,
              router_ping_ok: true
            }
          end
          restore_settled_s = connected_settled(session, seconds: 45)
          record_sample.call
        ensure
          sampling = false
          sampler.join(2) rescue nil
        end
        check(ok_samples >= 2 && missing.empty?,
              "Kernel LAN subnet route #{subnet_prefix} disappeared while #{iface} held a subnet address (samples=#{samples}, ok=#{ok_samples}, no_addr=#{no_addr_samples}, missing=#{missing.inspect})")
        after = env_11_sample_lan_route(iface, subnet_prefix)
        check(after[:status] == :ok, "Kernel LAN subnet route #{subnet_prefix} missing after rollback: #{after.inspect}")
        step.merge(
          lan_samples: samples,
          lan_ok_samples: ok_samples,
          lan_no_addr_samples: no_addr_samples,
          lan_missing_samples: missing.length,
          restore_settled_s: restore_settled_s,
          lan_route_after_rollback: true
        )
      end
    end

    helper_lines = cli_json('logs', '--source', 'helper', '--since', '120s').dig('result', 'lines') || []
    # Match both network_log::route_result's real success format (`[route] delete direct-network ok=N`)
    # and any failed delete mentioning the subnet prefix.
    lan_deletes = helper_lines.select do |line|
      line.include?('delete direct-network') ||
        (line.include?('delete') && (line.include?("#{subnet_prefix}.0/24") || line.include?("#{subnet_prefix}/24")))
    end
    observed[:helper_lan_delete_lines] = lan_deletes
    check(lan_deletes.empty?, "Helper attempted to delete LAN subnet route: #{lan_deletes.inspect}")

    observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
    observed
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

public :case_env_01, :case_env_02, :case_env_03, :case_env_04,
       :case_env_05, :case_env_06, :case_env_07, :case_env_08, :case_env_10, :case_env_11
