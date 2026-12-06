# Guest-only. The host stages the synthetic direct origin and root-private
# read-only observer. The registered child keeps the run armed across quit.

def vm_proxy_quit_empty?(state)
  state.values_at('dns_tcp', 'dns_udp', 'filter_rules', 'nat_rules') == [0, 0, 0, 0] &&
    state.fetch('synthetic_routes').empty? && !vm_proxy_tun_present?
end

def vm_proxy_quit_direct_https(scratch)
  address = address_after_rule_change(PROXY_HOST, synthetic: false).to_s
  check(address == VM_PROXY_DIRECT_IP, 'The guest did not resolve the direct HTTPS fixture')
  requests = vm_proxy_routing_requests(scratch)
  # Use normal system DNS and the fixture CA for the direct path.
  output, _, status = proxy_curl(scratch, '--ipv4', '--write-out', "\n%{remote_ip}\n%{http_code}\n")
  response = output.lines.map(&:strip).reject(&:empty?)
  check(status.success? && response == [VM_PROXY_DIRECT_ORIGIN, address, '200'],
        "Direct fixture HTTPS did not work with the App closed (curl #{status.exitstatus})")
  check(vm_proxy_routing_new_requests(scratch, requests).empty?, 'Direct HTTPS reached a proxy fixture')
  { address: address, http_status: 200, curl_exit: status.exitstatus }
end

def vm_proxy_quit_proxied_https(scratch)
  address = address_after_rule_change(PROXY_HOST, synthetic: true)
  exit_status = vm_proxy_https(scratch, PROXY_HOST, address)
  { synthetic_address: address.to_s, origin: PROXY_ORIGIN, curl_exit: exit_status }
end

def case_prx_14(scratch)
  baseline = VMFaults.inspect_guest('proxy-runtime')
  check(vm_proxy_quit_empty?(baseline), 'The guest had proxy network state before the quit fixture started')
  vm_case_proxy_fixture(scratch) do
    direct_baseline = vm_proxy_quit_direct_https(scratch)
    vm_proxy_on
    before_visit = vm_proxy_quit_proxied_https(scratch)
    before = VMFaults.inspect_guest('proxy-runtime')
    before['proxy_tun'] = vm_proxy_route_tun(before_visit.fetch(:synthetic_address))
    pf_counts = before.values_at('filter_rules', 'nat_rules')
    expected_path = before['proxy_tun'] ? pf_counts == [0, 0] : pf_counts.all?(&:positive?)
    check(before.values_at('dns_tcp', 'dns_udp').all?(&:positive?) && expected_path &&
          before.fetch('synthetic_routes').any? { |route| route.match?(/\A198\.19\.128(?:\.0)?\/17\z/) },
          'The running proxy did not install both DNS listeners and its expected forwarding path')

    begin
      quit_app
      closed = wait_until(10, 'Proxy DNS listeners, PF anchor or synthetic routes remained after app quit') do
        observed = VMFaults.inspect_guest('proxy-runtime')
        observed if vm_proxy_quit_empty?(observed)
      end
      direct = vm_proxy_quit_direct_https(scratch)
      _, _, app = Open3.capture3('/usr/bin/pgrep', '-fx', Regexp.escape(APP_EXECUTABLE))
      check(app.exitstatus == 1 && !File.exist?(File.join(CONTROL_DIR, 'control.sock')),
            'The App reopened before the closed-state checks finished')
    ensure
      command('/usr/bin/open', '-g', APP)
      wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
    end

    wait_until(20, 'The reopened App did not restore the saved only-proxy session') do
      cli_json('status').fetch('split').values_at('proxy', 'proxy_running') == [true, true]
    end
    reopened = vm_proxy_quit_proxied_https(scratch)
    { direct_baseline: direct_baseline, before_quit: before.merge('visit' => before_visit),
      while_closed: closed.merge('direct_https' => direct),
      reopened_from_settings: reopened }
  end
end

public :case_prx_14
