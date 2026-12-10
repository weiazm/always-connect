# The native editor owns proxy link input. Read saved values and verify the
# selected listener through the public CLI and system resolver.

def vm_proxy_input_case(id, scratch, change:)
  lifecycle_require_host(id)
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    baseline = cli_case_snapshot(scratch, 'before-proxy-editor')
    if change
      proxy_config('proxy.rules', [" \t#{PROXY_RULE} \n"])
      check(setting('proxy.0.rules') == [PROXY_RULE], 'The stored proxy rule retained outer whitespace')
    end
    lifecycle_mark(id, 'proxy-input-ready', { valid_port: fixture.fetch('second_proxy') })
    lifecycle_wait(id, 'proxy-input-complete', 145)

    peer = change ? second : scratch
    if change
      after = JSON.parse(File.read(cli_case_snapshot(scratch, 'after-proxy-editor')))
      route = after.fetch('settings').fetch('proxyRoutes').fetch(0)
      check(route.values_at('host', 'port', 'sites') == ['127.0.0.1', fixture.fetch('second_proxy'), [PROXY_RULE]],
            'The editor did not save the normalized link and rule')
    else
      cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after-proxy-editor'), bytes: true)
    end
    count = vm_proxy_routing_requests(peer).size
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    connects = vm_proxy_routing_requests(peer).drop(count)
    check(connects.any? { |row| row.values_at('transport', 'host', 'port') == ['socks5', PROXY_HOST, 443] },
          'The expected proxy listener did not receive the HTTPS connection')
    { normalized: change, snapshot_unchanged: !change, expected_listener_confirmed: true }
  end
end

public def case_prx_10(scratch)
  vm_proxy_input_case('PRX-10', scratch, change: true)
end

public def case_prx_11(scratch)
  vm_proxy_input_case('PRX-11', scratch, change: false)
end
