# Both origins are synthetic fixtures served in the disposable guest.
def case_prx_01(scratch)
  with_proxy_fixture(scratch) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    synthetic = address_after_rule_change(PROXY_HOST, synthetic: true)
    proxied, _, status = proxy_curl(scratch)
    check(status.success? && proxied.strip == PROXY_ORIGIN, 'HTTPS did not reach the SOCKS5 origin')

    cli('split', 'proxy', 'off')
    wait_until(12, 'Only-proxy mode did not stop') { !proxy_running? }
    direct = address_after_rule_change(PROXY_HOST, synthetic: false)
    check(direct.to_s == '203.0.113.31', 'DNS did not return the direct fixture address')
    body, _, status = proxy_curl(scratch)
    check(status.success? && body.strip == 'alwaysconnect-guest-direct-origin', 'HTTPS did not reach the direct origin')
    { synthetic_ipv4: synthetic.to_s, direct_ipv4: direct.to_s,
      proxied_origin: proxied.strip, direct_origin: body.strip }
  end
end
