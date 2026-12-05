# Guest-only. host.py holds a launchd-owned loopback UDP/53 socket while
# this registered child requests the only-proxy session.

def case_prx_09(scratch)
  id = 'PRX-09'
  vm_case_proxy_fixture(scratch) do
    cli('split', 'proxy', 'on')
    lifecycle_mark(id, 'startup-dns-requested')
    lifecycle_wait(id, 'startup-dns-released', 90)
    release = JSON.parse(File.read(File.join(lifecycle_case_dir(id), 'startup-dns-released')))
    check(!release['error'], release['error'])
    occupied = release.fetch('occupied')
    check(occupied.values_at('proxy_requested', 'proxy_running') == [true, false] && occupied.fetch('panel_reason'),
          'Missing evidence that the requested proxy was stopped and reported the DNS conflict')

    released = vm_proxy_now
    wait_until(40, 'Only-proxy mode did not start automatically after the conflicting DNS socket closed') { proxy_running? }
    recovery_ms = ((vm_proxy_now - released) * 1000).round
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    exit_status = vm_proxy_https(scratch, PROXY_HOST, address)
    { while_occupied: occupied, wait_after_release_receipt_ms: recovery_ms,
      recovered_visit: { synthetic_address: address.to_s, origin: PROXY_ORIGIN, curl_exit: exit_status } }
  end
end

public :case_prx_09
