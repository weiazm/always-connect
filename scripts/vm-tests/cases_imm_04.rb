# Guest-only. The host samples the guest's private helper log while the
# guarded child holds the final rules, before the fixture restores settings.

public def case_imm_04(scratch)
  id = 'IMM-04'
  lifecycle_require_host(id)
  removed = ['full:vm-unmatched.example']
  added = removed + [PROXY_RULE]

  vm_case_proxy_fixture(scratch, sites: added) do
    direct = vm_proxy_fixture_ip(PROXY_HOST, VM_PROXY_DIRECT_IP)
    vm_proxy_on
    check(setting('proxy.0.rules') == added, 'Expected the measured rule to be present before the burst')
    # Let the setup change settle before the host measures appended log lines.
    sleep 1.1
    lifecycle_mark(id, 'ready')
    lifecycle_wait(id, 'start-burst', 15)

    started = vm_proxy_now
    20.times do |index|
      proxy_config('proxy.rules', index.even? ? removed : added)
    end
    elapsed = vm_proxy_now - started
    observed = { changes: 20, elapsed_ms: (elapsed * 1000).round, baseline_ipv4: direct.to_s }
    if elapsed > 5
      raise VMFaults::Error.new('fail', 'Twenty successful rule changes took more than five seconds', observed)
    end

    final_rules = setting('proxy.0.rules')
    check(final_rules == added, 'The last rule write did not leave the added rule saved')
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
    check(proxy_running?, 'Only-proxy mode was no longer running after the burst')

    # §93.1 allows one second of reroute coalescing. Include the final flush.
    sleep 1.1
    lifecycle_mark(id, 'burst-finished')
    lifecycle_wait(id, 'log-observed', 20)
    observed.merge(final_rules: final_rules, final_ipv4: address.to_s, proxy_running: true, https_exit: https_exit)
  end
end
