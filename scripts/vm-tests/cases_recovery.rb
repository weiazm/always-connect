# Guest-only. The host observes the system dialog before allowing the
# mutation, and approves the same Recover action through the guest console.

def recovery_require_pending(output, worker)
  return if worker.alive? && !IO.select([output], nil, nil, 0)

  raise VMFaults::Error.new('inject-failed', 'The Recover command is no longer waiting for guest authorization')
end

def recovery_with_console(id)
  lifecycle_wait(id, 'recover', 30)
  Open3.popen2(CLI, '--json', 'recover', err: File::NULL) do |input, output, worker|
    input.close
    begin
      recovery_require_pending(output, worker)
      lifecycle_mark(id, 'recover-started')
      yield output, worker if block_given?
      check(worker.join(65), 'The guest Recover command did not finish')
      lifecycle_mark(id, 'recover-returned')
      reply = JSON.parse(output.read)
      check(worker.value.success? && reply['ok'] == true && reply['result'].is_a?(Hash),
            'The guest Recover command did not return success')
    ensure
      if worker.alive?
        cli_case_kill(worker.pid, 'TERM')
        worker.join
      end
    end
  end
end

def recovery_idle?(state)
  state.fetch(:connection) == 'disconnected' &&
    state.values_at(:holding, :proxy_on, :proxy_running, :egress_on, :egress_active) == [false] * 5
end

def recovery_verify_unchanged(before_mode, after_mode, before_snapshot, after_snapshot)
  observed = { recover_exit: 0, status_unchanged: before_mode == after_mode,
               settings_unchanged: FileUtils.compare_file(before_snapshot, after_snapshot) }
  unless observed.values_at(:status_unchanged, :settings_unchanged) == [true, true]
    raise VMFaults::Error.new('fail', 'Idle Recover changed the guest settings or activity', observed)
  end
  observed
end

public def case_rcv_03(scratch)
  id = 'RCV-03'
  lifecycle_require_host(id)
  before_mode = lifecycle_status
  unless recovery_idle?(before_mode)
    raise VMFaults::Error.new('blocked', 'Expected a disconnected guest with proxy and protection idle')
  end
  before_snapshot = cli_case_snapshot(scratch, 'before-recover')
  lifecycle_mark(id, 'ready')
  recovery_with_console(id)
  after_mode = lifecycle_status
  after_snapshot = cli_case_snapshot(scratch, 'after-recover')
  lifecycle_mark(id, 'recovered')
  lifecycle_wait(id, 'network-observed', 40)
  recovery_verify_unchanged(before_mode, after_mode, before_snapshot, after_snapshot)
end

def recovery_save_proxy_rule(id, output, worker, rules)
  lifecycle_wait(id, 'edit-while-pending', 27)
  recovery_require_pending(output, worker)
  proxy_config('proxy.rules', rules)
  check(setting('proxy.0.rules') == rules, 'The requested proxy rule was not saved before authorization')
  recovery_require_pending(output, worker)
  lifecycle_mark(id, 'rule-saved')
end

def recovery_verify_proxy_rule(scratch, target, rules)
  paused = wait_until(14, 'Recover did not leave the proxy paused') do
    state = lifecycle_status
    state if recovery_idle?(state) && setting('local.proxies_paused') == true
  end
  check(setting('proxy.0.rules') == rules, 'The rule saved during authorization was lost during Recover')
  # Prime the system with the original address while the proxy is paused.
  direct = vm_proxy_fixture_ip(target, VM_PROXY_DIRECT_IP)
  before = vm_proxy_routing_requests(scratch)
  cli('split', 'proxy', 'on')
  started = lifecycle_now
  address = address_after_rule_change(target, synthetic: true)
  elapsed_ms = ((lifecycle_now - started) * 1000).round
  https_exit = vm_proxy_https(scratch, target, address)
  requests = vm_proxy_routing_new_requests(scratch, before)
  forwarded = requests.any? { |row| row.values_at('transport', 'host', 'port') == ['socks5', target, 443] }
  check(forwarded && proxy_running?, 'The new matching HTTPS request did not use the guest SOCKS5 route')
  { recover_exit: 0, paused_state: paused, new_rules_saved: rules,
    direct_address_before_enable: direct, synthetic_address_after_enable: address.to_s,
    dns_switch_ms: elapsed_ms, https_exit: https_exit, matching_socks5_connect: forwarded }
end

public def case_imm_09(scratch)
  id = 'IMM-09'
  target = 'vm-egress-other.example'
  rules = [PROXY_RULE, "full:#{target}"]
  lifecycle_require_host(id)
  unless recovery_idle?(lifecycle_status)
    raise VMFaults::Error.new('blocked', 'Expected an idle guest before starting the only-proxy fixture')
  end
  vm_case_proxy_fixture(scratch) do
    # Start the initial route through the fixture snapshot so the setup
    # doesn't race the switch's automatic SOCKS5 health CONNECT.
    vm_proxy_settings(scratch) { |settings| settings['proxiesPaused'] = false }
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    check(setting('proxy.0.rules') == [PROXY_RULE], 'The new rule was already enabled before Recover')
    vm_proxy_fixture_ip(target, VM_PROXY_DIRECT_IP)
    vm_proxy_routing_visit(scratch, 'socks5')
    lifecycle_mark(id, 'ready')
    recovery_with_console(id) { |output, worker| recovery_save_proxy_rule(id, output, worker, rules) }
    recovery_verify_proxy_rule(scratch, target, rules)
  end
end
