require 'minitest/autorun'
require_relative 'vm-tests/faults'
require_relative 'vm-tests/fixtures'

class TunCrashMeasurementTest < Minitest::Test
  BEFORE = { state: 'utun-host', interface: 'utun4', exact_host: true }.freeze
  MISSING = { state: 'no-route' }.freeze

  def route_reply(destination:, flags:, interface:, mask: nil)
    output = "destination: #{destination}\ninterface: #{interface}\nflags: <#{flags}>\n"
    output += "mask: #{mask}\n" if mask
    [output, '', 0]
  end

  def lookup(reply)
    capture = lambda do |*args, limit:|
      assert_equal ['/sbin/route', '-n', 'get', '-inet', '192.0.2.55'], args
      assert_equal 2, limit
      reply
    end
    VMFaults.stub(:capture, capture) { VMFaults.tun_crash_route }
  end

  def test_only_exact_live_utun_route_is_a_proxy_sample
    assert_equal BEFORE, lookup(route_reply(destination: '192.0.2.55', flags: 'UP,HOST', interface: 'utun4'))
    assert_equal BEFORE, lookup(route_reply(destination: '192.0.2.55', mask: '255.255.255.255',
                                            flags: 'UP,STATIC', interface: 'utun4'))
    assert_equal 'other-route', lookup(route_reply(destination: '192.0.2.55', flags: 'UP,HOST', interface: 'lo0'))[:state]
    assert_equal 'other-route', lookup(route_reply(destination: '192.0.2.0', flags: 'UP', interface: 'utun4'))[:state]
    assert_equal 'reject-or-blackhole',
                 lookup(route_reply(destination: '192.0.2.55', flags: 'UP,HOST,REJECT', interface: 'utun4'))[:state]
  end

  def test_lookup_failure_is_distinct_from_route_absence
    assert_equal MISSING, lookup(['', 'route: route has not been found', 1])
    assert_raises(VMFaults::Error) { lookup(['', 'route: permission denied', 1]) }
    assert_raises(VMFaults::Error) { lookup(['unexpected output', '', 0]) }
  end

  def test_live_uplink_refuses_the_measurement
    VMFaults.stub(:read, "lo0 utun4 en0\n") do
      error = assert_raises(VMFaults::Error) { VMFaults.require_tun_crash_isolation! }
      assert_equal 'blocked', error.status
    end
    VMFaults.stub(:read, "lo0 utun4\n") { VMFaults.require_tun_crash_isolation! }
  end

  def test_loopback_fixture_answers_the_guard_head_without_a_body
    request = "HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    peer = StringIO.new(request.dup)
    http_response(peer, nil)
    response = peer.string.delete_prefix(request)
    assert_match(/\AHTTP\/1\.1 200 OK\r\n/, response)
    assert_equal '', response.split("\r\n\r\n", 2).fetch(1)
  end

  def test_failed_signal_has_no_route_sample_or_command_receipt
    refused = VMFaults::Error.new('inject-failed', 'Expected refusal')
    VMFaults.stub(:read, ->(*, **) { raise refused }) do
      error = assert_raises(VMFaults::Error) { VMFaults.observe_tun_crash(BEFORE, 200) }
      refute error.observed.key?(:signal_command_ms)
      assert_equal 0, error.observed[:samples]
    end
  end

  def observe(routes, pids)
    clock = 0.0
    signal = lambda do |*args, limit:|
      assert_equal ['/bin/launchctl', 'kill', 'SIGKILL', 'system/com.alwaysconnect.app.helper'], args
      assert_equal 2, limit
      clock += 0.02
    end
    sample = lambda do
      clock += 0.005
      routes.length > 1 ? routes.shift : routes.fetch(0)
    end
    helper = lambda do
      clock += 0.005
      pids.length > 1 ? pids.shift : pids.fetch(0)
    end
    VMFaults.stub(:read, signal) do
      VMFaults.stub(:now, -> { clock }) do
        VMFaults.stub(:sleep, ->(duration) { clock += duration }) do
          VMFaults.stub(:tun_crash_route, sample) do
            VMFaults.stub(:tun_crash_helper_pid, helper) { VMFaults.observe_tun_crash(BEFORE, 200) }
          end
        end
      end
    end
  end

  def test_reused_interface_is_confirmed_after_loss_and_process_replacement
    result = observe([BEFORE, MISSING, BEFORE], [200, nil, 201])
    assert_equal 'replacement-observed', result[:outcome]
    assert_equal 'no-route', result.dig(:first_non_utun_sample, :state)
    assert_equal 20, result[:signal_command_ms]
    assert_equal 145, result.dig(:replacement_route_sample, :completed_ms)
    assert_equal 150, result[:replacement_helper_seen_ms]
    assert_equal 60, result[:max_route_sample_gap_ms]
  end

  def test_different_utun_and_new_pid_can_confirm_replacement_when_gap_is_missed
    result = observe([BEFORE.merge(interface: 'utun5')], [201])
    assert_equal 'replacement-observed', result[:outcome]
    refute result.key?(:first_non_utun_sample)
  end

  def test_same_utun_and_new_pid_alone_do_not_confirm_replacement
    result = observe([BEFORE], [201])
    assert_equal 'replacement-unconfirmed-without-observed-route-loss', result[:outcome]
    refute result.key?(:replacement_route_sample)
  end

  def test_loss_with_no_observed_replacement_is_a_window_result
    result = observe([MISSING], [nil])
    assert_equal 'window-ended-without-observed-replacement', result[:outcome]
    assert_operator result[:samples], :>, 1
    assert_operator result.dig(:last_sample, :completed_ms), :<=, 25_020
    refute result.key?(:replacement_route_sample)
  end
end
