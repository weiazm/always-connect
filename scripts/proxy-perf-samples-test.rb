require 'minitest/autorun'
require_relative 'vm-tests/cases_proxy_perf'

class ProxyPerfSamplesTest < Minitest::Test
  def check(condition, message)
    raise message unless condition
  end

  def test_only_complete_samples_after_startup_contribute_to_medians
    rows = "71 1G - 99\n72 2G 10 10\n71 4M+ 1 101\n71 3072K 0.5% 102\n71 6M - 2 106\n71 5M 3 109\n"
    result = vm_proxy_perf_samples(rows, 71)
    assert_equal 4, result[:samples].size
    assert_equal({ footprint_bytes: 4.5 * 1024**2, cpu_percent: 1.5, idle_wakeups_per_second: 2.5 }, result[:medians])
  end

  def test_missing_sample_cannot_be_reported_as_a_median
    assert_raises(RuntimeError) { vm_proxy_perf_samples("71 4M 1 2\n" * 4, 71) }
  end

  def test_idle_counter_reset_invalidates_the_sample
    assert_raises(RuntimeError) { vm_proxy_perf_samples("71 4M 1 10\n" * 4 + "71 4M 1 9\n", 71) }
  end

  def test_unavailable_wakeups_still_preserve_cpu_and_footprint
    rows = "71 4M - 2,000\n71 4M 1 2,002+\n" + "71 4M 2 N/A\n" * 3
    result = vm_proxy_perf_samples(rows, 71)
    assert_equal({ footprint_bytes: 4 * 1024**2, cpu_percent: 2.0, idle_wakeups_per_second: nil }, result[:medians])
    assert_equal 2, result[:samples].first[:idle_wakeups_per_second]
  end
end
