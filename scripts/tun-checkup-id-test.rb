require 'minitest/autorun'
require_relative 'vm-tests/proxy_checks'

class TunCheckupIdTest < Minitest::Test
  def command(*args)
    assert_equal ['/sbin/ifconfig', '-a'], args
    @interfaces
  end

  def test_uses_the_tunnel_id_for_the_product_interface
    @interfaces = "utun7: flags=8051<UP>\n\tinet 198.19.255.249 --> 198.19.255.250 netmask 0xffffffff\n"
    assert vm_proxy_tun_present?
    assert_equal 'proxy.tun', vm_proxy_checkup_row_id
  end

  def test_an_unrelated_tunnel_does_not_prove_proxy_tun
    @interfaces = "utun2: flags=8051<UP>\n\tinet 192.0.2.10 --> 192.0.2.11 netmask 0xffffffff\n"
    refute vm_proxy_tun_present?
    assert_equal 'proxy.tun', vm_proxy_checkup_row_id
  end
end
