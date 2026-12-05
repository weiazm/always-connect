# frozen_string_literal: true

require 'resolv'

def vm_pool_address(socket, id, host)
  query = Resolv::DNS::Message.new(id)
  query.rd = 1
  query.add_question(host, Resolv::DNS::Resource::IN::A)
  socket.send(query.encode, 0)
  check(IO.select([socket], nil, nil, 2), "Timed out resolving synthetic fixture name #{id}")
  reply = Resolv::DNS::Message.decode(socket.recv(4096))
  check(reply.qr == 1 && reply.id == id && reply.rcode == 0 &&
        reply.question.map { |name, _| name.to_s } == [host],
        "Invalid DNS reply for synthetic fixture name #{id}")
  record = reply.answer.dig(0, 2)
  check(reply.answer.size == 1 && record.is_a?(Resolv::DNS::Resource::IN::A) &&
        SYNTHETIC.include?(record.address.to_s),
        "DNS reply outside the synthetic pool for fixture name #{id}")
  record.address.to_s
end

def case_prx_15(scratch)
  vm_case_proxy_fixture(scratch, sites: ['keyword:vm-pool-']) do
    vm_proxy_on
    pid = vm_dns_helper_pid
    before = vm_dns_footprint(pid)
    socket = UDPSocket.new
    socket.connect('127.0.0.1', 53)
    addresses = 5000.times.map { |id| vm_pool_address(socket, id, "vm-pool-#{id}.example") }
    check(addresses.uniq.size == addresses.size, 'Two names share a synthetic address')
    check(vm_pool_address(socket, 5000, 'vm-pool-0.example') == addresses.first,
          'An existing hostname acquired a new synthetic address')
    check(vm_dns_helper_pid == pid && proxy_running?, 'The background service did not survive the DNS checks')
    { addresses: addresses.size, stable_repeat: true,
      footprint_before: before, footprint_after: vm_dns_footprint(pid) }
  ensure
    socket&.close
  end
end
