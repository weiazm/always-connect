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
