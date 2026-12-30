# Read-only loopback release fixture for the signed App.
require 'digest'
require_relative 'fixtures'

VM_APP_RELEASE = '99.0.0'.freeze
VM_GEO_OLD_TAG = '20261124090120'.freeze
VM_GEO_NEW_TAG = '20261125090120'.freeze
VM_GEO_LIST = 'vm-update'.freeze
VM_GEO_DOWNLOAD = "/download/#{VM_GEO_NEW_TAG}/dlc.dat".freeze

def update_feed_payload(base)
  release = lambda do |version, draft: false, prerelease: false, body: ''|
    archive = "AlwaysConnect-#{version}-macos-arm64.zip"
    assets = [archive, "#{archive}.sha256"].map do |name|
      { name: name, size: 1, browser_download_url: "#{base}/assets/#{name}" }
    end
    { tag_name: "v#{version}", draft: draft, prerelease: prerelease, assets: assets, body: body,
      html_url: "https://github.com/example/alwaysconnect/releases/tag/v#{version}" }
  end
  notes_latest = "### 主要变化\n- **双网卡切换更稳**：测试说明\n- **更新提示列出主要变化**：测试说明\n"
  notes_prev = "### 主要变化\n- **连接断开更快恢复直连**：测试说明\n- **日志里说清断开原因**：测试说明\n"
  notes_pre = "### 主要变化\n- **预发布重复项不应显示**：测试说明\n"
  JSON.generate([release.call('999.0.0', draft: true, body: notes_pre),
                 release.call('98.0.0-beta.1', prerelease: true, body: notes_pre),
                 release.call('98.0.0', body: notes_prev),
                 release.call('0.1.0'),
                 release.call(VM_APP_RELEASE, body: notes_latest)])
end

def geo_fixture_varint(value)
  bytes = []
  while value >= 128
    bytes << ((value & 127) | 128)
    value >>= 7
  end
  (bytes << value).pack('C*')
end

def geo_fixture_field(field, bytes)
  geo_fixture_varint((field << 3) | 2) + geo_fixture_varint(bytes.bytesize) + bytes
end

def geo_fixture_site(name, hosts)
  site = geo_fixture_field(1, name)
  hosts.each do |host|
    site << geo_fixture_field(2, "\x08\x03".b + geo_fixture_field(2, host)) # Domain.Type = Full
  end
  geo_fixture_field(1, site)
end

def geo_fixture_payloads
  catalogue = geo_fixture_site(VM_GEO_LIST, [HOST])
  # The product importer requires at least 500 lists and 20,000 rules.
  500.times do |index|
    catalogue << geo_fixture_site("fixture-#{index}", Array.new(40) { |item| "d#{item}.l#{index}.example" })
  end
  { '/api' => JSON.generate(tag_name: VM_GEO_NEW_TAG),
    "#{VM_GEO_DOWNLOAD}.sha256sum" => "#{Digest::SHA256.hexdigest(catalogue)}  dlc.dat\n",
    VM_GEO_DOWNLOAD => catalogue }
end

def run_update_feed(directory)
  requests = File.join(directory, 'requests.jsonl')
  listener = TCPServer.new('127.0.0.1', 0)
  port = listener.addr[1]
  payloads = geo_fixture_payloads.merge('/releases' => update_feed_payload("http://127.0.0.1:#{port}"))
  worker = serve(listener) do |peer|
    method, path, = peer.gets("\n", 4096).to_s.split(' ', 3)
    next unless method && path

    40.times { break if [nil, "\r\n"].include?(peer.gets("\n", 4096)) }
    File.open(requests, 'a') { |file| file.puts(JSON.generate([method, path])) }
    body = payloads[path] if method == 'GET'
    status = body ? '200 OK' : '404 Not Found'
    body ||= ''
    peer.write("HTTP/1.1 #{status}\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
    peer.write(body)
  end
  ready = File.join(directory, 'port')
  File.write(ready + '.partial', "#{port}\n")
  File.rename(ready + '.partial', ready)
  worker.join
end

if $PROGRAM_NAME == __FILE__
  require_relative 'guard'
  require_guest
  run_update_feed(ARGV.fetch(0))
end
