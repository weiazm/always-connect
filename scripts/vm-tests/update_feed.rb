# Read-only loopback release fixture for the signed App.
require_relative 'fixtures'

VM_APP_RELEASE = '99.0.0'.freeze

def update_feed_payload(base)
  release = lambda do |version, draft: false, prerelease: false|
    archive = "AlwaysConnect-#{version}-macos-arm64.zip"
    assets = [archive, "#{archive}.sha256"].map do |name|
      { name: name, size: 1, browser_download_url: "#{base}/assets/#{name}" }
    end
    { tag_name: "v#{version}", draft: draft, prerelease: prerelease, assets: assets,
      html_url: "https://github.com/example/alwaysconnect/releases/tag/v#{version}" }
  end
  JSON.generate([release.call('999.0.0', draft: true),
                 release.call('98.0.0-beta.1', prerelease: true),
                 release.call('0.1.0'), release.call(VM_APP_RELEASE)])
end

def run_update_feed(directory)
  requests = File.join(directory, 'requests.jsonl')
  listener = TCPServer.new('127.0.0.1', 0)
  port = listener.addr[1]
  payload = update_feed_payload("http://127.0.0.1:#{port}")
  worker = serve(listener) do |peer|
    method, path, = peer.gets("\n", 4096).to_s.split(' ', 3)
    next unless method && path

    40.times { break if [nil, "\r\n"].include?(peer.gets("\n", 4096)) }
    File.open(requests, 'a') { |file| file.puts(JSON.generate([method, path])) }
    body = payload if method == 'GET' && path == '/releases'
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
