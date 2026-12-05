# GEO-01 uses the signed App's loopback feed and the existing proxy fixture.
require 'date'
require_relative 'cases_update_check'

def geo_case_stamp(directory)
  tag, release_hash = File.readlines(File.join(directory, 'version'), chomp: true)
  check(tag&.match?(/\A\d{8,20}\z/) && release_hash&.match?(/\A[0-9a-f]{64}\z/),
        'The App did not leave a valid catalogue version stamp')
  { version: tag, date: Date.strptime(tag[0, 8], '%Y%m%d').iso8601, release_sha256: release_hash,
    catalogue_sha256: Digest::SHA256.file(File.join(directory, 'geosite.txt')).hexdigest }
end

def case_geo_01(scratch)
  directory = File.join(scratch, 'geo')
  Dir.mkdir(directory, 0o700)
  old_catalogue = "[#{VM_GEO_LIST}]\nf:vm-old-list.example\n"
  File.write(File.join(directory, 'geosite.txt'), old_catalogue)
  File.write(File.join(directory, 'version'), "#{VM_GEO_OLD_TAG}\n#{Digest::SHA256.hexdigest(old_catalogue)}\n")
  before = geo_case_stamp(directory)
  # An existing catalogue plus this setting leaves the new release for the manual check.
  cli('config', 'set', 'general.site_lists_auto_update', 'off')
  with_update_feed(scratch) do |feed, requests|
    reopen_update_guest('ALWAYSCONNECT_GEO_DIR' => directory, 'ALWAYSCONNECT_GEO_FEED' => feed)
    rule = ["geosite:#{VM_GEO_LIST}"]
    observed = nil
    run = vm_fault_run(scratch) do |finish|
      observed = vm_case_proxy_fixture(scratch, sites: rule) do
        vm_proxy_on
        check(system_ipv4(PROXY_HOST).none? { |ip| SYNTHETIC.include?(ip) },
              'The original catalogue already matched the update target')

        reply = cli_json('geo', 'update').fetch('result')
        after = geo_case_stamp(directory)
        paths = release_requests(requests)
        expected = ['/api', "#{VM_GEO_DOWNLOAD}.sha256sum", VM_GEO_DOWNLOAD]
        check(reply['changed'] == true && after[:version] == VM_GEO_NEW_TAG && after[:date] != before[:date] &&
              after[:catalogue_sha256] != before[:catalogue_sha256] &&
              paths == expected.map { |path| ['GET', path] }, 'The fixture release was not downloaded and applied')
        check(setting('proxy.0.rules') == rule, 'Expected the same geosite rule after the update')

        address = wait_until(10, 'System DNS did not adopt the new catalogue') do
          Timeout.timeout(5) { system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) } }
        end
        baseline = vm_proxy_routing_requests(scratch)
        body, _, status = proxy_curl(scratch, '--ipv4')
        hits = vm_proxy_routing_new_requests(scratch, baseline).count do |request|
          request.values_at('transport', 'host', 'port') == ['socks5', PROXY_HOST, 443]
        end
        check(status.success? && body.strip == PROXY_ORIGIN && hits.positive?,
              'HTTPS did not reach the SOCKS5 origin through the updated geosite rule')
        { before: before, after: after, reply: reply, requests: paths,
          visit: { domain: PROXY_HOST, synthetic_ipv4: address.to_s, origin: body.strip, socks_requests: hits } }
      end
      finish.call
    end
    observed.merge(run: run)
  end
end

def case_geo_02(scratch)
  directory = File.join(scratch, 'geo')
  Dir.mkdir(directory, 0o700)
  old_catalogue = "[#{VM_GEO_LIST}]\nf:#{PROXY_HOST}\n"
  File.write(File.join(directory, 'geosite.txt'), old_catalogue)
  File.write(File.join(directory, 'version'), "#{VM_GEO_OLD_TAG}\n#{Digest::SHA256.hexdigest(old_catalogue)}\n")
  before = geo_case_stamp(directory)
  cli('config', 'set', 'general.site_lists_auto_update', 'off')
  reopen_update_guest('ALWAYSCONNECT_GEO_DIR' => directory)

  # Check the same official HTTPS feed the App will use during the fault.
  url = 'https://api.github.com/repos/v2fly/domain-list-community/releases/latest'
  _, _, baseline = VMFaults.capture('/usr/bin/curl', '--disable', '--noproxy', '*', '-4',
                                   '--silent', '--fail', '--max-time', '8', '--output', File::NULL,
                                   url, limit: 10)
  if baseline != 0
    raise VMFaults::Error.new('blocked', 'The guest cannot reach the public catalogue feed before injection')
  end

  observed = nil
  run = vm_fault_run(scratch, seconds: 165) do |finish|
    outage = VMFaults.with_fault('blackhole', seconds: 60) do |fault|
      rejection = vm_fault_failed_action('geo', 'update', limit: 35)
      check(rejection.fetch(:reason).include?('连不上 GitHub'), 'Expected the catalogue update to report its network failure')
      check(geo_case_stamp(directory) == before, 'The unsuccessful update replaced the installed catalogue')
      { fault: fault.applied, update: rejection, restored: fault.restore }
    end
    visit = vm_case_proxy_fixture(scratch, sites: ["geosite:#{VM_GEO_LIST}"]) do
      vm_proxy_on
      vm_proxy_routing_visit(scratch, 'socks5')
    end
    check(geo_case_stamp(directory) == before, 'The installed catalogue changed after connectivity returned')
    observed = { baseline_feed_exit: baseline, original_catalogue: before, outage: outage, old_rule_visit: visit }
    finish.call
  end
  observed.merge(run: run)
end
