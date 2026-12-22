# Both origins are synthetic fixtures served in the disposable guest.
def proxy_fixture_round_trip(scratch, kind)
  with_proxy_fixture(scratch, kind: kind) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    synthetic = address_after_rule_change(PROXY_HOST, synthetic: true)
    proxied, _, status = proxy_curl(scratch)
    check(status.success? && proxied.strip == PROXY_ORIGIN, 'HTTPS did not reach the proxy origin')

    cli('split', 'proxy', 'off')
    wait_until(12, 'Only-proxy mode did not stop') { !proxy_running? }
    direct = address_after_rule_change(PROXY_HOST, synthetic: false)
    check(direct.to_s == '203.0.113.31', 'DNS did not return the direct fixture address')
    body, _, status = proxy_curl(scratch)
    check(status.success? && body.strip == 'alwaysconnect-guest-direct-origin', 'HTTPS did not reach the direct origin')
    { synthetic_ipv4: synthetic.to_s, direct_ipv4: direct.to_s,
      proxied_origin: proxied.strip, direct_origin: body.strip }
  end
end


def case_prx_01(scratch)
  proxy_fixture_round_trip(scratch, 'socks5')
end

def case_prx_02(scratch)
  proxy_fixture_round_trip(scratch, 'http')
end

# Connections accepted so far by the listener on the site's real address. The
# host starts it for the cases in DIRECT_COUNTERS (fixtures.rb).
def direct_connections(id)
  path = "/Volumes/My Shared Files/output/#{id}/direct-connections"
  File.file?(path) ? File.readlines(path).size : 0
end

# A direct request that has to be answered and counted there.
def direct_control(scratch, id)
  before = direct_connections(id)
  smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{SMOKE_DIRECT_ADDRESS}", expected: SMOKE_DIRECT_ORIGIN)
  count = direct_connections(id)
  check(count == before + 1, 'The direct fixture did not count the control connection')
  count
end

def case_egr_22(scratch)
  FileUtils.cp(File.expand_path('../../fixture-cert.pem', __dir__), scratch)
  count = direct_control(scratch, 'EGR-22')
  smoke_with_only_proxy(scratch, protect: true) do |_address, fixture|
    smoke_proxy_request(scratch)
    check(!smoke_origin_events(scratch, 'trace').empty?, 'The proxy origin did not verify the allowed exit')
    File.write(File.join(scratch, 'proxy-down'), '')
    smoke_verify_socks_outage(fixture.fetch('proxy'))
    _, _, probe = proxy_curl(scratch, '--ipv4')
    check(!probe.success?, 'The protected request succeeded without its proxy')
    after = direct_connections('EGR-22')
    check(after == count, 'The protected request initiated a direct connection')
    { protected_request_exit: probe.exitstatus, direct_control_reached: true, direct_connections_in_fault: after - count }
  end
end
