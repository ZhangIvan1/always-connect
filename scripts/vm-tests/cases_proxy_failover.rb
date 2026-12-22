# Guest-only. A proxy that cannot be reached hands its sites to its backup
# (DESIGN §117.3) or to the next proxy whose rules match them (§122.2), never
# straight to the site. The fixtures log each connection they serve or, while
# stopped, refuse, so their logs show which proxies one request went through.

VM_FAILOVER_SKIP = 60 # seconds (FALLBACK_FOR in core/src/split_proxy.rs)
VM_FAILOVER_OTHER_SITE = 'example.com'.freeze

def vm_failover_proxy(name, port, sites, **options)
  { id: SecureRandom.uuid, name: name, kind: 'socks5', host: '127.0.0.1', port: port,
    sites: sites, enabled: true }.merge(options)
end

def vm_failover_start(scratch, *proxies)
  vm_proxy_settings(scratch) do |settings|
    settings['proxyRoutes'] = proxies
    # Applying the snapshot avoids the switch's separate health CONNECT.
    settings['proxiesPaused'] = false
  end
  wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
  address_after_rule_change(PROXY_HOST, synthetic: true)
end

# [time, what happened] for all fixtures so far, in the order it happened.
def vm_failover_log(scratch)
  second = File.join(scratch, 'second-socks')
  served = [['first', scratch, 'socks5'], ['second', second, 'socks5'], ['unmatched', scratch, 'http']]
  events = served.flat_map do |proxy, directory, transport|
    vm_proxy_routing_requests(directory).select { |row| row['transport'] == transport }
                                        .map { |row| [row.fetch('at'), "#{proxy} served #{row.fetch('host')}"] }
  end
  { 'first' => scratch, 'second' => second }.each do |proxy, directory|
    path = File.join(directory, 'proxy-refusals.jsonl')
    next unless File.file?(path)

    events.concat(File.readlines(path).map { |line| [JSON.parse(line).fetch('at'), "#{proxy} refused"] })
  end
  events.sort
end

# One request, which has to go through exactly these proxies in this order.
# Returns the times the fixtures gave them.
def vm_failover_request(scratch, address, path, host: PROXY_HOST, denied: false)
  before = vm_failover_log(scratch).size
  denied ? vm_proxy_denied(scratch, host, address) : vm_proxy_https(scratch, host, address)
  times, seen = vm_failover_log(scratch).drop(before).transpose
  check(seen == path, "The request went through [#{Array(seen).join(', ')}] instead of [#{path.join(', ')}]")
  times
end

# The first proxy runs again. The product skips it until its minute is over
# and then goes back to it. Both are read from the times in the fixtures' logs.
def vm_failover_window(scratch, address, refused_at)
  back = "first served #{PROXY_HOST}"
  skipped = []
  loop do
    sleep 3
    before = vm_failover_log(scratch).size
    vm_proxy_https(scratch, PROXY_HOST, address)
    events = vm_failover_log(scratch).drop(before)
    check(events.size == 1, "The request went through #{events.size} proxies")
    seconds = (events.first.first - refused_at).round(2)
    if events.first.last == back
      check(seconds >= VM_FAILOVER_SKIP - 0.5, "The first proxy was asked again after #{seconds} s")
      return { requests_at_backup: skipped.size, last_at_backup_s: skipped.last, first_back_s: seconds }
    end
    check(events.first.last == "second served #{PROXY_HOST}" && seconds <= VM_FAILOVER_SKIP + 1,
          "#{seconds} s after its refusal the request was #{events.first.last}, not the first proxy's")
    skipped << seconds
  end
end

def vm_failover_case(scratch, id)
  observed = {}
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  stops = [scratch, second].map { |directory| File.join(directory, 'proxy-down') }
  vm_case_proxy_fixture(scratch) do |fixture|
    count = direct_control(scratch, id)
    yield fixture, stops, observed
    check(direct_connections(id) == count, 'A request went straight to the real address of the site')
    observed[:direct_connections] = 0
    # The listener was there the whole time.
    direct_control(scratch, id)
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed.merge(error.observed))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

def case_prx_22(scratch)
  first, second = %w[first second].map { |proxy| "#{proxy} served #{PROXY_HOST}" }
  vm_failover_case(scratch, 'PRX-22') do |fixture, (first_stop, second_stop), observed|
    # A proxy without sites of its own only stands in for another one.
    backup = vm_failover_proxy('VM backup SOCKS5', fixture.fetch('second_proxy'), [])
    address = vm_failover_start(
      scratch, vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE], fallbackID: backup.fetch(:id)), backup
    )
    vm_failover_request(scratch, address, [first])

    File.write(first_stop, '')
    refused_at, = vm_failover_request(scratch, address, ['first refused', second])
    vm_failover_request(scratch, address, [second])
    observed.merge!(same_request_used_backup: true, next_request_skipped_first: true)

    File.unlink(first_stop)
    observed[:window] = vm_failover_window(scratch, address, refused_at)
    vm_failover_request(scratch, address, [first])

    [first_stop, second_stop].each { |stop| File.write(stop, '') }
    vm_failover_request(scratch, address, ['first refused', 'second refused'], denied: true)
    observed[:both_down] = 'refused'
  end
end

def case_prx_23(scratch)
  vm_failover_case(scratch, 'PRX-23') do |fixture, (first_stop, second_stop), observed|
    # The proxy whose rules do not match sits between the two whose rules do.
    address = vm_failover_start(
      scratch, vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE]),
      vm_failover_proxy('VM unmatched HTTP', fixture.fetch('http_proxy'), ["full:#{VM_FAILOVER_OTHER_SITE}"], kind: 'http'),
      vm_failover_proxy('VM second SOCKS5', fixture.fetch('second_proxy'), [PROXY_RULE])
    )
    other = address_after_rule_change(VM_FAILOVER_OTHER_SITE, synthetic: true)
    unmatched_works = lambda do
      vm_failover_request(scratch, other, ["unmatched served #{VM_FAILOVER_OTHER_SITE}"], host: VM_FAILOVER_OTHER_SITE)
    end
    vm_failover_request(scratch, address, ["first served #{PROXY_HOST}"])
    unmatched_works.call

    File.write(first_stop, '')
    vm_failover_request(scratch, address, ['first refused', "second served #{PROXY_HOST}"])
    observed[:first_down] = 'second served'

    # The first proxy is still skipped, so only the second one is asked.
    File.write(second_stop, '')
    vm_failover_request(scratch, address, ['second refused'], denied: true)
    unmatched_works.call
    observed.merge!(both_down: 'refused', unmatched_proxy: 'up and only used for its own site')
  end
end

public :case_prx_22, :case_prx_23
