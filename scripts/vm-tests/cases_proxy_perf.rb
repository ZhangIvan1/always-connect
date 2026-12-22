# Overhead samples of the App and the background service (EGR-20, PRX-21).

VM_PROXY_PERF_UNITS = { 'B' => 1, 'K' => 1024, 'M' => 1024**2, 'G' => 1024**3, 'T' => 1024**4 }.freeze

def vm_proxy_perf_median(samples, key)
  values = samples.map { |sample| sample.fetch(key) }
  return nil if values.any?(&:nil?)

  values.sort!
  (values[1] + values[2]) / 2.0
end

def vm_proxy_perf_samples(text, pid)
  rows = text.lines.map(&:strip).select { |line| line.split.first == pid.to_s }
  check(rows.size == 5, "Expected five top rows for PID #{pid}, found #{rows.size}")

  parsed = rows.map do |row|
    fields = row.split.drop(1)
    fields.delete_at(1) if fields.size == 4 && ['+', '-'].include?(fields[1])
    fields
  end
  counters = parsed.map do |fields|
    idle = fields[2]
    Integer(idle.delete(',').sub(/[+-]\z/, ''), 10) if idle&.match?(/\A\d+(?:,\d{3})*[+-]?\z/)
  end
  samples = parsed.drop(1).each_with_index.map do |fields, index|
    memory, cpu = fields
    amount = memory&.match(/\A(\d+(?:\.\d+)?)([BKMGT])[+-]?\z/)
    check(amount && cpu&.match?(/\A\d+(?:\.\d+)?%?\z/),
          "Missing footprint or CPU in top sample #{index + 2} for PID #{pid}")
    wakeups = counters[index + 1] - counters[index] if counters[index + 1] && counters[index]
    check(wakeups.nil? || wakeups >= 0, "Idle-wakeup counter reset for PID #{pid}")
    { footprint_bytes: (Float(amount[1]) * VM_PROXY_PERF_UNITS.fetch(amount[2])).round,
      cpu_percent: Float(cpu.delete_suffix('%')), idle_wakeups_per_second: wakeups }
  end
  { samples: samples, medians: samples.first.keys.to_h { |key| [key, vm_proxy_perf_median(samples, key)] } }
end

def vm_proxy_perf_read
  pids = { app: vm_fault_app_pid, background_service: Integer(vm_dns_helper_pid) }
  args = pids.values.flat_map { |pid| ['-pid', pid.to_s] }
  text = Timeout.timeout(12) do
    command('/usr/bin/top', '-c', 'n', '-l', '5', '-s', '1', '-ncols', '160', *args, '-stats', 'pid,mem,cpu,idlew')
  end
  check(pids.values == [vm_fault_app_pid, Integer(vm_dns_helper_pid)], 'Process identity changed while sampling')
  pids.transform_values { |pid| vm_proxy_perf_samples(text, pid) }
end
