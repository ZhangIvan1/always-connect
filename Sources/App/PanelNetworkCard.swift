import CoreWLAN
import SwiftUI

@_silgen_name("ac_net_quality")
private func ac_net_quality(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_net_quality_reset")
private func ac_net_quality_reset()
@_silgen_name("ac_net_quality_checkup")
private func ac_net_quality_checkup(_ request: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_string_free")
private func net_quality_string_free(_ s: UnsafeMutablePointer<CChar>?)

/// The speed card's health (spec/panel-network-quality.md, DESIGN
/// §一百一十二): which segment is at fault, judged in Rust.
struct NetVerdict: Codable, Equatable {
    struct Seg: Codable, Equatable {
        /// pending, ok, slow, down, dragged or unknown.
        var level: String
        var text: String
        var help: String
    }
    /// pending, ok, slow or down.
    var level: String
    /// local, exit, tunnel, proxy or dns.
    var root: String?
    var headline: String
    var advice: String?
    var local: Seg
    var exit: Seg
    var tunnel: Seg?
    var proxy: Seg?

    /// The Cisco row's own words: only a tunnel that is itself down.
    var tunnelDown: Bool { root == "tunnel" && tunnel?.level == "down" }
}

/// One request to the Rust core; the panel's own knowledge of the moment.
struct NetQualityInput: Encodable, Equatable {
    struct Proxy: Encodable, Equatable {
        var level: String
        var millis: Int?
        var text: String
    }
    var probe = false
    var physical: String?
    var wifi: String?
    var rssi: Int?
    var gateway: String?
    var vpn = false
    var hosts: [String] = []
    var proxy: Proxy?
    var dns: String?
}

/// Runs only while the panel shows it: a round every 2 s, off the main
/// thread (a round waits up to ~2.5 s). The window lives in Rust, so a
/// reopened panel shows the last answer at once (kept a minute).
final class NetworkQuality: ObservableObject {
    @Published private(set) var verdict: NetVerdict?
    private var running = false
    private var last = Date.distantPast
    private var previewing = false

    func showPreview(_ sample: NetVerdict) { previewing = true; verdict = sample }

    /// The connection changed: earlier rounds measured another path.
    func reset() {
        guard !previewing else { return }
        ac_net_quality_reset()
        verdict = nil
        last = .distantPast
    }

    /// The last answer, without measuring (panel just opened).
    func load(_ input: NetQualityInput) { run(input, probe: false) }

    func checkIfDue(_ input: NetQualityInput) {
        guard !previewing, !running, Date().timeIntervalSince(last) >= 2 else { return }
        last = Date()
        run(input, probe: true)
    }

    private func run(_ input: NetQualityInput, probe: Bool) {
        guard !previewing else { return }
        let work = { () -> NetVerdict? in
            var request = input
            request.probe = probe
            Self.fillPhysical(&request)
            guard let data = try? JSONEncoder().encode(request), let json = String(data: data, encoding: .utf8),
                  let raw = ac_net_quality(json) else { return nil as NetVerdict? }
            defer { net_quality_string_free(raw) }
            return try? JSONDecoder().decode(NetVerdict.self, from: Data(String(cString: raw).utf8))
        }
        guard probe else {
            if let verdict = work(), verdict.level != "pending" || self.verdict == nil { self.verdict = verdict }
            return
        }
        running = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let verdict = work()
            DispatchQueue.main.async {
                guard let self else { return }
                self.running = false
                if let verdict { self.verdict = verdict }
            }
        }
    }

    /// The Mac's physical interface and Wi-Fi signal (configd and
    /// CoreWLAN; the signal needs no location permission, only the SSID
    /// would). Rust prefers the interface the gateway is routed through.
    static func fillPhysical(_ input: inout NetQualityInput) {
        let wifi = CWWiFiClient.shared().interface()
        input.wifi = wifi?.interfaceName
        input.rssi = wifi.map { $0.rssiValue() }.flatMap { $0 < 0 ? $0 : nil }
        input.physical = PhysicalNetwork.current(preferring: input.wifi ?? "")?.interface
    }

    /// The 体检 row: three rounds of its own (Rust), about 6 s; never on
    /// the main thread.
    static func checkup(_ input: NetQualityInput) -> LeakCheckItem? {
        var request = input
        fillPhysical(&request)
        guard let data = try? JSONEncoder().encode(request), let json = String(data: data, encoding: .utf8),
              let raw = ac_net_quality_checkup(json) else { return nil }
        defer { net_quality_string_free(raw) }
        struct Row: Decodable { var passed: Bool; var warning: Bool; var informational: Bool; var detail: String }
        guard let row = try? JSONDecoder().decode(Row.self, from: Data(String(cString: raw).utf8)) else { return nil }
        return LeakCheckItem(id: "connection.quality", warning: row.warning, item: "网络状况", passed: row.passed,
                             informational: row.informational, detail: row.detail)
    }

    /// The probe hosts the panel already used (§69.8).
    static var hosts: [String] { ConnectionCheck.probes.compactMap(\.host) }
}

/// 网速 (DESIGN.md §45.4) with the network's health (C version,
/// maintainer 2026-12-14): a verdict line on top, a round-trip line under
/// each column, one line of advice when something is wrong.
struct PanelSpeedCard: View {
    var totals: PanelSpeed.Totals?
    var verdict: NetVerdict?
    var showCisco: Bool
    var showProxy: Bool
    var open: () -> Void

    var body: some View {
        Button(action: open) {
            VStack(alignment: .leading, spacing: 7) {
                headlineRow
                HStack(alignment: .top, spacing: 10) {
                    if showCisco {
                        column("Cisco", color: .green, totals?.vpn, verdict?.tunnel)
                        Divider().frame(height: 54)
                    }
                    if showProxy {
                        column("代理", color: .purple, totals.map { $0.proxy ?? [0, 0] }, verdict?.proxy)
                        Divider().frame(height: 54)
                    }
                    column("直连", color: .orange, totals?.direct, verdict?.exit)
                }
                if let advice = verdict?.advice {
                    Text(advice)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.horizontal, 12).padding(.vertical, 9)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.06)))
    }

    private var headlineRow: some View {
        let level = verdict?.level ?? "pending"
        let tint = Self.color(level)
        return HStack(spacing: 6) {
            Circle().fill(tint).frame(width: 7, height: 7)
            Text(verdict?.headline ?? "检测中…")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(level == "ok" || level == "pending" ? Color.primary : tint)
                .lineLimit(1)
            Spacer(minLength: 6)
            if let local = verdict?.local {
                Text(local.text)
                    .font(.system(size: 11).monospacedDigit())
                    .foregroundStyle(local.level == "slow" || local.level == "down" ? Self.color(local.level) : .secondary)
                    .lineLimit(1)
                    .help(local.help)
            }
            Image(systemName: "chevron.right")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.tertiary)
        }
        .help("网络状况与网速；点开看每条连接")
    }

    private func column(_ title: String, color: Color, _ rate: [Int]?, _ seg: NetVerdict.Seg?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 6, height: 6)
                Text(title).font(.caption).foregroundStyle(.secondary)
            }
            // Down above up: three columns fit without cutting a number.
            Text("↓ " + (rate.map { PanelSpeed.text($0[0]) } ?? "…"))
                .font(.system(size: 13, weight: .semibold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text("↑ " + (rate.map { PanelSpeed.text($0[1]) } ?? "…"))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
            latency(seg)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private func latency(_ seg: NetVerdict.Seg?) -> some View {
        let level = seg?.level ?? "pending"
        HStack(spacing: 4) {
            if level == "dragged" {
                Circle().stroke(Color.secondary, lineWidth: 1).frame(width: 6, height: 6)
            } else {
                Circle().fill(Self.color(level)).frame(width: 6, height: 6)
            }
            Text(seg?.text ?? "…")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(level == "slow" || level == "down" ? Self.color(level) : .secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .help(seg?.help ?? "")
    }

    static func color(_ level: String) -> Color {
        switch level {
        case "ok": return .green
        case "slow": return .orange
        case "down": return .red
        default: return Color.secondary.opacity(0.6)
        }
    }
}

extension HelperClient {
    /// The connected VPN's gateway "ip:port" (§一百一十二): the address the
    /// relay pinned for the own connection, the one Cisco reported for Cisco.
    func vpnGatewayEndpoint(server: String) -> String? {
        let target = GatewayAddress(CiscoProfiles.resolve(server))
        if usesCisco {
            guard let ip = ciscoGateway else { return nil }
            return "\(ip):\(target?.port ?? 443)"
        }
        if let live = relay?.gatewayEndpoint { return live }
        // The settings process has no relay: the address the session
        // pinned and remembered (§30.6).
        guard let target, let last = GatewayMemory.load(target.host).last else { return nil }
        return "\(last):\(target.port)"
    }
}
