import AppKit
import SwiftUI

/// The panel's network card (DESIGN §一百一十二, maintainer 2026-12-14:
/// "链路图常驻"): the path Wi-Fi → 外网出口 → Cisco / 代理 always drawn,
/// the segment at fault coloured, the ones it drags greyed, and when
/// something is wrong one line of where and one box of what to do, with a
/// button when there is something to press. The words come from Rust.
struct PanelPathCard: View {
    var verdict: NetVerdict?
    var vpn: Bool
    var proxy: Bool
    var openDetails: () -> Void
    var openProxySettings: () -> Void

    var body: some View {
        let v = verdict ?? NetVerdict.pending(vpn: vpn, proxy: proxy)
        VStack(alignment: .leading, spacing: 11) {
            Button(action: openDetails) { header(v).contentShape(Rectangle()) }
                .buttonStyle(.plain)
                .help("打开 设置 → 诊断：一键体检和掉线记录")
            PathDiagram(verdict: v)
            if let advice = v.advice { adviceBox(advice, v) }
            if let note = v.note {
                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: "info.circle").font(.system(size: 10.5)).padding(.top, 1)
                    Text(note).font(.system(size: 11)).fixedSize(horizontal: false, vertical: true)
                }
                .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(Color.primary.opacity(0.06)))
    }

    private func header(_ v: NetVerdict) -> some View {
        HStack(alignment: .top, spacing: 7) {
            Image(systemName: Self.symbol(v.level))
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(Self.tint(v.level))
                .padding(.top, 0.5)
            VStack(alignment: .leading, spacing: 1.5) {
                Text(v.headline)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(v.level == "slow" || v.level == "down" ? Self.tint(v.level) : Color.primary)
                    .lineLimit(1)
                if let subtitle = v.subtitle {
                    Text(subtitle).font(.system(size: 11)).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 6)
            HStack(spacing: 2) {
                Text("详情")
                Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
            }
            .font(.system(size: 11))
            .foregroundStyle(.tertiary)
            .padding(.top, 1)
        }
    }

    private func adviceBox(_ advice: String, _ v: NetVerdict) -> some View {
        let tint = Self.tint(v.level)
        return HStack(alignment: .top, spacing: 6) {
            Image(systemName: "lightbulb.fill")
                .font(.system(size: 10.5))
                .foregroundStyle(tint)
                .padding(.top, 1.5)
            VStack(alignment: .leading, spacing: 6) {
                Text(advice)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Color.primary.opacity(0.85))
                    .fixedSize(horizontal: false, vertical: true)
                if let action = v.action {
                    Button { perform(action) } label: {
                        Text(action.title)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(Color.accentColor)
                            .padding(.horizontal, 9).padding(.vertical, 3)
                            .background(Capsule().fill(Color.accentColor.opacity(0.16)))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(.horizontal, 9).padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 7, style: .continuous).fill(tint.opacity(0.13)))
    }

    private func perform(_ action: NetVerdict.Action) {
        switch action.kind {
        case "proxy":
            openProxySettings()
        default:
            // System Settings' own panes (macOS 13+).
            let pane = action.kind == "wifi" ? "com.apple.wifi-settings-extension" : "com.apple.Network-Settings.extension"
            if let url = URL(string: "x-apple.systempreferences:" + pane) { NSWorkspace.shared.open(url) }
        }
    }

    static func symbol(_ level: String) -> String {
        switch level {
        case "ok": return "checkmark.circle.fill"
        case "slow": return "exclamationmark.triangle.fill"
        case "down": return "xmark.octagon.fill"
        default: return "circle.dotted"
        }
    }

    static func tint(_ level: String) -> Color {
        switch level {
        case "ok": return .green
        case "slow": return .orange
        case "down": return .red
        default: return .secondary
        }
    }
}

/// Wi-Fi → 外网出口, then Cisco on the same line and the proxy branching
/// below it (either alone on the line when only one is on).
private struct PathDiagram: View {
    var verdict: NetVerdict
    private let width: CGFloat = 284, height: CGFloat = 64
    private let big: CGFloat = 28, small: CGFloat = 22
    private let local = CGPoint(x: 28, y: 17), exit = CGPoint(x: 106, y: 17)
    private let top = CGPoint(x: 168, y: 17), bottom = CGPoint(x: 168, y: 49)

    private var branches: [(symbol: String, seg: NetVerdict.Seg)] {
        [verdict.tunnel.map { ("lock.fill", $0) }, verdict.proxy.map { ("arrow.triangle.swap", $0) }].compactMap { $0 }
    }

    var body: some View {
        let ends = branches
        ZStack(alignment: .topLeading) {
            line(from: CGPoint(x: local.x + big / 2 + 3, y: local.y), to: CGPoint(x: exit.x - big / 2 - 3, y: exit.y),
                 into: verdict.exit)
            if let first = ends.first {
                line(from: CGPoint(x: exit.x + big / 2 + 3, y: exit.y), to: CGPoint(x: top.x - small / 2 - 3, y: top.y),
                     into: first.seg)
            }
            if ends.count > 1 { fork(into: ends[1].seg) }
            node(localSymbol, verdict.local, big, at: local)
            node("globe", verdict.exit, big, at: exit)
            under(verdict.local, at: local)
            under(verdict.exit, at: exit)
            ForEach(Array(ends.enumerated()), id: \.offset) { index, end in
                let at = index == 0 ? top : bottom
                node(end.symbol, end.seg, small, at: at)
                beside(end.seg, at: at)
            }
        }
        .frame(width: width, height: height, alignment: .topLeading)
    }

    private var localSymbol: String { verdict.local.name == "有线" ? "cable.connector" : "wifi" }

    private func stroke(_ seg: NetVerdict.Seg) -> (Color, [CGFloat]) {
        switch seg.level {
        case "ok": return (Color.primary.opacity(0.28), [])
        case "slow": return (.orange, [])
        case "down": return (.red, [3, 3])
        default: return (Color.primary.opacity(0.22), [3, 3])
        }
    }

    private func line(from a: CGPoint, to b: CGPoint, into seg: NetVerdict.Seg) -> some View {
        let (color, dash) = stroke(seg)
        return Path { p in p.move(to: a); p.addLine(to: b) }
            .stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round, dash: dash))
    }

    private func fork(into seg: NetVerdict.Seg) -> some View {
        let (color, dash) = stroke(seg)
        let start = CGPoint(x: 138, y: exit.y)
        let end = CGPoint(x: bottom.x - small / 2 - 3, y: bottom.y)
        return Path { p in
            p.move(to: start)
            p.addLine(to: CGPoint(x: start.x, y: end.y - 8))
            p.addQuadCurve(to: CGPoint(x: start.x + 8, y: end.y), control: CGPoint(x: start.x, y: end.y))
            p.addLine(to: end)
        }
        .stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round, dash: dash))
    }

    private func node(_ symbol: String, _ seg: NetVerdict.Seg, _ size: CGFloat, at p: CGPoint) -> some View {
        let (fill, glyph): (Color, Color) = {
            switch seg.level {
            case "ok": return (Color.green.opacity(0.20), .green)
            case "slow": return (.orange, .white)
            case "down": return (.red, .white)
            default: return (Color.primary.opacity(0.08), Color.secondary.opacity(0.7))
            }
        }()
        return ZStack {
            Circle().fill(fill)
            Image(systemName: symbol).font(.system(size: size * 0.42, weight: .semibold)).foregroundStyle(glyph)
        }
        .frame(width: size, height: size)
        .help(seg.help)
        .position(p)
    }

    private func valueColor(_ seg: NetVerdict.Seg) -> Color {
        switch seg.level {
        case "ok": return .primary
        case "slow": return .orange
        case "down": return .red
        default: return .secondary
        }
    }

    private func under(_ seg: NetVerdict.Seg, at p: CGPoint) -> some View {
        VStack(spacing: 0) {
            Text(seg.name).font(.system(size: 10.5)).foregroundStyle(.secondary)
            Text(seg.text).font(.system(size: 12, weight: .semibold).monospacedDigit()).foregroundStyle(valueColor(seg))
        }
        .lineLimit(1)
        .frame(width: 76)
        .help(seg.help)
        .position(x: p.x, y: p.y + 32)
    }

    private func beside(_ seg: NetVerdict.Seg, at p: CGPoint) -> some View {
        let room = width - p.x - small / 2 - 6
        return HStack(spacing: 4) {
            Text(seg.name).font(.system(size: 12, weight: .medium))
                .foregroundStyle(seg.level == "ok" || seg.level == "slow" || seg.level == "down" ? Color.primary : Color.secondary)
                .lineLimit(1).fixedSize()
            Spacer(minLength: 4)
            Text(seg.text).font(.system(size: 12, weight: .semibold).monospacedDigit()).foregroundStyle(valueColor(seg))
                .lineLimit(1).fixedSize()
        }
        .frame(width: room)
        .help(seg.help)
        .position(x: p.x + small / 2 + 6 + room / 2, y: p.y)
    }
}

/// 网速 (DESIGN.md §45.4): Cisco, the proxies and direct side by side.
/// The columns carry small marks, not coloured dots, so nothing on the
/// card reads like a health light but the path card's.
struct PanelSpeedCard: View {
    var totals: PanelSpeed.Totals?
    var showCisco: Bool
    var showProxy: Bool
    var open: () -> Void

    var body: some View {
        Button(action: open) {
            HStack(spacing: 10) {
                if showCisco {
                    column("lock.fill", "Cisco", totals?.vpn)
                    Divider().frame(height: 36)
                }
                // §69.17, §69.18: the columns are known when the panel
                // opens, from the settings, not from the first numbers.
                if showProxy {
                    column("arrow.triangle.swap", "代理", totals.map { $0.proxy ?? [0, 0] })
                    Divider().frame(height: 36)
                }
                column("arrow.up.right", "直连", totals?.direct)
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("网速；点开看每条连接")
        .padding(.horizontal, 12).padding(.vertical, 9)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.06)))
    }

    private func column(_ symbol: String, _ title: String, _ rate: [Int]?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Image(systemName: symbol).font(.system(size: 9, weight: .semibold))
                Text(title).font(.caption)
            }
            .foregroundStyle(.secondary)
            // Down above up: three columns fit without cutting a number.
            Text("↓ " + (rate.map { PanelSpeed.text($0[0]) } ?? "…"))
                .font(.system(size: 13, weight: .semibold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text("↑ " + (rate.map { PanelSpeed.text($0[1]) } ?? "…"))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
