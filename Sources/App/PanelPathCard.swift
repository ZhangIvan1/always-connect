import AppKit
import SwiftUI

/// The panel's one network card (DESIGN §一百二十七, maintainer 2026-12-24:
/// "一图三路"): the Wi-Fi fans out into the ways traffic takes, Cisco, 代理
/// and 直连, each with its round trip and its speed. A colour only ever says
/// how a segment itself is doing, a line's thickness only how much runs
/// through it; grey is for what has no answer. When something is wrong, one
/// sentence of why and what to do. The words and levels come from Rust.
struct PanelPathCard: View {
    var verdict: NetVerdict?
    var totals: PanelSpeed.Totals?
    var vpn: Bool
    var proxy: Bool
    var openDetails: () -> Void
    var openTraffic: () -> Void
    var openProxySettings: () -> Void

    var body: some View {
        let v = verdict ?? NetVerdict.pending(vpn: vpn, proxy: proxy)
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Button(action: openDetails) { header(v).contentShape(Rectangle()) }
                    .buttonStyle(.plain)
                    .help("打开 设置 → 诊断：一键体检和掉线记录")
                if let advice = v.advice { sentence(advice, v.action) }
            }
            Button(action: openTraffic) {
                LanesDiagram(verdict: v, totals: totals).contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("点开看每条连接")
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
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: Self.symbol(v.level))
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Self.tint(v.level))
            Text(v.headline)
                .font(.system(size: 13, weight: .semibold))
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 6)
            Image(systemName: "chevron.right")
                .font(.system(size: 9.5, weight: .semibold))
                .foregroundStyle(.tertiary)
        }
    }

    /// Why and what to do, with what can be pressed at its end.
    private func sentence(_ advice: String, _ action: NetVerdict.Action?) -> some View {
        var text = AttributedString(advice)
        text.foregroundColor = .secondary
        if let action {
            // The link stays in one piece when the line breaks.
            let title = action.title.map(String.init).joined(separator: "\u{2060}")
                .replacingOccurrences(of: " ", with: "\u{00A0}")
            var link = AttributedString(title + "\u{2060}\u{00A0}›")
            link.link = URL(string: "panel-action:" + action.kind)
            text += AttributedString(" ") + link
        }
        return Text(text)
            .font(.system(size: 11.5))
            .lineSpacing(1.5)
            .fixedSize(horizontal: false, vertical: true)
            .environment(\.openURL, OpenURLAction { _ in
                if let action { perform(action) }
                return .handled
            })
    }

    private func perform(_ action: NetVerdict.Action) {
        switch action.kind {
        case "proxy":
            openProxySettings()
        default:
            // System Settings' own panes.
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

/// The local network on the left, one line to each way out on the right.
private struct LanesDiagram: View {
    var verdict: NetVerdict
    var totals: PanelSpeed.Totals?
    private let width: CGFloat = 284, row: CGFloat = 35
    private let big: CGFloat = 34, small: CGFloat = 22
    private let localX: CGFloat = 24, laneX: CGFloat = 123

    private struct Lane {
        var symbol: String
        var seg: NetVerdict.Seg
        var rate: [Int]?
    }

    private var lanes: [Lane] {
        var out: [Lane] = []
        if let seg = verdict.tunnel { out.append(Lane(symbol: "lock.fill", seg: seg, rate: totals?.vpn)) }
        if let seg = verdict.proxy {
            out.append(Lane(symbol: "arrow.triangle.swap", seg: seg, rate: totals.map { $0.proxy ?? [0, 0] }))
        }
        out.append(Lane(symbol: "arrow.up.right", seg: verdict.exit, rate: totals?.direct))
        return out
    }

    var body: some View {
        let lanes = lanes
        let height = CGFloat(lanes.count) * row
        ZStack(alignment: .topLeading) {
            ForEach(Array(lanes.enumerated()), id: \.offset) { index, lane in
                let y = (CGFloat(index) + 0.5) * row
                line(lane, from: height / 2 + (CGFloat(index) - CGFloat(lanes.count - 1) / 2) * 6, to: y)
                node(lane.symbol, lane.seg, small, at: CGPoint(x: laneX, y: y))
                words(lane).position(x: (laneX + small / 2 + 7 + width) / 2, y: y)
            }
            node(verdict.local.name == "有线" ? "cable.connector" : "wifi", verdict.local, big,
                 at: CGPoint(x: localX, y: height / 2))
            VStack(spacing: 0) {
                Text(verdict.local.name).font(.system(size: 10.5)).foregroundStyle(.secondary)
                value(verdict.local)
            }
            .fixedSize()
            .help(verdict.local.help)
            .position(x: localX, y: height / 2 + big / 2 + 15)
        }
        .frame(width: width, height: max(height, height / 2 + big / 2 + 29), alignment: .topLeading)
    }

    /// How a lane's line is drawn: slow all the way out when the way out is.
    private func line(_ lane: Lane, from start: CGFloat, to end: CGFloat) -> some View {
        let level = lane.seg.level == "ok" && verdict.exit.level == "slow" ? "slow" : lane.seg.level
        let thick = PanelSpeed.lineWidth(lane.rate)
        let judged = level == "ok" || level == "slow"
        let tint = judged || level == "down" ? PanelPathCard.tint(level) : Color.primary
        let shades: [Double] = level == "down" ? [1, 1] : !judged ? [0.22, 0.22] : thick > PanelSpeed.idleLine ? [0.4, 0.95] : [0.35, 0.5]
        return Path { p in
            p.move(to: CGPoint(x: localX + big / 2 - 1, y: start))
            p.addCurve(to: CGPoint(x: laneX - small / 2, y: end),
                       control1: CGPoint(x: 78, y: start), control2: CGPoint(x: 76, y: end))
        }
        .stroke(LinearGradient(colors: shades.map { tint.opacity($0) }, startPoint: .leading, endPoint: .trailing),
                style: StrokeStyle(lineWidth: judged ? thick : level == "down" ? 2 : 1.5,
                                   lineCap: judged ? .butt : .round,
                                   dash: judged ? [] : level == "down" ? [3, 5] : [0.5, 5]))
    }

    private func node(_ symbol: String, _ seg: NetVerdict.Seg, _ size: CGFloat, at p: CGPoint) -> some View {
        let fault = seg.level == "slow" || seg.level == "down"
        let tint = PanelPathCard.tint(seg.level)
        return ZStack {
            Circle().fill(fault ? tint : seg.level == "ok" ? tint.opacity(0.2) : Color.primary.opacity(0.07))
            Image(systemName: symbol)
                .font(.system(size: size * 0.42, weight: .semibold))
                .foregroundStyle(fault ? Color.white : tint)
        }
        .frame(width: size, height: size)
        .help(seg.help)
        .position(p)
    }

    private func value(_ seg: NetVerdict.Seg) -> some View {
        let fault = seg.level == "slow" || seg.level == "down"
        return Text(seg.text)
            .font(.system(size: 10.5, weight: fault ? .semibold : .regular).monospacedDigit())
            .foregroundStyle(fault ? PanelPathCard.tint(seg.level) : Color.secondary)
            .lineLimit(1)
    }

    private func words(_ lane: Lane) -> some View {
        HStack(spacing: 6) {
            VStack(alignment: .leading, spacing: 1) {
                Text(lane.seg.name).font(.system(size: 12, weight: .medium))
                value(lane.seg)
            }
            .help(lane.seg.help)
            Spacer(minLength: 0)
            speed(lane)
        }
        .lineLimit(1)
        .frame(width: width - laneX - small / 2 - 7, height: row)
    }

    /// Download over upload. A lane with nothing in it says so in a word,
    /// or nothing at all when it could not carry anything anyway.
    @ViewBuilder private func speed(_ lane: Lane) -> some View {
        if let rate = lane.rate {
            if PanelSpeed.isIdle(rate) {
                if lane.seg.level == "ok" || lane.seg.level == "slow" {
                    Text("空闲").font(.system(size: 11)).foregroundStyle(.tertiary)
                }
            } else {
                VStack(alignment: .trailing, spacing: 1) {
                    Text("↓ " + PanelSpeed.text(rate[0])).font(.system(size: 12, weight: .semibold).monospacedDigit())
                    Text("↑ " + PanelSpeed.text(rate[1])).font(.system(size: 10.5).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}
