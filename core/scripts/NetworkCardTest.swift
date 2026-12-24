import AppKit
import SwiftUI

/// The panel's network card drawn from the JSON the Rust core answers with
/// (DESIGN §一百二十七): a healthy segment is green whatever is wrong before
/// it, only a segment without an answer is grey, and each way out shows its
/// own speed.
@MainActor enum NetworkCardTest {
    struct Sample {
        var name: String
        var json: String
        var rates: String
        var local: String
        var lanes: [String]
    }

    static func seg(_ name: String, _ level: String, _ text: String) -> String {
        #"{"level":"\#(level)","name":"\#(name)","text":"\#(text)","help":""}"#
    }

    static func verdict(_ level: String, _ headline: String, _ advice: String? = nil, _ action: (String, String)? = nil,
                        note: String? = nil, local: String, exit: String, tunnel: String? = nil, proxy: String? = nil) -> String {
        let text = { (value: String?) in value.map { "\"\($0)\"" } ?? "null" }
        let button = action.map { #"{"kind":"\#($0.0)","title":"\#($0.1)"}"# } ?? "null"
        return #"{"level":"\#(level)","root":null,"headline":"\#(headline)","advice":\#(text(advice)),"action":\#(button),"#
            + #""note":\#(text(note)),"local":\#(local),"exit":\#(exit),"tunnel":\#(tunnel ?? "null"),"proxy":\#(proxy ?? "null")}"#
    }

    static let quiet = #"{"ready":true,"total":[0,0],"vpn":[174000,1200000],"direct":[0,0],"proxy":[0,0]}"#
    static let busy = #"{"ready":true,"total":[0,0],"vpn":[29000,22000],"direct":[22000,2000],"proxy":[8600000,140000]}"#
    static let wifi = ("wifi", "打开 Wi-Fi 设置")

    static let samples: [Sample] = [
        Sample(name: "healthy", json: verdict("ok", "网络良好", note: "刚才 example.com 查询失败：自定义 DNS 未返回有效应答",
                                              local: seg("Wi-Fi", "ok", "20 ms"), exit: seg("直连", "ok", "50 ms"),
                                              tunnel: seg("Cisco", "ok", "76 ms"), proxy: seg("代理", "ok", "85 ms")),
               rates: quiet, local: "green", lanes: ["green", "green", "green"]),
        // The maintainer's screenshot of 2026-12-24.
        Sample(name: "two-slow", json: verdict("slow", "Wi-Fi 和 Cisco 都慢",
                                               "先换个 Wi-Fi 或插网线。Cisco 自己还多花 468 ms，之后还慢就断开重连。", wifi,
                                               local: seg("Wi-Fi", "slow", "93 ms"), exit: seg("直连", "ok", "66 ms"),
                                               tunnel: seg("Cisco", "slow", "534 ms"), proxy: seg("代理", "ok", "189 ms")),
               rates: quiet, local: "orange", lanes: ["orange", "green", "green"]),
        Sample(name: "wifi-slow", json: verdict("slow", "Wi-Fi 慢", "到路由器要 115 ms，正常在 10 ms 内。信号不差，多半是这里人多；插网线或换个 Wi-Fi 会好。", wifi,
                                                local: seg("Wi-Fi", "slow", "115 ms"), exit: seg("直连", "ok", "200 ms"),
                                                tunnel: seg("Cisco", "ok", "230 ms"), proxy: seg("代理", "ok", "260 ms")),
               rates: busy, local: "orange", lanes: ["green", "green", "green"]),
        Sample(name: "exit-slow", json: verdict("slow", "外网慢", "Wi-Fi 正常，出了路由器要 450 ms，不是 VPN 的问题。换个网络（比如手机热点）会好。", ("wifi", "换个网络"),
                                                local: seg("Wi-Fi", "ok", "4 ms"), exit: seg("直连", "slow", "450 ms"),
                                                tunnel: seg("Cisco", "ok", "480 ms"), proxy: seg("代理", "ok", "520 ms")),
               rates: busy, local: "green", lanes: ["green", "green", "orange"]),
        Sample(name: "proxy-down", json: verdict("down", "代理连不上", "代理服务器没有回应，只影响走代理的网站。", ("proxy", "代理设置"),
                                                 local: seg("有线", "ok", "1 ms"), exit: seg("直连", "ok", "38 ms"),
                                                 tunnel: seg("Cisco", "ok", "72 ms"), proxy: seg("代理", "down", "连不上")),
               rates: quiet, local: "green", lanes: ["green", "red", "green"]),
        Sample(name: "wifi-down", json: verdict("down", "本机网络不通", "路由器没有回应，检查 Wi-Fi 是否连着。", wifi,
                                                local: seg("Wi-Fi", "down", "不通"), exit: seg("直连", "unreached", "到不了"),
                                                tunnel: seg("Cisco", "unreached", "到不了"), proxy: seg("代理", "unreached", "到不了")),
               rates: #"{"ready":true,"total":[0,0],"vpn":[0,0],"direct":[0,0],"proxy":[0,0]}"#, local: "red", lanes: ["grey", "grey", "grey"]),
        Sample(name: "proxy-only", json: verdict("ok", "网络良好", local: seg("Wi-Fi", "ok", "通"), exit: seg("直连", "ok", "38 ms"),
                                                 proxy: seg("代理", "ok", "109 ms")),
               rates: busy, local: "green", lanes: ["green", "green"]),
    ]

    static func card(_ sample: Sample) -> some View {
        guard let verdict = try? JSONDecoder().decode(NetVerdict.self, from: Data(sample.json.utf8)),
              let totals = try? JSONDecoder().decode(PanelSpeed.Totals.self, from: Data(sample.rates.utf8)) else {
            fail("\(sample.name): the core's answer does not decode")
        }
        return PanelPathCard(verdict: verdict, totals: totals, vpn: true, proxy: true,
                             openDetails: {}, openTraffic: {}, openProxySettings: {})
            .frame(width: 308)
    }

    static func image(_ view: some View, dark: Bool) -> NSBitmapImageRep {
        let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: host.fittingSize), styleMask: [.borderless],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.1))
        host.displayIfNeeded()
        let size = host.bounds.size
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * 2), pixelsHigh: Int(size.height * 2),
                                         bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                         colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { fail("prepare a bitmap") }
        rep.size = size
        host.cacheDisplay(in: host.bounds, to: rep)
        return rep
    }

    /// The colours of the circles a vertical line crosses, top to bottom.
    /// `x` runs beside their icons.
    static func circles(_ rep: NSBitmapImageRep, x: CGFloat, minimum: Int) -> [String] {
        func name(_ y: Int) -> String {
            guard let c = rep.colorAt(x: Int(x * 2), y: y) else { return "" }
            let (r, g, b) = (c.redComponent, c.greenComponent, c.blueComponent)
            if r > 0.75 && g < 0.45 && b < 0.45 { return "red" }
            if r > 0.8 && g > 0.45 && b < 0.45 { return "orange" }
            if g - max(r, b) > 0.03 { return "green" }
            return ""
        }
        var found: [String] = [], last = "", length = 0
        for y in 0...rep.pixelsHigh {
            let now = y < rep.pixelsHigh ? name(y) : ""
            if now == last { length += 1; continue }
            if !last.isEmpty && length >= minimum { found.append(last) }
            (last, length) = (now, 1)
        }
        return found
    }

    static func run() {
        for sample in samples {
            for dark in [true, false] {
                let rep = image(card(sample), dark: dark)
                let look = "\(sample.name), \(dark ? "dark" : "light")"
                let local = circles(rep, x: 12 + 24 - 12.5, minimum: 36), lanes = circles(rep, x: 12 + 123 - 7.5, minimum: 20)
                check(local == [sample.local].filter { $0 != "grey" }, "\(look): the local network's circle is \(sample.local) (\(local))")
                check(lanes == sample.lanes.filter { $0 != "grey" }, "\(look): the ways out are \(sample.lanes) (\(lanes))")
            }
        }
        let widths = [[0, 0], [500, 400], [29_000, 22_000], [174_000, 1_200_000], [8_600_000, 140_000], [900_000_000, 0]]
            .map { PanelSpeed.lineWidth($0) }
        check(widths[0] == PanelSpeed.idleLine && widths[1] == PanelSpeed.idleLine && widths[5] == 6.5
              && zip(widths.dropFirst(), widths.dropFirst(2)).allSatisfy(<), "a line gets thicker with its traffic, up to a limit (\(widths))")
        check(PanelSpeed.lineWidth(nil) == PanelSpeed.idleLine, "without a reading the line is thin")
        print("PASS the network card colours each segment by its own health")
    }

    /// Every state on one sheet, for a look (AC_EGRESS_RENDER_DIR).
    static func render(to output: String) {
        for dark in [true, false] {
            let sheet = VStack(alignment: .leading, spacing: 14) { ForEach(samples, id: \.name) { card($0) } }.padding(16)
            let path = URL(fileURLWithPath: output).appendingPathComponent("network-card-\(dark ? "dark" : "light").png")
            guard let png = image(sheet, dark: dark).representation(using: .png, properties: [:]),
                  (try? png.write(to: path)) != nil else { fail("write the network card sheet") }
        }
    }

    /// The README's picture of the whole panel.
    static func renderPanel(to output: String, _ panel: AnyView) {
        let path = URL(fileURLWithPath: output).appendingPathComponent("panel.png")
        guard let png = image(panel, dark: true).representation(using: .png, properties: [:]),
              (try? png.write(to: path)) != nil else { fail("write the README panel") }
    }

    private static func check(_ condition: Bool, _ message: String) { if !condition { fail(message) } }

    private static func fail(_ message: String) -> Never {
        print("FAIL \(message)")
        exit(1)
    }
}
