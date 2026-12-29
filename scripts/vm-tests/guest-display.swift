// Gives the guest one fixed, sharp screen: 1024×768 points on 2048×1536
// pixels. The VM's own display is 2048×1536 pixels whatever monitor the host
// has (host.py); without this macOS would draw it unscaled.
// Usage, in the graphical session: guest-display <points wide> <points high>
import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 3, let width = Int(CommandLine.arguments[1]), let height = Int(CommandLine.arguments[2]) else {
    FileHandle.standardError.write(Data("usage: guest-display <points wide> <points high>\n".utf8))
    exit(2)
}

func describe(_ mode: CGDisplayMode) -> String { "\(mode.width)x\(mode.height)@\(mode.pixelWidth)x\(mode.pixelHeight)" }

let display = CGMainDisplayID()
let options = [kCGDisplayShowDuplicateLowResolutionModes: true] as CFDictionary
let modes = CGDisplayCopyAllDisplayModes(display, options) as? [CGDisplayMode] ?? []
let before = CGDisplayCopyDisplayMode(display)
var error = CGError.success
if before.map(describe) != "\(width)x\(height)@\(width * 2)x\(height * 2)",
   let sharp = modes.first(where: { $0.width == width && $0.height == height && $0.pixelWidth == width * 2 && $0.pixelHeight == height * 2 }) {
    var change: CGDisplayConfigRef?
    error = CGBeginDisplayConfiguration(&change)
    if error == .success { error = CGConfigureDisplayWithDisplayMode(change, display, sharp, nil) }
    if error == .success { error = CGCompleteDisplayConfiguration(change, .permanently) } else { CGCancelDisplayConfiguration(change) }
}
let now = CGDisplayCopyDisplayMode(display)
let report: [String: Any] = ["before": before.map(describe) ?? "none", "now": now.map(describe) ?? "none",
                             "error": Int(error.rawValue), "modes": Array(Set(modes.map(describe))).sorted()]
FileHandle.standardOutput.write(try! JSONSerialization.data(withJSONObject: report, options: [.sortedKeys]))
exit(now.map { $0.width == width && $0.pixelWidth == width * 2 } == true ? 0 : 1)
