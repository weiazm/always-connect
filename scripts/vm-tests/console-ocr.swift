import Foundation
import ImageIO
import Vision

struct Line: Encodable {
    let text: String
    let x: Double
    let y: Double
}

let args = CommandLine.arguments
let regionIndex = args.firstIndex(of: "--region") ?? args.endIndex
guard [2, 3].contains(regionIndex) else { exit(2) }
let label = regionIndex == 3 ? args[2] : nil
let url = URL(fileURLWithPath: args[1])
var frame = CGRect(x: 0, y: 0, width: 1, height: 1)
let handler: VNImageRequestHandler
if regionIndex < args.count {
    let values = args.dropFirst(regionIndex + 1).compactMap(Double.init)
    guard args.count == regionIndex + 5, values.count == 4, values.allSatisfy(\.isFinite),
          let source = CGImageSourceCreateWithURL(url as CFURL, nil),
          let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else { exit(2) }
    let crop = CGRect(x: values[0] * Double(image.width), y: values[1] * Double(image.height),
                      width: values[2] * Double(image.width), height: values[3] * Double(image.height)).integral
    guard crop.width > 0, crop.height > 0,
          CGRect(x: 0, y: 0, width: image.width, height: image.height).contains(crop),
          let cut = image.cropping(to: crop),
          let enlarged = CGContext(data: nil, width: cut.width * 2, height: cut.height * 2, bitsPerComponent: 8,
                                   bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(),
                                   bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue) else { exit(2) }
    enlarged.interpolationQuality = .high
    enlarged.draw(cut, in: CGRect(x: 0, y: 0, width: enlarged.width, height: enlarged.height))
    guard let scaled = enlarged.makeImage() else { exit(2) }
    frame = CGRect(x: crop.minX / CGFloat(image.width), y: crop.minY / CGFloat(image.height),
                   width: crop.width / CGFloat(image.width), height: crop.height / CGFloat(image.height))
    handler = VNImageRequestHandler(cgImage: scaled)
} else {
    handler = VNImageRequestHandler(url: url)
}
let request = VNRecognizeTextRequest()
request.revision = VNRecognizeTextRequestRevision3
request.recognitionLanguages = ["zh-Hans", "en-US"]
request.automaticallyDetectsLanguage = true
try handler.perform([request])
func line(_ text: String, in bounds: CGRect) -> Line {
    Line(text: text, x: frame.minX + bounds.midX * frame.width, y: frame.minY + (1 - bounds.midY) * frame.height)
}
let lines = (request.results ?? []).compactMap { observation -> Line? in
    guard let candidate = observation.topCandidates(1).first else { return nil }
    let text = candidate.string
    if let label {
        let range = text.range(of: label)
            ?? text.range(of: label.replacingOccurrences(of: "…", with: "..."))
            ?? text.range(of: label.replacingOccurrences(of: "…", with: "⋯"))
            ?? text.range(of: label.replacingOccurrences(of: "…", with: "."))
        guard let range,
              let bounds = try? candidate.boundingBox(for: range) else { return nil }
        return line(label, in: bounds.boundingBox)
    }
    return line(text, in: observation.boundingBox)
}
FileHandle.standardOutput.write(try JSONEncoder().encode(lines))
