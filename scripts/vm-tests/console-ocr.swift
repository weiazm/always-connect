import Foundation
import Vision

struct Line: Encodable {
    let text: String
    let x: Double
    let y: Double
}

guard (2...3).contains(CommandLine.arguments.count) else { exit(2) }
let label = CommandLine.arguments.count == 3 ? CommandLine.arguments[2] : nil
let request = VNRecognizeTextRequest()
request.revision = VNRecognizeTextRequestRevision3
request.recognitionLanguages = ["zh-Hans", "en-US"]
request.automaticallyDetectsLanguage = true
let handler = VNImageRequestHandler(url: URL(fileURLWithPath: CommandLine.arguments[1]))
try handler.perform([request])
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
        return Line(text: label, x: bounds.boundingBox.midX, y: 1 - bounds.boundingBox.midY)
    }
    return Line(text: text, x: observation.boundingBox.midX, y: 1 - observation.boundingBox.midY)
}
FileHandle.standardOutput.write(try JSONEncoder().encode(lines))
