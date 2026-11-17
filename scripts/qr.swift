import CoreImage
import Foundation
import ImageIO
import UniformTypeIdentifiers

func fail(_ message: String) -> Never {
    FileHandle.standardError.write((message + "\n").data(using: .utf8)!)
    exit(1)
}

let args = Array(CommandLine.arguments.dropFirst())
let context = CIContext()

if args.count == 2, args[0] == "decode" {
    guard let image = CIImage(contentsOf: URL(fileURLWithPath: args[1])) else { fail("cannot read image") }
    let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: context, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
    let messages = (detector?.features(in: image) ?? []).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
    guard let message = messages.first else { fail("no QR code found") }
    print(message, terminator: "")
    exit(0)
}

guard args.count == 1 else { fail("usage: qr.swift OUT.png < text   |   qr.swift decode IN.png") }

let payload = FileHandle.standardInput.readDataToEndOfFile()
guard !payload.isEmpty, let filter = CIFilter(name: "CIQRCodeGenerator") else { fail("nothing to encode") }
filter.setValue(payload, forKey: "inputMessage")
filter.setValue("M", forKey: "inputCorrectionLevel")
guard let modules = filter.outputImage else { fail("QR generation failed") }

// The generator emits one pixel per module with only a 1-module margin; phone cameras need the 4-module quiet zone and a larger scale.
let quiet: CGFloat = 4
let scale: CGFloat = 10
let padded = modules.extent.insetBy(dx: -quiet, dy: -quiet)
let white = CIImage(color: .white).cropped(to: padded)
let scaled = modules.composited(over: white)
    .transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    .samplingNearest()

guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { fail("render failed") }
let url = URL(fileURLWithPath: args[0])
FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
guard let destination = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else { fail("cannot write image") }
CGImageDestinationAddImage(destination, cgImage, nil)
guard CGImageDestinationFinalize(destination) else { fail("cannot write image") }
// ImageIO replaces the file on finalize, which drops the mode set at creation.
try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
