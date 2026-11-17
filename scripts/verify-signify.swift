import CryptoKit
import Foundation

func fail(_ message: String) -> Never {
    FileHandle.standardError.write((message + "\n").data(using: .utf8)!)
    exit(1)
}

let args = Array(CommandLine.arguments.dropFirst())
guard args.count == 2 else { fail("usage: verify-signify.swift PUBKEY_BASE64 SIGNED_FILE   (prints the signed body if the signature is valid)") }
guard let pub = Data(base64Encoded: args[0]), pub.count == 42 else { fail("bad public key") }
guard let file = FileManager.default.contents(atPath: args[1]) else { fail("cannot read \(args[1])") }

// signify embedded-signature layout: comment line, base64("Ed" + 8-byte key id + 64-byte signature), then the signed body.
let newline = UInt8(ascii: "\n")
guard let firstBreak = file.firstIndex(of: newline),
      let secondBreak = file[(firstBreak + 1)...].firstIndex(of: newline),
      let sigLine = String(data: file[(firstBreak + 1)..<secondBreak], encoding: .utf8),
      let sig = Data(base64Encoded: sigLine), sig.count == 74 else { fail("not a signify signature file") }
let body = file[(secondBreak + 1)...]

guard sig.prefix(10) == pub.prefix(10) else { fail("signed by a different key") }
guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pub.dropFirst(10)),
      key.isValidSignature(sig.dropFirst(10), for: body) else { fail("INVALID SIGNATURE") }
FileHandle.standardOutput.write(body)
