import CryptoKit
import Foundation

func fail(_ message: String) -> Never {
    FileHandle.standardError.write((message + "\n").data(using: .utf8)!)
    exit(1)
}

func readKeyFromStdin() -> Data {
    let text = String(data: FileHandle.standardInput.readDataToEndOfFile(), encoding: .utf8) ?? ""
    guard let raw = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)), raw.count == 32 else {
        fail("expected a base64 32-byte key on stdin")
    }
    return raw
}

let mode = CommandLine.arguments.dropFirst().first ?? ""
switch mode {
case "genkey":
    var raw = [UInt8](Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
    // Same clamping `wg genkey` applies, so the stored key is byte-identical to what WireGuard uses internally.
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    print(Data(raw).base64EncodedString())
case "pubkey":
    guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: readKeyFromStdin()) else {
        fail("invalid private key")
    }
    print(key.publicKey.rawRepresentation.base64EncodedString())
case "genpsk":
    print(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64EncodedString())
default:
    fail("usage: wgkeys.swift genkey | pubkey < privatekey | genpsk")
}
