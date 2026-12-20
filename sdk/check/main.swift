// Check for sdk/ios/VisitorPrint.swift in the iOS Simulator, as run for the README (Apps), with the server reachable from the Mac:
//   xcrun --sdk iphonesimulator swiftc -swift-version 6 -target x86_64-apple-ios17.0-simulator ../ios/VisitorPrint.swift main.swift \
//     -o Probe.app/Probe -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker ent.plist
//   ent.plist: application-identifier <prefix>.vn.xsolutions.visitorprint.probe and keychain-access-groups [the same], the simulated
//   entitlements Xcode links into simulator builds. Probe.app/Info.plist as any app's (CFBundleIdentifier vn.xsolutions.visitorprint.probe,
//   CFBundleExecutable Probe, CFBundlePackageType APPL, MinimumOSVersion 17.0) plus NSAppTransportSecurity:
//   NSAllowsLocalNetworking. Sign with `codesign -s - Probe.app`, without --entitlements: SpringBoard refused to launch the app
//   with them in the signature.
//   SIMCTL_CHILD_VISITORPRINT=http://127.0.0.1:8080 SIMCTL_CHILD_API_KEY=<key> xcrun simctl launch --console-pty booted vn.xsolutions.visitorprint.probe <label>
// A last argument `forget` deletes the kept token first (the app's data cleared), `cleanup` deletes it and stops.
// Prints the event's method and the answer, never an ID.
import Foundation
import Security
import UIKit

let args = CommandLine.arguments.dropFirst()
let label = args.first ?? "run"
let environment = ProcessInfo.processInfo.environment
let base = environment["VISITORPRINT"] ?? "http://127.0.0.1:8080"
let token: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "visitorprint", kSecAttrAccount as String: "token"]
if args.contains("forget") || args.contains("cleanup") {
  print("VISITORPRINT \(label): token deleted \(SecItemDelete(token as CFDictionary) == errSecSuccess)")
  if args.contains("cleanup") { exit(0) }
}
do {
  let r = try await VisitorPrint.identify(endpoint: URL(string: base)!, linkedId: "sdk-probe")
  var request = URLRequest(url: URL(string: base + "/events/" + r.requestId)!)
  request.setValue(environment["API_KEY"], forHTTPHeaderField: "auth-api-key")
  let event = try JSONSerialization.jsonObject(with: try await URLSession.shared.data(for: request).0) as? [String: Any] ?? [:]
  let kept = SecItemCopyMatching(token as CFDictionary, nil) == errSecSuccess
  print("VISITORPRINT \(label): method=\(event["method"] ?? "?") visitorId=\(r.visitorId.prefix(8)) found=\(r.visitorFound) score=\(r.confidence.score) tampering=\((event["tampering"] as? [String: Any])?["result"] ?? "?") tokenKept=\(kept)")
} catch {
  print("VISITORPRINT \(label): error \(error)")
}
exit(0)
