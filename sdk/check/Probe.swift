// Check for the VisitorPrint Swift package (sdk/ios, Package.swift) in an app, as run for the README (Apps). Arguments: a label,
// then optionally `forget` (delete the kept token first, as when the app's data is cleared) or `cleanup` (delete it and
// stop). Environment: VISITORPRINT (the server's URL) and API_KEY. Logs the event's method and the answer, never the device ID,
// and quits.
//
// iPhone: an xtool app (`xtool new`, bundleID vn.xsolutions.visitorprint.probe) with this file as its source and this repository as a
// package dependency (`.package(url: "<this repository>", branch: "main")`, `.product(name: "VisitorPrint", package: "visitorprint")`),
// built with `xtool dev build`, signed with your certificate and profile (zsign) and installed with go-ios (`ios install`).
// With `ios syslog` running:
//   ios launch vn.xsolutions.visitorprint.probe --arg=<label> --env=VISITORPRINT=<server URL, https> --env=API_KEY=<key>
// iOS Simulator, with the server reachable from the Mac (as one app, without the package; drop `import VisitorPrint`):
//   xcrun --sdk iphonesimulator swiftc -parse-as-library -swift-version 6 -target x86_64-apple-ios17.0-simulator \
//     ../ios/VisitorPrint.swift Probe.swift -o Probe.app/Probe -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker ent.plist
//   ent.plist: application-identifier <prefix>.vn.xsolutions.visitorprint.probe and keychain-access-groups [the same], the simulated
//   entitlements Xcode links into simulator builds. Probe.app/Info.plist as any app's (CFBundleIdentifier vn.xsolutions.visitorprint.probe,
//   CFBundleExecutable Probe, CFBundlePackageType APPL, MinimumOSVersion 17.0) plus NSAppTransportSecurity:
//   NSAllowsLocalNetworking. Sign with `codesign -s - Probe.app`, without --entitlements: SpringBoard refused to launch the app
//   with them in the signature.
//   SIMCTL_CHILD_VISITORPRINT=http://127.0.0.1:8080 SIMCTL_CHILD_API_KEY=<key> xcrun simctl launch --console-pty booted vn.xsolutions.visitorprint.probe <label>
import VisitorPrint
import Foundation
import Security
import SwiftUI
import os

@main
struct Probe: App {
  init() {
    Task {
      await check()
      exit(0)
    }
  }

  var body: some Scene {
    WindowGroup { Text("visitorprint check") }
  }
}

func check() async {
  let args = CommandLine.arguments.dropFirst()
  let label = args.first ?? "run"
  let environment = ProcessInfo.processInfo.environment
  let base = environment["VISITORPRINT"] ?? "http://127.0.0.1:8080"
  let token: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "visitorprint", kSecAttrAccount as String: "token"]
  func log(_ line: String) {
    let text = "VISITORPRINT \(label): \(line)"
    print(text) // the Simulator's console
    Logger().notice("\(text, privacy: .public)") // a device's syslog; NSLog shows there as <private>
  }
  if args.contains("forget") || args.contains("cleanup") {
    log("token deleted \(SecItemDelete(token as CFDictionary) == errSecSuccess)")
    if args.contains("cleanup") { return }
  }
  do {
    let r = try await VisitorPrint.identify(endpoint: URL(string: base)!, linkedId: "sdk-probe")
    var request = URLRequest(url: URL(string: base + "/events/" + r.requestId)!)
    request.setValue(environment["API_KEY"], forHTTPHeaderField: "auth-api-key")
    let event = try JSONSerialization.jsonObject(with: try await URLSession.shared.data(for: request).0) as? [String: Any] ?? [:]
    let kept = SecItemCopyMatching(token as CFDictionary, nil) == errSecSuccess
    log("method=\(event["method"] ?? "?") visitorId=\(r.visitorId.prefix(8)) found=\(r.visitorFound) score=\(r.confidence.score) tampering=\((event["tampering"] as? [String: Any])?["result"] ?? "?") tokenKept=\(kept)")
  } catch {
    log("error \(error)")
  }
}
