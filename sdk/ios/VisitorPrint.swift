// visitorprint for iOS apps (README, Apps): posts identifierForVendor and the token of the last answer to /identify.
// iOS 15+, no dependencies: the VisitorPrint product of this repository's Swift package (Package.swift).
import Foundation
import Security
import UIKit

public enum VisitorPrint {
  public struct Result: Decodable, Sendable {
    public let requestId: String
    public let visitorId: String
    public let visitorFound: Bool
    public let confidence: Confidence
    public let sealedResult: String? // nil unless the server has SEAL_KEY
    let token: String
    public struct Confidence: Decodable, Sendable { public let score: Double }
  }

  /// Thrown after a restart until the first unlock: neither identifierForVendor nor the Keychain can be read then, and the
  /// call would make a new visitor. Call again once the device has been unlocked.
  public struct Locked: Error {}

  /// endpoint: the server's base URL, such as https://your-site.example.
  public static func identify(endpoint: URL, linkedId: String? = nil) async throws -> Result {
    let idfv = await MainActor.run { UIDevice.current.identifierForVendor?.uuidString }
    let token = storedToken()
    guard idfv != nil || token != nil else { throw Locked() }
    var body: [String: Any] = ["components": [String: Any](), "device": idfv.map { ["idfv": $0] } ?? [:]]
    if let token { body["stored"] = [token] }
    if let linkedId { body["linkedId"] = linkedId }
    var request = URLRequest(url: endpoint.appendingPathComponent("identify"))
    request.httpMethod = "POST"
    request.httpShouldHandleCookies = false // the Keychain keeps the token; the app's cookie jar is left alone
    request.setValue("application/json", forHTTPHeaderField: "content-type")
    request.httpBody = try JSONSerialization.data(withJSONObject: body)
    let (data, response) = try await URLSession.shared.data(for: request)
    guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
    let result = try JSONDecoder().decode(Result.self, from: data)
    store(result.token)
    return result
  }

  // One generic password, this device only: a backup restored on another device does not bring the visitor along.
  private static func keychain(_ extra: [String: Any] = [:]) -> CFDictionary {
    let item: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "visitorprint", kSecAttrAccount as String: "token"]
    return item.merging(extra) { $1 } as CFDictionary
  }

  private static func storedToken() -> String? {
    var item: CFTypeRef?
    guard SecItemCopyMatching(keychain([kSecReturnData as String: true]), &item) == errSecSuccess, let data = item as? Data else { return nil }
    return String(data: data, encoding: .utf8)
  }

  private static func store(_ token: String) {
    let data = Data(token.utf8)
    if SecItemUpdate(keychain(), [kSecValueData as String: data] as CFDictionary) == errSecItemNotFound {
      SecItemAdd(keychain([kSecValueData as String: data, kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]), nil)
    }
  }
}
