# Apps: what was measured

Part of the [visitorprint documentation](../README.md).

Measured on 2026-12-20 and 2026-12-21 with the checks in `sdk/check` (see [Tests](tests.md)). On the Redmi Note 8 Pro (Android 11)
`VisitorPrint.java` in an app installed with adb read the Widevine ID through `MediaDrm` (also once packaged: an app built with
Gradle, taking the library from Maven, got `new`, then `stored`): the first launch was `new`, the next
`stored`, also after an update installed over the app; after an uninstall and reinstall the same visitorId came back
(`device`), also when the reinstalled app was signed with another key. On this phone each package gets its own MediaDrm ID:
the same app under another package name, signed with the same key, sent another MediaDrm ID and the same Android ID, and the
Android ID found the first app's visitor (`device`; before the server looked it up, it got a new visitorId); under a third
package name signed with another key it got another Android ID and another visitorId. Run outside an app (`app_process`)
with MediaDrm failing, as on a phone without Widevine, the Android ID found the visitor the same way, and another Android
ID got another visitorId. On an iPhone 16 Pro Max (iOS 27.3; the app signed with an ad hoc profile and installed with
go-ios) and in the iOS 26.5 Simulator, `VisitorPrint.swift` in an app got `new`, then `stored`; `device` with its
token deleted (on the iPhone also after an update installed over the app); `stored` after a reinstall (the Keychain outlived
the app); after a reinstall with the token deleted, `device` while another app of the same vendor stayed installed; and a new
visitorId once every app of the vendor was removed, as Apple documents for `identifierForVendor`. On the iPhone that other
app kept the ID only if it had been opened once: installed but never opened, three reinstalls out of three got a new
visitorId (the Simulator kept it). Apple also warns that ad hoc and development installs can change the ID, so this may
differ for apps from the App Store. Once packaged, an iPhone app taking the Swift package from a git URL (`branch: "main"`)
got the same: `new`, `stored`, `device` with its token deleted, `stored` after an update and after a reinstall, one visitorId
throughout, read back on the backend with `searchEvents` and `getVisits`. By fingerprintjs-android's stability table the Android ID changes with a factory reset
and the MediaDrm ID usually does not, and both change when the app is repackaged; since Android 8 the Android ID also
differs per signing key. Vendors report MediaDrm IDs shared by several devices of some makers, so a device ID is not proof
on its own.
