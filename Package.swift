// swift-tools-version: 5.9
// The iOS library (README, Apps): add this repository as a package dependency and `import VisitorPrint`.
import PackageDescription

let package = Package(
  name: "visitorprint",
  platforms: [.iOS(.v15)],
  products: [.library(name: "VisitorPrint", targets: ["VisitorPrint"])],
  targets: [.target(name: "VisitorPrint", path: "sdk/ios")]
)
