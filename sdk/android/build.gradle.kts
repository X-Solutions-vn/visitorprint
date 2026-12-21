// The Android library (README, Apps): ./gradlew publishToMavenLocal, then implementation("vn.xsolutions.visitorprint:visitorprint:0.1.0").
plugins {
  id("com.android.library") version "9.5.3"
  `maven-publish`
}

group = "vn.xsolutions.visitorprint"
version = "0.1.0"

android {
  namespace = "vn.xsolutions.visitorprint"
  compileSdk = 36
  defaultConfig { minSdk = 21 }
  publishing { singleVariant("release") }
}

publishing {
  publications {
    register<MavenPublication>("release") {
      artifactId = "visitorprint"
      afterEvaluate { from(components["release"]) }
    }
  }
}
