// Check for the visitorprint Android library (sdk/android) on an Android phone, as an installed app or outside one.
// As an app taking the library from Maven, as a customer's app would: publish it (`./gradlew publishToMavenLocal` in
// sdk/android), then an application module (com.android.application) with this file as a source,
// implementation("vn.xsolutions.visitorprint:visitorprint:0.1.0"), mavenLocal() among its repositories and AndroidManifest.xml from here without
// its uses-permission line (the library's manifest brings INTERNET). With the server reachable from the phone
// (adb reverse tcp:8080 tcp:8080):
//   adb install app-debug.apk
//   adb shell am start -S -n vn.xsolutions.visitorprint.probe/vn.xsolutions.visitorprint.Probe --es endpoint http://127.0.0.1:8080 --es apiKey <key> --es label first
//   adb logcat -s System.out
// Without a PC toolchain, built on the phone in Termux from `apt download ecj dx aapt fmt libzopfli` and `dpkg-deb -x`,
// nothing installed ($R: the extracted usr directory; $L: ../android/src/main/java/vn/xsolutions/visitorprint):
//   dalvikvm -cp $R/share/dex/ecj.jar org.eclipse.jdt.internal.compiler.batch.Main -proc:none -7 -cp $R/share/java/android.jar -d classes $L/VisitorPrint.java Probe.java
//   dalvikvm -cp $R/share/dex/dx.jar dx.dx.command.Main --dex --output=classes.dex classes
// aapt and zipalign need LD_LIBRARY_PATH=$R/lib; apksigner.jar (`apt download apksigner`) runs on the PC's Java with a key
// from openssl:
//   openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=check -keyout key.pem -out cert.pem
//   openssl pkcs8 -topk8 -nocrypt -outform DER -in key.pem -out key.pk8
//   aapt package -M AndroidManifest.xml -I /system/framework/framework-res.apk -F probe.ap_ && aapt add probe.ap_ classes.dex
//   zipalign -p 4 probe.ap_ probe.apk && java -jar apksigner.jar sign --key key.pk8 --cert cert.pem probe.apk && adb install probe.apk
// Outside an app, with a made-up Android ID (Termux cannot read the real one), and plain instead of drm to fail MediaDrm as
// a phone without Widevine would:
//   API_KEY=<key> CLASSPATH=$PWD/classes.dex /system/bin/app_process64 / vn.xsolutions.visitorprint.Probe http://127.0.0.1:8080 token first <id> drm
// Prints the event's method and the answer, never the device ID.
package vn.xsolutions.visitorprint;

import android.app.Activity;
import android.app.Application;
import android.content.ContextWrapper;
import android.content.Intent;
import android.os.Bundle;
import android.os.Looper;
import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Scanner;
import org.json.JSONObject;

public final class Probe extends Activity {
  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    final Intent intent = getIntent();
    new Thread() { // identify blocks on the network
      @Override
      public void run() {
        String endpoint = intent.getStringExtra("endpoint"), label = intent.getStringExtra("label");
        try {
          report(endpoint, intent.getStringExtra("apiKey"), label, VisitorPrint.identify(Probe.this, endpoint, "sdk-probe"));
        } catch (Exception e) {
          System.out.println("VISITORPRINT " + label + ": " + e);
        }
        finish();
      }
    }.start();
  }

  public static void main(String[] args) throws Exception {
    if (args[4].equals("drm")) fakeApp();
    report(args[0], System.getenv("API_KEY"), args[2], VisitorPrint.identify(args[0], new File(args[1]), args[3], "sdk-probe"));
  }

  static void report(String endpoint, String apiKey, String label, VisitorPrint.Result r) throws Exception {
    HttpURLConnection c = (HttpURLConnection) new URL(endpoint + "/events/" + r.requestId).openConnection();
    c.setRequestProperty("auth-api-key", apiKey);
    JSONObject e = new JSONObject(new Scanner(c.getInputStream(), "UTF-8").useDelimiter("\\A").next());
    System.out.println("VISITORPRINT " + label + ": method=" + e.optString("method") + " visitorId=" + r.visitorId.substring(0, 8)
        + " found=" + r.visitorFound + " score=" + r.confidence + " mediaDrm=" + (VisitorPrint.mediaDrmId() != null)
        + " tampering=" + e.getJSONObject("tampering").getBoolean("result"));
  }

  // MediaDrm passes ActivityThread.currentOpPackageName() to the DRM service, which app_process has not: give it an
  // application, as scrcpy does for AudioRecord. An app has one already.
  static void fakeApp() throws Exception {
    Looper.prepareMainLooper(); // ActivityThread makes a Handler
    Class<?> thread = Class.forName("android.app.ActivityThread");
    Constructor<?> constructor = thread.getDeclaredConstructor();
    constructor.setAccessible(true);
    Object current = constructor.newInstance();
    Field field = thread.getDeclaredField("sCurrentActivityThread");
    field.setAccessible(true);
    field.set(null, current);
    field = thread.getDeclaredField("mInitialApplication");
    field.setAccessible(true);
    field.set(current, new FakeApp());
  }

  static final class FakeApp extends Application {
    FakeApp() {
      attachBaseContext(new ContextWrapper(null) {
        public String getOpPackageName() { return "com.termux"; }
      });
    }
  }
}
