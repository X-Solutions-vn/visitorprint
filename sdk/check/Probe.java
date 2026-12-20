// Check for sdk/android/VisitorPrint.java outside an app, on the phone in Termux with the server reachable (for instance through
// `ssh -R 8080:127.0.0.1:8080`). `apt download ecj dx` and `dpkg-deb -x` give ecj.jar, android.jar and dx.jar, not installed:
//   dalvikvm -cp ecj.jar org.eclipse.jdt.internal.compiler.batch.Main -proc:none -7 -cp android.jar -d classes ../android/VisitorPrint.java Probe.java
//   dalvikvm -cp dx.jar dx.dx.command.Main --dex --output=probe.dex classes
//   API_KEY=<key> CLASSPATH=$PWD/probe.dex /system/bin/app_process64 / vn.xsolutions.visitorprint.Probe http://127.0.0.1:8080 token first <id> drm
// args: endpoint, token file, label, a stand-in Android ID (Termux cannot read the real one), and drm, or plain to fail
// MediaDrm as a phone without Widevine would. Prints the event's method and the answer, never the device ID.
package vn.xsolutions.visitorprint;

import android.app.Application;
import android.content.ContextWrapper;
import android.os.Looper;
import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Scanner;
import org.json.JSONObject;

public final class Probe {
  public static void main(String[] args) throws Exception {
    String endpoint = args[0], label = args[2], androidId = args[3];
    if (args[4].equals("drm")) fakeApp();
    VisitorPrint.Result r = VisitorPrint.identify(endpoint, new File(args[1]), androidId, "sdk-probe");
    HttpURLConnection c = (HttpURLConnection) new URL(endpoint + "/events/" + r.requestId).openConnection();
    c.setRequestProperty("auth-api-key", System.getenv("API_KEY"));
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
