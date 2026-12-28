// visitorprint for Android apps (README, Apps): posts the MediaDrm ID, the Android ID and the token of the last answer to
// /identify. API 21+, no dependencies; the library's manifest adds the INTERNET permission.
package vn.xsolutions.visitorprint;

import android.content.Context;
import android.media.MediaDrm;
import android.os.Build;
import android.provider.Settings;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class VisitorPrint {
  public static final class Result {
    public final String requestId, visitorId, sealedResult; // sealedResult: null unless the server has SEAL_KEY
    public final boolean visitorFound;
    public final double confidence;
    final String token;

    Result(JSONObject r) throws JSONException {
      requestId = r.getString("requestId");
      visitorId = r.getString("visitorId");
      visitorFound = r.getBoolean("visitorFound");
      confidence = r.getJSONObject("confidence").getDouble("score");
      sealedResult = r.optString("sealedResult", null);
      token = r.getString("token");
    }
  }

  private static final UUID WIDEVINE = UUID.fromString("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed");

  private VisitorPrint() {}

  /**
   * Blocks on the network: call it off the main thread. endpoint: the server's base URL, such as https://your-site.example;
   * linkedId may be null. The token is kept in getNoBackupFilesDir(): Auto Backup never brings it to another device.
   */
  public static Result identify(Context context, String endpoint, String linkedId) throws IOException {
    String androidId = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
    return identify(endpoint, new File(context.getNoBackupFilesDir(), "visitorprint-token"), androidId, linkedId);
  }

  // All but the two Context calls, so it also runs outside an app (README, Apps: measured through app_process).
  static Result identify(String endpoint, File tokenFile, String androidId, String linkedId) throws IOException {
    try {
      JSONObject device = new JSONObject().putOpt("mediaDrmId", mediaDrmId()).putOpt("androidId", androidId);
      JSONObject body = new JSONObject().put("components", new JSONObject()).put("device", device).putOpt("linkedId", linkedId);
      if (tokenFile.exists()) body.put("stored", new JSONArray().put(read(new FileInputStream(tokenFile))));
      HttpURLConnection connection = (HttpURLConnection) new URL(endpoint.replaceAll("/+$", "") + "/identify").openConnection();
      try {
        connection.setRequestMethod("POST");
        connection.setRequestProperty("content-type", "application/json");
        connection.setConnectTimeout(10000);
        connection.setReadTimeout(10000);
        connection.setDoOutput(true);
        try (OutputStream out = connection.getOutputStream()) {
          out.write(body.toString().getBytes(StandardCharsets.UTF_8));
        }
        int status = connection.getResponseCode();
        if (status != 200) throw new IOException("identify failed: HTTP " + status);
        Result result = new Result(new JSONObject(read(connection.getInputStream())));
        try (OutputStream out = new FileOutputStream(tokenFile)) {
          out.write(result.token.getBytes(StandardCharsets.UTF_8));
        }
        return result;
      } finally {
        connection.disconnect();
      }
    } catch (JSONException e) {
      throw new IOException(e);
    }
  }

  // SHA-256 (hex) of Widevine's device unique ID, as fingerprintjs-android (MIT) computes it. Null without Widevine.
  static String mediaDrmId() {
    MediaDrm drm = null;
    try {
      drm = new MediaDrm(WIDEVINE);
      StringBuilder hex = new StringBuilder();
      for (byte b : MessageDigest.getInstance("SHA-256").digest(drm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)))
        hex.append(Character.forDigit((b >> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
      return hex.toString();
    } catch (Exception e) {
      return null;
    } finally {
      if (drm != null) {
        if (Build.VERSION.SDK_INT >= 28) drm.close();
        else drm.release();
      }
    }
  }

  private static String read(InputStream in) throws IOException {
    try (InputStream input = in) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[4096];
      for (int n; (n = input.read(buffer)) != -1; ) out.write(buffer, 0, n);
      return out.toString("UTF-8");
    }
  }
}
