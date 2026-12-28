package demo;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONObject;
import java.io.*;
import java.net.URL;
import java.security.*;
import java.util.UUID;
import java.util.concurrent.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.HttpsURLConnection;
import static java.nio.charset.StandardCharsets.UTF_8;

/** One instance per application. Never wait on a Future on the UI thread. */
public final class Features implements AutoCloseable {
    static { System.loadLibrary("feature"); }
    public static native String preview();
    private static native byte[] license(byte[][] fields, boolean activate);
    private static final String ALIAS = "demo.rile.activation";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final SharedPreferences prefs;
    private final String base, workspace, product, publicKey, fingerprint;
    private final URL endpoint;

    // Supply trusted build configuration, never URLs or keys from user input.
    public Features(Context context, String base, String workspace, String product,
                    String publicKey, URL endpoint) throws IOException {
        if (!"https".equals(endpoint.getProtocol())) throw new IOException("HTTPS required");
        this.endpoint = endpoint;
        this.base = base;
        this.workspace = workspace;
        this.product = product;
        this.publicKey = publicKey;
        prefs = context.getSharedPreferences(ALIAS, Context.MODE_PRIVATE);
        fingerprint = prefs.getString("installation", UUID.randomUUID().toString());
        if (!prefs.contains("installation") && !prefs.edit().putString("installation", fingerprint).commit())
            throw new IOException("Cannot persist installation ID");
    }

    private byte[] nativeCall(String key, byte[] token) {
        return license(new byte[][]{base.getBytes(UTF_8), workspace.getBytes(UTF_8),
            product.getBytes(UTF_8), publicKey.getBytes(UTF_8), key.getBytes(UTF_8),
            fingerprint.getBytes(UTF_8), token}, token == null);
    }

    private SecretKey storageKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(ALIAS)) return (SecretKey) ks.getKey(ALIAS, null);
        KeyGenerator gen = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return gen.generateKey();
    }

    private byte[] binding(String key) {
        return (workspace + "\n" + product + "\n" + fingerprint + "\n" + key).getBytes(UTF_8);
    }

    public Future<Void> activate(String key) {
        return worker.submit(() -> {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, storageKey());
            cipher.updateAAD(binding(key));
            byte[] token = nativeCall(key, null);
            if (token == null || token.length == 0) throw new IOException("Activation failed");
            if (!prefs.edit().putString("iv", Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                .putString("token", Base64.encodeToString(cipher.doFinal(token), Base64.NO_WRAP)).commit())
                throw new IOException("Cannot persist activation");
            return null;
        });
    }

    private byte[] token(String key) throws Exception {
        if (!prefs.contains("token")) throw new IOException("Activation required");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, storageKey(), new GCMParameterSpec(128,
            Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP)));
        cipher.updateAAD(binding(key));
        return cipher.doFinal(Base64.decode(prefs.getString("token", ""), Base64.NO_WRAP));
    }

    // UI hint only. report() always goes to the backend, even if called directly.
    public Future<Boolean> canReport(String key) {
        return worker.submit(() -> nativeCall(key, token(key)) != null);
    }

    public Future<Long> report(String key) {
        return worker.submit(() -> {
            byte[] request = new JSONObject().put("licenseKey", key).put("deviceFingerprint", fingerprint)
                .put("activationToken", new String(token(key), UTF_8)).toString().getBytes(UTF_8);
            HttpsURLConnection conn = (HttpsURLConnection) endpoint.openConnection();
            try {
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(5000);
                conn.setReadTimeout(12000);
                conn.setRequestMethod("POST");
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setDoOutput(true);
                try (OutputStream out = conn.getOutputStream()) { out.write(request); }
                if (conn.getResponseCode() != 200) throw new IOException("Report unavailable");
                try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream(), UTF_8))) {
                    return new JSONObject(in.readLine()).getLong("total");
                }
            } finally { conn.disconnect(); }
        });
    }

    @Override public void close() { worker.shutdown(); }
}
