package id.hwmonitoring.agent;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.os.SystemClock;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;

public final class MainActivity extends Activity {
    static { System.loadLibrary("hwandroid"); }
    private static native String report(String site, String host, double ram, double storage,
        double battery, double seconds, double temp);
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private EditText site, host, server, token;
    private TextView status, preview;
    private Button repeat;
    private LinearLayout panel;
    private final OfflineQueue queue = new OfflineQueue();
    private boolean running, busy;
    private final Runnable tick = () -> { if (running) send(); };

    private int dp(int n) { return Math.round(n * getResources().getDisplayMetrics().density); }
    private TextView text(String label, int size) {
        TextView v = new TextView(this);
        v.setText(label);
        v.setTextSize(size);
        v.setPadding(0, dp(8), 0, dp(6));
        panel.addView(v);
        return v;
    }
    private EditText field(String label, String value) {
        EditText v = new EditText(this);
        v.setHint(label);
        v.setSingleLine(true);
        v.setText(value);
        v.setSaveEnabled(false);
        panel.addView(v);
        return v;
    }
    private Button action(String label, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setOnClickListener(listener);
        panel.addView(b);
        return b;
    }
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView view = new ScrollView(this);
        panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(20), dp(36), dp(20), dp(36));
        view.addView(panel);
        setContentView(view);
        text("HWMonitoring", 28);
        text("Android  •  JSON v2", 15);
        site = field("Site", "lab");
        host = field("Nama host unik", "");
        server = field("https://monitor.example.org", "");
        token = field("Token agen", "");
        token.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        token.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        text("Token hanya di memori. Pengiriman berkala berhenti saat aplikasi ditinggalkan.", 14);
        action("Pratinjau lokal", v -> { if (!running) collect(); });
        action("Kirim sekali", v -> { if (!running) send(); });
        repeat = action("Mulai setiap 60 detik", v -> {
            if (running) { stop(); return; }
            if (busy) return;
            running = true;
            repeat.setText("Hentikan pengiriman");
            send();
        });
        status = text("Belum mengirim data.", 16);
        preview = text("", 14);
        preview.setTextIsSelectable(true);
    }

    private String collect() {
        ActivityManager.MemoryInfo mem = new ActivityManager.MemoryInfo();
        getSystemService(ActivityManager.class).getMemoryInfo(mem);
        StatFs disk = new StatFs(getFilesDir().getAbsolutePath());
        Intent power = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        double battery = -1, temp = Double.NaN;
        if (power != null && power.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true)) {
            int level = power.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = power.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            if (level >= 0 && scale > 0) battery = 100.0 * level / scale;
            if (power.hasExtra(BatteryManager.EXTRA_TEMPERATURE))
                temp = power.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) / 10.0;
        }
        String json = report(site.getText().toString().trim(), host.getText().toString().trim(),
            100.0 * (1 - (double)mem.availMem / mem.totalMem),
            100.0 * (1 - (double)disk.getAvailableBytes() / disk.getTotalBytes()),
            battery, SystemClock.elapsedRealtime()/1000.0, temp);
        preview.setText(json == null ? "" : json);
        status.setText(json == null ? "Periksa site, host dan data perangkat." : "Sampel siap.");
        return json;
    }

    private void send() {
        if (busy) return;
        String data = collect();
        if (data == null) { stop(); return; }
        final URL url;
        final String key = token.getText().toString().trim();
        try {
            URL origin = new URL(server.getText().toString().trim());
            if (!origin.getProtocol().equals("https") || origin.getHost().isEmpty()
                    || origin.getUserInfo()!=null || origin.getQuery()!=null || origin.getRef()!=null
                    || !origin.getPath().matches("/?") || !key.matches("[a-zA-Z0-9_-]{24,}"))
                throw new IllegalArgumentException();
            url = new URL(origin, "/api/ingest");
        } catch (Exception e) {
            stop();
            status.setText("Gunakan alamat dasar HTTPS dan token agen yang valid.");
            return;
        }
        final String scope = url.toExternalForm() + "|" + site.getText().toString().trim()
            + "|" + host.getText().toString().trim();
        final long sampled = System.currentTimeMillis();
        busy = true;
        status.setText("Mengirim…");
        worker.execute(() -> {
            int result = queue.send(scope, data, sampled,
                (body, ms, replay) -> post(url, key, body, ms, replay));
            int remaining = queue.size();
            ui.post(() -> {
                busy = false;
                if (isDestroyed()) return;
                status.setText((result == 204 ? "Laporan diterima." : result < 0 ?
                    "Koneksi gagal. Periksa jaringan dan HTTPS." : "Server merespons HTTP " + result) + " Antrean memori: " + remaining);
                if (result >= 400 && result < 500 && result != 408 && result != 429) stop();
                if (running) ui.postDelayed(tick, 60000);
            });
        });
    }
    private static int post(URL url, String key, String data, long ms, boolean replay) {
        HttpsURLConnection c = null;
        try {
            if (replay) url = new URL(url, "/api/replay");
            c = (HttpsURLConnection)url.openConnection();
            c.setRequestProperty("X-HW-Sample-Ms", Long.toString(ms));
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setRequestMethod("POST");
            c.setRequestProperty("Authorization", "Bearer " + key);
            c.setRequestProperty("Content-Type", "application/json");
            c.setDoOutput(true);
            try (OutputStream out = c.getOutputStream()) { out.write(data.getBytes(StandardCharsets.UTF_8)); }
            return c.getResponseCode();
        } catch (Exception e) { return -1; }
        finally { if (c != null) c.disconnect(); }
    }
    private void stop() {
        running = false;
        ui.removeCallbacks(tick);
        repeat.setText("Mulai setiap 60 detik");
    }
    @Override protected void onPause() { stop(); super.onPause(); }
    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
