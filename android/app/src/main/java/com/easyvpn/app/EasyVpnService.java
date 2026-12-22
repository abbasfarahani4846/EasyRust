package com.easyvpn.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.widget.RemoteViews;

import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

public final class EasyVpnService extends VpnService {
    public static final String ACTION_START = "com.easyvpn.app.START";
    public static final String ACTION_STOP = "com.easyvpn.app.STOP";
    public static final String EXTRA_PORT = "socksPort";
    public static final String EXTRA_ALLOWED = "allowedApps";
    public static final String EXTRA_DISALLOWED = "disallowedApps";
    public static final String EXTRA_SESSION = "vpnSession";
    public static final String EXTRA_SERVER = "serverName";
    public static final String EXTRA_DETAIL = "serverDetail";
    public static final String EXTRA_CORE = "coreName";
    public static final String EXTRA_STATS_PORT = "statsPort";

    private static final String TAG = "EasyVpn";
    private static final String CHANNEL_ID = "vpn";
    private static final int NOTIFICATION_ID = 1;
    private static final int MTU = 1400;
    private static volatile EasyVpnService instance;
    private static volatile boolean serviceActive;
    private static volatile String activeServer = "";
    private static volatile boolean userRequestedStop;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private ParcelFileDescriptor tun;
    private volatile boolean nativeStarted;
    private volatile boolean trafficRunning;
    private volatile int watchdogGeneration;
    private volatile int trafficGeneration;
    private volatile long activeSession;
    private Thread trafficThread;
    private boolean failed;
    private String serverName = "";
    private String serverDetail = "";
    private String coreName = "xray";
    private int statsPort;
    private long lastUpload;
    private long lastDownload;
    private long lastSampleNanos;
    private volatile String lastUploadText = "0 KB/s · 0 KB";
    private volatile String lastDownloadText = "0 KB/s · 0 KB";

    public static boolean isActive() {
        return instance != null && serviceActive;
    }

    public static String activeServerLabel() {
        return activeServer;
    }

    public static void requestStop(Context context) {
        try {
            // stopService is allowed from the background (for example from the
            // Quick Settings tile), unlike starting the service with ACTION_STOP
            // on recent Android releases.
            userRequestedStop = true;
            context.stopService(new Intent(context, EasyVpnService.class));
        } catch (RuntimeException error) {
            userRequestedStop = false;
            Log.e(TAG, "Cannot request VPN stop", error);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            shutdown(true);
            stopSelfResult(startId);
            return START_NOT_STICKY;
        }
        if (ACTION_STOP.equals(intent.getAction())) {
            long session = activeSession;
            failed = true;
            shutdown(false);
            stopForeground(STOP_FOREGROUND_REMOVE);
            activeServer = "";
            if (session > 0) {
                Native.onVpnState(session, 6, "");
            }
            publishTileState();
            stopSelfResult(startId);
            return START_NOT_STICKY;
        }
        if (!ACTION_START.equals(intent.getAction())) {
            stopSelfResult(startId);
            return START_NOT_STICKY;
        }

        failed = false;
        userRequestedStop = false;
        final long session = intent.getLongExtra(EXTRA_SESSION, 0);
        final int port = intent.getIntExtra(EXTRA_PORT, 0);
        statsPort = intent.getIntExtra(EXTRA_STATS_PORT, 0);
        serverName = extra(intent, EXTRA_SERVER, "EasyVpn");
        serverDetail = extra(intent, EXTRA_DETAIL, "Encrypted connection");
        coreName = extra(intent, EXTRA_CORE, "xray");
        activeServer = serverName;
        try {
            showForegroundNotification("Connecting…");
            shutdown(false);
            final int generation = ++watchdogGeneration;
            if (session <= 0) {
                throw new IllegalArgumentException("Invalid VPN session");
            }
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Invalid SOCKS port");
            }
            if (statsPort < 1 || statsPort > 65535) {
                throw new IllegalArgumentException("Invalid statistics port");
            }
            activeSession = session;
            serviceActive = true;
            activeServer = serverName;
            publishTileState();
            Native.onVpnState(activeSession, 1, "");

            Builder builder = new Builder()
                    .setSession("EasyVpn")
                    .setMtu(MTU)
                    .addAddress("172.19.0.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1");
            if (Build.VERSION.SDK_INT >= 29) {
                builder.setMetered(false);
            }

            Set<String> allowed = packages(intent.getStringExtra(EXTRA_ALLOWED));
            Set<String> disallowed = packages(intent.getStringExtra(EXTRA_DISALLOWED));

            if (!allowed.isEmpty()) {
                int added = 0;
                for (String name : allowed) {
                    // Our own package must NEVER enter the VPN, including allowlist mode.
                    if (getPackageName().equals(name)) {
                        continue;
                    }
                    try {
                        builder.addAllowedApplication(name);
                        added++;
                    } catch (PackageManager.NameNotFoundException error) {
                        Log.w(TAG, "Skipping unknown package " + name);
                    }
                }
                if (added == 0) {
                    throw new IllegalArgumentException("No installed apps in VPN allowlist");
                }
            } else {
                builder.addDisallowedApplication(getPackageName());
                for (String name : disallowed) {
                    if (getPackageName().equals(name)) {
                        continue;
                    }
                    try {
                        builder.addDisallowedApplication(name);
                    } catch (PackageManager.NameNotFoundException error) {
                        Log.w(TAG, "Skipping unknown package " + name);
                    }
                }
            }

            try {
                tun = builder.establish();
            } catch (IllegalStateException first) {
                // A previous VPN interface can still be tearing down on some
                // Android builds. Retry once rather than leaving later attempts broken.
                Log.w(TAG, "VPN establish failed; retrying once", first);
                try {
                    Thread.sleep(150L);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw interrupted;
                }
                tun = builder.establish();
            }
            if (tun == null) {
                throw new IllegalStateException("VPN permission revoked or establish failed");
            }
            // Java owns the descriptor. Rust uses close_fd_on_drop(false).
            nativeStarted = true;
            int result = Native.startTun(tun.getFd(), port, MTU);
            if (result != 0) {
                String detail = Native.takeTunError();
                throw new IllegalStateException(
                        detail != null && !detail.trim().isEmpty()
                                ? detail
                                : "TUN forwarding failed: " + result);
            }
            Native.onVpnState(activeSession, 2, "");
            updateNotification("CONNECTED", lastDownloadText, lastUploadText);
            watchTun(startId, generation, activeSession);
            startTrafficUpdates();
            publishTileState();
        } catch (Exception error) {
            Log.e(TAG, "VPN startup failed", error);
            failed = true;
            serviceActive = false;
            shutdown(false);
            stopForeground(STOP_FOREGROUND_REMOVE);
            activeServer = "";
            Native.onVpnState(session, 4, error.toString());
            publishTileState();
            stopSelfResult(startId);
        }
        return START_NOT_STICKY;
    }

    private static String extra(Intent intent, String key, String fallback) {
        String value = intent.getStringExtra(key);
        return value == null || value.trim().isEmpty() ? fallback : value.trim();
    }

    private void watchTun(final int startId, final int generation, final long session) {
        Thread watchdog = new Thread(new Runnable() {
            @Override
            public void run() {
                while (generation == watchdogGeneration && nativeStarted) {
                    final String error = Native.takeTunError();
                    if (error != null) {
                        mainHandler.post(new Runnable() {
                            @Override
                            public void run() {
                                if (generation != watchdogGeneration || !nativeStarted) {
                                    return;
                                }
                                Log.e(TAG, "TUN worker stopped: " + error);
                                failed = true;
                                shutdown(false);
                                stopForeground(STOP_FOREGROUND_REMOVE);
                                Native.onVpnState(session, 4, error);
                                stopSelfResult(startId);
                            }
                        });
                        return;
                    }
                    try {
                        Thread.sleep(200L);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "easyvpn-tun-watchdog");
        watchdog.setDaemon(true);
        watchdog.start();
    }

    private void startTrafficUpdates() {
        stopTrafficUpdates();
        trafficRunning = true;
        final int generation = ++trafficGeneration;
        final int port = statsPort;
        final String core = coreName;
        lastUpload = 0;
        lastDownload = 0;
        lastSampleNanos = 0;
        trafficThread = new Thread(new Runnable() {
            @Override
            public void run() {
                while (trafficRunning && generation == trafficGeneration && nativeStarted) {
                    try {
                        long[] totals = trafficTotals(port, core);
                        long now = System.nanoTime();
                        long upload = totals[0];
                        long download = totals[1];
                        double upRate = 0.0d;
                        double downRate = 0.0d;
                        if (lastSampleNanos != 0 && now > lastSampleNanos) {
                            double seconds = (now - lastSampleNanos) / 1_000_000_000.0d;
                            upRate = Math.max(0.0d, upload - lastUpload) / seconds;
                            downRate = Math.max(0.0d, download - lastDownload) / seconds;
                        }
                        lastUpload = upload;
                        lastDownload = download;
                        lastSampleNanos = now;
                        lastUploadText = rate(upRate) + " · " + bytes(upload);
                        lastDownloadText = rate(downRate) + " · " + bytes(download);
                        mainHandler.post(new Runnable() {
                            @Override
                            public void run() {
                                if (trafficRunning && generation == trafficGeneration) {
                                    updateNotification("CONNECTED", lastDownloadText, lastUploadText);
                                }
                            }
                        });
                    } catch (Exception error) {
                        Log.d(TAG, "Traffic statistics unavailable: " + error);
                    }
                    try {
                        Thread.sleep(2000L);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "easyvpn-notification-traffic");
        trafficThread.setDaemon(true);
        trafficThread.start();
    }

    private void stopTrafficUpdates() {
        trafficRunning = false;
        trafficGeneration++;
        Thread thread = trafficThread;
        trafficThread = null;
        if (thread != null) {
            thread.interrupt();
        }
    }

    private static long[] trafficTotals(int port, String core) throws Exception {
        String path = "xray".equals(core) ? "/debug/vars" : "/connections";
        JSONObject body = new JSONObject(request("127.0.0.1", port, path));
        if ("xray".equals(core)) {
            JSONObject stats = body.optJSONObject("stats");
            JSONObject outbound = stats == null ? null : stats.optJSONObject("outbound");
            JSONObject proxy = outbound == null ? null : outbound.optJSONObject("proxy");
            if (proxy == null) {
                throw new IOException("Xray traffic counters are unavailable");
            }
            return new long[] { proxy.optLong("uplink", 0), proxy.optLong("downlink", 0) };
        }
        return new long[] { body.optLong("uploadTotal", 0), body.optLong("downloadTotal", 0) };
    }

    private static String request(String host, int port, String path) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), 900);
            socket.setSoTimeout(1200);
            OutputStream output = socket.getOutputStream();
            String request = "GET " + path + " HTTP/1.0\r\nHost: " + host + ":" + port
                    + "\r\nConnection: close\r\n\r\n";
            output.write(request.getBytes(StandardCharsets.US_ASCII));
            output.flush();
            BufferedInputStream input = new BufferedInputStream(socket.getInputStream());
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            int count;
            while ((count = input.read(buffer)) != -1) {
                bytes.write(buffer, 0, count);
                if (bytes.size() > 8 * 1024 * 1024) {
                    throw new IOException("statistics response is too large");
                }
            }
            byte[] response = bytes.toByteArray();
            int headerEnd = -1;
            for (int i = 0; i + 3 < response.length; i++) {
                if (response[i] == '\r' && response[i + 1] == '\n'
                        && response[i + 2] == '\r' && response[i + 3] == '\n') {
                    headerEnd = i + 4;
                    break;
                }
            }
            if (headerEnd < 0) {
                throw new IOException("invalid statistics response");
            }
            String headers = new String(response, 0, headerEnd, StandardCharsets.US_ASCII);
            if (!headers.startsWith("HTTP/1.") || headers.contains(" 200 ") == false) {
                throw new IOException("statistics endpoint returned an error");
            }
            return new String(response, headerEnd, response.length - headerEnd, StandardCharsets.UTF_8);
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static String bytes(long value) {
        double amount = Math.max(0L, value);
        if (amount >= 1024.0d * 1024.0d * 1024.0d) {
            return String.format(Locale.US, "%.2f GB", amount / (1024.0d * 1024.0d * 1024.0d));
        }
        if (amount >= 1024.0d * 1024.0d) {
            return String.format(Locale.US, "%.1f MB", amount / (1024.0d * 1024.0d));
        }
        return String.format(Locale.US, "%.0f KB", amount / 1024.0d);
    }

    private static String rate(double bytesPerSecond) {
        return bytes((long) Math.max(0.0d, bytesPerSecond)) + "/s";
    }

    private static Set<String> packages(String csv) {
        Set<String> result = new LinkedHashSet<String>();
        if (csv != null) {
            for (String entry : csv.split(",")) {
                String name = entry.trim();
                if (!name.isEmpty()) {
                    result.add(name);
                }
            }
        }
        return result;
    }

    private void showForegroundNotification(String status) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(
                CHANNEL_ID, getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW));
        try {
            startForegroundCompat(buildNotification(status, lastDownloadText, lastUploadText));
        } catch (RuntimeException error) {
            // A custom-view problem must never prevent the FGS deadline from
            // being met. Fall back to a plain, system-rendered notification.
            Log.e(TAG, "Custom notification failed; using standard layout", error);
            startForegroundCompat(new Notification.Builder(this, CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_vpn)
                    .setContentTitle("EasyVpn · " + status)
                    .setContentText(serverName + " · " + serverDetail)
                    .setOngoing(true)
                    .setOnlyAlertOnce(true)
                    .setCategory(Notification.CATEGORY_SERVICE)
                    .build());
        }
    }

    private void startForegroundCompat(Notification notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void updateNotification(String status, String download, String upload) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        try {
            manager.notify(NOTIFICATION_ID, buildNotification(status, download, upload));
        } catch (RuntimeException error) {
            Log.e(TAG, "Cannot update custom notification", error);
        }
    }

    private Notification buildNotification(String status, String download, String upload) {
        PendingIntent open = PendingIntent.getActivity(
                this, 0, new Intent(this, MainActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent stopIntent = new Intent(this, EasyVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stop = PendingIntent.getService(
                this, 1, stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        RemoteViews compact = notificationViews(R.layout.notification_vpn_compact, status, download, upload);
        RemoteViews expanded = notificationViews(R.layout.notification_vpn, status, download, upload);
        Notification.Builder builder = new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_vpn)
                .setContentTitle("EasyVpn · " + status)
                .setContentText(serverName + " · " + download)
                .setContentIntent(open)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setColor(0xFF3B82F6)
                .setCustomContentView(compact)
                .setCustomBigContentView(expanded)
                .setStyle(new Notification.DecoratedCustomViewStyle())
                .addAction(new Notification.Action.Builder(
                        android.graphics.drawable.Icon.createWithResource(
                                this, R.drawable.ic_stat_vpn),
                        getString(R.string.disconnect), stop).build());
        if (Build.VERSION.SDK_INT >= 31) {
            builder.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }
        return builder.build();
    }

    private RemoteViews notificationViews(int layout, String status, String download, String upload) {
        RemoteViews views = new RemoteViews(getPackageName(), layout);
        views.setTextViewText(R.id.notif_status, status);
        views.setTextViewText(R.id.notif_server, serverName);
        views.setTextViewText(R.id.notif_detail, serverDetail);
        views.setTextViewText(R.id.notif_download, download);
        views.setTextViewText(R.id.notif_upload, upload);
        return views;
    }

    private void shutdown(boolean reportIdle) {
        watchdogGeneration++;
        stopTrafficUpdates();
        if (nativeStarted) {
            nativeStarted = false;
            try {
                Native.stopTun();
            } catch (RuntimeException error) {
                Log.e(TAG, "Cannot stop TUN forwarding", error);
            }
        }
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException error) {
                Log.w(TAG, "Cannot close TUN descriptor", error);
            } finally {
                tun = null;
            }
        }
        serviceActive = false;
        if (reportIdle) {
            failed = false;
            stopForeground(STOP_FOREGROUND_REMOVE);
            long session = activeSession;
            activeSession = 0;
            activeServer = "";
            // A tile-initiated stop is a deliberate choice: report Stopped so
            // the UI does not treat it as an unexpected loss and reconnect.
            boolean requested = userRequestedStop;
            userRequestedStop = false;
            if (session > 0) {
                Native.onVpnState(session, requested ? 6 : 0, "");
            }
        }
        publishTileState();
    }

    private void publishTileState() {
        getSharedPreferences("vpn_state", MODE_PRIVATE).edit()
                .putBoolean("active", serviceActive)
                .putString("server", activeServer)
                .apply();
        VpnTileService.refresh(this);
    }

    @Override
    public void onRevoke() {
        shutdown(true);
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        shutdown(!failed);
        stopForeground(STOP_FOREGROUND_REMOVE);
        if (instance == this) {
            instance = null;
            serviceActive = false;
            activeServer = "";
        }
        publishTileState();
        super.onDestroy();
    }
}
