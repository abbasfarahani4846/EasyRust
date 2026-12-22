package com.easyvpn.app;

import android.Manifest;
import android.app.Activity;
import android.app.NativeActivity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public final class MainActivity extends NativeActivity {
    private static final String TAG = "EasyVpn";
    public static final String ACTION_QUICK_CONNECT = "com.easyvpn.app.QUICK_CONNECT";
    private static final int VPN_PERMISSION_REQUEST = 1;
    private static final int NOTIFICATION_PERMISSION_REQUEST = 2;
    private static volatile MainActivity instance;
    private static volatile Context applicationContext;

    private static final String ACTION_INSTALL_RESULT = "com.easyvpn.app.INSTALL_RESULT";

    private final BroadcastReceiver installResult = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            int status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, -1);
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                Intent confirm = intent.getParcelableExtra(Intent.EXTRA_INTENT);
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(confirm);
                }
            } else if (status != PackageInstaller.STATUS_SUCCESS) {
                Toast.makeText(MainActivity.this, "Update failed: "
                        + intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE),
                        Toast.LENGTH_LONG).show();
            }
        }
    };

    // Static so a VPN permission dialog survives Activity recreation in the
    // same process and still delivers its result to the recreated instance.
    private static boolean awaitingVpnPermission;
    private static int pendingPort;
    private static int pendingStatsPort;
    private static long pendingSession;
    private static String pendingAllowed = "";
    private static String pendingDisallowed = "";
    private static String pendingServer = "";
    private static String pendingDetail = "";
    private static String pendingCore = "";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // NativeActivity loads Rust during super.onCreate(), so prepare assets first.
        try {
            copyCoreAssets();
        } catch (IOException error) {
            Log.e(TAG, "Cannot prepare core assets", error);
            throw new IllegalStateException("Cannot prepare core assets", error);
        }

        instance = this;
        applicationContext = getApplicationContext();
        super.onCreate(savedInstanceState);
        handleLaunchIntent(getIntent());

        IntentFilter filter = new IntentFilter(ACTION_INSTALL_RESULT);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(installResult, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(installResult, filter);
        }

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[] { Manifest.permission.POST_NOTIFICATIONS },
                    NOTIFICATION_PERMISSION_REQUEST);
        }
    }

    private void copyCoreAssets() throws IOException {
        File directory = new File(getFilesDir(), "assets");
        if (!directory.isDirectory() && !directory.mkdirs()) {
            throw new IOException("Cannot create " + directory);
        }
        copyAsset(directory, "geoip.dat");
        copyAsset(directory, "geosite.dat");
    }

    private void copyAsset(File directory, String name) throws IOException {
        File target = new File(directory, name);
        File temporary = new File(directory, name + ".tmp");
        long size = 0;
        try {
            try (InputStream input = getAssets().open(name);
                 FileOutputStream output = new FileOutputStream(temporary)) {
                byte[] buffer = new byte[65536];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    output.write(buffer, 0, count);
                    size += count;
                }
                output.getFD().sync();
            }
            if (target.isFile() && target.length() == size) {
                return;
            }
            if (!temporary.renameTo(target)) {
                try (FileInputStream input = new FileInputStream(temporary);
                     FileOutputStream output = new FileOutputStream(target)) {
                    byte[] buffer = new byte[65536];
                    int count;
                    while ((count = input.read(buffer)) != -1) {
                        output.write(buffer, 0, count);
                    }
                    output.getFD().sync();
                }
            }
        } finally {
            if (temporary.exists() && !temporary.delete()) {
                Log.w(TAG, "Cannot delete " + temporary);
            }
        }
    }

    public static void startScanner() {
        final MainActivity activity = instance;
        if (activity == null) {
            Native.onQrResult(2, "Activity is not available");
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (activity.isFinishing() || activity.isDestroyed()) {
                        Native.onQrResult(2, "Activity is not available");
                        return;
                    }
                    activity.startActivity(new Intent(activity, ScannerActivity.class));
                } catch (RuntimeException error) {
                    Log.e(TAG, "Cannot open QR scanner", error);
                    Native.onQrResult(2, "Cannot open camera scanner: " + error.toString());
                }
            }
        });
    }

    public static void startVpn(final int port, final String allowed,
                                final String disallowed, final String server,
                                final String detail, final String core,
                                final int statsPort, final long session) {
        final MainActivity activity = instance;
        if (activity == null) {
            Native.onVpnState(session, 4, "Activity is not available");
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (activity.isFinishing() || activity.isDestroyed()) {
                    Native.onVpnState(session, 4, "Activity is not available");
                    return;
                }
                activity.requestVpn(port, allowed, disallowed, server, detail, core, statsPort, session);
            }
        });
    }

    private void requestVpn(int port, String allowed, String disallowed, String server,
                            String detail, String core, int statsPort, long session) {
        if (port < 1 || port > 65535 || statsPort < 1 || statsPort > 65535 || session <= 0) {
            Native.onVpnState(session, 4, "Invalid VPN ports or session");
            return;
        }
        pendingPort = port;
        pendingStatsPort = statsPort;
        pendingSession = session;
        pendingAllowed = allowed == null ? "" : allowed;
        pendingDisallowed = disallowed == null ? "" : disallowed;
        pendingServer = server == null ? "" : server;
        pendingDetail = detail == null ? "" : detail;
        pendingCore = core == null ? "" : core;
        try {
            Intent permission = VpnService.prepare(this);
            if (permission != null) {
                Native.onVpnState(pendingSession, 5, "");
                if (!awaitingVpnPermission) {
                    awaitingVpnPermission = true;
                    startActivityForResult(permission, VPN_PERMISSION_REQUEST);
                }
            } else {
                awaitingVpnPermission = false;
                Native.onVpnState(pendingSession, 1, "");
                launchVpnService();
            }
        } catch (RuntimeException error) {
            long requestSession = pendingSession;
            clearPendingVpn();
            Native.onVpnState(requestSession, 4, error.toString());
        }
    }

    private void launchVpnService() {
        if (pendingPort == 0) {
            return;
        }
        Intent intent = new Intent(this, EasyVpnService.class);
        intent.setAction(EasyVpnService.ACTION_START);
        intent.putExtra(EasyVpnService.EXTRA_PORT, pendingPort);
        intent.putExtra(EasyVpnService.EXTRA_ALLOWED, pendingAllowed);
        intent.putExtra(EasyVpnService.EXTRA_DISALLOWED, pendingDisallowed);
        intent.putExtra(EasyVpnService.EXTRA_SERVER, pendingServer);
        intent.putExtra(EasyVpnService.EXTRA_DETAIL, pendingDetail);
        intent.putExtra(EasyVpnService.EXTRA_CORE, pendingCore);
        intent.putExtra(EasyVpnService.EXTRA_STATS_PORT, pendingStatsPort);
        intent.putExtra(EasyVpnService.EXTRA_SESSION, pendingSession);
        startForegroundService(intent);
        pendingPort = 0;
        pendingStatsPort = 0;
        pendingSession = 0;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != VPN_PERMISSION_REQUEST) {
            return;
        }
        boolean requested = awaitingVpnPermission;
        awaitingVpnPermission = false;
        if (!requested || pendingPort == 0) {
            return;
        }
        if (resultCode == Activity.RESULT_OK) {
            long session = pendingSession;
            try {
                Native.onVpnState(session, 1, "");
                launchVpnService();
            } catch (RuntimeException error) {
                pendingPort = 0;
                pendingStatsPort = 0;
                pendingSession = 0;
                Native.onVpnState(session, 4, error.toString());
            }
        } else {
            pendingPort = 0;
            pendingStatsPort = 0;
            Native.onVpnState(pendingSession, 3, "permission denied");
            pendingSession = 0;
        }
    }

    private static void clearPendingVpn() {
        pendingPort = 0;
        pendingStatsPort = 0;
        pendingSession = 0;
        awaitingVpnPermission = false;
    }

    public static void stopVpn() {
        final MainActivity activity = instance;
        if (activity == null) {
            clearPendingVpn();
            stopVpnWithContext(applicationContext);
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                clearPendingVpn();
                stopVpnWithContext(activity);
            }
        });
    }

    private static void stopVpnWithContext(Context context) {
        if (context == null) {
            return;
        }
        try {
            // stopService is allowed from the background, unlike starting a
            // new service with ACTION_STOP on recent Android versions.
            context.stopService(new Intent(context, EasyVpnService.class));
        } catch (RuntimeException error) {
            Log.e(TAG, "Cannot stop VPN", error);
        }
    }

    /** Hands the downloaded APK to the system installer; the user confirms in the system dialog. */
    public static void installApk(final String path) {
        final MainActivity activity = instance;
        if (activity == null) {
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    activity.commitInstall(path);
                } catch (IOException | RuntimeException error) {
                    Log.e(TAG, "Cannot install update", error);
                    Toast.makeText(activity, "Update failed: " + error, Toast.LENGTH_LONG).show();
                }
            }
        });
    }

    private void commitInstall(String path) throws IOException {
        PackageInstaller installer = getPackageManager().getPackageInstaller();
        int id = installer.createSession(
                new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL));
        try (PackageInstaller.Session session = installer.openSession(id)) {
            try (InputStream input = new FileInputStream(path);
                 OutputStream output = session.openWrite("easyvpn", 0, -1)) {
                byte[] buffer = new byte[65536];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    output.write(buffer, 0, count);
                }
                session.fsync(output);
            }
            // Mutable so the system can attach the status extras.
            PendingIntent result = PendingIntent.getBroadcast(this, id,
                    new Intent(ACTION_INSTALL_RESULT).setPackage(getPackageName()),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
            session.commit(result.getIntentSender());
        }
    }

    public static void openUrl(final String url) {
        if (url == null || url.trim().isEmpty()) {
            return;
        }
        final MainActivity activity = instance;
        if (activity == null) {
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    activity.startActivity(intent);
                } catch (RuntimeException error) {
                    Log.e(TAG, "Cannot open URL", error);
                }
            }
        });
    }

    public static void moveToBackground() {
        final MainActivity activity = instance;
        if (activity == null) {
            return;
        }
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                activity.moveTaskToBack(true);
            }
        });
    }

    // winit lets Back through as unhandled; Rust owns navigation and calls moveTaskToBack at the root.
    @Override
    public void onBackPressed() {
        Native.onBack();
    }

    private void handleLaunchIntent(Intent intent) {
        if (intent != null && ACTION_QUICK_CONNECT.equals(intent.getAction())) {
            intent.setAction(null);
            Native.onQuickConnect();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleLaunchIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        Native.onAppForeground(true);
    }

    @Override
    protected void onPause() {
        Native.onAppForeground(false);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        // Native teardown must run while the static bridge is still available:
        // Rust App::drop stops the core and requests VPN shutdown from here.
        super.onDestroy();
        unregisterReceiver(installResult);
        if (instance == this) {
            instance = null;
            applicationContext = null;
        }
    }
}
