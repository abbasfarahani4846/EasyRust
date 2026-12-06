package com.easyvpn.app;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/** Quick Settings tile: stop an active VPN or reconnect the last working server. */
public final class VpnTileService extends TileService {
    public static void refresh(Context context) {
        if (context == null) {
            return;
        }
        try {
            TileService.requestListeningState(context,
                    new ComponentName(context, VpnTileService.class));
        } catch (RuntimeException ignored) {
            // The tile may not be added to Quick Settings yet.
        }
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTile(false);
    }

    @Override
    public void onClick() {
        super.onClick();
        boolean active = EasyVpnService.isActive()
                || getSharedPreferences("vpn_state", MODE_PRIVATE).getBoolean("active", false);
        if (active) {
            getSharedPreferences("vpn_state", MODE_PRIVATE).edit()
                    .putBoolean("active", false).apply();
            EasyVpnService.requestStop(this);
            updateTile(true);
            return;
        }
        final Intent intent = new Intent(this, MainActivity.class);
        intent.setAction(MainActivity.ACTION_QUICK_CONNECT);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                | Intent.FLAG_ACTIVITY_CLEAR_TOP
                | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        Runnable launch = new Runnable() {
            @Override
            public void run() {
                PendingIntent pending = PendingIntent.getActivity(
                        VpnTileService.this, 20, intent,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                if (Build.VERSION.SDK_INT >= 34) {
                    startActivityAndCollapse(pending);
                } else {
                    // The PendingIntent overload only exists on Android 14+.
                    startActivityAndCollapse(intent);
                }
            }
        };
        if (isLocked()) {
            unlockAndRun(launch);
        } else {
            launch.run();
        }
    }

    private void updateTile(boolean optimisticStop) {
        Tile tile = getQsTile();
        if (tile == null) {
            return;
        }
        android.content.SharedPreferences state =
                getSharedPreferences("vpn_state", MODE_PRIVATE);
        boolean active = !optimisticStop && (EasyVpnService.isActive()
                || state.getBoolean("active", false));
        String server = state.getString("server", "");
        if (server == null || server.trim().isEmpty()) {
            server = EasyVpnService.activeServerLabel();
        }
        tile.setState(active ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.setLabel(getString(R.string.app_name));
        tile.setIcon(Icon.createWithResource(this, R.drawable.ic_stat_vpn));
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setSubtitle(active
                    ? (server.isEmpty() ? getString(R.string.vpn_active) : server)
                    : getString(R.string.vpn_tile_connect));
        }
        tile.setContentDescription(active
                ? getString(R.string.vpn_tile_disconnect)
                : getString(R.string.vpn_tile_connect));
        tile.updateTile();
    }
}
