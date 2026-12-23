package org.lineageos.tvbox.keys;

import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.util.Log;
import android.view.KeyEvent;

/** Opens the first installed entry of the list that belongs to a remote button. */
public final class KeyReceiver extends BroadcastReceiver {
    private static final String TAG = "TvBoxRemote";

    @Override
    public void onReceive(Context context, Intent intent) {
        KeyEvent event = intent.getParcelableExtra(Intent.EXTRA_KEY_EVENT);
        if (event == null || event.getAction() != KeyEvent.ACTION_DOWN || event.getRepeatCount() != 0) {
            return;
        }
        int list = list(event.getKeyCode());
        if (list == 0) {
            return;
        }
        for (String name : context.getResources().getStringArray(list)) {
            Intent launch = launch(context.getPackageManager(), name);
            if (launch == null) {
                continue;
            }
            try {
                context.startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                return;
            } catch (ActivityNotFoundException | SecurityException error) {
                Log.w(TAG, "Cannot open " + name, error);
            }
        }
        Log.w(TAG, "Nothing to open for " + KeyEvent.keyCodeToString(event.getKeyCode()));
    }

    private static Intent launch(PackageManager packages, String name) {
        if (name.indexOf('/') >= 0) {
            return new Intent(Intent.ACTION_MAIN).setComponent(ComponentName.unflattenFromString(name));
        }
        Intent launch = packages.getLeanbackLaunchIntentForPackage(name);
        return launch != null ? launch : packages.getLaunchIntentForPackage(name);
    }

    private static int list(int key) {
        switch (key) {
            case KeyEvent.KEYCODE_F5:
                return R.array.bluetooth_pairing;
            case KeyEvent.KEYCODE_F6:
                return R.array.youtube;
            case KeyEvent.KEYCODE_F7:
                return R.array.netflix;
            case KeyEvent.KEYCODE_F8:
                return R.array.prime_video;
            case KeyEvent.KEYCODE_F9:
                return R.array.play_store;
            case KeyEvent.KEYCODE_F10:
            case KeyEvent.KEYCODE_STEM_1:
            case KeyEvent.KEYCODE_SETTINGS:
                return R.array.settings;
            case KeyEvent.KEYCODE_STEM_2:
                return R.array.app_list;
            default:
                return 0;
        }
    }
}
