package org.lineageos.tvbox.keys;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.view.KeyEvent;

/** Opens the first installed app of the list that belongs to a remote button. */
public final class KeyReceiver extends BroadcastReceiver {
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
        PackageManager packages = context.getPackageManager();
        for (String name : context.getResources().getStringArray(list)) {
            Intent launch = packages.getLeanbackLaunchIntentForPackage(name);
            if (launch == null) {
                launch = packages.getLaunchIntentForPackage(name);
            }
            if (launch != null) {
                context.startActivity(launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                return;
            }
        }
    }

    private static int list(int key) {
        switch (key) {
            case KeyEvent.KEYCODE_F7:
                return R.array.f7;
            case KeyEvent.KEYCODE_F8:
                return R.array.f8;
            case KeyEvent.KEYCODE_F9:
                return R.array.f9;
            case KeyEvent.KEYCODE_F10:
                return R.array.f10;
            default:
                return 0;
        }
    }
}
