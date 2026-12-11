package org.arena.tvsettings.compat;

import android.os.Build;
import android.os.IBinder;
import android.os.RemoteException;
import android.content.ContentResolver;
import android.provider.Settings;
import com.android.internal.widget.VerifyCredentialResponse;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/** Narrow API29 adapters, app-local only. No fake success or hidden-API bypass.
 * Reflection is necessary for platform APIs absent from the public SDK. Every
 * target signature is separately checked against the exact donor bootclasspath.
 * Invocation remains subject to platform access and service permission checks.
 */
public final class QBridge {
    private QBridge() {}

    public static Class<?> type(String name) {
        try { return Class.forName(name); }
        catch (ClassNotFoundException e) { throw new IllegalStateException("Required API29 class missing: " + name, e); }
    }

    public static Object call(Class<?> owner, Object receiver, String name, Class<?>[] signature, Object... args)
            throws RemoteException {
        try { return owner.getMethod(name, signature).invoke(receiver, args); }
        catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RemoteException) throw (RemoteException) cause;
            if (cause instanceof RuntimeException) throw (RuntimeException) cause;
            if (cause instanceof Error) throw (Error) cause;
            throw new IllegalStateException("API29 call failed: " + name, cause);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("API29 access/signature unavailable: " + name, e);
        }
    }

    public static Object localCall(Class<?> owner, Object receiver, String name, Class<?>[] signature, Object... args) {
        try { return call(owner, receiver, name, signature, args); }
        catch (RemoteException e) { throw new IllegalStateException("Unexpected remote error: " + name, e); }
    }

    public static int getDuration(Object entry) {
        long duration = ((Number)localCall(type("android.app.AppOpsManager$OpEntry"), entry,
                "getDuration", new Class<?>[0])).longValue();
        return duration > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int)duration;
    }

    public static int installExistingPackageAsUser(Object pm, String pkg, int user, int flags, int reason)
            throws RemoteException {
        return (Integer)call(type("android.content.pm.IPackageManager"), pm, "installExistingPackageAsUser",
                new Class<?>[]{String.class, int.class, int.class, int.class, List.class},
                pkg, user, flags, reason, null);
    }

    public static void clearUsbDebuggingKeys(Object usb) throws RemoteException {
        if (usb == null) throw new NullPointerException("USB manager missing");
        IBinder binder = (IBinder)call(type("android.os.ServiceManager"), null, "getService",
                new Class<?>[]{String.class}, "adb");
        if (binder == null) throw new IllegalStateException("API29 ADB service unavailable");
        Object adb = call(type("android.debug.IAdbManager$Stub"), null, "asInterface",
                new Class<?>[]{IBinder.class}, binder);
        call(type("android.debug.IAdbManager"), adb, "clearDebuggingKeys", new Class<?>[0]);
    }

    public static boolean setAlwaysOnVpnPackageForUser(Object cm, int user, String pkg, boolean lockdown)
            throws RemoteException {
        return (Boolean)call(type("android.net.ConnectivityManager"), cm, "setAlwaysOnVpnPackageForUser",
                new Class<?>[]{int.class, String.class, boolean.class, List.class}, user, pkg, lockdown, null);
    }

    public static VerifyCredentialResponse checkCredential(Object service, String credential, int credentialType,
            int user, Object callback) throws RemoteException {
        byte[] bytes = credential == null ? null : credential.getBytes(StandardCharsets.UTF_8);
        try {
            return (VerifyCredentialResponse)call(type("com.android.internal.widget.ILockSettings"), service,
                    "checkCredential", new Class<?>[]{byte[].class, int.class, int.class,
                    type("com.android.internal.widget.ICheckCredentialProgressCallback")},
                    bytes, credentialType, user, callback);
        } finally { if (bytes != null) Arrays.fill(bytes, (byte)0); }
    }

    public static void clearLock(Object utils, String credential, int user) throws RemoteException {
        byte[] bytes = credential == null ? null : credential.getBytes(StandardCharsets.UTF_8);
        try {
            boolean result = (Boolean)call(type("com.android.internal.widget.LockPatternUtils"), utils,
                    "clearLock", new Class<?>[]{byte[].class, int.class}, bytes, user);
            if (!result) throw new IllegalStateException("API29 refused credential change");
        } finally { if (bytes != null) Arrays.fill(bytes, (byte)0); }
    }

    public static void saveLockPassword(Object utils, String password, String saved, int quality, int user)
            throws RemoteException {
        boolean result = (Boolean)call(type("com.android.internal.widget.LockPatternUtils"), utils,
                "saveLockPassword", new Class<?>[]{String.class, String.class, int.class, int.class},
                password, saved, quality, user);
        if (!result) throw new IllegalStateException("API29 refused password change");
    }

    private static boolean supportsBluetoothProfile(String field) {
        android.bluetooth.BluetoothAdapter adapter=android.bluetooth.BluetoothAdapter.getDefaultAdapter();
        if (adapter==null) return false; // actual absence of Bluetooth, not an access-error fallback
        List<?> profiles=(List<?>)localCall(android.bluetooth.BluetoothAdapter.class,adapter,
                "getSupportedProfiles",new Class<?>[0]);
        try {
            int profile=type("android.bluetooth.BluetoothProfile").getField(field).getInt(null);
            return profiles!=null && profiles.contains(profile);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("API29 Bluetooth profile constant unavailable",e);
        }
    }
    public static boolean isPbapClientSupported(Object unusedResources,int unusedLegacyId) {
        return supportsBluetoothProfile("PBAP_CLIENT");
    }
    public static boolean isMapClientSupported(Object unusedResources,int unusedLegacyId) {
        return supportsBluetoothProfile("MAP_CLIENT");
    }

    public static String getUserModel() {
        // Stock-only Build.USER_MODEL is not an Android API. Use the actual base
        // model for the display label, never spoof Google certification/identity.
        return Build.MODEL;
    }

    public static String enabledInputMethods(ContentResolver resolver, int user) {
        return (String)localCall(Settings.Secure.class, null, "getStringForUser",
                new Class<?>[]{ContentResolver.class, String.class, int.class},
                resolver, "enabled_input_methods", user);
    }
}
