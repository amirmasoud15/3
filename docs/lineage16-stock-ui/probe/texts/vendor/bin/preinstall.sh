#! /system/bin/sh

MARK=/data/local/symbol_thirdpart_apks_installed
PKGS=/system/preinstall/

echo "---------------------init----start--------------------------" > /dev/kmsg
echo 1 > /sys/class/remount/need_remount

settings put secure user_setup_complete 1
settings put secure tv_user_setup_complete 1
find /data/app -type d -name 'vmdl*.tmp' -exec rm -r {} +
#svc bluetooth enable
sleep 10
flag=$(getprop persist.sys.installfinish)
serialno=$(getprop ro.serialno)
if [ "$flag" -ne 1 ]; then
#    if [[ "$serialno" == b0c2d4* ]]; then
	am start -n com.hcy.myapplication/.PairActivity
#    fi
fi


if [ ! -e $MARK ]; then
echo "booting the first time, so pre-install some APKs."

settings put global selected_apps_list  com.android.chrome,com.netflix.mediaclient
settings put system screen_off_timeout 2147483647
settings put global hdmi_control_enabled  0
#wm  density 213
#settings put global zen_mode 1
settings put secure user_setup_complete 1
settings put secure tv_user_setup_complete 1
settings put global captive_portal_mode 0

settings put secure show_ime_with_hard_keyboard 1

setprop persist.sys.storageinfo 1

# User setup complete
settings put global device_provisioned 1

# Disable Play Protect
settings put global package_verifier_enable 0
settings put global package_verifier_user_consent -1
settings put global upload_apk_enable 0
settings put secure assist_structure_enabled 0
settings put secure accessibility_shortcut_enabled 0
settings put secure assist_screenshot_enabled 0

sleep 5

busybox find $PKGS -name "*\.apk" -exec sh /system/bin/pm install -g {} \;




# for app permission
pm grant com.apkpure.aegon android.permission.READ_EXTERNAL_STORAGE
pm grant com.apkpure.aegon android.permission.WRITE_EXTERNAL_STORAGE
pm grant com.apkpure.aegon android.permission.READ_PHONE_STATE

setprop persist.sys.appinstalled 1
touch $MARK
echo "OK, installation complete."  > /dev/console

fi
setprop persist.sys.appinstalled 1

