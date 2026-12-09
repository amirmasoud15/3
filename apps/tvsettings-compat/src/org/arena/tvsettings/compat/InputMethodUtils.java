/*
 * Copyright (C) 2008 The Android Open Source Project
 * Adapted subset for this experimental API29 TV Settings port.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.arena.tvsettings.compat;

import android.content.Context;
import android.content.ContentResolver;
import android.content.pm.ApplicationInfo;
import android.content.res.Resources;
import android.text.TextUtils;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodSubtype;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Locale;

/** Only the Pie methods actually referenced by the original APK. App-local:
 * does not expose system_server classes or replace Android10 framework JARs.
 */
public final class InputMethodUtils {
    public static final String SUBTYPE_MODE_ANY = null;
    private InputMethodUtils() {}

    public static boolean isSystemIme(InputMethodInfo imi) {
        return (imi.getServiceInfo().applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
    }

    public static String getLanguageFromLocaleString(String locale) {
        int i = locale.indexOf('_');
        return i < 0 ? locale : locale.substring(0, i);
    }

    public static boolean containsSubtypeOf(InputMethodInfo imi, Locale locale, boolean checkCountry, String mode) {
        if (locale == null) return false;
        for (int i=0; i<imi.getSubtypeCount(); i++) {
            InputMethodSubtype subtype = imi.getSubtypeAt(i);
            if (checkCountry) {
                Locale candidate = (Locale)QBridge.localCall(InputMethodSubtype.class, subtype,
                        "getLocaleObject", new Class<?>[0]);
                if (candidate == null || !TextUtils.equals(candidate.getLanguage(), locale.getLanguage())
                        || !TextUtils.equals(candidate.getCountry(), locale.getCountry())) continue;
            } else {
                Locale candidate = new Locale(getLanguageFromLocaleString(subtype.getLocale()));
                if (!TextUtils.equals(candidate.getLanguage(), locale.getLanguage())) continue;
            }
            if (mode == SUBTYPE_MODE_ANY || TextUtils.isEmpty(mode) || mode.equalsIgnoreCase(subtype.getMode())) return true;
        }
        return false;
    }

    public static boolean isSystemImeThatHasSubtypeOf(InputMethodInfo imi, Context context,
            boolean checkDefault, Locale locale, boolean checkCountry, String mode) {
        if (!isSystemIme(imi)) return false;
        if (checkDefault && !(Boolean)QBridge.localCall(InputMethodInfo.class, imi,
                "isDefault", new Class<?>[]{Context.class}, context)) return false;
        return containsSubtypeOf(imi, locale, checkCountry, mode);
    }

    public static final class InputMethodSettings {
        private final ContentResolver resolver;
        private final HashMap<String,InputMethodInfo> methodMap;
        private final int user;
        public InputMethodSettings(Resources res, ContentResolver resolver,
                HashMap<String,InputMethodInfo> map, ArrayList<InputMethodInfo> unusedList,
                int user, boolean copyOnWrite) {
            this.resolver=resolver;this.methodMap=map;this.user=user;
            // Original read-only subset: before any write, copy-on-write mode
            // reads the real user's settings too. No write APIs are supplied.
        }
        public ArrayList<InputMethodInfo> getEnabledInputMethodListLocked() {
            ArrayList<InputMethodInfo> result = new ArrayList<>();
            String encoded=QBridge.enabledInputMethods(resolver,user);
            if (TextUtils.isEmpty(encoded)) return result;
            TextUtils.SimpleStringSplitter imes=new TextUtils.SimpleStringSplitter(':');
            imes.setString(encoded);
            while (imes.hasNext()) {
                String entry=imes.next();int divider=entry.indexOf(';');
                String id=divider<0 ? entry : entry.substring(0,divider);
                if (id.length()==0) continue;
                InputMethodInfo info=methodMap.get(id);
                if (info!=null && !(Boolean)QBridge.localCall(InputMethodInfo.class,info,
                        "isVrOnly",new Class<?>[0])) result.add(info);
            }
            return result;
        }
    }
}
