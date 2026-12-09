/* Copyright (C) 2017 The Android Open Source Project
 * Adapted constants from Pie StorageVolume.ScopedAccessProviderContract.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software is
 * distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */
package org.arena.tvsettings.compat;

/** Constants only, not a replacement permission provider. Build must check
 * that the donor's DocumentsUI really declares the legacy scopedAccess
 * authority. These constants do NOT grant any storage access.
 */
public final class ScopedAccessContract {
    private ScopedAccessContract() {}
    public static final String[] TABLE_PACKAGES_COLUMNS = {"package_name"};
    public static final String[] TABLE_PERMISSIONS_COLUMNS = {"package_name","volume_uuid","directory","granted"};
}
