package org.lineageos.tvbox;

/**
 * Never called. TvSettings reads Build.USER_MODEL, which only the vendor's framework
 * has. Merging this class into its DEX adds an entry for Build.MODEL, so those reads
 * can be pointed at the standard field.
 */
final class BuildModel {
    static String model() {
        return android.os.Build.MODEL;
    }
}
