package org.arena.orbithome;
import java.util.LinkedHashSet;

/** Bounded, ordered, defensive preference codec; no dependency on Android. */
public final class Favorites {
    public static final int LIMIT=48;
    private Favorites() {}
    public static LinkedHashSet<String> decode(String text) {
        LinkedHashSet<String> result=new LinkedHashSet<>();
        if(text==null || text.length()>32768) return result;
        for(String value:text.split("\\n")) {
            if(value.length()<=512 && value.matches("[A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+") && result.size()<LIMIT) result.add(value);
        }
        return result;
    }
    public static String encode(LinkedHashSet<String> values) {
        StringBuilder out=new StringBuilder();
        for(String value:values) { if(out.length()>0) out.append('\n');out.append(value); }
        return out.toString();
    }
}
