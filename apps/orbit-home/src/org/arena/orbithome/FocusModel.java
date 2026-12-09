package org.arena.orbithome;

/** Android-free D-pad geometry: -1 means return to the selected top tab. */
public final class FocusModel {
    public static final int LEFT=0, RIGHT=1, UP=2, DOWN=3;
    private FocusModel() {}
    public static int columns(int widthDp) { return Math.max(2,Math.min(6,widthDp/152)); }
    public static int next(int index,int count,int columns,int key,boolean rtl) {
        if(count<1 || columns<1 || index<0 || index>=count || key<LEFT || key>DOWN) throw new IllegalArgumentException();
        if(rtl && key<2) key=key==LEFT?RIGHT:LEFT;
        int col=index%columns;
        if(key==LEFT) return col==0?index:index-1;
        if(key==RIGHT) return col==columns-1 || index==count-1?index:index+1;
        if(key==UP) return index<columns?-1:index-columns;
        return index/columns<(count-1)/columns?Math.min(count-1,index+columns):index;
    }
    public static int tab(int index,int key,boolean rtl) {
        if(index<0 || index>3) throw new IllegalArgumentException();
        if(key!=LEFT && key!=RIGHT) return index;
        int delta=key==LEFT?-1:1;
        return Math.max(0,Math.min(3,index+(rtl?-delta:delta)));
    }
}
