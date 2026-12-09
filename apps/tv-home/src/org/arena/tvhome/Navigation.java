package org.arena.tvhome;

/** Pure navigation model, exhaustively host tested; no Android dependency. */
public final class Navigation {
    public static final int LEFT=0, RIGHT=1, UP=2, DOWN=3;
    public static final int ACTIONS=3;
    private Navigation() {}
    public static int next(int index,int apps,int columns,int direction,boolean rtl) {
        int total=ACTIONS+apps;
        if (apps<0 || columns<1 || index<0 || index>=total) throw new IllegalArgumentException();
        if (rtl && direction<2) direction=direction==LEFT?RIGHT:LEFT;
        if (index<ACTIONS) {
            if (direction==LEFT) return Math.max(0,index-1);
            if (direction==RIGHT) return Math.min(ACTIONS-1,index+1);
            if (direction==DOWN && apps>0) return ACTIONS+Math.min(apps-1,index*columns/ACTIONS);
            return index;
        }
        int cell=index-ACTIONS,col=cell%columns;
        if (direction==LEFT) return col==0?index:index-1;
        if (direction==RIGHT) return col==columns-1 || cell==apps-1?index:index+1;
        if (direction==UP) return cell<columns?Math.min(ACTIONS-1,col*ACTIONS/columns):index-columns;
        if (direction==DOWN && cell/columns < (apps-1)/columns) return ACTIONS+Math.min(apps-1,cell+columns);
        return index;
    }
}
