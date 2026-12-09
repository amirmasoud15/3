import org.arena.tvhome.Navigation;
public class NavigationTest {
    public static void main(String[] args) {
        int checks=0;
        for(int apps=0;apps<=80;apps++) for(int columns=2;columns<=5;columns++)
            for(boolean rtl:new boolean[]{false,true}) for(int index=0;index<3+apps;index++) for(int key=0;key<4;key++) {
                int next=Navigation.next(index,apps,columns,key,rtl);
                if(next<0 || next>=3+apps) throw new AssertionError("focus escaped");
                checks++;
            }
        if(Navigation.next(3,7,4,Navigation.UP,false)!=0) throw new AssertionError();
        if(Navigation.next(6,7,4,Navigation.DOWN,false)!=9) throw new AssertionError("partial row");
        if(Navigation.next(0,0,4,Navigation.LEFT,true)!=1) throw new AssertionError("RTL");
        System.out.println("Navigation range/boundary/RTL checks passed: "+checks);
    }
}
