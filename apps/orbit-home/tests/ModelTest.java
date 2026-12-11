import org.arena.orbithome.FocusModel;
import org.arena.orbithome.Favorites;
import java.util.*;
public final class ModelTest {
    private static int checks=0;
    private static void check(boolean value,String why){checks++;if(!value)throw new AssertionError(why);}
    public static void main(String[] args){
        for(int count=1;count<=160;count++)for(int cols=2;cols<=6;cols++)for(boolean rtl:new boolean[]{false,true}){
            boolean[] reached=new boolean[count];ArrayDeque<Integer> queue=new ArrayDeque<>();queue.add(0);reached[0]=true;
            while(!queue.isEmpty()){
                int at=queue.remove();
                for(int dir=0;dir<4;dir++){
                    int next=FocusModel.next(at,count,cols,dir,rtl);
                    check(next>=-1&&next<count,"range");
                    if(next>=0&&!reached[next]){reached[next]=true;queue.add(next);}
                    if(dir==FocusModel.UP)check((next==-1)==(at<cols),"up to nav only from first row");
                    if(dir==FocusModel.DOWN&&at/cols==(count-1)/cols)check(next==at,"last row");
                }
            }
            for(boolean value:reached)check(value,"every app reachable");
        }
        for(int width=0;width<4096;width++)check(FocusModel.columns(width)>=2&&FocusModel.columns(width)<=6,"columns");
        for(boolean rtl:new boolean[]{false,true})for(int tab=0;tab<4;tab++)for(int direction=0;direction<4;direction++)check(FocusModel.tab(tab,direction,rtl)>=0&&FocusModel.tab(tab,direction,rtl)<4,"tab bounds");
        LinkedHashSet<String> favorites=Favorites.decode("com.a/com.a.Home\ninvalid\ncom.b/com.b.Home\ncom.a/com.a.Home");
        check(favorites.size()==2,"dedup/invalid");check(Favorites.decode(Favorites.encode(favorites)).equals(favorites),"roundtrip");
        check(Favorites.decode(null).isEmpty(),"null");check(Favorites.decode(String.join("",Collections.nCopies(32769,"x"))).isEmpty(),"oversized");
        StringBuilder many=new StringBuilder();for(int i=0;i<100;i++)many.append("com.a"+i+"/com.a.Home\n");check(Favorites.decode(many.toString()).size()==48,"bounded favorites");
        try{FocusModel.next(0,0,4,0,false);throw new AssertionError("empty not rejected");}catch(IllegalArgumentException expected){checks++;}
        check(FocusModel.next(0,5,4,FocusModel.LEFT,true)==1,"RTL mirrors left");
        System.out.println("MODEL_CHECKS="+checks);
    }
}
