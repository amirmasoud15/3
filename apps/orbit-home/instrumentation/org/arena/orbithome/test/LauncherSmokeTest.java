package org.arena.orbithome.test;
import android.app.*;
import android.content.*;
import android.graphics.Bitmap;
import android.os.*;
import android.view.*;
import android.widget.*;
import java.io.*;

/** Real Android Activity/UI smoke tests. No mocking of Android framework. */
public final class LauncherSmokeTest extends Instrumentation {
    private Activity activity;
    private int checks=0;
    private void check(boolean ok,String why){checks++;if(!ok)throw new AssertionError(why);}
    private View tagged(String name){return activity.getWindow().getDecorView().findViewWithTag(name);}
    private void ui(Runnable action){
        final Throwable[] error={null};
        runOnMainSync(()->{try{action.run();}catch(Throwable caught){error[0]=caught;}});
        waitForIdleSync();if(error[0]!=null)throw new AssertionError(error[0]);
    }
    private void key(int code){
        try(ParcelFileDescriptor fd=getUiAutomation().executeShellCommand("input keyevent "+code);
            FileInputStream input=new FileInputStream(fd.getFileDescriptor())){
            while(input.read()!=-1){} // Wait for the real Android input command to finish.
        }catch(IOException error){throw new AssertionError(error);}
        waitForIdleSync();
        try{getUiAutomation().waitForIdle(120,3000);}catch(java.util.concurrent.TimeoutException error){throw new AssertionError(error);}
    }
    private void screenshot(String name) throws Exception {
        Bitmap shot=getUiAutomation().takeScreenshot();check(shot!=null,"screenshot available");
        File file=new File(getTargetContext().getExternalFilesDir(null),name);
        try(FileOutputStream stream=new FileOutputStream(file)){shot.compress(Bitmap.CompressFormat.PNG,100,stream);}shot.recycle();
    }
    @Override public void onCreate(Bundle args){super.onCreate(args);start();}
    @Override public void onStart(){
        Bundle result=new Bundle();
        try{
            getUiAutomation();
            setInTouchMode(false);
            getTargetContext().getSharedPreferences("orbit",0).edit().clear().commit();
            Intent intent=new Intent(Intent.ACTION_MAIN).setClassName("org.arena.orbithome","org.arena.orbithome.HomeActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            activity=startActivitySync(intent);waitForIdleSync();
            // Poll bounded UI state, not a guessed fixed startup sleep.
            long deadline=SystemClock.uptimeMillis()+20000;
            while(SystemClock.uptimeMillis()<deadline){final boolean[] ready={false};ui(()->ready[0]=activity.hasWindowFocus()&&((GridView)tagged("apps-grid")).getChildCount()>0);if(ready[0])break;SystemClock.sleep(100);}
            ui(()->{check(tagged("orbit-root")!=null,"root");check(((GridView)tagged("apps-grid")).getCount()>0,"async app inventory");check(((TextView)tagged("clock")).length()>0,"clock");tagged("tab-0").requestFocus();check(tagged("tab-0").hasFocus(),"initial tab focus");check(activity.hasWindowFocus(),"activity window focus");});
            key(KeyEvent.KEYCODE_DPAD_DOWN);
            ui(()->check(tagged("apps-grid").hasFocus(),"D-pad enters grid; focused="+(activity.getCurrentFocus()==null?"null":activity.getCurrentFocus().getClass().getName()+"/"+activity.getCurrentFocus().getTag())+" gridFocusable="+tagged("apps-grid").isFocusable()));
            key(KeyEvent.KEYCODE_DPAD_UP);
            ui(()->check(tagged("tab-0").hasFocus(),"top row returns to header"));
            key(KeyEvent.KEYCODE_DPAD_RIGHT);
            ui(()->{check(tagged("tab-1").hasFocus(),"header right");tagged("tab-2").performClick();});
            ui(()->check(tagged("empty-state").getVisibility()==View.VISIBLE,"empty favorites message"));
            key(KeyEvent.KEYCODE_BACK);
            ui(()->{check(tagged("tab-0").hasFocus(),"Back restores home");tagged("tab-1").performClick();});
            key(KeyEvent.KEYCODE_DPAD_DOWN);
            key(KeyEvent.KEYCODE_MENU);
            ui(()->check(!activity.getWindow().getDecorView().hasWindowFocus(),"remote app menu opened"));
            // Native dialog: select second row, Add to favorites.
            key(KeyEvent.KEYCODE_DPAD_UP);key(KeyEvent.KEYCODE_DPAD_UP);key(KeyEvent.KEYCODE_DPAD_UP);
            key(KeyEvent.KEYCODE_DPAD_DOWN);key(KeyEvent.KEYCODE_DPAD_CENTER);
            ui(()->{check(!getTargetContext().getSharedPreferences("orbit",0).getString("favorites","").isEmpty(),"favorite persisted");tagged("tab-2").performClick();check(((GridView)tagged("apps-grid")).getCount()==1,"favorites filters inventory");});
            key(KeyEvent.KEYCODE_BACK);
            // Capture real UI with all apps shown.
            ui(()->tagged("tab-1").performClick());SystemClock.sleep(700);waitForIdleSync();screenshot("orbit-en.png");
            // Activity recreation validates restoring persisted favorites and RTL render.
            getTargetContext().getSharedPreferences("orbit",0).edit().putString("language","fa").commit();
            ui(()->activity.finish());activity=startActivitySync(intent);waitForIdleSync();
            deadline=SystemClock.uptimeMillis()+20000;
            while(SystemClock.uptimeMillis()<deadline){final boolean[] ready={false};ui(()->ready[0]=activity.hasWindowFocus()&&((GridView)tagged("apps-grid")).getChildCount()>0);if(ready[0])break;SystemClock.sleep(100);}
            ui(()->{check(tagged("orbit-root").getLayoutDirection()==View.LAYOUT_DIRECTION_RTL,"Persian RTL");check(((TextView)tagged("tab-0")).getText().toString().equals("خانه"),"Persian labels");check(((GridView)tagged("apps-grid")).getCount()==1,"favorite survives restart");tagged("tab-0").requestFocus();});
            key(KeyEvent.KEYCODE_DPAD_LEFT);ui(()->check(tagged("tab-1").hasFocus(),"RTL physical left moves logical right"));
            ui(()->tagged("tab-1").performClick());SystemClock.sleep(700);waitForIdleSync();screenshot("orbit-fa.png");
            result.putString("stream","ORBIT_UI_PASS checks="+checks+"\n");finish(Activity.RESULT_OK,result);
        }catch(Throwable error){
            try{
                Bitmap image=getUiAutomation().takeScreenshot();
                if(image!=null){Bitmap small=Bitmap.createScaledBitmap(image,480,270,true);ByteArrayOutputStream bytes=new ByteArrayOutputStream();small.compress(Bitmap.CompressFormat.JPEG,65,bytes);result.putString("screen","ORBIT_SCREENSHOT:"+android.util.Base64.encodeToString(bytes.toByteArray(),android.util.Base64.NO_WRAP));}
                android.view.accessibility.AccessibilityNodeInfo active=getUiAutomation().getRootInActiveWindow();
                if(active!=null)result.putString("active",active.toString());
            }catch(Throwable ignored){}
            result.putString("stream","ORBIT_UI_FAIL checks="+checks+" "+android.util.Log.getStackTraceString(error)+"\nACTIVE:"+result.getString("active","")+"\n"+result.getString("screen","")+"\n");finish(Activity.RESULT_CANCELED,result);}
    }
}
