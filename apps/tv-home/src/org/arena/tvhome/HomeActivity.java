package org.arena.tvhome;

import android.app.Activity;
import android.content.*;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.text.TextUtils;
import android.view.*;
import android.widget.*;
import java.text.DateFormat;
import java.util.*;

/** Offline, permission-free, D-pad-only-capable home. No feeds or UI libraries. */
public final class HomeActivity extends Activity {
    private final ArrayList<View> targets=new ArrayList<>();
    private final Handler clockHandler=new Handler();
    private final int background=Color.rgb(13,22,32),panel=Color.rgb(28,42,55),accent=Color.rgb(115,228,205);
    private TextView clock;
    private int focused=0,columns=4,appCount=0;
    private boolean rtl,fa,dirty=true;
    private final Runnable tick=new Runnable(){public void run(){
        if(clock!=null)clock.setText(DateFormat.getTimeInstance(DateFormat.SHORT).format(new Date()));
        clockHandler.postDelayed(this,60000);
    }};
    private final BroadcastReceiver packages=new BroadcastReceiver(){public void onReceive(Context c,Intent i){dirty=true;}};
    private int dp(int x){return Math.round(x*getResources().getDisplayMetrics().density);}
    private String tr(String en,String persian){return fa?persian:en;}
    @Override public void onCreate(Bundle state){
        super.onCreate(state);fa=Locale.getDefault().getLanguage().equals("fa");
        rtl=TextUtils.getLayoutDirectionFromLocale(Locale.getDefault())==View.LAYOUT_DIRECTION_RTL;
        if(state!=null)focused=state.getInt("focus",0);
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN);
    }
    @Override protected void onStart(){super.onStart();IntentFilter f=new IntentFilter();
        f.addAction(Intent.ACTION_PACKAGE_ADDED);f.addAction(Intent.ACTION_PACKAGE_REMOVED);f.addAction(Intent.ACTION_PACKAGE_CHANGED);f.addDataScheme("package");registerReceiver(packages,f);}
    @Override protected void onStop(){unregisterReceiver(packages);super.onStop();}
    @Override protected void onResume(){super.onResume();if(dirty || targets.isEmpty())render();
        if(!targets.isEmpty())targets.get(Math.min(focused,targets.size()-1)).requestFocus();
        clockHandler.removeCallbacks(tick);tick.run();}
    @Override protected void onPause(){clockHandler.removeCallbacks(tick);super.onPause();}
    @Override protected void onSaveInstanceState(Bundle out){out.putInt("focus",focused);super.onSaveInstanceState(out);}
    @Override protected void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);focus(0);}
    @Override public void onBackPressed(){focus(0);}
    private void focus(int index){if(index>=0 && index<targets.size())targets.get(index).requestFocus();}
    private GradientDrawable surface(boolean selected){GradientDrawable d=new GradientDrawable();
        d.setColor(selected?Color.rgb(37,64,72):panel);d.setCornerRadius(dp(10));d.setStroke(dp(selected?3:1),selected?accent:Color.rgb(48,63,76));return d;}
    private TextView label(String s,int size,int color){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);return t;}
    private void clickable(final View v,Runnable action){final int index=targets.size();targets.add(v);
        v.setId(View.generateViewId());v.setFocusable(true);v.setClickable(true);v.setBackground(surface(false));
        v.setOnClickListener(w->action.run());v.setOnFocusChangeListener((w,has)->{w.setBackground(surface(has));if(has){focused=index;}});
        v.setOnKeyListener((w,key,event)->{
            int direction=key==KeyEvent.KEYCODE_DPAD_LEFT?Navigation.LEFT:key==KeyEvent.KEYCODE_DPAD_RIGHT?Navigation.RIGHT:key==KeyEvent.KEYCODE_DPAD_UP?Navigation.UP:key==KeyEvent.KEYCODE_DPAD_DOWN?Navigation.DOWN:-1;
            if(direction>=0){if(event.getAction()==KeyEvent.ACTION_DOWN)focus(Navigation.next(index,appCount,columns,direction,rtl));return true;}
            if(key==KeyEvent.KEYCODE_DPAD_CENTER || key==KeyEvent.KEYCODE_ENTER || key==KeyEvent.KEYCODE_NUMPAD_ENTER){if(event.getAction()==KeyEvent.ACTION_UP && !event.isCanceled())w.performClick();return true;}
            return false;
        });
    }
    private void launch(Intent i){if(i==null){unavailable();return;}try{startActivity(i);}catch(ActivityNotFoundException|SecurityException e){unavailable();}}
    private void unavailable(){Toast.makeText(this,tr("Unavailable on this system","در این سیستم در دسترس نیست"),Toast.LENGTH_SHORT).show();}
    private void settings(){launch(new Intent(Intent.ACTION_MAIN).setComponent(new ComponentName("com.android.tv.settings","com.android.tv.settings.MainSettings")));}
    private Intent appIntent(String pkg){Intent i=getPackageManager().getLeanbackLaunchIntentForPackage(pkg);return i!=null?i:getPackageManager().getLaunchIntentForPackage(pkg);}
    private void render(){
        int restore=focused;targets.clear();dirty=false;
        List<ResolveInfo> apps=installed();appCount=apps.size();
        int widthDp=(int)(getResources().getDisplayMetrics().widthPixels/getResources().getDisplayMetrics().density)-48;
        columns=Math.max(2,Math.min(5,widthDp/180));
        ScrollView scroll=new ScrollView(this);scroll.setBackgroundColor(background);scroll.setFillViewport(true);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(24),dp(18),dp(24),dp(20));
        root.setLayoutDirection(rtl?View.LAYOUT_DIRECTION_RTL:View.LAYOUT_DIRECTION_LTR);scroll.addView(root);
        LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);
        TextView title=label(tr("TV Home","خانهٔ تلویزیون"),27,Color.WHITE);title.setTypeface(null,Typeface.BOLD);
        header.addView(title,new LinearLayout.LayoutParams(0,-2,1));clock=label("",23,accent);header.addView(clock);root.addView(header);
        TextView hint=label(tr("Arrows to move  •  OK to open  •  Back for home","جهت‌ها: حرکت   •   OK: انتخاب   •   بازگشت: خانه"),14,Color.rgb(174,191,205));hint.setPadding(0,dp(10),0,dp(14));root.addView(hint);
        LinearLayout actions=new LinearLayout(this);root.addView(actions);
        String[] names={tr("Apps","برنامه‌ها"),tr("Settings","تنظیمات"),"Play Store"};
        for(int n=0;n<3;n++){final int action=n;TextView tile=label(names[n],21,Color.WHITE);tile.setGravity(Gravity.CENTER);tile.setTypeface(null,Typeface.BOLD);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,dp(78),1);lp.setMargins(dp(4),dp(4),dp(4),dp(12));actions.addView(tile,lp);
            clickable(tile,()->{if(action==0){if(appCount>0)focus(3);else unavailable();}else if(action==1)settings();else launch(appIntent("com.android.vending"));});
        }
        GridLayout grid=new GridLayout(this);grid.setColumnCount(columns);root.addView(grid);
        for(ResolveInfo app:apps){final String pkg=app.activityInfo.packageName;LinearLayout cell=new LinearLayout(this);cell.setGravity(Gravity.CENTER_VERTICAL);cell.setPadding(dp(12),dp(10),dp(12),dp(10));
            GridLayout.LayoutParams lp=new GridLayout.LayoutParams();lp.width=dp(widthDp/columns-8);lp.height=dp(78);lp.setMargins(dp(4),dp(4),dp(4),dp(4));cell.setLayoutParams(lp);
            ImageView icon=new ImageView(this);try{icon.setImageDrawable(app.loadIcon(getPackageManager()));}catch(RuntimeException ignored){}cell.addView(icon,new LinearLayout.LayoutParams(dp(36),dp(36)));
            TextView name=label(app.loadLabel(getPackageManager()).toString(),16,Color.WHITE);name.setMaxLines(2);name.setEllipsize(TextUtils.TruncateAt.END);name.setPadding(dp(10),0,dp(6),0);cell.addView(name,new LinearLayout.LayoutParams(0,-2,1));
            cell.setContentDescription(name.getText());grid.addView(cell);clickable(cell,()->launch(appIntent(pkg)));
        }
        if(apps.isEmpty())root.addView(label(tr("No launchable apps found","برنامه‌ای برای نمایش نیست"),17,Color.WHITE));
        setContentView(scroll);focus(Math.min(restore,targets.size()-1));
    }
    private List<ResolveInfo> installed(){
        Map<String,ResolveInfo> unique=new HashMap<>();
        // Ordinary launchers first; the TV-specific activity wins duplicate packages.
        for(String cat:new String[]{Intent.CATEGORY_LAUNCHER,Intent.CATEGORY_LEANBACK_LAUNCHER}){
            Intent query=new Intent(Intent.ACTION_MAIN).addCategory(cat);
            for(ResolveInfo r:getPackageManager().queryIntentActivities(query,0))if(r.activityInfo!=null){String p=r.activityInfo.packageName;
                if(p.equals(getPackageName()) || p.equals("com.android.launcher3") || p.equals("com.android.settings"))continue;
                unique.put(p,r);
            }
        }
        List<ResolveInfo> result=new ArrayList<>(unique.values());Collections.sort(result,(a,b)->a.loadLabel(getPackageManager()).toString().compareToIgnoreCase(b.loadLabel(getPackageManager()).toString()));
        // No arbitrary app count cap: every installed launchable app remains reachable.
        return result;
    }
}
