package org.arena.stockhome;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.*;
import java.text.DateFormat;
import java.util.*;

/** Non-privileged, offline and reversible TV home preview. No firmware tweaks. */
public final class HomeActivity extends Activity {
    private final int ink=Color.rgb(234,241,247), muted=Color.rgb(151,169,190);
    private final int accent=Color.rgb(104,228,203), panel=Color.rgb(24,38,55);
    private final Handler clockHandler=new Handler();
    private TextView clock;
    private boolean fa;
    private final Runnable tick=new Runnable(){public void run(){
        if(clock!=null)clock.setText(DateFormat.getTimeInstance(DateFormat.SHORT).format(new Date()));
        clockHandler.postDelayed(this,30000);
    }};

    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        fa=Locale.getDefault().getLanguage().equals("fa");
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN);
    }
    @Override public void onResume(){super.onResume();render();clockHandler.removeCallbacks(tick);tick.run();}
    @Override public void onPause(){clockHandler.removeCallbacks(tick);super.onPause();}
    private int dp(float value){return Math.round(value*getResources().getDisplayMetrics().density);}
    private String tr(String english,String persian){return fa?persian:english;}
    private GradientDrawable surface(int color,int border){
        GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(17));
        if(border!=0)d.setStroke(dp(2),border);return d;
    }
    private TextView text(String value,int size,int color){
        TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setTextColor(color);
        t.setFontFeatureSettings("tnum");return t;
    }
    private void launch(Intent intent){
        if(intent==null){Toast.makeText(this,tr("App unavailable","برنامه در دسترس نیست"),Toast.LENGTH_SHORT).show();return;}
        try{startActivity(intent);}catch(ActivityNotFoundException|SecurityException e){
            Toast.makeText(this,tr("This screen is unavailable on this firmware","این صفحه در رام فعلی در دسترس نیست"),Toast.LENGTH_SHORT).show();
        }
    }
    private void focusable(final View view){
        view.setFocusable(true);view.setClickable(true);view.setBackground(surface(panel,0));
        view.setOnFocusChangeListener((v,focused)->{
            v.setBackground(surface(focused?Color.rgb(35,64,78):panel,focused?accent:0));
            v.setElevation(dp(focused?5:0));
        });
    }
    private LinearLayout tile(String title,String subtitle,int width,Runnable action){
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(19),dp(17),dp(19),dp(17));box.setGravity(Gravity.CENTER_VERTICAL);
        TextView name=text(title,20,ink);name.setTypeface(null,Typeface.BOLD);box.addView(name);
        TextView detail=text(subtitle,12,muted);detail.setPadding(0,dp(7),0,0);box.addView(detail);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(dp(width),dp(96));lp.setMargins(dp(5),dp(5),dp(5),dp(5));
        box.setLayoutParams(lp);focusable(box);box.setOnClickListener(v->action.run());return box;
    }
    private void render(){
        ScrollView scroll=new ScrollView(this);scroll.setFillViewport(true);
        scroll.setBackground(new GradientDrawable(GradientDrawable.Orientation.TL_BR,new int[]{Color.rgb(9,18,31),Color.rgb(18,36,48)}));
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(35),dp(26),dp(35),dp(30));
        scroll.addView(root);
        LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);
        TextView brand=text("STOCK / HOME",14,accent);brand.setLetterSpacing(.17f);
        header.addView(brand,new LinearLayout.LayoutParams(0,-2,1));
        clock=text("",25,ink);header.addView(clock);root.addView(header);
        TextView title=text(tr("Make yourself at home.","خانه، به سلیقهٔ شما"),35,ink);title.setTypeface(null,Typeface.BOLD);title.setPadding(0,dp(29),0,dp(6));root.addView(title);
        root.addView(text(tr("Your apps. A quieter screen. Nothing in the way.","برنامه‌های شما، در محیطی ساده و آرام"),15,muted));
        HorizontalScrollView actionsScroll=new HorizontalScrollView(this);actionsScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout actions=new LinearLayout(this);actions.setPadding(0,dp(21),0,dp(22));actionsScroll.addView(actions);root.addView(actionsScroll);
        LinearLayout appsTile=tile(tr("Applications","برنامه‌ها"),tr("Browse your installed apps","فهرست برنامه‌های نصب‌شده"),215,()->{
            View target=root.findViewWithTag("app-grid");if(target!=null){target.requestFocus();}
        });actions.addView(appsTile);
        actions.addView(tile(tr("Settings","تنظیمات"),tr("Your original system settings","تنظیمات اصلی دستگاه"),215,()->launch(new Intent(Settings.ACTION_SETTINGS))));
        actions.addView(tile(tr("Network","شبکه"),tr("Wi-Fi & Ethernet settings","تنظیمات وای‌فای و شبکه"),215,()->launch(new Intent(Settings.ACTION_WIRELESS_SETTINGS))));
        actions.addView(tile(tr("Default home","صفحهٔ اصلی"),tr("Switch back at any time","بازگشت به لانچر قبلی"),215,()->launch(new Intent(Settings.ACTION_HOME_SETTINGS))));
        TextView section=text(tr("YOUR APPLICATIONS","برنامه‌های شما"),13,muted);section.setPadding(dp(5),0,0,dp(12));root.addView(section);
        List<ResolveInfo> apps=installed();
        GridLayout grid=new GridLayout(this);grid.setColumnCount(4);grid.setUseDefaultMargins(true);
        int width=getResources().getDisplayMetrics().widthPixels-dp(70);
        for(int i=0;i<apps.size();i++){
            final ResolveInfo app=apps.get(i);final String pkg=app.activityInfo.packageName;
            LinearLayout cell=new LinearLayout(this);cell.setOrientation(LinearLayout.HORIZONTAL);cell.setGravity(Gravity.CENTER_VERTICAL);cell.setPadding(dp(13),dp(12),dp(10),dp(12));
            GridLayout.LayoutParams lp=new GridLayout.LayoutParams();lp.width=Math.max(dp(110),width/4-dp(12));lp.height=dp(76);lp.setMargins(dp(4),dp(4),dp(4),dp(4));cell.setLayoutParams(lp);
            ImageView icon=new ImageView(this);icon.setImageDrawable(app.loadIcon(getPackageManager()));cell.addView(icon,new LinearLayout.LayoutParams(dp(38),dp(38)));
            TextView label=text(app.loadLabel(getPackageManager()).toString(),14,ink);label.setMaxLines(2);label.setPadding(dp(11),0,0,0);cell.addView(label,new LinearLayout.LayoutParams(0,-2,1));
            focusable(cell);cell.setOnClickListener(v->{
                Intent intent=getPackageManager().getLeanbackLaunchIntentForPackage(pkg);
                if(intent==null)intent=getPackageManager().getLaunchIntentForPackage(pkg);
                launch(intent);
            });
            if(i==0)cell.setTag("app-grid");grid.addView(cell);
        }
        root.addView(grid);
        TextView footer=text(tr("PREVIEW 0.1  /  Stock firmware and network configuration are not modified.","پیش‌نمایش ۰٫۱  /  رام و تنظیمات شبکه تغییر نمی‌کنند."),11,muted);footer.setPadding(dp(5),dp(23),0,0);root.addView(footer);
        setContentView(scroll);appsTile.requestFocus();
    }
    private List<ResolveInfo> installed(){
        Map<String,ResolveInfo> unique=new HashMap<>();
        for(String category:new String[]{Intent.CATEGORY_LAUNCHER,Intent.CATEGORY_LEANBACK_LAUNCHER}){
            Intent query=new Intent(Intent.ACTION_MAIN);query.addCategory(category);
            for(ResolveInfo r:getPackageManager().queryIntentActivities(query,0)){
                if(r.activityInfo!=null&&!r.activityInfo.packageName.equals(getPackageName()))unique.put(r.activityInfo.packageName,r);
            }
        }
        List<ResolveInfo> result=new ArrayList<>(unique.values());
        Collections.sort(result,(a,b)->a.loadLabel(getPackageManager()).toString().compareToIgnoreCase(b.loadLabel(getPackageManager()).toString()));
        return result;
    }
}
