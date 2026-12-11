package org.arena.orbithome;

import android.app.*;
import android.content.*;
import android.content.pm.*;
import android.graphics.*;
import android.graphics.drawable.*;
import android.os.*;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.LruCache;
import android.view.*;
import android.widget.*;
import java.text.Collator;
import java.text.DateFormat;
import java.util.*;
import java.util.concurrent.*;

/** Native, offline TV Home. No services, network, permissions, root or firmware changes. */
public final class HomeActivity extends Activity {
    private static final int INK=0xff0b141b, PANEL=0xff17252f, WHITE=0xfff1f5f5, MUTED=0xffa1b3be;
    private static final int[] ACCENTS={0xff93edce,0xff9ec8ff,0xffffd396};
    private final Handler main=new Handler(Looper.getMainLooper());
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Set<String> iconRequests=new HashSet<>();
    private final LruCache<String,Bitmap> icons=new LruCache<String,Bitmap>(4096) {
        @Override protected int sizeOf(String key,Bitmap value) { return Math.max(1,value.getAllocationByteCount()/1024); }
    };
    private final ArrayList<AppEntry> all=new ArrayList<>(), visible=new ArrayList<>();
    private final TextView[] tabs=new TextView[4];
    private SharedPreferences prefs;
    private LinkedHashSet<String> favorites;
    private GridView grid;
    private AppAdapter adapter;
    private TextView clock,date,section,empty,summary;
    private int accent=ACCENTS[0],page=0,nav=0,columns=4,generation=0;
    private boolean fa,rtl,resumed,destroyed,registered,dirty=true,loaded=false,restoreGrid=false,longTriggered;
    private String focusKey="";
    private AppEntry pressedEntry;
    private final Runnable refresh=new Runnable(){ public void run(){ if(resumed && dirty) scan(); }};
    private final Runnable tick=new Runnable(){ public void run(){
        if(!resumed || destroyed) return;
        Locale locale=fa?new Locale("fa"):Locale.getDefault();
        Date now=new Date();
        clock.setText(DateFormat.getTimeInstance(DateFormat.SHORT,locale).format(now));
        date.setText(DateFormat.getDateInstance(DateFormat.MEDIUM,locale).format(now));
        main.postDelayed(this,60000-System.currentTimeMillis()%60000);
    }};
    private final Runnable longPress=new Runnable(){ public void run(){
        if(pressedEntry!=null && resumed && !destroyed) { longTriggered=true;appMenu(pressedEntry); }
    }};
    private final BroadcastReceiver packages=new BroadcastReceiver(){
        @Override public void onReceive(Context context,Intent intent){
            dirty=true;icons.evictAll();main.removeCallbacks(refresh);if(resumed) main.postDelayed(refresh,180);
        }
    };

    private static final class AppEntry {
        final ComponentName component;
        final String key,label;
        final boolean tv;
        AppEntry(ResolveInfo info,String label,boolean tv) {
            component=new ComponentName(info.activityInfo.packageName,info.activityInfo.name);
            key=component.flattenToString();this.label=label;this.tv=tv;
        }
    }
    private int dp(float value){return Math.round(value*getResources().getDisplayMetrics().density);}
    private String text(String english,String persian){return fa?persian:english;}
    private GradientDrawable surface(int color,int stroke){
        GradientDrawable shape=new GradientDrawable();shape.setColor(color);shape.setCornerRadius(dp(14));
        if(stroke!=0) shape.setStroke(dp(2),stroke);return shape;
    }
    private TextView label(String value,int size,int color){
        TextView view=new TextView(this);view.setText(value);view.setTextSize(size);view.setTextColor(color);
        view.setFontFeatureSettings("kern");return view;
    }
    private void style(){
        String language=prefs.getString("language","auto");
        fa=language.equals("fa") || (language.equals("auto") && Locale.getDefault().getLanguage().equals("fa"));
        rtl=fa || (language.equals("auto") && TextUtils.getLayoutDirectionFromLocale(Locale.getDefault())==View.LAYOUT_DIRECTION_RTL);
        int palette=prefs.getInt("palette",0);accent=ACCENTS[palette>=0 && palette<ACCENTS.length?palette:0];
    }
    @Override public void onCreate(Bundle state){
        super.onCreate(state);prefs=getSharedPreferences("orbit",MODE_PRIVATE);
        favorites=Favorites.decode(prefs.getString("favorites",""));
        if(state!=null){page=Math.max(0,Math.min(2,state.getInt("page",0)));nav=Math.max(0,Math.min(3,state.getInt("nav",0)));focusKey=state.getString("key","");restoreGrid=state.getBoolean("grid",false);}
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
        render();
    }
    @Override protected void onStart(){
        super.onStart();IntentFilter filter=new IntentFilter();filter.addAction(Intent.ACTION_PACKAGE_ADDED);filter.addAction(Intent.ACTION_PACKAGE_REMOVED);filter.addAction(Intent.ACTION_PACKAGE_CHANGED);filter.addAction(Intent.ACTION_PACKAGE_REPLACED);filter.addDataScheme("package");
        registerReceiver(packages,filter);registered=true;dirty=true; // Also catch package changes while Home was stopped.
    }
    @Override protected void onResume(){
        super.onResume();resumed=true;main.removeCallbacks(tick);tick.run();if(dirty) scan();
    }
    @Override protected void onPause(){
        restoreGrid=grid!=null && grid.hasFocus();resumed=false;cancelPress();main.removeCallbacks(tick);main.removeCallbacks(refresh);super.onPause();
    }
    @Override protected void onStop(){if(registered){unregisterReceiver(packages);registered=false;}super.onStop();}
    @Override protected void onDestroy(){destroyed=true;generation++;worker.shutdownNow();main.removeCallbacksAndMessages(null);icons.evictAll();super.onDestroy();}
    @Override protected void onSaveInstanceState(Bundle state){
        state.putInt("page",page);state.putInt("nav",nav);state.putString("key",focusKey);state.putBoolean("grid",grid.hasFocus()||restoreGrid);super.onSaveInstanceState(state);
    }
    @Override protected void onNewIntent(Intent intent){super.onNewIntent(intent);setIntent(intent);page=0;nav=0;restoreGrid=false;showApps();tabs[0].requestFocus();}
    @Override public void onBackPressed(){cancelPress();page=0;nav=0;restoreGrid=false;showApps();tabs[0].requestFocus();}
    private void cancelPress(){main.removeCallbacks(longPress);pressedEntry=null;longTriggered=false;}

    private void render(){
        style();
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(dp(32),dp(20),dp(32),dp(12));
        root.setLayoutDirection(rtl?View.LAYOUT_DIRECTION_RTL:View.LAYOUT_DIRECTION_LTR);root.setBackground(new Ambient());root.setTag("orbit-root");
        LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout brand=new LinearLayout(this);brand.setOrientation(LinearLayout.VERTICAL);
        TextView word=label("ORBIT",22,WHITE);word.setLetterSpacing(0.22f);word.setTypeface(null,Typeface.BOLD);brand.addView(word);
        TextView edition=label("TV / PERSONAL SPACE",9,accent);edition.setLetterSpacing(0.12f);brand.addView(edition);
        header.addView(brand,new LinearLayout.LayoutParams(dp(132),-2));
        LinearLayout navigation=new LinearLayout(this);navigation.setGravity(Gravity.CENTER);
        String[] names={text("Home","خانه"),text("All apps","برنامه‌ها"),text("Favorites","علاقه‌مندی‌ها"),text("Settings","تنظیمات")};
        for(int i=0;i<4;i++){
            final int index=i;TextView tab=label(names[i],15,MUTED);tab.setTag("tab-"+i);tab.setGravity(Gravity.CENTER);tab.setPadding(dp(14),dp(10),dp(14),dp(10));tab.setFocusable(true);tab.setFocusableInTouchMode(true);tab.setClickable(true);tab.setSingleLine(true);
            LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,dp(44));lp.setMargins(dp(3),0,dp(3),0);navigation.addView(tab,lp);tabs[i]=tab;
            tab.setOnFocusChangeListener((view,has)->{if(has){nav=index;restoreGrid=false;}paintTabs();});
            tab.setOnClickListener(view->{if(index==3)options();else{page=index;showApps();paintTabs();}});
            tab.setOnKeyListener((view,key,event)->{
                int direction=direction(key);
                if(direction==FocusModel.LEFT||direction==FocusModel.RIGHT){if(event.getAction()==KeyEvent.ACTION_DOWN)tabs[FocusModel.tab(index,direction,rtl)].requestFocus();return true;}
                if(direction==FocusModel.DOWN){if(event.getAction()==KeyEvent.ACTION_DOWN)enterGrid();return true;}
                if(direction==FocusModel.UP)return true;
                return false;
            });
        }
        header.addView(navigation,new LinearLayout.LayoutParams(0,-2,1));
        LinearLayout time=new LinearLayout(this);time.setOrientation(LinearLayout.VERTICAL);time.setGravity(Gravity.END);
        clock=label("",22,WHITE);clock.setTag("clock");date=label("",10,MUTED);time.addView(clock);time.addView(date);header.addView(time,new LinearLayout.LayoutParams(dp(110),-2));
        root.addView(header,new LinearLayout.LayoutParams(-1,dp(56)));
        LinearLayout hero=new LinearLayout(this);hero.setOrientation(LinearLayout.VERTICAL);hero.setGravity(Gravity.CENTER_VERTICAL);hero.setPadding(dp(22),dp(8),dp(22),dp(8));hero.setBackground(surface(0x991c3339,0));
        TextView eyebrow=label(text("A LITTLE LESS NOISE. A LOT MORE YOU.","ساده‌تر، شخصی‌تر، برای تلویزیون شما"),10,accent);eyebrow.setLetterSpacing(fa?0:0.08f);hero.addView(eyebrow);
        TextView headline=label(text("Your space. On the big screen.","خانهٔ شما، در قاب بزرگ‌تر."),29,WHITE);headline.setTypeface(null,Typeface.BOLD);hero.addView(headline);
        summary=label(text("Your apps, one remote. No feeds. No distractions.","برنامه‌های شما، با یک ریموت؛ بدون تبلیغ و شلوغی."),13,MUTED);hero.addView(summary);
        LinearLayout.LayoutParams heroLp=new LinearLayout.LayoutParams(-1,dp(108));heroLp.setMargins(0,dp(16),0,dp(15));root.addView(hero,heroLp);
        LinearLayout sectionRow=new LinearLayout(this);sectionRow.setGravity(Gravity.CENTER_VERTICAL);section=label("",17,WHITE);section.setTypeface(null,Typeface.BOLD);section.setTag("section-title");sectionRow.addView(section,new LinearLayout.LayoutParams(0,-2,1));
        TextView help=label(text("HOLD OK  /  OPTIONS", "نگه‌داشتن OK: گزینه‌های برنامه"),11,MUTED);sectionRow.addView(help);root.addView(sectionRow,new LinearLayout.LayoutParams(-1,dp(30)));
        FrameLayout body=new FrameLayout(this);root.addView(body,new LinearLayout.LayoutParams(-1,0,1));
        grid=new GridView(this);grid.setTag("apps-grid");grid.setId(View.generateViewId());grid.setVerticalSpacing(dp(10));grid.setHorizontalSpacing(dp(10));grid.setPadding(dp(3),dp(3),dp(3),dp(8));grid.setClipToPadding(false);
        grid.setStretchMode(GridView.STRETCH_COLUMN_WIDTH);grid.setGravity(Gravity.CENTER);grid.setSelector(surface(Color.TRANSPARENT,accent));grid.setDrawSelectorOnTop(true);grid.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);grid.setFastScrollEnabled(false);grid.setFocusable(true);grid.setFocusableInTouchMode(true);
        grid.setOnItemClickListener((parent,view,position,id)->{if(position<visible.size())launch(visible.get(position));});
        grid.setOnItemLongClickListener((parent,view,position,id)->{if(position<visible.size())appMenu(visible.get(position));return true;});
        grid.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onNothingSelected(AdapterView<?> p){}public void onItemSelected(AdapterView<?> p,View v,int position,long id){if(position>=0&&position<visible.size())focusKey=visible.get(position).key;}});
        grid.setOnFocusChangeListener((view,has)->{if(has){restoreGrid=true;paintTabs();}else cancelPress();});
        grid.setOnKeyListener((view,key,event)->gridKey(key,event));
        grid.addOnLayoutChangeListener((view,l,t,r,b,ol,ot,or,ob)->{int next=FocusModel.columns((int)((r-l)/getResources().getDisplayMetrics().density));if(next!=columns){columns=next;grid.setNumColumns(columns);}});
        columns=FocusModel.columns((int)(getResources().getDisplayMetrics().widthPixels/getResources().getDisplayMetrics().density)-64);grid.setNumColumns(columns);
        adapter=new AppAdapter();grid.setAdapter(adapter);body.addView(grid,new FrameLayout.LayoutParams(-1,-1));
        empty=label("",17,MUTED);empty.setTag("empty-state");empty.setGravity(Gravity.CENTER);body.addView(empty,new FrameLayout.LayoutParams(-1,-1));
        TextView footer=label(text("D-PAD  Move     OK  Open     BACK  Home", "جهت‌ها: حرکت      OK: انتخاب      بازگشت: خانه"),10,MUTED);footer.setPadding(0,dp(7),0,0);root.addView(footer);
        setContentView(root);showApps();paintTabs();tabs[nav].requestFocus();if(resumed){main.removeCallbacks(tick);tick.run();}
    }
    private void paintTabs(){
        for(int i=0;i<tabs.length;i++) if(tabs[i]!=null){boolean focused=tabs[i].hasFocus();tabs[i].setTextColor(focused?INK:i==page?accent:MUTED);tabs[i].setBackground(surface(focused?accent:i==page?0xff20363d:Color.TRANSPARENT,0));}
    }
    private static int direction(int key){
        if(key==KeyEvent.KEYCODE_DPAD_LEFT)return FocusModel.LEFT;if(key==KeyEvent.KEYCODE_DPAD_RIGHT)return FocusModel.RIGHT;if(key==KeyEvent.KEYCODE_DPAD_UP)return FocusModel.UP;if(key==KeyEvent.KEYCODE_DPAD_DOWN)return FocusModel.DOWN;return -1;
    }
    @Override public boolean dispatchKeyEvent(KeyEvent event){
        // Route at the Activity boundary as GridView children may own focus on OEM builds.
        if(grid!=null&&grid.hasFocus()&&gridKey(event.getKeyCode(),event))return true;
        return super.dispatchKeyEvent(event);
    }
    @Override public void onWindowFocusChanged(boolean hasFocus){
        super.onWindowFocusChanged(hasFocus);
        if(hasFocus)getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
    }
    private boolean gridKey(int key,KeyEvent event){
        int index=grid.getSelectedItemPosition(),count=visible.size();if(count==0)return false;
        if(index<0||index>=count){index=0;grid.setSelection(index);}
        int dir=direction(key);
        if(dir>=0){if(event.getAction()==KeyEvent.ACTION_DOWN){cancelPress();int next=FocusModel.next(index,count,columns,dir,rtl);if(next<0)tabs[page].requestFocus();else grid.setSelection(next);}return true;}
        if(key==KeyEvent.KEYCODE_MENU){if(event.getAction()==KeyEvent.ACTION_UP)appMenu(visible.get(index));return true;}
        if(key==KeyEvent.KEYCODE_DPAD_CENTER||key==KeyEvent.KEYCODE_ENTER||key==KeyEvent.KEYCODE_NUMPAD_ENTER){
            if(event.getAction()==KeyEvent.ACTION_DOWN&&event.getRepeatCount()==0){cancelPress();pressedEntry=visible.get(index);main.postDelayed(longPress,600);}
            if(event.getAction()==KeyEvent.ACTION_UP){AppEntry entry=pressedEntry;boolean held=longTriggered;cancelPress();if(!held&&!event.isCanceled()&&entry!=null)launch(entry);}return true;
        }
        return false;
    }
    private void enterGrid(){
        if(visible.isEmpty())return;int position=0;for(int i=0;i<visible.size();i++)if(visible.get(i).key.equals(focusKey)){position=i;break;}
        grid.requestFocus();grid.setSelection(position);
    }
    private void showApps(){
        visible.clear();
        if(page==2 || (page==0&&!favorites.isEmpty())){
            for(String key:favorites)for(AppEntry entry:all)if(entry.key.equals(key)){visible.add(entry);break;}
            if(page==0&&visible.isEmpty())visible.addAll(all);
        }else visible.addAll(all);
        String title=page==1?text("All apps","همهٔ برنامه‌ها"):page==2?text("Your favorites","علاقه‌مندی‌های شما"):text("Ready when you are","آمادهٔ انتخاب شما");
        section.setText(title+"  /  "+visible.size());
        empty.setText(!loaded?text("Finding your apps…","در حال دریافت فهرست برنامه‌ها…"):page==2?text("Make it yours. Hold OK on an app to pin it here.","برای افزودن برنامه، روی آن OK را نگه دارید و افزودن به علاقه‌مندی‌ها را بزنید."):text("No apps found. Open Settings to refresh.","برنامه‌ای پیدا نشد؛ از تنظیمات فهرست را تازه کنید."));
        empty.setVisibility(visible.isEmpty()?View.VISIBLE:View.GONE);grid.setVisibility(visible.isEmpty()?View.INVISIBLE:View.VISIBLE);adapter.notifyDataSetChanged();
        if(visible.isEmpty()&&restoreGrid){restoreGrid=false;tabs[page].requestFocus();}
    }
    private void scan(){
        dirty=false;final int token=++generation;final Locale locale=fa?new Locale("fa"):Locale.getDefault();
        worker.execute(()->{
            ArrayList<AppEntry> entries=new ArrayList<>();boolean failed=false;
            try{
                Map<String,AppEntry> unique=new HashMap<>();PackageManager pm=getPackageManager();
                for(String category:new String[]{Intent.CATEGORY_LAUNCHER,Intent.CATEGORY_LEANBACK_LAUNCHER}){
                    Intent query=new Intent(Intent.ACTION_MAIN).addCategory(category);
                    for(ResolveInfo info:pm.queryIntentActivities(query,0)){
                        ActivityInfo activity=info.activityInfo;if(activity==null||!activity.exported||activity.packageName.equals(getPackageName()))continue;
                        String name;try{name=String.valueOf(info.loadLabel(pm));}catch(RuntimeException error){name=activity.packageName;}
                        unique.put(activity.packageName,new AppEntry(info,name,category.equals(Intent.CATEGORY_LEANBACK_LAUNCHER)));
                    }
                }
                entries.addAll(unique.values());Collator order=Collator.getInstance(locale);Collections.sort(entries,(a,b)->{int result=order.compare(a.label,b.label);return result==0?a.key.compareTo(b.key):result;});
            }catch(RuntimeException error){failed=true;}
            final boolean error=failed;
            main.post(()->{if(destroyed||token!=generation)return;boolean hadGrid=restoreGrid||grid.hasFocus();all.clear();all.addAll(entries);loaded=true;showApps();if(error){dirty=true;toast(text("Couldn't load apps. Refresh in Settings.","دریافت برنامه‌ها ناموفق بود؛ از تنظیمات دوباره تلاش کنید."));}if(hadGrid&&!visible.isEmpty())grid.post(()->{if(!destroyed&&resumed)enterGrid();});});
        });
    }
    private void launch(AppEntry entry){
        Intent intent=new Intent(Intent.ACTION_MAIN).addCategory(entry.tv?Intent.CATEGORY_LEANBACK_LAUNCHER:Intent.CATEGORY_LAUNCHER).setComponent(entry.component).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK|Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        if(!startSafely(intent)){dirty=true;main.post(refresh);}
    }
    private boolean startSafely(Intent intent){try{startActivity(intent);return true;}catch(ActivityNotFoundException|SecurityException error){toast(text("This app or page isn't available on this system.","این برنامه یا صفحه در این سیستم در دسترس نیست."));return false;}}
    private void systemSettings(){
        Intent intent=new Intent(Intent.ACTION_MAIN).setComponent(new ComponentName("com.android.tv.settings","com.android.tv.settings.MainSettings"));
        try{startActivity(intent);}catch(ActivityNotFoundException|SecurityException error){startSafely(new Intent(Settings.ACTION_SETTINGS));}
    }
    private void toast(String value){Toast.makeText(this,value,Toast.LENGTH_SHORT).show();}
    private AlertDialog dialog(String title,String[] items,DialogInterface.OnClickListener click){
        AlertDialog result=new AlertDialog.Builder(this).setTitle(title).setItems(items,click).setNegativeButton(text("Close","بستن"),null).create();result.show();return result;
    }
    private void appMenu(AppEntry entry){
        cancelPress();final boolean pinned=favorites.contains(entry.key);
        dialog(entry.label,new String[]{text("Open","باز کردن"),pinned?text("Remove from favorites","حذف از علاقه‌مندی‌ها"):text("Add to favorites","افزودن به علاقه‌مندی‌ها"),text("App information","اطلاعات برنامه")},(d,which)->{
            if(which==0)launch(entry);
            else if(which==1){if(pinned)favorites.remove(entry.key);else if(favorites.size()<Favorites.LIMIT)favorites.add(entry.key);else{toast(text("Favorites is full (48). Remove an item first.","علاقه‌مندی‌ها پر است (۴۸ مورد)؛ ابتدا یک مورد را حذف کنید."));return;}prefs.edit().putString("favorites",Favorites.encode(favorites)).apply();showApps();if(!visible.isEmpty())enterGrid();}
            else startSafely(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,android.net.Uri.parse("package:"+entry.component.getPackageName())));
        });
    }
    private void options(){
        dialog(text("Make it your space","خانه را شخصی کنید"),new String[]{text("System settings","تنظیمات اصلی دستگاه"),text("Display settings (system)","تنظیمات تصویر سیستم"),text("Language / زبان","زبان / Language"),text("Accent color","رنگ رابط"),text("Refresh apps","تازه‌سازی برنامه‌ها"),text("Choose default Home","انتخاب لانچر پیش‌فرض"),text("About Orbit TV","دربارهٔ Orbit TV")},(d,which)->{
            if(which==0)systemSettings();
            else if(which==1)startSafely(new Intent(Settings.ACTION_DISPLAY_SETTINGS));
            else if(which==2)dialog("Language / زبان",new String[]{"System / سیستم","فارسی","English"},(x,choice)->{prefs.edit().putString("language",new String[]{"auto","fa","en"}[choice]).apply();restoreGrid=false;render();dirty=true;scan();});
            else if(which==3)dialog(text("Accent color","رنگ رابط"),new String[]{text("Mint","نعنایی"),text("Sky","آبی آسمانی"),text("Sand","شنی")},(x,choice)->{prefs.edit().putInt("palette",choice).apply();render();});
            else if(which==4){dirty=true;icons.evictAll();scan();}
            else if(which==5)startSafely(new Intent(Settings.ACTION_HOME_SETTINGS));
            else new AlertDialog.Builder(this).setTitle("Orbit TV / 1.0 RC1").setMessage(text("Native TV Home. No ads, network permission or background service.\n\nHDMI, resolution and hardware controls remain the responsibility of the original system. This launcher cannot repair missing vendor services.\n\nDevelopment-signed build; physical TV-box testing is still needed.","لانچر بومی تلویزیون؛ بدون تبلیغ، مجوز اینترنت یا سرویس پس‌زمینه.\n\nکنترل HDMI و رزولوشن به سیستم اصلی وابسته است؛ این لانچر سرویس سخت‌افزاریِ مفقود را تعمیر نمی‌کند.\n\nنسخه با امضای توسعه؛ آزمون روی باکس واقعی هنوز لازم است.")).setPositiveButton(text("Got it","متوجه شدم"),null).show();
        });
    }
    private final class AppAdapter extends BaseAdapter {
        public int getCount(){return visible.size();}public Object getItem(int p){return visible.get(p);}public long getItemId(int p){return p;}
        public View getView(int position,View recycled,ViewGroup parent){
            Tile tile=recycled instanceof Tile?(Tile)recycled:new Tile();AppEntry entry=visible.get(position);tile.boundKey=entry.key;tile.setContentDescription(entry.label+(favorites.contains(entry.key)?text(", favorite","، علاقه‌مندی"):""));
            tile.name.setText(entry.label);tile.badge.setText(favorites.contains(entry.key)?"★":entry.tv?"TV":"APP");tile.badge.setTextColor(favorites.contains(entry.key)?accent:MUTED);
            Bitmap bitmap=icons.get(entry.key);tile.icon.setImageBitmap(bitmap);tile.placeholder.setText(bitmap==null?entry.label.substring(0,Math.min(1,entry.label.length())):"");
            if(bitmap==null)loadIcon(entry,tile);return tile;
        }
    }
    private final class Tile extends LinearLayout {
        final ImageView icon;final TextView name,badge,placeholder;String boundKey="";
        Tile(){super(HomeActivity.this);setOrientation(VERTICAL);setGravity(Gravity.CENTER);setPadding(dp(12),dp(8),dp(12),dp(8));setBackground(surface(PANEL,0));setLayoutParams(new AbsListView.LayoutParams(-1,dp(126)));setFocusable(false);
            LinearLayout top=new LinearLayout(HomeActivity.this);top.setGravity(Gravity.END);badge=label("",9,MUTED);badge.setLetterSpacing(0.08f);top.addView(badge);addView(top,new LinearLayout.LayoutParams(-1,dp(13)));
            FrameLayout art=new FrameLayout(HomeActivity.this);icon=new ImageView(HomeActivity.this);icon.setScaleType(ImageView.ScaleType.FIT_CENTER);art.addView(icon,new FrameLayout.LayoutParams(-1,-1));placeholder=label("",28,accent);placeholder.setGravity(Gravity.CENTER);art.addView(placeholder,new FrameLayout.LayoutParams(-1,-1));addView(art,new LinearLayout.LayoutParams(dp(48),dp(48)));
            name=label("",13,WHITE);name.setGravity(Gravity.CENTER);name.setSingleLine(true);name.setEllipsize(TextUtils.TruncateAt.END);LinearLayout.LayoutParams title=new LinearLayout.LayoutParams(-1,-2);title.topMargin=dp(9);addView(name,title);
        }
    }
    private void loadIcon(AppEntry entry,Tile tile){
        if(!iconRequests.add(entry.key)||destroyed)return;
        final int token=generation,size=dp(48);
        worker.execute(()->{
            Bitmap bitmap=null;
            try{Drawable drawable=getPackageManager().getActivityIcon(entry.component);bitmap=Bitmap.createBitmap(size,size,Bitmap.Config.ARGB_8888);Canvas canvas=new Canvas(bitmap);drawable.setBounds(0,0,size,size);drawable.draw(canvas);}catch(PackageManager.NameNotFoundException|RuntimeException error){}
            final Bitmap result=bitmap;
            main.post(()->{iconRequests.remove(entry.key);if(destroyed)return;if(token!=generation){adapter.notifyDataSetChanged();return;}if(result!=null){icons.put(entry.key,result);if(tile.boundKey.equals(entry.key)){tile.icon.setImageBitmap(result);tile.placeholder.setText("");} // Another recycled tile may now represent this key.
                for(int i=0;i<grid.getChildCount();i++){View view=grid.getChildAt(i);if(view instanceof Tile && ((Tile)view).boundKey.equals(entry.key)){((Tile)view).icon.setImageBitmap(result);((Tile)view).placeholder.setText("");}}
            }});
        });
    }
    private final class Ambient extends Drawable {
        private final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);
        @Override public void draw(Canvas canvas){
            Rect bounds=getBounds();paint.setShader(new LinearGradient(0,0,bounds.width(),bounds.height(),new int[]{0xff0b171e,0xff142b30,0xff0b141b},null,Shader.TileMode.CLAMP));canvas.drawRect(bounds,paint);paint.setShader(null);paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(dp(1));paint.setColor(0x156fd8bc);
            float x=rtl?bounds.width()*0.14f:bounds.width()*0.86f,y=bounds.height()*0.38f;for(int i=0;i<3;i++)canvas.drawCircle(x,y,dp(145+i*37),paint);paint.setStyle(Paint.Style.FILL);
        }
        @Override public void setAlpha(int alpha){}@Override public void setColorFilter(ColorFilter filter){}@Override public int getOpacity(){return PixelFormat.OPAQUE;}
    }
}
