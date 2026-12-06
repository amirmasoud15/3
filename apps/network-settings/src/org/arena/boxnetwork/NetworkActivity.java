package org.arena.boxnetwork;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/** Non-privileged settings hub. Does not change routes, root, radio policy or tethering. */
public final class NetworkActivity extends Activity {
    private TextView status;
    private LinearLayout content;
    private String pendingExport;
    private static final int EXPORT = 41;
    private final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) { refreshOnUi(); }
        @Override public void onLost(Network network) { refreshOnUi(); }
        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) { refreshOnUi(); }
        @Override public void onLinkPropertiesChanged(Network network, LinkProperties links) { refreshOnUi(); }
    };
    private boolean registered;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(40, 24, 40, 32);
        scroll.setFillViewport(true);
        scroll.addView(content);
        setContentView(scroll);
        text("Box Network Settings", 28);
        text("LAN + Wi-Fi / LAN to hotspot", 21);
        text("This panel opens Android's own settings and reports network state. It is NOT a driver fix, dual-link switch or internet speed combiner. No root or ADB access is enabled.", 17);
        Button wifi = button("1  Wi-Fi settings", v -> openActions(Settings.ACTION_WIFI_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS));
        button("2  Hotspot / tethering settings", v -> openHotspot());
        button("3  Ethernet settings (if installed)", v -> openEthernet());
        button("4  Refresh live network status", v -> refresh());
        button("5  Export private status report", v -> exportReport());
        text("Dual-link test: connect Wi-Fi, then insert LAN and refresh. Two interfaces listed below indicate framework-visible networks, not that both carry internet traffic. Android normally chooses one default network.\n\nHotspot test: keep LAN connected and enable hotspot in Android Settings with a strong password. Test internet from a second device. A hotspot being visible alone does not prove internet sharing. Wi-Fi client + hotspot concurrently is a separate hardware/HAL capability.", 17);
        status = text("", 16);
        status.setTextIsSelectable(true);
        wifi.requestFocus();
        refresh();
    }

    private TextView text(String value, int size) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setPadding(0, 8, 0, 12);
        content.addView(view);
        return view;
    }

    private Button button(String label, View.OnClickListener action) {
        Button view = new Button(this);
        view.setText(label);
        view.setTextSize(19);
        view.setMinHeight(68);
        view.setFocusable(true);
        view.setOnClickListener(action);
        content.addView(view, new LinearLayout.LayoutParams(-1, -2));
        return view;
    }

    private boolean launch(Intent intent) {
        try {
            startActivity(intent);
            return true;
        } catch (ActivityNotFoundException | SecurityException error) {
            return false;
        }
    }

    private void openActions(String... actions) {
        for (String action : actions) {
            if (launch(new Intent(action))) return;
        }
        if (!launch(new Intent(Settings.ACTION_SETTINGS))) {
            Toast.makeText(this, "No accessible Android settings activity", Toast.LENGTH_LONG).show();
        } else {
            Toast.makeText(this, "Requested page unavailable; opened general Settings", Toast.LENGTH_LONG).show();
        }
    }

    private void openHotspot() {
        if (launch(new Intent("android.settings.TETHER_SETTINGS"))) return;
        Intent nativePage = new Intent().setComponent(new ComponentName("com.android.settings", "com.android.settings.Settings$TetherSettingsActivity"));
        if (launch(nativePage)) return;
        Toast.makeText(this, "Dedicated hotspot page unavailable; try Hotspot in Network settings", Toast.LENGTH_LONG).show();
        openActions(Settings.ACTION_WIRELESS_SETTINGS);
    }

    private void openEthernet() {
        if (launch(new Intent("android.settings.ETHERNET_SETTINGS"))) return;
        for (String owner : new String[]{"com.android.settings", "com.android.tv.settings"}) {
            String activity = owner.equals("com.android.settings") ? owner + ".Settings$EthernetSettingsActivity" : owner + ".connectivity.NetworkActivity";
            if (launch(new Intent().setComponent(new ComponentName(owner, activity)))) return;
        }
        Toast.makeText(this, "No accessible Ethernet page. This app cannot add a missing system component; status remains available below.", Toast.LENGTH_LONG).show();
        openActions(Settings.ACTION_WIRELESS_SETTINGS);
    }

    private String report() {
        StringBuilder out = new StringBuilder("Box Network Settings 0.1 — PUBLIC API snapshot\n");
        out.append("No root/driver/HAL logs; not a tethering or concurrent-radio certification.\n");
        out.append("Private: contains local addresses, routes and DNS. Review before sharing.\n\n");
        ConnectivityManager manager = (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
        if (manager == null) return out.append("Connectivity service unavailable\n").toString();
        try {
            Network active = manager.getActiveNetwork();
            Network[] networks = manager.getAllNetworks();
            out.append("Visible networks: ").append(networks.length).append("\n");
            for (Network network : networks) {
                NetworkCapabilities caps = manager.getNetworkCapabilities(network);
                LinkProperties links = manager.getLinkProperties(network);
                out.append("\nNetwork ").append(network).append(network.equals(active) ? " [DEFAULT]\n" : "\n");
                if (caps != null) {
                    out.append("Ethernet=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
                    out.append(" Wi-Fi=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI));
                    out.append(" VPN=").append(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
                    out.append(" Internet capability=").append(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET));
                    out.append(" Validated=").append(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)).append("\n");
                }
                if (links != null) {
                    out.append("Interface: ").append(links.getInterfaceName()).append("\n");
                    out.append("Addresses: ").append(links.getLinkAddresses()).append("\n");
                    out.append("DNS: ").append(links.getDnsServers()).append("\n");
                    out.append("Routes: ").append(links.getRoutes()).append("\n");
                }
            }
        } catch (SecurityException error) {
            out.append("Network status access denied by this ROM\n");
        }
        return out.toString();
    }

    private void refreshOnUi() { runOnUiThread(() -> { if (status != null) refresh(); }); }
    private void refresh() { status.setText(report()); }

    @Override protected void onStart() {
        super.onStart();
        ConnectivityManager manager = (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
        if (manager != null) {
            try {
                manager.registerNetworkCallback(new android.net.NetworkRequest.Builder().clearCapabilities().build(), callback);
                registered = true;
            } catch (SecurityException | IllegalArgumentException error) {
                registered = false;
            }
        }
        refresh();
    }

    @Override protected void onStop() {
        if (registered) {
            ConnectivityManager manager = (ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
            if (manager != null) {
                try { manager.unregisterNetworkCallback(callback); } catch (IllegalArgumentException ignored) { }
            }
            registered = false;
        }
        super.onStop();
    }

    private void exportReport() {
        pendingExport = report();
        Intent create = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        create.addCategory(Intent.CATEGORY_OPENABLE);
        create.setType("text/plain");
        create.putExtra(Intent.EXTRA_TITLE, "box-network-" + System.currentTimeMillis() + ".txt");
        try { startActivityForResult(create, EXPORT); }
        catch (ActivityNotFoundException error) {
            pendingExport = null;
            Toast.makeText(this, "No document picker installed. Photograph the status panel instead.", Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != EXPORT) return;
        try {
            if (result == RESULT_OK && data != null && data.getData() != null && pendingExport != null) {
                try (OutputStream output = getContentResolver().openOutputStream(data.getData(), "wt")) {
                    if (output == null) throw new java.io.IOException("No output stream");
                    output.write(pendingExport.getBytes(StandardCharsets.UTF_8));
                }
                Toast.makeText(this, "Private status report saved", Toast.LENGTH_LONG).show();
            }
        } catch (java.io.IOException | SecurityException error) {
            Toast.makeText(this, "Could not save report", Toast.LENGTH_LONG).show();
        } finally { pendingExport = null; }
    }
}
