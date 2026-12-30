package com.blooddesk.app;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Lightweight SharedPreferences store for Saved BloodDesk Devices (quick 1-tap connect, rename, delete).
 */
public final class DeviceStore {
    private static final String PREF = "blooddesk_devices_v2";
    private static final String KEY_LIST = "saved_entries";

    public static final class SavedDevice {
        public String id;
        public String name;
        public String host;
        public int port;
        public String pin;
        public long lastUsedMs;
        public boolean tls;

        public SavedDevice(String id, String name, String host, int port, String pin, long lastUsedMs) {
            this(id, name, host, port, pin, lastUsedMs, port == 443);
        }

        public SavedDevice(String id, String name, String host, int port, String pin, long lastUsedMs, boolean tls) {
            this.id = id;
            this.name = name;
            this.host = host;
            this.port = port;
            this.pin = pin;
            this.lastUsedMs = lastUsedMs;
            this.tls = tls;
        }
    }

    private final SharedPreferences prefs;

    public DeviceStore(Context ctx) {
        this.prefs = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    public List<SavedDevice> list() {
        List<SavedDevice> out = new ArrayList<>();
        String raw = prefs.getString(KEY_LIST, "");
        if (raw == null || raw.isEmpty()) return out;
        for (String line : raw.split("\n")) {
            String[] p = line.split("\t", -1);
            if (p.length >= 6) {
                try {
                    int port = Integer.parseInt(p[3]);
                    boolean tls = p.length >= 7 ? "1".equals(p[6]) : (port == 443);
                    out.add(new SavedDevice(p[0], p[1], p[2], port, p[4], Long.parseLong(p[5]), tls));
                } catch (NumberFormatException ignored) {}
            }
        }
        Collections.sort(out, (a, b) -> Long.compare(b.lastUsedMs, a.lastUsedMs));
        return out;
    }

    public void upsert(SavedDevice dev) {
        List<SavedDevice> all = list();
        boolean replaced = false;
        for (int i = 0; i < all.size(); i++) {
            SavedDevice cur = all.get(i);
            if (cur.host.equals(dev.host) && cur.port == dev.port) {
                if (dev.name == null || dev.name.isEmpty()) dev.name = cur.name;
                if (dev.id == null || dev.id.isEmpty()) dev.id = cur.id;
                all.set(i, dev);
                replaced = true;
                break;
            }
        }
        if (!replaced) all.add(dev);
        saveAll(all);
    }

    public void rename(String host, int port, String newName) {
        List<SavedDevice> all = list();
        for (SavedDevice d : all) {
            if (d.host.equals(host) && d.port == port) {
                d.name = sanitize(newName);
                break;
            }
        }
        saveAll(all);
    }

    public void remove(String host, int port) {
        List<SavedDevice> all = list();
        for (int i = all.size() - 1; i >= 0; i--) {
            if (all.get(i).host.equals(host) && all.get(i).port == port) {
                all.remove(i);
            }
        }
        saveAll(all);
    }

    private void saveAll(List<SavedDevice> all) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < all.size(); i++) {
            SavedDevice d = all.get(i);
            if (i > 0) sb.append('\n');
            sb.append(sanitize(d.id)).append('\t')
              .append(sanitize(d.name)).append('\t')
              .append(sanitize(d.host)).append('\t')
              .append(d.port).append('\t')
              .append(sanitize(d.pin)).append('\t')
              .append(d.lastUsedMs).append('\t')
              .append(d.tls ? "1" : "0");
        }
        prefs.edit().putString(KEY_LIST, sb.toString()).apply();
    }

    private static String sanitize(String s) {
        if (s == null) return "";
        return s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').trim();
    }
}
