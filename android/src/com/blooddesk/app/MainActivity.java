package com.blooddesk.app;

import android.Manifest;
import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.view.animation.DecelerateInterpolator;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.InputStream;
import java.util.List;
import java.util.Locale;

/**
 * BloodDesk v1.0.0 — 120 FPS Hardware H.264 Zero-Copy Mobile Remote Client (~165 KB, 0 dependencies):
 * - 100% edge-to-edge fullscreen in BOTH landscape & portrait (no cropped bottom bar!)
 * - CS:GO-style 6-wedge Radial Command Wheel launched from draggable translucent Blood Orb
 * - Multi-touch holdable WoW / Gaming WASD + Space + L/R camera overlay + hardware scancode typing
 * - Full 8-language localization (ES, EN, FR, DE, PT, IT, JA, ZH) + persistent unattended password auth
 */
public final class MainActivity extends Activity implements BdkClient.Listener,
        RemoteSurfaceView.InputSink, RadialMenuView.Listener, GamePadOverlayView.Listener {

    private static final int COL_BG = Color.rgb(9, 9, 12);
    private static final int COL_SURFACE = Color.rgb(18, 20, 26);
    private static final int COL_SURFACE_2 = Color.rgb(26, 29, 38);
    private static final int COL_SHEET = Color.rgb(21, 23, 32);
    private static final int COL_BAR = Color.argb(244, 15, 17, 24);
    private static final int COL_KEYBAR = Color.argb(226, 12, 13, 19);
    private static final int COL_HAIRLINE = Color.argb(28, 255, 255, 255);
    private static final int COL_HAIRLINE_HI = Color.argb(56, 255, 255, 255);
    private static final int COL_TEXT = Color.rgb(245, 246, 248);
    private static final int COL_SECONDARY = Color.rgb(176, 183, 198);
    private static final int COL_MUTED = Color.rgb(122, 129, 146);
    private static final int COL_CRIMSON = Color.rgb(217, 20, 58);
    private static final int COL_CRIMSON_TINT = Color.argb(46, 217, 20, 58);
    private static final int COL_RIPPLE = Color.argb(66, 255, 255, 255);
    private static final int COL_EMERALD = Color.rgb(16, 185, 129);
    private static final int COL_EMERALD_TINT = Color.argb(38, 16, 185, 129);
    private static final int COL_AMBER = Color.rgb(245, 158, 11);

    private static final int REQ_QR_SCAN = 1001;
    private static final int REQ_CAM_PERM = 1002;
    private static final int REQ_FILE_PICK = 1003;
    private static final int MAX_RECONNECT = 4;

    private static final int VK_CTRL = 0x11;
    private static final int VK_ALT = 0x12;
    private static final int VK_SHIFT = 0x10;
    private static final int VK_LWIN = 0x5B;
    private static final int VK_TAB = 0x09;
    private static final int VK_ESC = 0x1B;
    private static final int VK_DEL = 0x2E;
    private static final int VK_HOME = 0x24;
    private static final int VK_END = 0x23;
    private static final int VK_PGUP = 0x21;
    private static final int VK_PGDN = 0x22;

    private static final String INIT_TEXT = buildInitText();

    private static String buildInitText() {
        StringBuilder sb = new StringBuilder(1024);
        for (int i = 0; i < 1024; i++) sb.append('1');
        return sb.toString();
    }

    /** ScrollView capped at a fraction of screen height so bottom sheets never overflow on 9:16 or landscape. */
    private static final class MaxHeightScrollView extends ScrollView {
        private final int maxHeightPx;

        MaxHeightScrollView(Context ctx, int maxHeightPx) {
            super(ctx);
            this.maxHeightPx = maxHeightPx;
            setOverScrollMode(OVER_SCROLL_IF_CONTENT_SCROLLS);
        }

        @Override
        protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            int capped = MeasureSpec.makeMeasureSpec(maxHeightPx, MeasureSpec.AT_MOST);
            super.onMeasure(widthMeasureSpec, capped);
        }
    }

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private UiPrefs prefs;
    private DeviceStore deviceStore;
    private BdkClient client;

    private View rootContainer;
    private View homeScreen;
    private View sessionScreen;
    private LinearLayout savedListContainer;
    private TextView savedCountLabel;
    private LinearLayout clipBanner;
    private TextView clipBannerSub;
    private String detectedClipCode = "";
    private EditText codeInput;
    private TextView homeStatus;
    private View manualBox;
    private EditText manualHostInput;
    private EditText manualPinInput;
    private LinearLayout updateBanner;
    private TextView updateTitleTv;
    private TextView updateActionTv;
    private String availUpdateTag = "";
    private String availReleaseUrl = "";
    private String availApkUrl = "";
    private boolean updatingApk = false;

    // Safe system bar insets cached for 9:16 portrait notch + gesture pill clearance
    private int insetTopPx = 0;
    private int insetBottomPx = 0;

    // Immersive Remote Session views (100% fullscreen, CS:GO Radial Wheel + WoW GamePad)
    private RemoteSurfaceView surfaceView;
    private GamePadOverlayView gamePadOverlay;
    private RadialMenuView radialMenu;
    private ImageButton bloodOrb;
    private TextView monitorBtn;
    private LinearLayout telemetryPill;
    private View telemetryDot;
    private TextView telemetryText;
    private final Runnable dimOrbTask = () -> {
        if (bloodOrb != null && (radialMenu == null || !radialMenu.isOpen())) {
            bloodOrb.animate().alpha(0.46f).setDuration(260L).start();
        }
    };
    private boolean orbFlickActive = false;

    // 1024-char hidden EditText + single-row adapted keyboard bar
    private EditText hiddenImeInput;
    private String lastImeValue = INIT_TEXT;
    private boolean suppressingIme = false;
    private boolean softKeyboardOpen = false;
    private boolean imeVisible = false;
    private LinearLayout keyHelpBar;
    private View keyPrimaryScroll;
    private View keyFnScroll;
    private boolean keyBarPinned = false;
    private boolean showFnRow = false;

    // Sticky modifiers
    private boolean modCtrl, modAlt, modShift, modWin;
    private Button modCtrlBtn, modAltBtn, modShiftBtn, modWinBtn;

    private boolean controlEnabled = true;
    private boolean audioEnabled = false;
    private int remoteMonitorCount = 1;
    private int remoteActiveMonitor = 0;
    private boolean monitorSwitchPending = false;
    private final Runnable unlockMonitorBtnTask = () -> {
        monitorSwitchPending = false;
        if (monitorBtn != null) monitorBtn.setEnabled(true);
    };
    private AudioTrack audioTrack;
    private int qualityPreset = BdkClient.QUALITY_4G;
    private DeviceStore.SavedDevice activeDevice;
    private DeviceStore.SavedDevice pendingDevice;
    private int reconnectAttempt = 0;
    private Runnable pendingReconnectTask;
    private long lastBackPressMs = 0L;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        configureSystemBars();

        prefs = new UiPrefs(this);
        deviceStore = new DeviceStore(this);
        client = new BdkClient(this);
        rootContainer = buildRoot();
        setContentView(rootContainer);

        rootContainer.setOnApplyWindowInsetsListener((v, insets) -> {
            int top = insets.getSystemWindowInsetTop();
            int bot = insets.getSystemWindowInsetBottom();
            int left = insets.getSystemWindowInsetLeft();
            int right = insets.getSystemWindowInsetRight();
            if (top > 0) insetTopPx = top;
            if (bot > 0 && bot < dp(100)) insetBottomPx = bot;

            boolean inSession = sessionScreen != null && sessionScreen.getVisibility() == View.VISIBLE;
            if (inSession) {
                boolean kbNow = bot > dp(120);
                v.setPadding(0, 0, 0, kbNow ? bot : 0);
                if (kbNow && !imeVisible && softKeyboardOpen) {
                    imeVisible = true;
                    uiHandler.postDelayed(() -> {
                        if (softKeyboardOpen && surfaceView != null) surfaceView.centerCursorForKeyboard();
                    }, 90L);
                } else if (!kbNow && imeVisible && softKeyboardOpen) {
                    imeVisible = false;
                    uiHandler.post(this::closeSoftKeyboard);
                } else {
                    imeVisible = kbNow;
                }
                applySessionSafeInsets();
            } else {
                imeVisible = false;
                v.setPadding(left, top, right, bot);
            }
            return insets.consumeSystemWindowInsets();
        });

        refreshSavedDevices();
        handleIncomingIntent(getIntent());
        startUpdateCheck();
    }

    private void startUpdateCheck() {
        String curVer = "3.1.0";
        try {
            String vn = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            if (vn != null && !vn.isEmpty()) curVer = vn;
        } catch (Exception ignored) {}
        AppUpdater.checkLatestAsync(curVer, (latestTag, releaseUrl, apkUrl) -> uiHandler.post(() -> {
            availUpdateTag = latestTag;
            availReleaseUrl = releaseUrl;
            availApkUrl = apkUrl;
            if (updateBanner != null && updateTitleTv != null && updateActionTv != null) {
                updateTitleTv.setText(I18n.t("Nueva versión", "Update available") + " " + latestTag);
                updateActionTv.setText(I18n.t("Actualizar", "Update now"));
                updateBanner.setVisibility(View.VISIBLE);
            }
        }));
    }

    private void triggerApkSelfUpdate() {
        if (updatingApk || availApkUrl.isEmpty()) return;
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            Toast.makeText(this,
                    I18n.t("Permite instalar apps una vez y pulsa Actualizar de nuevo.",
                            "Allow app installs once, then tap Update again."),
                    Toast.LENGTH_LONG).show();
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName())));
            } catch (Exception e) {
                openReleaseFallback();
            }
            return;
        }
        updatingApk = true;
        if (updateActionTv != null) updateActionTv.setText(I18n.t("Descargando ", "Downloading ") + "0%");
        File dst = new File(getCacheDir(), UpdateApkProvider.APK_NAME);
        AppUpdater.downloadApkAsync(availApkUrl, dst, new AppUpdater.DownloadCallback() {
            @Override public void onProgress(int pct) {
                uiHandler.post(() -> {
                    if (updateActionTv != null) {
                        updateActionTv.setText(I18n.t("Descargando ", "Downloading ") + pct + "%");
                    }
                });
            }
            @Override public void onReady(File apkFile) {
                uiHandler.post(() -> {
                    updatingApk = false;
                    if (updateActionTv != null) updateActionTv.setText(I18n.t("Actualizar", "Update now"));
                    try {
                        Intent intent = new Intent(Intent.ACTION_VIEW);
                        intent.setDataAndType(UpdateApkProvider.contentUri(), "application/vnd.android.package-archive");
                        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(intent);
                    } catch (Exception e) {
                        openReleaseFallback();
                    }
                });
            }
            @Override public void onError(String reason) {
                uiHandler.post(() -> {
                    updatingApk = false;
                    if (updateActionTv != null) updateActionTv.setText(I18n.t("Actualizar", "Update now"));
                    openReleaseFallback();
                });
            }
        });
    }

    private void openReleaseFallback() {
        if (availReleaseUrl == null || availReleaseUrl.isEmpty()) return;
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(availReleaseUrl)));
        } catch (Exception ignored) {}
    }

    private void applySessionSafeInsets() {
        if (telemetryPill != null) {
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) telemetryPill.getLayoutParams();
            int safeTop = Math.max(dp(10), insetTopPx + dp(4));
            if (lp.topMargin != safeTop) {
                lp.topMargin = safeTop;
                telemetryPill.setLayoutParams(lp);
            }
        }
        int orbTop = Math.max(dp(58), insetTopPx + dp(48));
        if (bloodOrb != null) {
            FrameLayout.LayoutParams olp = (FrameLayout.LayoutParams) bloodOrb.getLayoutParams();
            if (olp.topMargin != orbTop) {
                olp.topMargin = orbTop;
                bloodOrb.setLayoutParams(olp);
            }
        }
        if (monitorBtn != null) {
            FrameLayout.LayoutParams mlp = (FrameLayout.LayoutParams) monitorBtn.getLayoutParams();
            int monTop = orbTop + dp(5);
            if (mlp.topMargin != monTop) {
                mlp.topMargin = monTop;
                monitorBtn.setLayoutParams(mlp);
            }
        }
    }

    @SuppressWarnings("deprecation")
    private void configureSystemBars() {
        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        w.setStatusBarColor(COL_BG);
        w.setNavigationBarColor(COL_BG);
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams lp = w.getAttributes();
            lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            w.setAttributes(lp);
        }
    }

    @SuppressWarnings("deprecation")
    private void setImmersiveMode(boolean immersive) {
        View decor = getWindow().getDecorView();
        if (immersive) {
            decor.setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                            | View.SYSTEM_UI_FLAG_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                            | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                            | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                            | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        } else {
            decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_VISIBLE);
        }
        rootContainer.requestApplyInsets();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (sessionScreen.getVisibility() == View.VISIBLE) {
            if (!softKeyboardOpen) setImmersiveMode(true);
        } else {
            uiHandler.postDelayed(this::checkClipboardForCode, 180L);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleIncomingIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        Uri data = intent.getData();
        if (data != null && "blooddesk".equalsIgnoreCase(data.getScheme())) {
            connectWithCodeOrUri(data.toString());
        }
    }

    @Override
    protected void onDestroy() {
        cancelReconnect();
        if (surfaceView != null) surfaceView.resetDecoder();
        if (client != null) client.disconnect();
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (sessionScreen.getVisibility() == View.VISIBLE) {
            if (radialMenu != null && radialMenu.isOpen()) {
                radialMenu.close();
                return;
            }
            if (softKeyboardOpen) {
                closeSoftKeyboard();
                return;
            }
            long now = System.currentTimeMillis();
            if (now - lastBackPressMs < 2000L) {
                cancelReconnect();
                disconnectToHome(I18n.t("Sesión finalizada", "Session closed"));
            } else {
                lastBackPressMs = now;
                Toast.makeText(this,
                        I18n.t("Pulsa atrás otra vez para desconectar", "Press back again to disconnect"),
                        Toast.LENGTH_SHORT).show();
            }
            return;
        }
        super.onBackPressed();
    }

    private View buildRoot() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(COL_BG);

        homeScreen = buildHomeScreen();
        sessionScreen = buildSessionScreen();
        sessionScreen.setVisibility(View.GONE);

        root.addView(homeScreen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        root.addView(sessionScreen, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));
        return root;
    }

    // ==================== UNSLOPPED 9:16 PORTRAIT HOME SCREEN ====================

    private View buildHomeScreen() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setBackgroundColor(COL_BG);

        // Quiet single-line darkroom header (no tech-spec subtitle)
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(20), dp(14), dp(12), dp(14));

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_launcher);
        logo.setContentDescription("BloodDesk");
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(dp(32), dp(32));
        llp.setMarginEnd(dp(12));
        bar.addView(logo, llp);

        TextView appTitle = new TextView(this);
        appTitle.setText("BloodDesk");
        appTitle.setTextColor(COL_TEXT);
        appTitle.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        appTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19);
        bar.addView(appTitle, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button langPill = new Button(this);
        langPill.setText(I18n.currentLabel() + " ▾");
        langPill.setAllCaps(false);
        langPill.setTextColor(COL_SECONDARY);
        langPill.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        langPill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        langPill.setMinWidth(0); langPill.setMinimumWidth(0);
        langPill.setMinHeight(0); langPill.setMinimumHeight(0);
        langPill.setPadding(dp(10), dp(6), dp(10), dp(6));
        langPill.setBackground(rippleBox(COL_SURFACE, COL_HAIRLINE_HI, dp(10)));
        langPill.setOnClickListener(v -> {
            haptic(v);
            prefs.langCode = I18n.cycleNextCode();
            prefs.save();
            recreate();
        });
        LinearLayout.LayoutParams lplp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(36));
        lplp.setMarginEnd(dp(4));
        bar.addView(langPill, lplp);

        bar.addView(makeVectorIconBtn(R.drawable.ic_settings, Color.TRANSPARENT,
                I18n.t("Ajustes", "Settings"),
                v -> showInputModeSheet()));
        page.addView(bar);

        View topRule = new View(this);
        topRule.setBackgroundColor(COL_HAIRLINE);
        page.addView(topRule, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1));

        ScrollView scroll = new ScrollView(this);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(20), dp(24), dp(20), dp(32));

        // RustDesk-style 1-click crimson update bar (hidden until newer GitHub release is detected)
        updateBanner = new LinearLayout(this);
        updateBanner.setOrientation(LinearLayout.HORIZONTAL);
        updateBanner.setGravity(Gravity.CENTER_VERTICAL);
        updateBanner.setPadding(dp(14), dp(10), dp(12), dp(10));
        updateBanner.setBackground(rippleBox(COL_CRIMSON_TINT, COL_CRIMSON, dp(12)));
        updateBanner.setVisibility(View.GONE);
        updateBanner.setOnClickListener(v -> { haptic(v); triggerApkSelfUpdate(); });

        updateTitleTv = new TextView(this);
        updateTitleTv.setTextColor(COL_TEXT);
        updateTitleTv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        updateTitleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        updateBanner.addView(updateTitleTv, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        updateActionTv = new TextView(this);
        updateActionTv.setTextColor(Color.WHITE);
        updateActionTv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        updateActionTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        updateActionTv.setPadding(dp(12), dp(6), dp(12), dp(6));
        updateActionTv.setBackground(box(COL_CRIMSON, COL_CRIMSON, dp(8)));
        updateBanner.addView(updateActionTv);

        LinearLayout.LayoutParams ublp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        ublp.bottomMargin = dp(16);
        body.addView(updateBanner, ublp);

        // Direct RustDesk-style Connect Hero (flat, calm, zero outer card clutter)
        TextView heroLbl = new TextView(this);
        heroLbl.setText(I18n.t("Conectar a un ordenador", "Connect to a computer"));
        heroLbl.setTextColor(COL_SECONDARY);
        heroLbl.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        heroLbl.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        heroLbl.setPadding(dp(2), 0, 0, dp(10));
        body.addView(heroLbl);

        // Input + primary crimson connect button side-by-side
        LinearLayout inputRow = new LinearLayout(this);
        inputRow.setOrientation(LinearLayout.HORIZONTAL);
        inputRow.setGravity(Gravity.CENTER_VERTICAL);

        codeInput = makeInput(I18n.t("Código del PC", "PC access code"),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        codeInput.setTypeface(Typeface.MONOSPACE);
        codeInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        codeInput.setBackground(box(COL_SURFACE, COL_HAIRLINE_HI, dp(12)));
        LinearLayout.LayoutParams cilp = new LinearLayout.LayoutParams(0, dp(52), 1f);
        cilp.setMarginEnd(dp(10));
        inputRow.addView(codeInput, cilp);

        Button goBtn = new Button(this);
        goBtn.setText(I18n.t("Entrar", "Go"));
        goBtn.setAllCaps(false);
        goBtn.setTextColor(Color.WHITE);
        goBtn.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        goBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        goBtn.setPadding(dp(20), 0, dp(20), 0);
        goBtn.setBackground(rippleBox(COL_CRIMSON, COL_CRIMSON, dp(12)));
        goBtn.setOnClickListener(v -> {
            haptic(v);
            connectWithCodeOrUri(codeInput.getText().toString());
        });
        inputRow.addView(goBtn, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(52)));
        body.addView(inputRow);

        // Clean 2-button action row: Built-in QR Scanner + Paste
        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams arlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(48));
        arlp.topMargin = dp(12);

        LinearLayout scanBtn = new LinearLayout(this);
        scanBtn.setOrientation(LinearLayout.HORIZONTAL);
        scanBtn.setGravity(Gravity.CENTER);
        scanBtn.setBackground(rippleBox(COL_SURFACE, COL_HAIRLINE_HI, dp(12)));
        scanBtn.setOnClickListener(v -> { haptic(v); launchQrScanner(); });

        ImageView qrIv = new ImageView(this);
        qrIv.setImageResource(R.drawable.ic_qr);
        LinearLayout.LayoutParams qilp = new LinearLayout.LayoutParams(dp(18), dp(18));
        qilp.setMarginEnd(dp(8));
        scanBtn.addView(qrIv, qilp);

        TextView qrTv = new TextView(this);
        qrTv.setText(I18n.t("Escanear QR", "Scan QR"));
        qrTv.setTextColor(COL_TEXT);
        qrTv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        qrTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        scanBtn.addView(qrTv);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(0, dp(48), 1f);
        slp.setMarginEnd(dp(10));
        actionRow.addView(scanBtn, slp);

        LinearLayout pasteBtn = new LinearLayout(this);
        pasteBtn.setOrientation(LinearLayout.HORIZONTAL);
        pasteBtn.setGravity(Gravity.CENTER);
        pasteBtn.setBackground(rippleBox(COL_SURFACE, COL_HAIRLINE_HI, dp(12)));
        pasteBtn.setOnClickListener(v -> {
            haptic(v);
            if (!tryPastePairingCode()) {
                showHomeError(I18n.t("No hay ningún código copiado.", "No code in clipboard."));
            }
        });

        ImageView clipIv = new ImageView(this);
        clipIv.setImageResource(R.drawable.ic_clipboard);
        LinearLayout.LayoutParams clipLp = new LinearLayout.LayoutParams(dp(18), dp(18));
        clipLp.setMarginEnd(dp(8));
        pasteBtn.addView(clipIv, clipLp);

        TextView pasteTv = new TextView(this);
        pasteTv.setText(I18n.t("Pegar código", "Paste code"));
        pasteTv.setTextColor(COL_TEXT);
        pasteTv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        pasteTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        pasteBtn.addView(pasteTv);
        actionRow.addView(pasteBtn, new LinearLayout.LayoutParams(0, dp(48), 1f));
        body.addView(actionRow, arlp);

        // Quiet inline clipboard suggestion pill (replaces loud green banner)
        clipBanner = new LinearLayout(this);
        clipBanner.setOrientation(LinearLayout.HORIZONTAL);
        clipBanner.setGravity(Gravity.CENTER_VERTICAL);
        clipBanner.setPadding(dp(14), dp(10), dp(14), dp(10));
        clipBanner.setBackground(rippleBox(COL_SURFACE, COL_HAIRLINE_HI, dp(10)));
        clipBanner.setVisibility(View.GONE);
        clipBanner.setOnClickListener(v -> {
            haptic(v);
            if (!detectedClipCode.isEmpty()) connectWithCodeOrUri(detectedClipCode);
        });

        View cbDot = new View(this);
        cbDot.setBackground(box(COL_EMERALD, COL_EMERALD, dp(4)));
        LinearLayout.LayoutParams cdlp = new LinearLayout.LayoutParams(dp(7), dp(7));
        cdlp.setMarginEnd(dp(10));
        clipBanner.addView(cbDot, cdlp);

        clipBannerSub = new TextView(this);
        clipBannerSub.setTextColor(COL_TEXT);
        clipBannerSub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        clipBannerSub.setSingleLine(true);
        clipBanner.addView(clipBannerSub, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView cbGo = new TextView(this);
        cbGo.setText(I18n.t("Usar", "Use"));
        cbGo.setTextColor(COL_CRIMSON);
        cbGo.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        cbGo.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        clipBanner.addView(cbGo);

        LinearLayout.LayoutParams cblp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cblp.topMargin = dp(12);
        body.addView(clipBanner, cblp);

        homeStatus = new TextView(this);
        homeStatus.setTextColor(Color.rgb(255, 128, 150));
        homeStatus.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        homeStatus.setPadding(dp(2), dp(10), 0, 0);
        homeStatus.setVisibility(View.GONE);
        body.addView(homeStatus);

        TextView manualToggle = new TextView(this);
        manualToggle.setText(I18n.t("Conexión manual (IP / URL)", "Manual host (IP / URL)"));
        manualToggle.setTextColor(COL_MUTED);
        manualToggle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        manualToggle.setPadding(dp(2), dp(14), 0, dp(4));
        manualToggle.setOnClickListener(v ->
                manualBox.setVisibility(manualBox.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE));
        body.addView(manualToggle);

        manualBox = buildManualFallbackBox();
        manualBox.setVisibility(View.GONE);
        body.addView(manualBox);

        View midRule = new View(this);
        midRule.setBackgroundColor(COL_HAIRLINE);
        LinearLayout.LayoutParams mrlp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1);
        mrlp.topMargin = dp(20);
        body.addView(midRule, mrlp);

        // Flat Saved Computers Section
        LinearLayout savedHeader = new LinearLayout(this);
        savedHeader.setOrientation(LinearLayout.HORIZONTAL);
        savedHeader.setGravity(Gravity.CENTER_VERTICAL);
        savedHeader.setPadding(dp(2), dp(20), dp(2), dp(10));

        TextView savedTitle = new TextView(this);
        savedTitle.setText(I18n.t("Ordenadores", "Computers"));
        savedTitle.setTextColor(COL_SECONDARY);
        savedTitle.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        savedTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        savedHeader.addView(savedTitle, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        savedCountLabel = new TextView(this);
        savedCountLabel.setText("0");
        savedCountLabel.setTextColor(COL_MUTED);
        savedCountLabel.setTypeface(Typeface.MONOSPACE);
        savedCountLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        savedHeader.addView(savedCountLabel);
        body.addView(savedHeader);

        savedListContainer = new LinearLayout(this);
        savedListContainer.setOrientation(LinearLayout.VERTICAL);
        body.addView(savedListContainer);

        scroll.addView(body);
        page.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));
        return page;
    }

    private View buildManualFallbackBox() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(12), 0, 0);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);

        manualHostInput = makeInput("https://... o IP:21118",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(0, dp(50), 1.35f);
        hlp.setMarginEnd(dp(8));
        row.addView(manualHostInput, hlp);

        manualPinInput = makeInput(I18n.t("PIN o contraseña", "PIN / Password"),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        row.addView(manualPinInput, new LinearLayout.LayoutParams(0, dp(50), 0.75f));
        box.addView(row);

        Button mBtn = new Button(this);
        mBtn.setText(I18n.t("Conectar manualmente", "Connect manually"));
        mBtn.setAllCaps(false);
        mBtn.setTextColor(COL_TEXT);
        mBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        mBtn.setBackground(rippleBox(COL_BG, COL_HAIRLINE_HI, dp(12)));
        LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(48));
        mlp.topMargin = dp(10);
        mBtn.setOnClickListener(v -> triggerManualConnect());
        box.addView(mBtn, mlp);
        return box;
    }

    // ==================== IMMERSIVE 100% FULLSCREEN REMOTE SESSION ====================

    private View buildSessionScreen() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.rgb(6, 6, 8));

        // 1. Hardware GPU TextureView + Zero-Cursor Full-Edge Viewport (zero bottom crop in landscape!)
        surfaceView = new RemoteSurfaceView(this, this);
        surfaceView.applyPrefs(prefs);
        root.addView(surfaceView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        // 2. Invisible 1x1 px 1024-char IME input
        hiddenImeInput = new EditText(this);
        hiddenImeInput.setAlpha(0f);
        hiddenImeInput.setBackground(null);
        hiddenImeInput.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        hiddenImeInput.setImeOptions(EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        hiddenImeInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override
            public void afterTextChanged(Editable s) {
                if (suppressingIme) return;
                handleSoftKeyboardDiff(s.toString());
            }
        });
        hiddenImeInput.setOnKeyListener((v, keyCode, event) -> {
            if (event.getAction() == KeyEvent.ACTION_DOWN) {
                if (keyCode == KeyEvent.KEYCODE_ENTER) { sendKeyWithMods(0x0D); return true; }
                if (keyCode == KeyEvent.KEYCODE_DEL) { sendKeyWithMods(0x08); return true; }
            }
            return false;
        });
        root.addView(hiddenImeInput, new FrameLayout.LayoutParams(1, 1));

        // 3. Translucent Multi-Touch Gaming Overlay (WoW WASD + Space + L/R Camera + 1-4)
        gamePadOverlay = new GamePadOverlayView(this, this);
        gamePadOverlay.setHapticsEnabled(prefs.haptics);
        gamePadOverlay.setVisibility(prefs.gamePadEnabled ? View.VISIBLE : View.GONE);
        root.addView(gamePadOverlay, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        // 4. Notch-Safe Top-Right Translucent Telemetry Pill
        telemetryPill = new LinearLayout(this);
        telemetryPill.setOrientation(LinearLayout.HORIZONTAL);
        telemetryPill.setGravity(Gravity.CENTER_VERTICAL);
        telemetryPill.setPadding(dp(10), dp(5), dp(10), dp(5));
        telemetryPill.setBackground(box(Color.argb(165, 11, 12, 18), COL_HAIRLINE_HI, dp(14)));
        telemetryPill.setOnClickListener(v -> { haptic(v); showDisplaySheet(); });

        telemetryDot = new View(this);
        telemetryDot.setBackground(box(COL_EMERALD, COL_EMERALD, dp(4)));
        LinearLayout.LayoutParams tdlp = new LinearLayout.LayoutParams(dp(7), dp(7));
        tdlp.setMarginEnd(dp(6));
        telemetryPill.addView(telemetryDot, tdlp);

        telemetryText = new TextView(this);
        telemetryText.setText("H.264 · 120");
        telemetryText.setTextColor(Color.argb(235, 245, 246, 248));
        telemetryText.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        telemetryText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        telemetryPill.addView(telemetryText);

        FrameLayout.LayoutParams tplp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.END);
        tplp.setMargins(0, dp(10), dp(12), 0);
        telemetryPill.setVisibility(prefs.showTelemetry ? View.VISIBLE : View.GONE);
        root.addView(telemetryPill, tplp);

        // 5. Sleek single-row 46dp keyboard bar (ONLY appears above Gboard when typing!)
        keyHelpBar = buildKeyHelpBar();
        keyHelpBar.setVisibility(View.GONE);
        root.addView(keyHelpBar, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));

        // 6. Draggable Translucent Blood Orb -> Opens CS:GO 6-Wedge Radial Wheel (zero screen crop!)
        bloodOrb = new ImageButton(this);
        bloodOrb.setImageResource(R.drawable.ic_launcher);
        bloodOrb.setContentDescription("BloodDesk Menu");
        bloodOrb.setScaleType(ImageView.ScaleType.FIT_CENTER);
        bloodOrb.setPadding(dp(7), dp(7), dp(7), dp(7));
        bloodOrb.setBackground(box(Color.argb(215, 14, 15, 22), COL_CRIMSON, dp(23)));
        bloodOrb.setElevation(dp(6));
        installOrbTouchHandler(bloodOrb);

        FrameLayout.LayoutParams orbLp = new FrameLayout.LayoutParams(dp(46), dp(46), Gravity.TOP | Gravity.END);
        orbLp.setMargins(0, dp(58), dp(12), 0);
        root.addView(bloodOrb, orbLp);

        // 6b. One-tap monitor cycle (hidden until the host reports 2+ displays)
        monitorBtn = new TextView(this);
        monitorBtn.setText("Mon 1/1");
        monitorBtn.setTextColor(COL_TEXT);
        monitorBtn.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        monitorBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        monitorBtn.setGravity(Gravity.CENTER_VERTICAL);
        monitorBtn.setPadding(dp(10), dp(8), dp(12), dp(8));
        monitorBtn.setCompoundDrawablePadding(dp(6));
        Drawable monIcon = getDrawable(R.drawable.ic_display);
        if (monIcon != null) {
            monIcon = monIcon.mutate();
            monIcon.setTint(COL_TEXT);
            monitorBtn.setCompoundDrawablesWithIntrinsicBounds(monIcon, null, null, null);
        }
        monitorBtn.setBackground(rippleBox(Color.argb(215, 14, 15, 22), COL_CRIMSON, dp(18)));
        monitorBtn.setElevation(dp(6));
        monitorBtn.setVisibility(View.GONE);
        monitorBtn.setContentDescription(I18n.t("Cambiar monitor", "Switch monitor"));
        monitorBtn.setOnClickListener(v -> {
            haptic(v);
            requestNextMonitor();
        });
        FrameLayout.LayoutParams monLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, dp(36), Gravity.TOP | Gravity.END);
        monLp.setMargins(0, dp(63), dp(66), 0);
        root.addView(monitorBtn, monLp);

        // 7. CS:GO-Style 6-Wedge Radial Command Wheel (full-screen overlay when active)
        radialMenu = new RadialMenuView(this, this);
        radialMenu.setHapticsEnabled(prefs.haptics);
        root.addView(radialMenu, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        return root;
    }

    private void wakeBloodOrb() {
        if (bloodOrb == null) return;
        uiHandler.removeCallbacks(dimOrbTask);
        bloodOrb.animate().alpha(0.95f).setDuration(120L).start();
        uiHandler.postDelayed(dimOrbTask, 2600L);
    }

    private void installOrbTouchHandler(final View orb) {
        final float[] st = new float[6]; // downRawX, downRawY, startTX, startTY, movedFlag, downTime
        final Runnable holdOpenWheel = () -> {
            if (st[4] == 0f) {
                orbFlickActive = true;
                haptic(orb);
                openMainRadialWheel();
            }
        };
        orb.setOnTouchListener((v, ev) -> {
            int act = ev.getActionMasked();
            float rx = ev.getRawX(), ry = ev.getRawY();
            if (act == android.view.MotionEvent.ACTION_DOWN) {
                wakeBloodOrb();
                st[0] = rx; st[1] = ry;
                st[2] = v.getTranslationX(); st[3] = v.getTranslationY();
                st[4] = 0f;
                orbFlickActive = false;
                uiHandler.removeCallbacks(holdOpenWheel);
                uiHandler.postDelayed(holdOpenWheel, 210L);
                return true;
            }
            if (act == android.view.MotionEvent.ACTION_MOVE) {
                if (orbFlickActive && radialMenu.isOpen()) {
                    int[] loc = new int[2];
                    radialMenu.getLocationOnScreen(loc);
                    radialMenu.trackScreenPoint(rx - loc[0], ry - loc[1]);
                    return true;
                }
                float dx = rx - st[0], dy = ry - st[1];
                if (st[4] == 0f && Math.hypot(dx, dy) > dp(10)) {
                    st[4] = 1f;
                    uiHandler.removeCallbacks(holdOpenWheel);
                }
                if (st[4] == 1f) {
                    v.setTranslationX(st[2] + dx);
                    v.setTranslationY(st[3] + dy);
                }
                return true;
            }
            if (act == android.view.MotionEvent.ACTION_UP || act == android.view.MotionEvent.ACTION_CANCEL) {
                uiHandler.removeCallbacks(holdOpenWheel);
                if (orbFlickActive && radialMenu.isOpen()) {
                    orbFlickActive = false;
                    int[] loc = new int[2];
                    radialMenu.getLocationOnScreen(loc);
                    radialMenu.commitFlickPoint(rx - loc[0], ry - loc[1]);
                } else if (st[4] == 0f && act == android.view.MotionEvent.ACTION_UP) {
                    haptic(v);
                    if (radialMenu.isOpen()) radialMenu.close();
                    else openMainRadialWheel();
                }
                wakeBloodOrb();
                return true;
            }
            return false;
        });
    }

    private void openMainRadialWheel() {
        RadialMenuView.Slice[] items = new RadialMenuView.Slice[] {
            new RadialMenuView.Slice("KEYB", I18n.t("Teclado", "Keys"), softKeyboardOpen ? "ON" : I18n.t("Escribir", "Type"), softKeyboardOpen, false),
            new RadialMenuView.Slice("SUB_KEYS", I18n.t("Atajos", "Shortcuts"), "Ctrl · Alt", false, false),
            new RadialMenuView.Slice("RCLICK", I18n.t("Clic Dcho", "Right Click"), I18n.t("Menú PC", "PC Menu"), false, false),
            new RadialMenuView.Slice("SUB_VIEW", I18n.t("Vista", "View"), qualityShortLabel(), false, false),
            new RadialMenuView.Slice("GAME", I18n.t("Juego", "Game"), prefs.gamePadEnabled ? "ON" : "WASD", prefs.gamePadEnabled, false),
            new RadialMenuView.Slice("SUB_MORE", I18n.t("Más", "More"), I18n.t("Archivo · Audio", "File · Audio"), false, false)
        };
        radialMenu.open("BloodDesk", items, false, "");
    }

    private String qualityShortLabel() {
        if (qualityPreset == BdkClient.QUALITY_RAW) return I18n.t("Exacto", "Exact");
        if (qualityPreset == BdkClient.QUALITY_HD) return I18n.t("Nítido", "Sharp");
        return I18n.t("Rápido", "Fast");
    }

    private void openShortcutsRadialWheel() {
        RadialMenuView.Slice[] items = new RadialMenuView.Slice[] {
            new RadialMenuView.Slice("K_COPY", I18n.t("Copiar", "Copy"), "Ctrl+C", false, false),
            new RadialMenuView.Slice("K_PASTE", I18n.t("Pegar", "Paste"), "Ctrl+V", false, false),
            new RadialMenuView.Slice("K_ATAB", "Alt+Tab", I18n.t("Cambiar", "Switch"), false, false),
            new RadialMenuView.Slice("K_WIN", "Win", I18n.t("Inicio", "Start"), false, false),
            new RadialMenuView.Slice("K_TASK", I18n.t("Tareas", "Tasks"), "Ctrl+Shift", false, false),
            new RadialMenuView.Slice("K_CAD", "C+A+Del", I18n.t("Sistema", "Security"), false, true)
        };
        radialMenu.open(I18n.t("Atajos", "Shortcuts"), items, true, "BloodDesk");
    }

    private void openViewRadialWheel() {
        RadialMenuView.Slice[] items = new RadialMenuView.Slice[] {
            new RadialMenuView.Slice("Q_4G", I18n.t("Rápido", "Fast"), "60 FPS", qualityPreset == BdkClient.QUALITY_4G, false),
            new RadialMenuView.Slice("Q_HD", I18n.t("Nítido", "Sharp"), "Full HD+", qualityPreset == BdkClient.QUALITY_HD, false),
            new RadialMenuView.Slice("Q_RAW", I18n.t("Exacto", "Exact"), I18n.t("Sin pérdida", "Lossless"), qualityPreset == BdkClient.QUALITY_RAW, false),
            new RadialMenuView.Slice("FIT_FILL", I18n.t("Encajar", "Fit/Fill"), surfaceView.getZoom() > 1.15f ? "Zoom" : "100%", surfaceView.getZoom() > 1.15f, false),
            new RadialMenuView.Slice("TOGGLE_MODE", prefs.touchMode ? I18n.t("Táctil", "Touch") : I18n.t("Ratón", "Mouse"), I18n.t("Cambiar", "Switch"), prefs.touchMode, false),
            new RadialMenuView.Slice("ROTATE", I18n.t("Girar", "Rotate"), I18n.t("Pantalla", "Screen"), false, false)
        };
        radialMenu.open(I18n.t("Vista", "View"), items, true, "BloodDesk");
    }

    private void openMoreRadialWheel() {
        String monLbl = remoteMonitorCount > 1
                ? ("Mon " + (remoteActiveMonitor + 1) + "/" + remoteMonitorCount)
                : I18n.t("Bloq. zoom", "Lock zoom");
        String monId = remoteMonitorCount > 1 ? "NEXT_MON" : "LOCK_ZOOM";
        RadialMenuView.Slice[] items = new RadialMenuView.Slice[] {
            new RadialMenuView.Slice("SEND_FILE", I18n.t("Enviar archivo", "Send file"), I18n.t("Foto · Archivo", "Photo · File"), false, false),
            new RadialMenuView.Slice("TOGGLE_AUDIO", I18n.t("Audio", "Audio"), audioEnabled ? "ON" : "OFF", audioEnabled, false),
            new RadialMenuView.Slice(monId, monLbl, remoteMonitorCount > 1 ? I18n.t("Siguiente", "Next") : (prefs.lockCanvas ? "ON" : "OFF"), remoteMonitorCount > 1 || prefs.lockCanvas, false),
            new RadialMenuView.Slice("CLIP_SEND", I18n.t("Enviar txt", "Send clip"), I18n.t("Móvil → PC", "Phone → PC"), false, false),
            new RadialMenuView.Slice("CLIP_PULL", I18n.t("Traer txt", "Pull clip"), I18n.t("PC → Móvil", "PC → Phone"), false, false),
            new RadialMenuView.Slice("DISCONNECT", I18n.t("Salir", "Exit"), I18n.t("Desconectar", "Disconnect"), false, true)
        };
        radialMenu.open(I18n.t("Más", "More"), items, true, "BloodDesk");
    }

    @Override
    public void onRadialAction(String id) {
        if ("BACK".equals(id)) { openMainRadialWheel(); return; }
        if ("SUB_KEYS".equals(id)) { openShortcutsRadialWheel(); return; }
        if ("SUB_VIEW".equals(id)) { openViewRadialWheel(); return; }
        if ("SUB_MORE".equals(id)) { openMoreRadialWheel(); return; }

        radialMenu.close();
        if ("KEYB".equals(id)) {
            toggleSoftKeyboard();
        } else if ("GAME".equals(id)) {
            prefs.gamePadEnabled = !prefs.gamePadEnabled;
            prefs.save();
            syncGamePadVisibility();
            announce(prefs.gamePadEnabled
                    ? I18n.t("Modo Juego ON (WASD + Cámara)", "Game pad ON (WASD + Camera)")
                    : I18n.t("Modo Juego OFF", "Game pad OFF"));
        } else if ("RCLICK".equals(id)) {
            surfaceView.triggerRightClickAtCursor();
        } else if ("K_COPY".equals(id)) {
            sendCombo(new int[] { VK_CTRL, 'C' });
        } else if ("K_PASTE".equals(id)) {
            sendCombo(new int[] { VK_CTRL, 'V' });
        } else if ("K_ATAB".equals(id)) {
            sendCombo(new int[] { VK_ALT, VK_TAB });
        } else if ("K_WIN".equals(id)) {
            sendCombo(new int[] { VK_LWIN });
        } else if ("K_TASK".equals(id)) {
            sendCombo(new int[] { VK_CTRL, VK_SHIFT, VK_ESC });
        } else if ("K_CAD".equals(id)) {
            sendCombo(new int[] { VK_CTRL, VK_ALT, VK_DEL });
        } else if ("Q_4G".equals(id)) {
            qualityPreset = BdkClient.QUALITY_4G; client.setQuality(qualityPreset);
        } else if ("Q_HD".equals(id)) {
            qualityPreset = BdkClient.QUALITY_HD; client.setQuality(qualityPreset);
        } else if ("Q_RAW".equals(id)) {
            qualityPreset = BdkClient.QUALITY_RAW; client.setQuality(qualityPreset);
        } else if ("FIT_FILL".equals(id)) {
            surfaceView.toggleFitOrFill();
        } else if ("TOGGLE_MODE".equals(id)) {
            prefs.touchMode = !prefs.touchMode; prefs.save();
            syncInputModeUi();
            announce(prefs.touchMode ? I18n.t("Táctil", "Touch") : I18n.t("Ratón", "Mouse"));
        } else if ("ROTATE".equals(id)) {
            toggleOrientation();
        } else if ("TOGGLE_AUDIO".equals(id)) {
            audioEnabled = !audioEnabled;
            if (!audioEnabled) stopAudioTrack();
            client.setAudioEnabled(audioEnabled);
            announce(audioEnabled ? "Audio ON" : "Audio OFF");
        } else if ("NEXT_MON".equals(id)) {
            requestNextMonitor();
        } else if ("SEND_FILE".equals(id)) {
            launchFileUploadPicker();
        } else if ("CLIP_SEND".equals(id)) {
            pushClipboardToPc();
        } else if ("CLIP_PULL".equals(id)) {
            client.requestClipboard();
            announce(I18n.t("Portapapeles solicitado", "Clipboard requested"));
        } else if ("LOCK_ZOOM".equals(id)) {
            prefs.lockCanvas = !prefs.lockCanvas; prefs.save();
            surfaceView.applyPrefs(prefs);
        } else if ("TOGGLE_FPS".equals(id)) {
            prefs.showTelemetry = !prefs.showTelemetry; prefs.save();
            telemetryPill.setVisibility(prefs.showTelemetry ? View.VISIBLE : View.GONE);
        } else if ("TOGGLE_CTRL".equals(id)) {
            controlEnabled = !controlEnabled;
            announce(controlEnabled ? I18n.t("Control activo", "Control on") : I18n.t("Solo ver", "View only"));
        } else if ("DISCONNECT".equals(id)) {
            cancelReconnect();
            disconnectToHome(I18n.t("Sesión finalizada", "Session closed"));
        }
    }

    @Override
    public void onRadialDismissed() {
        radialMenu.close();
        wakeBloodOrb();
    }

    private void syncGamePadVisibility() {
        if (gamePadOverlay == null) return;
        boolean show = prefs.gamePadEnabled && !softKeyboardOpen && sessionScreen.getVisibility() == View.VISIBLE;
        if (!show) gamePadOverlay.releaseAll();
        gamePadOverlay.setVisibility(show ? View.VISIBLE : View.GONE);
    }

    @Override
    public void onGameKey(int vk, boolean down) {
        if (isControlEnabled()) client.sendKeyEvent(vk, down);
    }

    @Override
    public void onGameMouseButton(int button, boolean down) {
        if (isControlEnabled()) client.sendMouseButton(button, down);
    }

    /** Sleek single-row 46dp keyboard bar flush above Gboard — fixed left close button + horizontal keys (zero FAB overlap!). */
    private LinearLayout buildKeyHelpBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.VERTICAL);
        bar.setBackgroundColor(COL_KEYBAR);

        View topRule = new View(this);
        topRule.setBackgroundColor(COL_HAIRLINE_HI);
        bar.addView(topRule, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1));

        LinearLayout rowWrap = new LinearLayout(this);
        rowWrap.setOrientation(LinearLayout.HORIZONTAL);
        rowWrap.setGravity(Gravity.CENTER_VERTICAL);
        rowWrap.setPadding(dp(6), dp(5), dp(6), dp(5));

        // Fixed left close-keyboard button (never overlaps keys!)
        ImageButton closeKb = new ImageButton(this);
        closeKb.setImageResource(R.drawable.ic_expand_more);
        closeKb.setContentDescription(I18n.t("Ocultar teclado", "Hide keyboard"));
        closeKb.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        closeKb.setPadding(dp(8), dp(8), dp(8), dp(8));
        closeKb.setBackground(rippleBox(COL_CRIMSON_TINT, COL_CRIMSON, dp(8)));
        closeKb.setOnClickListener(v -> {
            haptic(v);
            if (softKeyboardOpen) closeSoftKeyboard();
            else {
                keyBarPinned = false;
                syncKeyHelpBarVisibility();
            }
        });
        LinearLayout.LayoutParams cklp = new LinearLayout.LayoutParams(dp(40), dp(36));
        cklp.setMarginEnd(dp(6));
        rowWrap.addView(closeKb, cklp);

        // Primary compact single-row keys
        HorizontalScrollView r1Scroll = new HorizontalScrollView(this);
        r1Scroll.setHorizontalScrollBarEnabled(false);
        LinearLayout r1 = new LinearLayout(this);
        r1.setOrientation(LinearLayout.HORIZONTAL);

        modCtrlBtn = makeKeyChip("Ctrl", false, v -> { modCtrl = !modCtrl; styleKeyChip(modCtrlBtn, modCtrl); });
        modAltBtn = makeKeyChip("Alt", false, v -> { modAlt = !modAlt; styleKeyChip(modAltBtn, modAlt); });
        modShiftBtn = makeKeyChip("Shift", false, v -> { modShift = !modShift; styleKeyChip(modShiftBtn, modShift); });
        modWinBtn = makeKeyChip("Win", false, v -> { modWin = !modWin; styleKeyChip(modWinBtn, modWin); });

        r1.addView(modCtrlBtn);
        r1.addView(modAltBtn);
        r1.addView(modShiftBtn);
        r1.addView(modWinBtn);
        r1.addView(makeKeyChip("Esc", false, v -> sendKeyWithMods(VK_ESC)));
        r1.addView(makeKeyChip("Tab", false, v -> sendKeyWithMods(VK_TAB)));
        r1.addView(makeKeyChip("←", false, v -> sendKeyWithMods(0x25)));
        r1.addView(makeKeyChip("↑", false, v -> sendKeyWithMods(0x26)));
        r1.addView(makeKeyChip("↓", false, v -> sendKeyWithMods(0x28)));
        r1.addView(makeKeyChip("→", false, v -> sendKeyWithMods(0x27)));
        r1.addView(makeKeyChip("Del", false, v -> sendKeyWithMods(VK_DEL)));
        r1.addView(makeKeyChip(I18n.t("Copiar", "Copy"), false, v -> sendCombo(new int[] { VK_CTRL, 'C' })));
        r1.addView(makeKeyChip(I18n.t("Pegar", "Paste"), false, v -> sendCombo(new int[] { VK_CTRL, 'V' })));
        r1.addView(makeKeyChip("Fn", false, v -> { showFnRow = true; syncKeyRows(); }));
        r1.addView(makeKeyChip(I18n.t("Dictar", "Draft"), false, v -> showDictateDialog()));
        r1Scroll.addView(r1);
        keyPrimaryScroll = r1Scroll;
        rowWrap.addView(r1Scroll, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        // Inline F1-F12 swap (stays inside the exact same 46dp single row!)
        HorizontalScrollView fnScroll = new HorizontalScrollView(this);
        fnScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout fnRow = new LinearLayout(this);
        fnRow.setOrientation(LinearLayout.HORIZONTAL);
        fnRow.addView(makeKeyChip("←", true, v -> { showFnRow = false; syncKeyRows(); }));
        for (int i = 1; i <= 12; i++) {
            final int vk = 0x70 + (i - 1);
            fnRow.addView(makeKeyChip("F" + i, false, v -> sendKeyWithMods(vk)));
        }
        fnRow.addView(makeKeyChip("Home", false, v -> sendKeyWithMods(VK_HOME)));
        fnRow.addView(makeKeyChip("End", false, v -> sendKeyWithMods(VK_END)));
        fnRow.addView(makeKeyChip("PgUp", false, v -> sendKeyWithMods(VK_PGUP)));
        fnRow.addView(makeKeyChip("PgDn", false, v -> sendKeyWithMods(VK_PGDN)));
        fnScroll.addView(fnRow);
        fnScroll.setVisibility(View.GONE);
        keyFnScroll = fnScroll;
        rowWrap.addView(fnScroll, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        bar.addView(rowWrap);
        return bar;
    }

    private void syncKeyRows() {
        keyPrimaryScroll.setVisibility(showFnRow ? View.GONE : View.VISIBLE);
        keyFnScroll.setVisibility(showFnRow ? View.VISIBLE : View.GONE);
    }

    private void syncKeyHelpBarVisibility() {
        boolean show = softKeyboardOpen || keyBarPinned || hasArmedMods();
        keyHelpBar.setVisibility(show ? View.VISIBLE : View.GONE);
    }

    // ==================== 1024-CHAR SOFT KEYBOARD ENGINE ====================

    private void toggleSoftKeyboard() {
        if (softKeyboardOpen) closeSoftKeyboard();
        else openSoftKeyboard();
    }

    private void openSoftKeyboard() {
        softKeyboardOpen = true;
        showFnRow = false;
        syncKeyRows();
        setImmersiveMode(false);
        suppressingIme = true;
        lastImeValue = INIT_TEXT;
        hiddenImeInput.setText(INIT_TEXT);
        hiddenImeInput.setSelection(INIT_TEXT.length());
        suppressingIme = false;

        syncGamePadVisibility();
        if (bloodOrb != null) bloodOrb.setVisibility(View.GONE);
        if (monitorBtn != null) monitorBtn.setVisibility(View.GONE);
        syncKeyHelpBarVisibility();

        hiddenImeInput.requestFocus();
        hiddenImeInput.postDelayed(() -> {
            InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) imm.showSoftInput(hiddenImeInput, InputMethodManager.SHOW_IMPLICIT);
        }, 50L);
    }

    private void closeSoftKeyboard() {
        if (!softKeyboardOpen) return;
        softKeyboardOpen = false;
        imeVisible = false;
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(hiddenImeInput.getWindowToken(), 0);
        hiddenImeInput.clearFocus();
        surfaceView.requestFocus();
        if (bloodOrb != null) { bloodOrb.setVisibility(View.VISIBLE); wakeBloodOrb(); }
        syncMonitorButton();
        syncGamePadVisibility();
        syncKeyHelpBarVisibility();
        if (sessionScreen.getVisibility() == View.VISIBLE) {
            uiHandler.postDelayed(() -> setImmersiveMode(true), 80L);
        }
    }

    private void handleSoftKeyboardDiff(String newVal) {
        if (!isControlEnabled()) return;
        String oldVal = lastImeValue;
        lastImeValue = newVal;

        if (newVal.length() < oldVal.length()) {
            int deletes = oldVal.length() - newVal.length();
            for (int i = 0; i < deletes; i++) sendKeyWithMods(0x08);
            if (newVal.length() < 128) {
                suppressingIme = true;
                lastImeValue = INIT_TEXT;
                hiddenImeInput.setText(INIT_TEXT);
                hiddenImeInput.setSelection(INIT_TEXT.length());
                suppressingIme = false;
            }
        } else if (newVal.length() > oldVal.length()) {
            int common = 0;
            int minLen = Math.min(oldVal.length(), newVal.length());
            while (common < minLen && oldVal.charAt(common) == newVal.charAt(common)) common++;
            int backspaces = oldVal.length() - common;
            for (int i = 0; i < backspaces; i++) sendKeyWithMods(0x08);
            String added = newVal.substring(common);
            if (!added.isEmpty()) sendTypedText(added);
        } else if (!newVal.equals(oldVal)) {
            int common = 0;
            while (common < oldVal.length() && oldVal.charAt(common) == newVal.charAt(common)) common++;
            for (int i = common; i < oldVal.length(); i++) sendKeyWithMods(0x08);
            sendTypedText(newVal.substring(common));
        }
    }

    private void showDictateDialog() {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        final EditText et = makeInput(I18n.t("Usa el micrófono o escribe aquí...", "Use voice mic or type here..."),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_AUTO_CORRECT | InputType.TYPE_TEXT_FLAG_CAP_SENTENCES);
        content.addView(et, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(54)));

        final Dialog[] holder = new Dialog[1];
        Button send = new Button(this);
        send.setText(I18n.t("Enviar texto al PC", "Send text to PC"));
        send.setAllCaps(false);
        send.setTextColor(Color.WHITE);
        send.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        send.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        send.setBackground(rippleBox(COL_CRIMSON, COL_CRIMSON, dp(12)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        lp.topMargin = dp(14);
        send.setOnClickListener(v -> {
            String txt = et.getText().toString();
            if (!txt.isEmpty()) client.sendUnicodeText(txt);
            if (holder[0] != null) holder[0].dismiss();
        });
        content.addView(send, lp);

        holder[0] = presentBottomSheet(I18n.t("Escribir o dictar al PC", "Type or dictate to PC"), content);
    }

    // ==================== SIMPLIFIED, NON-SLOP 9:16 BOTTOM SHEETS ====================

    private void showDisplaySheet() {
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);

        body.addView(makeSectionHeader(I18n.t("Calidad", "Quality")));

        LinearLayout qRow = new LinearLayout(this);
        qRow.setOrientation(LinearLayout.HORIZONTAL);
        final Button[] qBtns = new Button[3];
        final Runnable syncQuality = () -> {
            styleSegmentPill(qBtns[0], qualityPreset == BdkClient.QUALITY_4G);
            styleSegmentPill(qBtns[1], qualityPreset == BdkClient.QUALITY_HD);
            styleSegmentPill(qBtns[2], qualityPreset == BdkClient.QUALITY_RAW);
        };
        qBtns[0] = makeSegmentPill(I18n.t("Rápido", "Fast"), v -> {
            qualityPreset = BdkClient.QUALITY_4G; client.setQuality(qualityPreset); syncQuality.run();
        });
        qBtns[1] = makeSegmentPill(I18n.t("Nítido", "Sharp"), v -> {
            qualityPreset = BdkClient.QUALITY_HD; client.setQuality(qualityPreset); syncQuality.run();
        });
        qBtns[2] = makeSegmentPill(I18n.t("Exacto", "Exact"), v -> {
            qualityPreset = BdkClient.QUALITY_RAW; client.setQuality(qualityPreset); syncQuality.run();
        });

        LinearLayout.LayoutParams q1 = new LinearLayout.LayoutParams(0, dp(44), 1f); q1.setMarginEnd(dp(8));
        LinearLayout.LayoutParams q2 = new LinearLayout.LayoutParams(0, dp(44), 1f); q2.setMarginEnd(dp(8));
        qRow.addView(qBtns[0], q1);
        qRow.addView(qBtns[1], q2);
        qRow.addView(qBtns[2], new LinearLayout.LayoutParams(0, dp(44), 1f));
        LinearLayout.LayoutParams qrlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        qrlp.bottomMargin = dp(18);
        body.addView(qRow, qrlp);
        syncQuality.run();

        final TextView scaleLbl = makeSectionHeader("Zoom · " + Math.round(surfaceView.getZoom() * 100f) + "%");
        body.addView(scaleLbl);

        final SeekBar sb = new SeekBar(this);
        sb.setMax(70);
        sb.setProgress(Math.max(0, Math.min(70, Math.round((surfaceView.getZoom() - 1.0f) * 10f))));
        sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar bar, int progress, boolean fromUser) {
                float z = 1.0f + (progress / 10f);
                scaleLbl.setText("Zoom · " + Math.round(z * 100f) + "%");
                if (fromUser) surfaceView.setZoomExact(z);
            }
            @Override public void onStartTrackingTouch(SeekBar bar) {}
            @Override public void onStopTrackingTouch(SeekBar bar) {}
        });
        LinearLayout.LayoutParams sblp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        sblp.bottomMargin = dp(10);
        body.addView(sb, sblp);

        LinearLayout zoomRow = new LinearLayout(this);
        zoomRow.setOrientation(LinearLayout.HORIZONTAL);
        final Dialog[] dlgRef = new Dialog[1];
        Button fitB = makeSegmentPill(I18n.t("Encajar", "Fit"), v -> {
            surfaceView.resetZoom();
            if (dlgRef[0] != null) dlgRef[0].dismiss();
        });
        styleSegmentPill(fitB, surfaceView.getZoom() <= 1.15f);
        Button fillB = makeSegmentPill(I18n.t("Llenar", "Fill"), v -> {
            surfaceView.toggleFitOrFill();
            if (dlgRef[0] != null) dlgRef[0].dismiss();
        });
        styleSegmentPill(fillB, surfaceView.getZoom() > 1.15f);
        LinearLayout.LayoutParams zl1 = new LinearLayout.LayoutParams(0, dp(44), 1f); zl1.setMarginEnd(dp(10));
        zoomRow.addView(fitB, zl1);
        zoomRow.addView(fillB, new LinearLayout.LayoutParams(0, dp(44), 1f));
        LinearLayout.LayoutParams zrlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        zrlp.bottomMargin = dp(16);
        body.addView(zoomRow, zrlp);

        body.addView(buildLiveToggleRow(
                I18n.t("Bloquear pantalla", "Lock zoom"), null,
                () -> prefs.lockCanvas,
                () -> {
                    prefs.lockCanvas = !prefs.lockCanvas; prefs.save();
                    surfaceView.applyPrefs(prefs);
                }));

        body.addView(buildLiveToggleRow(
                I18n.t("Mostrar FPS", "Show FPS"), null,
                () -> prefs.showTelemetry,
                () -> {
                    prefs.showTelemetry = !prefs.showTelemetry; prefs.save();
                    telemetryPill.setVisibility(prefs.showTelemetry ? View.VISIBLE : View.GONE);
                }));

        dlgRef[0] = presentBottomSheet(I18n.t("Vista", "View"), body);
    }

    private void showInputModeSheet() {
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);

        LinearLayout seg = new LinearLayout(this);
        seg.setOrientation(LinearLayout.HORIZONTAL);
        final Button[] modeBtns = new Button[2];
        final TextView hint = new TextView(this);
        hint.setTextColor(COL_MUTED);
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        hint.setPadding(dp(2), dp(8), dp(2), dp(14));

        final Runnable syncMode = () -> {
            styleSegmentPill(modeBtns[0], !prefs.touchMode);
            styleSegmentPill(modeBtns[1], prefs.touchMode);
            hint.setText(!prefs.touchMode
                    ? I18n.t("1 dedo mueve · toque clic · 2 dedos clic dcho / zoom",
                             "1 finger moves · tap clicks · 2 fingers right-click / zoom")
                    : I18n.t("Toque clic directo · mantener clic dcho · 2 dedos zoom",
                             "Direct tap · long-press right-click · 2 fingers zoom"));
            syncInputModeUi();
        };

        modeBtns[0] = makeSegmentPill(I18n.t("Ratón", "Mouse"), v -> {
            prefs.touchMode = false; prefs.save(); syncMode.run();
        });
        modeBtns[1] = makeSegmentPill(I18n.t("Táctil", "Touch"), v -> {
            prefs.touchMode = true; prefs.save(); syncMode.run();
        });

        LinearLayout.LayoutParams s1 = new LinearLayout.LayoutParams(0, dp(44), 1f); s1.setMarginEnd(dp(10));
        seg.addView(modeBtns[0], s1);
        seg.addView(modeBtns[1], new LinearLayout.LayoutParams(0, dp(44), 1f));
        body.addView(seg);
        body.addView(hint);
        syncMode.run();

        final String[] spdLbls = { I18n.t("Preciso", "Precise"), I18n.t("Normal", "Normal"), I18n.t("Rápido", "Fast") };
        body.addView(buildLiveCycleRow(
                I18n.t("Velocidad", "Pointer speed"), null,
                () -> spdLbls[prefs.pointerSpeed],
                () -> {
                    prefs.pointerSpeed = (prefs.pointerSpeed + 1) % 3; prefs.save();
                    surfaceView.applyPrefs(prefs);
                }));

        body.addView(buildLiveCycleRow(
                I18n.t("Idioma", "Language"), null,
                I18n::currentLabel,
                () -> {
                    prefs.langCode = I18n.cycleNextCode();
                    prefs.save();
                    if (homeScreen.getVisibility() == View.VISIBLE) recreate();
                }));

        body.addView(buildLiveToggleRow(
                I18n.t("Seguir cursor", "Follow cursor"), null,
                () -> prefs.autoFollowCursor,
                () -> {
                    prefs.autoFollowCursor = !prefs.autoFollowCursor; prefs.save();
                    surfaceView.applyPrefs(prefs);
                }));

        body.addView(buildLiveToggleRow(
                I18n.t("Scroll lateral", "Edge scroll"), null,
                () -> prefs.scrollRail,
                () -> {
                    prefs.scrollRail = !prefs.scrollRail; prefs.save();
                    surfaceView.applyPrefs(prefs);
                }));

        presentBottomSheet(I18n.t("Control", "Control"), body);
    }

    private void syncInputModeUi() {
        if (surfaceView != null) surfaceView.applyPrefs(prefs);
    }

    // ==================== DEVICE LIST & CONNECTION LOGIC ====================

    private void checkClipboardForCode() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip()) {
            ClipData clip = cm.getPrimaryClip();
            if (clip != null && clip.getItemCount() > 0 && clip.getItemAt(0).getText() != null) {
                String txt = clip.getItemAt(0).getText().toString().trim();
                PairingCodec.Parsed p = PairingCodec.parseAny(txt);
                if (p != null) {
                    detectedClipCode = txt;
                    clipBannerSub.setText(p.tls
                            ? I18n.t("Código 4G copiado", "Copied 4G code")
                            : I18n.t("Código Wi-Fi · ", "Wi-Fi code · ") + p.host);
                    clipBanner.setVisibility(View.VISIBLE);
                    return;
                }
            }
        }
        detectedClipCode = "";
        clipBanner.setVisibility(View.GONE);
    }

    private void refreshSavedDevices() {
        savedListContainer.removeAllViews();
        List<DeviceStore.SavedDevice> list = deviceStore.list();
        savedCountLabel.setText(String.valueOf(list.size()));

        if (list.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(I18n.t(
                    "Los equipos a los que te conectes aparecerán aquí.",
                    "Computers you connect to will appear here."));
            empty.setTextColor(COL_MUTED);
            empty.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
            empty.setPadding(dp(2), dp(8), dp(2), dp(12));
            savedListContainer.addView(empty);
            return;
        }

        for (int idx = 0; idx < list.size(); idx++) {
            final DeviceStore.SavedDevice d = list.get(idx);
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(2), dp(12), 0, dp(12));

            View dot = new View(this);
            int dotCol = d.tls ? COL_EMERALD : COL_CRIMSON;
            dot.setBackground(box(dotCol, dotCol, dp(4)));
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(dp(8), dp(8));
            dlp.setMarginEnd(dp(12));
            row.addView(dot, dlp);

            LinearLayout info = new LinearLayout(this);
            info.setOrientation(LinearLayout.VERTICAL);

            TextView nameTv = new TextView(this);
            nameTv.setText(d.name.isEmpty() ? I18n.t("Mi PC", "My PC") : d.name);
            nameTv.setTextColor(COL_TEXT);
            nameTv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
            nameTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
            nameTv.setSingleLine(true);
            info.addView(nameTv);

            TextView idTv = new TextView(this);
            String netLabel = d.tls ? "4G" : "Wi-Fi";
            String idPrefix = (!d.id.isEmpty() && !d.id.equals(d.name)) ? (d.id + " · ") : "";
            idTv.setText(idPrefix + netLabel + " · " + formatTimeAgo(d.lastUsedMs));
            idTv.setTextColor(COL_MUTED);
            idTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            idTv.setSingleLine(true);
            info.addView(idTv);

            row.addView(info, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

            Button conn = new Button(this);
            conn.setText(I18n.t("Entrar", "Open"));
            conn.setAllCaps(false);
            conn.setTextColor(COL_TEXT);
            conn.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
            conn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
            conn.setBackground(rippleBox(COL_SURFACE, COL_HAIRLINE_HI, dp(10)));
            conn.setPadding(dp(14), 0, dp(14), 0);
            conn.setOnClickListener(v -> { haptic(v); connectSavedDevice(d); });
            row.addView(conn, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, dp(40)));

            row.addView(makeVectorIconBtn(R.drawable.ic_more, Color.TRANSPARENT,
                    I18n.t("Opciones", "Options"), v -> showDeviceMenu(d)));
            row.setOnLongClickListener(v -> { haptic(v); showRenameDialog(d); return true; });

            savedListContainer.addView(row);
            if (idx + 1 < list.size()) {
                View sep = new View(this);
                sep.setBackgroundColor(COL_HAIRLINE);
                savedListContainer.addView(sep, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1));
            }
        }
    }

    private void showDeviceMenu(final DeviceStore.SavedDevice d) {
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        final Dialog[] dlgRef = new Dialog[1];

        body.addView(makeActionRow(I18n.t("Cambiar nombre", "Rename computer"), false, v -> {
            if (dlgRef[0] != null) dlgRef[0].dismiss();
            showRenameDialog(d);
        }));
        body.addView(makeActionRow(I18n.t("Eliminar de guardados", "Remove from saved"), true, v -> {
            if (dlgRef[0] != null) dlgRef[0].dismiss();
            deviceStore.remove(d.host, d.port);
            refreshSavedDevices();
        }));

        dlgRef[0] = presentBottomSheet(
                d.name.isEmpty() ? I18n.t("Ordenador guardado", "Saved computer") : d.name, body);
    }

    private void showRenameDialog(final DeviceStore.SavedDevice d) {
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        final EditText input = makeInput(I18n.t("Ej: PC Casa, Oficina...", "e.g. Home PC..."),
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_WORDS);
        input.setText(d.name);
        body.addView(input, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(52)));

        final Dialog[] dlgRef = new Dialog[1];
        Button saveBtn = new Button(this);
        saveBtn.setText(I18n.t("Guardar nombre", "Save name"));
        saveBtn.setAllCaps(false);
        saveBtn.setTextColor(Color.WHITE);
        saveBtn.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        saveBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        saveBtn.setBackground(rippleBox(COL_CRIMSON, COL_CRIMSON, dp(12)));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        slp.topMargin = dp(14);
        saveBtn.setOnClickListener(v -> {
            deviceStore.rename(d.host, d.port, input.getText().toString());
            refreshSavedDevices();
            if (dlgRef[0] != null) dlgRef[0].dismiss();
        });
        body.addView(saveBtn, slp);
        dlgRef[0] = presentBottomSheet(I18n.t("Nombre del ordenador", "Computer name"), body);
    }

    private void launchQrScanner() {
        if (Build.VERSION.SDK_INT >= 23
                && checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] { Manifest.permission.CAMERA }, REQ_CAM_PERM);
            return;
        }
        startActivityForResult(new Intent(this, QrScanActivity.class), REQ_QR_SCAN);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAM_PERM) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startActivityForResult(new Intent(this, QrScanActivity.class), REQ_QR_SCAN);
            } else {
                showHomeError(I18n.t("Permiso de cámara necesario para leer el QR.",
                        "Camera permission is required to scan QR codes."));
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_QR_SCAN && resultCode == RESULT_OK && data != null) {
            String contents = data.getStringExtra("SCAN_RESULT");
            if (contents != null) connectWithCodeOrUri(contents);
        } else if (requestCode == REQ_FILE_PICK && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) uploadSelectedUriToPc(uri);
        }
    }

    private void launchFileUploadPicker() {
        if (client == null || !client.isConnected() || client.getHttpToken().isEmpty()) {
            announce(I18n.t("Sin conexión activa para enviar.", "No active connection for upload."));
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_FILE_PICK);
        } catch (Exception e) {
            announce(I18n.t("Error al enviar: ", "Upload failed: ") + e.getMessage());
        }
    }

    private void uploadSelectedUriToPc(final Uri uri) {
        final BdkClient activeClient = this.client;
        if (activeClient == null || !activeClient.isConnected()) {
            announce(I18n.t("Sin conexión activa para enviar.", "No active connection for upload."));
            return;
        }
        String name = "file.bin";
        long size = -1L;
        try (Cursor cur = getContentResolver().query(uri,
                new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE }, null, null, null)) {
            if (cur != null && cur.moveToFirst()) {
                int ni = cur.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                int si = cur.getColumnIndex(OpenableColumns.SIZE);
                if (ni >= 0 && !cur.isNull(ni)) name = cur.getString(ni);
                if (si >= 0 && !cur.isNull(si)) size = cur.getLong(si);
            }
        } catch (Exception ignored) {}
        final String finalName = name;
        final long finalSize = size;
        announce(I18n.t("Enviando ", "Sending ") + finalName + "...");

        Thread t = new Thread(() -> {
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) throw new java.io.IOException("Cannot open file");
                BdkClient.UploadResult res = activeClient.uploadFileHttp(in, finalName, finalSize);
                double mb = res.bytes / (1024.0 * 1024.0);
                double sec = Math.max(0.001, res.elapsedMs / 1000.0);
                double mbps = mb / sec;
                String sizeLbl = mb >= 1.0
                        ? String.format(Locale.US, "%.1f MB · %.1f MB/s", mb, mbps)
                        : String.format(Locale.US, "%d KB · %d ms", Math.max(1L, res.bytes / 1024L), res.elapsedMs);
                runOnUiThread(() -> announce(I18n.t("Enviado al PC: ", "Sent to PC: ") + finalName + " (" + sizeLbl + ")"));
            } catch (Exception e) {
                final String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                runOnUiThread(() -> announce(I18n.t("Error al enviar: ", "Upload failed: ") + msg));
            }
        }, "blooddesk-upload");
        t.setDaemon(true);
        t.start();
    }

    private boolean tryPastePairingCode() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip()) {
            ClipData clip = cm.getPrimaryClip();
            if (clip != null && clip.getItemCount() > 0 && clip.getItemAt(0).getText() != null) {
                String txt = clip.getItemAt(0).getText().toString().trim();
                if (PairingCodec.parseAny(txt) != null) {
                    codeInput.setText(txt);
                    connectWithCodeOrUri(txt);
                    return true;
                }
            }
        }
        return false;
    }

    private void connectWithCodeOrUri(String raw) {
        PairingCodec.Parsed p = PairingCodec.parseAny(raw);
        if (p == null) {
            showHomeError(I18n.t("Código no reconocido. Copia el código completo de tu PC.",
                    "Unrecognized code. Copy the full code shown on your PC."));
            return;
        }
        String label = p.deviceId.contains(".") ? I18n.t("Mi PC remoto", "My Remote PC") : ("PC " + p.deviceId);
        connectSavedDevice(new DeviceStore.SavedDevice(
                p.deviceId, label, p.host, p.port, p.pin, System.currentTimeMillis(), p.tls));
    }

    private void triggerManualConnect() {
        String raw = manualHostInput.getText().toString().trim();
        String pin = manualPinInput.getText().toString().trim();
        if (raw.isEmpty() || pin.isEmpty()) {
            showHomeError(I18n.t("Introduce dirección y PIN.", "Enter host and session PIN."));
            return;
        }
        boolean tls = false;
        String clean = raw;
        if (clean.startsWith("https://")) { tls = true; clean = clean.substring(8); }
        else if (clean.startsWith("wss://")) { tls = true; clean = clean.substring(6); }
        else if (clean.startsWith("http://")) { clean = clean.substring(7); }
        else if (clean.startsWith("ws://")) { clean = clean.substring(5); }
        int slash = clean.indexOf('/');
        if (slash >= 0) clean = clean.substring(0, slash);

        String host = clean;
        int port = tls ? 443 : 21118;
        int colon = clean.lastIndexOf(':');
        if (colon > 0 && colon < clean.length() - 1) {
            host = clean.substring(0, colon).trim();
            try { port = Integer.parseInt(clean.substring(colon + 1).trim()); }
            catch (NumberFormatException e) { showHomeError(I18n.t("Puerto inválido.", "Invalid port.")); return; }
        }
        if (port == 443) tls = true;
        connectSavedDevice(new DeviceStore.SavedDevice(host, host, host, port, pin, System.currentTimeMillis(), tls));
    }

    private void connectSavedDevice(DeviceStore.SavedDevice dev) {
        cancelReconnect();
        reconnectAttempt = 0;
        pendingDevice = dev;
        // Default mobile sessions to smooth 60 FPS <=1080p hardware decode (avoids 3440x1440 Wi-Fi/MediaCodec stutter; Sharp is 1 tap in radial menu).
        qualityPreset = BdkClient.QUALITY_4G;
        showHomeError(I18n.t("Conectando con ", "Connecting to ") + dev.name + "...");
        surfaceView.resetDecoder();
        client.disconnect();
        client = new BdkClient(this);
        client.connect(dev.host, dev.port, dev.pin, dev.tls);
    }

    private void cancelReconnect() {
        if (pendingReconnectTask != null) {
            uiHandler.removeCallbacks(pendingReconnectTask);
            pendingReconnectTask = null;
        }
    }

    private void toggleOrientation() {
        int cur = getRequestedOrientation();
        setRequestedOrientation(cur == ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
                ? ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
                : ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE);
    }

    private void pushClipboardToPc() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip()) {
            ClipData clip = cm.getPrimaryClip();
            if (clip != null && clip.getItemCount() > 0 && clip.getItemAt(0).getText() != null) {
                client.sendClipboard(clip.getItemAt(0).getText().toString());
                announce(I18n.t("Portapapeles enviado al PC", "Clipboard sent to PC"));
                return;
            }
        }
        announce(I18n.t("Portapapeles vacío", "Clipboard is empty"));
    }

    // ==================== KEY DISPATCH ====================

    private void sendCombo(int[] vks) {
        if (!isControlEnabled()) return;
        for (int vk : vks) client.sendKeyEvent(vk, true);
        for (int i = vks.length - 1; i >= 0; i--) client.sendKeyEvent(vks[i], false);
    }

    private boolean hasArmedMods() { return modCtrl || modAlt || modShift || modWin; }

    private void sendKeyWithMods(int vk) {
        if (!isControlEnabled()) return;
        if (modCtrl) client.sendKeyEvent(VK_CTRL, true);
        if (modAlt) client.sendKeyEvent(VK_ALT, true);
        if (modShift) client.sendKeyEvent(VK_SHIFT, true);
        if (modWin) client.sendKeyEvent(VK_LWIN, true);
        client.sendKeyEvent(vk, true);
        client.sendKeyEvent(vk, false);
        releaseStickyMods();
    }

    private void releaseStickyMods() {
        if (modWin) { client.sendKeyEvent(VK_LWIN, false); modWin = false; styleKeyChip(modWinBtn, false); }
        if (modShift) { client.sendKeyEvent(VK_SHIFT, false); modShift = false; styleKeyChip(modShiftBtn, false); }
        if (modAlt) { client.sendKeyEvent(VK_ALT, false); modAlt = false; styleKeyChip(modAltBtn, false); }
        if (modCtrl) { client.sendKeyEvent(VK_CTRL, false); modCtrl = false; styleKeyChip(modCtrlBtn, false); }
        syncKeyHelpBarVisibility();
    }

    private void sendTypedText(String text) {
        if (!isControlEnabled() || text == null || text.isEmpty()) return;
        // Dispatch ASCII letters/digits/space as real hardware VK events so games (e.g. WoW 'w') respond natively!
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch >= 'a' && ch <= 'z') {
                sendKeyWithMods(Character.toUpperCase(ch));
            } else if (ch >= 'A' && ch <= 'Z') {
                if (!hasArmedMods()) {
                    client.sendKeyEvent(VK_SHIFT, true);
                    client.sendKeyEvent(ch, true);
                    client.sendKeyEvent(ch, false);
                    client.sendKeyEvent(VK_SHIFT, false);
                } else {
                    sendKeyWithMods(ch);
                }
            } else if ((ch >= '0' && ch <= '9') || ch == ' ') {
                sendKeyWithMods(ch);
            } else {
                client.sendUnicodeText(String.valueOf(ch));
            }
        }
    }

    // ==================== CALLBACKS ====================

    @Override
    public void onAuthOk() {
        runOnUiThread(() -> {
            reconnectAttempt = 0;
            cancelReconnect();
            if (pendingDevice != null) {
                pendingDevice.lastUsedMs = System.currentTimeMillis();
                deviceStore.upsert(pendingDevice);
                activeDevice = pendingDevice;
                refreshSavedDevices();
            }
            client.setQuality(qualityPreset);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            homeStatus.setVisibility(View.GONE);
            homeScreen.setVisibility(View.GONE);
            sessionScreen.setVisibility(View.VISIBLE);
            telemetryDot.setBackground(box(COL_EMERALD, COL_EMERALD, dp(4)));
            syncInputModeUi();
            syncGamePadVisibility();
            if (radialMenu != null) radialMenu.close();
            monitorSwitchPending = false;
            uiHandler.removeCallbacks(unlockMonitorBtnTask);
            if (monitorBtn != null) monitorBtn.setEnabled(true);
            syncMonitorButton();
            if (bloodOrb != null) { bloodOrb.setVisibility(View.VISIBLE); wakeBloodOrb(); }
            setImmersiveMode(true);
            applySessionSafeInsets();
            surfaceView.requestFocus();
        });
    }

    @Override
    public void onAuthReject(final String reason) {
        runOnUiThread(() -> {
            cancelReconnect();
            String base = I18n.t("PIN incorrecto o sesión bloqueada.", "Invalid PIN or session locked.");
            String detail = (reason != null && !reason.isEmpty()) ? ("\n(" + reason + ")") : "";
            disconnectToHome(base + detail);
        });
    }

    @Override
    public void onClipboardReceived(final String text) {
        runOnUiThread(() -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("BloodDesk PC", text));
                announce(I18n.t("Portapapeles del PC copiado en tu móvil", "PC clipboard copied to phone"));
            }
        });
    }

    @Override public void onResize(int w, int h) { surfaceView.resizeBitmap(w, h); }
    @Override public void onTile(int x0, int y0, int tw, int th, int[] argb) { surfaceView.blitTile(x0, y0, tw, th, argb); }
    @Override public void runTileBatch(Runnable decode) { surfaceView.runWithFrameLock(decode); }
    @Override public void onJpegRect(int x, int y, int w, int h, byte[] d, int o, int l) { surfaceView.blitJpegRect(x, y, d, o, l); }
    @Override public void onH264Frame(int w, int h, boolean isKey, byte[] d, int o, int l) { surfaceView.submitH264Frame(w, h, isKey, d, o, l); }
    @Override public void onFrameComplete(int w, int h, int d, int us, int b) { surfaceView.present(); }

    @Override
    public void onH264FallbackRequested() {
        runOnUiThread(() -> {
            if (qualityPreset == BdkClient.QUALITY_HD) {
                qualityPreset = BdkClient.QUALITY_4G;
                client.setQuality(BdkClient.QUALITY_4G);
            } else {
                qualityPreset = BdkClient.QUALITY_RAW;
                client.setQuality(BdkClient.QUALITY_RAW);
            }
        });
    }

    @Override
    public void onRequestKeyframe() {
        if (client != null && client.isConnected()) {
            client.requestKeyframe();
        }
    }

    @Override
    public void onMonitorInfo(final int count, final int active) {
        runOnUiThread(() -> {
            boolean wasPending = monitorSwitchPending;
            remoteMonitorCount = Math.max(1, count);
            remoteActiveMonitor = Math.max(0, Math.min(active, remoteMonitorCount - 1));
            uiHandler.removeCallbacks(unlockMonitorBtnTask);
            monitorSwitchPending = false;
            if (monitorBtn != null) monitorBtn.setEnabled(true);
            syncMonitorButton();
            if (wasPending && remoteMonitorCount > 1) {
                announce("Mon " + (remoteActiveMonitor + 1) + "/" + remoteMonitorCount);
            }
        });
    }

    @Override
    public void onAudioPcm(short[] samples, int count, int sampleRateHz) {
        if (!audioEnabled || count <= 0) return;
        try {
            if (audioTrack == null) {
                int minBuf = AudioTrack.getMinBufferSize(
                        sampleRateHz, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT);
                AudioTrack.Builder b = new AudioTrack.Builder()
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                                .build())
                        .setAudioFormat(new AudioFormat.Builder()
                                .setSampleRate(sampleRateHz)
                                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                                .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                                .build())
                        .setBufferSizeInBytes(Math.max(minBuf, 4096))
                        .setTransferMode(AudioTrack.MODE_STREAM);
                audioTrack = b.build();
                audioTrack.play();
            }
            audioTrack.write(samples, 0, count);
        } catch (Throwable ignored) {}
    }

    private void stopAudioTrack() {
        AudioTrack at = audioTrack;
        audioTrack = null;
        if (at != null) {
            try { at.stop(); } catch (Throwable ignored) {}
            try { at.release(); } catch (Throwable ignored) {}
        }
    }

    @Override
    public void onStats(final int fps, final int kbps, final int rttMs, final int lastDirty, final int lastDecodeUs) {
        final String modeTag = surfaceView.isH264Active()
                ? (qualityPreset == BdkClient.QUALITY_HD ? "HD" : "H264")
                : (qualityPreset == BdkClient.QUALITY_RAW ? "RAW" : "JPG");
        final String encTag = client.isE2eeActive() ? " · E2EE" : "";
        runOnUiThread(() -> telemetryText.setText(
                fps + " fps · " + (rttMs > 0 ? rttMs + "ms" : "--") + " · " + kbps + "K · " + modeTag + encTag));
    }

    @Override public void onZoomChanged(final float z) {}

    @Override
    public void onDisconnected(final String reason) {
        runOnUiThread(() -> {
            if (sessionScreen.getVisibility() == View.VISIBLE && activeDevice != null && reconnectAttempt < MAX_RECONNECT) {
                reconnectAttempt++;
                long delayMs = reconnectAttempt * 1200L;
                telemetryDot.setBackground(box(COL_AMBER, COL_AMBER, dp(4)));
                telemetryText.setText(I18n.t("Reconectando ", "Reconnecting ") + reconnectAttempt + "/" + MAX_RECONNECT);
                final DeviceStore.SavedDevice target = activeDevice;
                pendingReconnectTask = () -> {
                    surfaceView.resetDecoder();
                    client = new BdkClient(MainActivity.this);
                    client.connect(target.host, target.port, target.pin, target.tls);
                };
                uiHandler.postDelayed(pendingReconnectTask, delayMs);
            } else {
                String base = I18n.t("Conexión perdida. Comprueba BloodDesk en tu PC.", "Connection lost. Check BloodDesk on your PC.");
                String detail = (reason != null && !reason.isEmpty()) ? ("\n(" + reason + ")") : "";
                disconnectToHome(base + detail);
            }
        });
    }

    private void disconnectToHome(String msg) {
        activeDevice = null;
        audioEnabled = false;
        remoteMonitorCount = 1;
        remoteActiveMonitor = 0;
        monitorSwitchPending = false;
        uiHandler.removeCallbacks(unlockMonitorBtnTask);
        if (monitorBtn != null) {
            monitorBtn.setEnabled(true);
            monitorBtn.setVisibility(View.GONE);
        }
        stopAudioTrack();
        if (radialMenu != null) radialMenu.close();
        if (gamePadOverlay != null) { gamePadOverlay.releaseAll(); gamePadOverlay.setVisibility(View.GONE); }
        closeSoftKeyboard();
        surfaceView.setDragLocked(false);
        surfaceView.resetDecoder();
        client.disconnect();
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
        sessionScreen.setVisibility(View.GONE);
        homeScreen.setVisibility(View.VISIBLE);
        setImmersiveMode(false);
        refreshSavedDevices();
        checkClipboardForCode();
        if (msg != null && !msg.isEmpty()) showHomeError(msg);
    }

    private void showHomeError(String msg) {
        homeStatus.setText(msg);
        homeStatus.setVisibility(View.VISIBLE);
    }

    private void requestNextMonitor() {
        if (client == null || !client.isConnected() || remoteMonitorCount <= 1) return;
        if (monitorSwitchPending) return;
        monitorSwitchPending = true;
        if (monitorBtn != null) monitorBtn.setEnabled(false);
        client.switchMonitor(255);
        announce(I18n.t("Cambiando monitor…", "Switching monitor…"));
        uiHandler.removeCallbacks(unlockMonitorBtnTask);
        uiHandler.postDelayed(unlockMonitorBtnTask, 1500L);
    }

    private void syncMonitorButton() {
        if (monitorBtn == null) return;
        boolean show = remoteMonitorCount > 1
                && sessionScreen != null
                && sessionScreen.getVisibility() == View.VISIBLE
                && !softKeyboardOpen;
        monitorBtn.setVisibility(show ? View.VISIBLE : View.GONE);
        if (!show) return;
        String label = "Mon " + (remoteActiveMonitor + 1) + "/" + remoteMonitorCount;
        monitorBtn.setText(label);
        monitorBtn.setContentDescription(I18n.t(
                "Monitor " + (remoteActiveMonitor + 1) + " de " + remoteMonitorCount + ". Toca para cambiar.",
                "Monitor " + (remoteActiveMonitor + 1) + " of " + remoteMonitorCount + ". Tap to switch."));
    }

    private void announce(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
        if (rootContainer != null) rootContainer.announceForAccessibility(msg);
    }

    private void haptic(View v) {
        if (prefs.haptics && v != null) v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
    }

    @Override public boolean isControlEnabled() { return controlEnabled && client.isConnected(); }
    @Override public void onMouseMove(int x, int y, int w, int h) { client.sendMouseMove(x, y, w, h); }
    @Override public void onMouseButton(int button, boolean down) { client.sendMouseButton(button, down); }
    @Override public void onMouseWheel(int deltaY) { client.sendMouseWheel(deltaY); }

    // ==================== FULL-WIDTH 9:16 BOTTOM SHEET SYSTEM ====================

    private interface BoolGetter { boolean get(); }
    private interface StrGetter { String get(); }

    /**
     * Presents a true full-width 9:16 darkroom bottom sheet:
     * - Theme_Translucent_NoTitleBar + MATCH_PARENT window set AFTER setContentView (fixes squished Android dialogs!)
     * - Full-screen dimmed scrim backdrop (tap outside to dismiss)
     * - Bounded MaxHeightScrollView (72% screen height) + bottom gesture-bar safe padding
     * - Crisp header with drag handle + bold title + 48dp circular close button + smooth slide-up entrance
     */
    private Dialog presentBottomSheet(String title, View bodyContent) {
        final Dialog dlg = new Dialog(this, android.R.style.Theme_Translucent_NoTitleBar);
        dlg.setCanceledOnTouchOutside(true);

        FrameLayout backdrop = new FrameLayout(this);
        backdrop.setBackgroundColor(Color.argb(172, 0, 0, 0));
        backdrop.setOnClickListener(v -> dlg.dismiss());

        LinearLayout sheet = new LinearLayout(this);
        sheet.setOrientation(LinearLayout.VERTICAL);
        sheet.setClickable(true); // Consume clicks inside sheet so backdrop doesn't dismiss
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(COL_SHEET);
        bg.setStroke(1, COL_HAIRLINE_HI);
        float r = dp(24);
        bg.setCornerRadii(new float[] { r, r, r, r, 0, 0, 0, 0 });
        sheet.setBackground(bg);

        // Top drag handle pill
        View handle = new View(this);
        handle.setBackground(box(Color.argb(95, 255, 255, 255), Color.TRANSPARENT, dp(3)));
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(dp(40), dp(4));
        hlp.gravity = Gravity.CENTER_HORIZONTAL;
        hlp.topMargin = dp(10);
        hlp.bottomMargin = dp(8);
        sheet.addView(handle, hlp);

        // Header row: Bold Title + 48dp Circular Close Button
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(20), dp(4), dp(12), dp(12));

        TextView hdrTitle = new TextView(this);
        hdrTitle.setText(title);
        hdrTitle.setTextColor(COL_TEXT);
        hdrTitle.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        hdrTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
        hdrTitle.setSingleLine(true);
        header.addView(hdrTitle, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        ImageButton closeBtn = new ImageButton(this);
        closeBtn.setImageResource(R.drawable.ic_close);
        closeBtn.setContentDescription(I18n.t("Cerrar", "Close"));
        closeBtn.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        closeBtn.setPadding(dp(11), dp(11), dp(11), dp(11));
        closeBtn.setBackground(rippleBox(COL_SURFACE_2, COL_HAIRLINE, dp(22)));
        closeBtn.setOnClickListener(v -> { haptic(v); dlg.dismiss(); });
        header.addView(closeBtn, new LinearLayout.LayoutParams(dp(42), dp(42)));
        sheet.addView(header);

        View divider = new View(this);
        divider.setBackgroundColor(COL_HAIRLINE);
        sheet.addView(divider, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1));

        // Bounded scrollable content area with safe bottom padding for Android gesture pill
        int screenH = getResources().getDisplayMetrics().heightPixels;
        MaxHeightScrollView sv = new MaxHeightScrollView(this, (int) (screenH * 0.72f));
        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        int botPad = Math.max(dp(24), insetBottomPx + dp(20));
        inner.setPadding(dp(20), dp(16), dp(20), botPad);
        inner.addView(bodyContent, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        sv.addView(inner);
        sheet.addView(sv, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        FrameLayout.LayoutParams slp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM);
        backdrop.addView(sheet, slp);

        dlg.setContentView(backdrop);

        // CRITICAL: Set MATCH_PARENT AFTER setContentView so Android never squishes sheet width in 9:16!
        Window w = dlg.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            w.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
            if (Build.VERSION.SDK_INT >= 28) {
                WindowManager.LayoutParams lp = w.getAttributes();
                lp.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
                w.setAttributes(lp);
            }
        }

        // Smooth hardware-accelerated slide-up entrance
        sheet.setTranslationY(dp(56));
        sheet.setAlpha(0f);
        dlg.show();
        sheet.animate()
                .translationY(0f)
                .alpha(1f)
                .setDuration(190L)
                .setInterpolator(new DecelerateInterpolator(2.0f))
                .start();
        return dlg;
    }

    private TextView makeSectionHeader(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(COL_SECONDARY);
        tv.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        tv.setPadding(dp(2), 0, dp(2), dp(10));
        return tv;
    }

    private Button makeSegmentPill(String label, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        b.setSingleLine(true);
        b.setPadding(dp(8), 0, dp(8), 0);
        b.setOnClickListener(v -> { haptic(v); click.onClick(v); });
        return b;
    }

    private void styleSegmentPill(Button b, boolean active) {
        b.setTextColor(active ? Color.WHITE : COL_SECONDARY);
        b.setBackground(rippleBox(active ? COL_CRIMSON : COL_SURFACE_2,
                active ? COL_CRIMSON : COL_HAIRLINE_HI, dp(12)));
    }

    private Button makeGridAction(String label, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(COL_TEXT);
        b.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        b.setSingleLine(true);
        b.setPadding(dp(12), 0, dp(12), 0);
        b.setBackground(rippleBox(COL_SURFACE_2, COL_HAIRLINE_HI, dp(14)));
        b.setOnClickListener(v -> { haptic(v); click.onClick(v); });
        return b;
    }

    private Button makeActionRow(String label, boolean danger, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setGravity(danger ? Gravity.CENTER : (Gravity.START | Gravity.CENTER_VERTICAL));
        b.setTextColor(danger ? Color.rgb(255, 118, 140) : COL_TEXT);
        b.setTypeface(Typeface.SANS_SERIF, danger ? Typeface.BOLD : Typeface.NORMAL);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        b.setPadding(dp(16), 0, dp(16), 0);
        b.setBackground(rippleBox(
                danger ? COL_CRIMSON_TINT : COL_SURFACE_2,
                danger ? COL_CRIMSON : COL_HAIRLINE,
                dp(14)));
        b.setOnClickListener(v -> { haptic(v); click.onClick(v); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        lp.bottomMargin = dp(8);
        b.setLayoutParams(lp);
        return b;
    }

    private View buildLiveToggleRow(String title, String sub, final BoolGetter state, final Runnable onToggle) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(11), dp(12), dp(11));
        row.setBackground(rippleBox(COL_SURFACE_2, COL_HAIRLINE, dp(12)));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rlp.bottomMargin = dp(8);
        row.setLayoutParams(rlp);

        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        txt.setPadding(0, 0, dp(12), 0);
        TextView t1 = new TextView(this);
        t1.setText(title);
        t1.setTextColor(COL_TEXT);
        t1.setTypeface(Typeface.SANS_SERIF, Typeface.NORMAL);
        t1.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        txt.addView(t1);

        if (sub != null && !sub.isEmpty()) {
            TextView t2 = new TextView(this);
            t2.setText(sub);
            t2.setTextColor(COL_SECONDARY);
            t2.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            txt.addView(t2);
        }
        row.addView(txt, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        final TextView pill = new TextView(this);
        pill.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        pill.setGravity(Gravity.CENTER);
        pill.setMinWidth(dp(56));
        pill.setPadding(dp(12), dp(7), dp(12), dp(7));
        row.addView(pill);

        final Runnable sync = () -> {
            boolean on = state.get();
            pill.setText(on ? I18n.t("Sí", "On") : I18n.t("No", "Off"));
            pill.setTextColor(on ? Color.WHITE : COL_SECONDARY);
            pill.setBackground(box(on ? COL_CRIMSON : COL_BG, on ? COL_CRIMSON : COL_HAIRLINE_HI, dp(10)));
        };
        sync.run();

        row.setOnClickListener(v -> {
            haptic(v);
            onToggle.run();
            sync.run();
        });
        return row;
    }

    private View buildLiveCycleRow(String title, String sub, final StrGetter label, final Runnable onCycle) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(14), dp(11), dp(12), dp(11));
        row.setBackground(rippleBox(COL_SURFACE_2, COL_HAIRLINE, dp(12)));
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rlp.bottomMargin = dp(8);
        row.setLayoutParams(rlp);

        LinearLayout txt = new LinearLayout(this);
        txt.setOrientation(LinearLayout.VERTICAL);
        txt.setPadding(0, 0, dp(12), 0);
        TextView t1 = new TextView(this);
        t1.setText(title);
        t1.setTextColor(COL_TEXT);
        t1.setTypeface(Typeface.SANS_SERIF, Typeface.NORMAL);
        t1.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        txt.addView(t1);

        if (sub != null && !sub.isEmpty()) {
            TextView t2 = new TextView(this);
            t2.setText(sub);
            t2.setTextColor(COL_SECONDARY);
            t2.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            txt.addView(t2);
        }
        row.addView(txt, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        final TextView pill = new TextView(this);
        pill.setText(label.get());
        pill.setTextColor(Color.WHITE);
        pill.setTypeface(Typeface.SANS_SERIF, Typeface.BOLD);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        pill.setPadding(dp(14), dp(7), dp(14), dp(7));
        pill.setBackground(box(COL_CRIMSON, COL_CRIMSON, dp(10)));
        row.addView(pill);

        row.setOnClickListener(v -> {
            haptic(v);
            onCycle.run();
            pill.setText(label.get());
        });
        return row;
    }

    private ImageButton makeVectorIconBtn(int resId, int bgCol, String desc, View.OnClickListener click) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(resId);
        b.setContentDescription(desc);
        b.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        b.setPadding(dp(11), dp(11), dp(11), dp(11));
        b.setBackground(rippleBox(bgCol, bgCol == Color.TRANSPARENT ? Color.TRANSPARENT : COL_HAIRLINE, dp(12)));
        b.setOnClickListener(v -> { haptic(v); click.onClick(v); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(48), dp(48));
        lp.setMarginStart(dp(6));
        b.setLayoutParams(lp);
        return b;
    }

    private Button makeKeyChip(String label, boolean active, View.OnClickListener click) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(Color.WHITE);
        b.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setMinHeight(0); b.setMinimumHeight(0); b.setMinWidth(0); b.setMinimumWidth(0);
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        styleKeyChip(b, active);
        b.setOnClickListener(v -> { haptic(v); click.onClick(v); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(36));
        lp.setMarginEnd(dp(6));
        b.setLayoutParams(lp);
        return b;
    }

    private void styleKeyChip(Button b, boolean active) {
        b.setBackground(rippleBox(active ? COL_CRIMSON : Color.argb(150, 38, 41, 56),
                active ? COL_CRIMSON : COL_HAIRLINE, dp(8)));
    }

    private EditText makeInput(String hint, int inputType) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(COL_MUTED);
        et.setTextColor(COL_TEXT);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        et.setInputType(inputType);
        et.setSingleLine(true);
        et.setPadding(dp(14), dp(10), dp(14), dp(10));
        et.setBackground(box(COL_BG, COL_HAIRLINE_HI, dp(12)));
        return et;
    }

    private static String formatTimeAgo(long ms) {
        long diffSec = Math.max(0L, (System.currentTimeMillis() - ms) / 1000L);
        if (diffSec < 60L) return I18n.t("Ahora", "Just now");
        long min = diffSec / 60L;
        if (min < 60L) return I18n.t("Hace " + min + " min", min + "m ago");
        long hrs = min / 60L;
        if (hrs < 24L) return I18n.t("Hace " + hrs + " h", hrs + "h ago");
        return I18n.t("Hace " + (hrs / 24L) + " d", (hrs / 24L) + "d ago");
    }

    private static GradientDrawable box(int fill, int stroke, int radiusPx) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fill);
        gd.setStroke(1, stroke);
        gd.setCornerRadius(radiusPx);
        return gd;
    }

    private static Drawable rippleBox(int fill, int stroke, int radiusPx) {
        GradientDrawable content = box(fill, stroke, radiusPx);
        return new RippleDrawable(ColorStateList.valueOf(COL_RIPPLE), content, content);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
