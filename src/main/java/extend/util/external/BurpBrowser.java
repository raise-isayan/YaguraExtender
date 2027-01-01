package extend.util.external;

import burp.BurpExtension;
import burp.api.montoya.MontoyaApi;
import extension.burp.BurpConfig;
import extension.burp.BurpVersion;
import extension.helpers.FileUtil;
import extension.helpers.StringUtil;
import extension.helpers.json.JsonUtil;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.annotations.Expose;
import java.io.File;
import java.io.FileFilter;
import java.io.FilenameFilter;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;

/**
 *
 * @author isayan
 */
public class BurpBrowser {

    private final static Logger logger = Logger.getLogger(BurpBrowser.class.getName());

    public final static String BROWSER_PROFILE_DEFAULT = "Default";

    public final static String BROWSER_PROFILE_GUEST = "Guest Profile";

    private final static String CHROMIUM_BROWSER = "burpbrowser";

    private final static String BURP_CHROMIUM_BROWSER = "resources/Browser/";

    private final static Map<String, String> BURP_CHROMIUM_EXTENSIONS = new HashMap<>();

    private final static String BURP_CHROMIUM_PROPERTIES = "/chromium.properties";

    private final static String BURP_CHROMIUM_STATE = "Local State";

    private final static Properties chromium_prop = new Properties();

    static {
        try {
            chromium_prop.load(BurpBrowser.class.getResourceAsStream(BURP_CHROMIUM_PROPERTIES));
            BURP_CHROMIUM_EXTENSIONS.put("ChromiumExtension", "burp-chromium-extension");
            BURP_CHROMIUM_EXTENSIONS.put("DomInvader", "dom-invader");
            BURP_CHROMIUM_EXTENSIONS.put("NavigationRecorder", "navigation-recorder");
            BURP_CHROMIUM_EXTENSIONS.put("NewTab", "new-tab");
        } catch (IOException | java.lang.NullPointerException ex) {
            logger.log(Level.SEVERE, ex.getMessage(), ex);
        }
    }

    private final MontoyaApi api;

    private BurpBrowser(final MontoyaApi api) {
        this.api = api;
    }

    public static BurpBrowser getInstance(final MontoyaApi api) {
        return new BurpBrowser(api);
    }

    public static String getOSArc() {
        String os_arc = null;
        BurpVersion.OSType os = BurpVersion.getOSType();
        BurpVersion.ArcType arc = BurpVersion.getArchType();
        switch (os) {
            case WINDOWS: {
                os_arc = "win";
                break;
            }
            case LINUX: {
                os_arc = "linux";
                break;
            }
            case MAC: {
                os_arc = "macos";
                break;
            }
        }
        switch (arc) {
            case AMD64: {
                if (os == BurpVersion.OSType.MAC) {
                    os_arc += "x64";
                } else {
                    os_arc += "64";
                }
                break;
            }
            case ARM64: {
                os_arc += "arm64";
                break;
            }
        }
        return os_arc;
    }

    public static String getBrowserVersion() {
        String key = getOSArc();
        return chromium_prop.getProperty(key);
    }

    public static Path getBrowseDirectoryPath() {
        Path browserPath = getBaseDirectory().resolve(CHROMIUM_BROWSER);
        File browserDir = browserPath.toFile();
        if (browserDir.exists() && browserDir.list().length > 0) {
            return browserDir.toPath();
        } else {
            Path burpPath = BurpConfig.getBurpSuiteDirectoryPath();
            return burpPath.resolve(CHROMIUM_BROWSER);
        }
    }

    public Path getBrowseUserDataDirectory() {
        Path dir = BurpConfig.getBurpSuiteDirectoryPath();
        Path path = Path.of("pre-wired-browser");
        BurpConfig.EmbeddedBrowser browserConfig = BurpConfig.getEmbeddedBrowser(api);
        if (browserConfig.isAllowSavingBrowserSettings() && !StringUtil.isNullOrEmpty(browserConfig.getBrowserDataDirectory())) {
            path = Path.of(browserConfig.getBrowserDataDirectory());
        }
        return dir.resolve(path);
    }

    public static File [] getBrowseExtensionDirectory() {
        File dir = BurpConfig.getBurpSuiteDirectoryPath().toFile();
        return dir.listFiles(new FilenameFilter() {
            @Override
            public boolean accept(File dir, String name) {
                return BURP_CHROMIUM_EXTENSIONS.values().contains(name);
            }
        });
    }

    public static File [] getBrowseExtensions() {
        Path burpDir = BurpConfig.getBurpSuiteDirectoryPath();
        Path launchJar = getBaseLaunchJar();
        //BurpExtension.api().logging().logToOutput("jar:" + launchJar.toAbsolutePath().toString());
        List<File> paths = new ArrayList<>();
        try {
            String [] extensions = ZipUtil.getSubDirectories(launchJar.toAbsolutePath().toFile(), BURP_CHROMIUM_BROWSER);
            for (String ext : extensions) {
                String fileName = BURP_CHROMIUM_EXTENSIONS.get(ext);
                if (fileName != null) {
                    paths.add(new File(burpDir.toFile(), fileName));
                }
            }
        } catch (IOException ex) {
            logger.log(Level.SEVERE, ex.getMessage(), ex);
        }
        return paths.toArray(File[]::new);
    }

    /**
     * JDK 24 の場合以下の値がnullになる BurpBrowser.class.getResource("/")
     *
     * @return
     *
     */
    public static Path getBaseDirectory() {
        String exe4j = System.getProperty("install4j.appDir");
        if (exe4j != null) {
            File execFile = new File(exe4j);
            return execFile.toPath();
        }
        URL burpJarUrl = BurpBrowser.class.getResource("/");
        if (burpJarUrl != null) {
            File path = new File(ZipUtil.getBaseJar(burpJarUrl));
            return path.getParentFile().toPath();
        }
        String command = System.getProperty("sun.java.command");
        if (command != null) {
            File execFile = new File(command);
            return execFile.getParentFile().toPath();
        }
        return null;
    }

    public static Path getBaseLaunchJar() {
        String exe4j = System.getProperty("exe4j.launchName");
        if (exe4j != null) {
            File execFile = new File(exe4j);
            File execFileJar [] = execFile.getParentFile().listFiles(new FilenameFilter() {
                @Override
                public boolean accept(File dir, String name) {
                    return (name.endsWith(".jar"));
                }
            });
            if (execFileJar.length > 0) {
                return execFileJar[0].toPath();
            }
        }
        String command = System.getProperty("sun.java.command");
        if (command != null) {
            File execFile = new File(command);
            return execFile.toPath();
        }
        return null;
    }

    public static Path getBrowsePath() {
        String chromeExec = "";
        BurpVersion.OSType os = BurpVersion.getOSType();
        Path browserDir = getBrowseDirectoryPath().resolve(getBrowserVersion());
        switch (os) {
            case WINDOWS: {
                chromeExec = "chrome.exe";
                break;
            }
            case LINUX: {
                chromeExec = "chrome";
                break;
            }
            case MAC: {
                Path chromeDir = browserDir.resolve("Chromium.app");
                if (chromeDir.toFile().exists()) {
                    chromeExec = "Chromium.app/Contents/MacOS/Chromium";
                } else {
                    chromeExec = "Burp Browser.app/Contents/MacOS/Burp Browser";
                }
                break;
            }
        }
        return browserDir.resolve(chromeExec);
    }

    public static void copyBrowserExtension() throws IOException {
        Path burpDir = BurpConfig.getBurpSuiteDirectoryPath();
        Path launchJar = getBaseLaunchJar();
        String [] extensions = ZipUtil.getSubDirectories(launchJar.toAbsolutePath().toFile(), BURP_CHROMIUM_BROWSER);
        for (String ext : extensions) {
            String  fileName = BURP_CHROMIUM_EXTENSIONS.get(ext);
            if (fileName != null) {
                File browserExtensions = new File(burpDir.toFile(), fileName);
                if (!browserExtensions.exists()) {
                    browserExtensions.mkdir();
                    ZipUtil.decompressZip(launchJar.toFile(), browserExtensions, BURP_CHROMIUM_BROWSER + ext);
                }
            }
        }
    }

    public List<String> getBrowserExecAndArgs(String profileKey, int port) {
        File [] extensionFiles = getBrowseExtensions();
        String extensions =  Arrays.stream(extensionFiles).map(x -> x.getAbsolutePath()).collect(Collectors.joining(","));
        //BurpExtension.api().logging().logToOutput("args;" + extensions);
        // chrome://version/ から情報取得
        final List<String> CHROME_ARGS = List.of(
                "--disable-ipc-flooding-protection",
                "--disable-xss-auditor",
                "--disable-bundled-ppapi-flash",
                "--disable-plugins-discovery",
                "--disable-default-apps",
                "--disable-prerender-local-predictor",
                "--disable-sync",
                "--disable-breakpad",
                "--disable-crash-reporter",
                "--disable-prerender-local-predictor",
                "--disk-cache-size=0",
                "--disable-settings-window",
                "--disable-notifications",
                "--disable-speech-api",
                "--disable-file-system",
                "--disable-presentation-api",
                "--disable-permissions-api",
                "--disable-new-zip-unpacker",
                "--disable-media-session-api",
                "--no-experiments",
                "--no-events",
                "--no-first-run",
                "--no-default-browser-check",
                "--no-pings",
                "--no-service-autorun",
                "--media-cache-size=0",
                "--use-fake-device-for-media-stream",
                "--dbus-stub",
                "--disable-background-networking",
                "--disable-features=ChromeWhatsNewUI,HttpsUpgrades,ImageServiceObserveSyncDownloadStatus,LensOverlay,RenderDocument,SessionRestoreInfobar,TrackingProtection3pcd",
                String.format("--proxy-server=localhost:%d", port),
                "--proxy-bypass-list=<-loopback>",
                "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36",
                String.format("--user-data-dir=%s", getBrowseUserDataDirectory().toString()),
                String.format("--profile-directory=%s", profileKey),
                "--ignore-certificate-errors",
                String.format("--load-extension=%s", extensions),
                "chrome://newtab"
        );
        List<String> chromeExecAndArg = new ArrayList<>();
        chromeExecAndArg.add(getBrowsePath().toString());
        chromeExecAndArg.addAll(CHROME_ARGS);
        return chromeExecAndArg;
    }

    public File[] getBrowserProfileDirectory() {
        File file = getBrowseUserDataDirectory().toFile();
        File[] profiles = file.listFiles(new FileFilter() {

            @Override
            public boolean accept(File pathname) {
                return pathname.isDirectory() && pathname.getName().startsWith("Profile ");
            }

        });
        profiles = (profiles == null) ? new File[]{} : profiles;
        Arrays.sort(profiles, new Comparator<File>() {
            @Override
            public int compare(File f1, File f2) {
                try {
                    int p1 = Integer.parseInt(f1.getName().substring("Profile ".length()));
                    int p2 = Integer.parseInt(f2.getName().substring("Profile ".length()));
                    return p1 - p2;
                } catch (NumberFormatException ex) {
                    return f1.getName().compareTo(f2.getName());
                }
            }
        });
        return profiles;
    }

    public void openBrowser(String profileKey, int port) {
        try {
            List<String> chromeExeAndArg = getBrowserExecAndArgs(profileKey, port);
            ProcessBuilder process = new ProcessBuilder(chromeExeAndArg);
            process.start();
        } catch (IOException ex) {
            logger.log(Level.SEVERE, ex.getMessage(), ex);
            JOptionPane.showMessageDialog(null, ex.getMessage());
        }
    }

    private Path getBrowserProfilePath() {
        Path path = getBrowseUserDataDirectory();
        return path.resolve(BURP_CHROMIUM_STATE);
    }

    public Map<String, BrowserProfile> getBrowserProfile() {
        try {
            Path path = getBrowserProfilePath();
            return getBrowserProfile(path);
        } catch (IOException ex) {
            File[] profiles = this.getBrowserProfileDirectory();
            Map<String, BrowserProfile> order_profile = new LinkedHashMap<>();
            for (File p : profiles) {
                BrowserProfile profile = new BrowserProfile();
                profile.setName(p.getName());
                order_profile.put(p.getName(), profile);
            }
            return order_profile;
        }
    }

    /**
     *
     * @param path
     * @return
     * @throws java.io.IOException
     */
    protected static Map<String, BrowserProfile> getBrowserProfile(final Path path) throws IOException {
        String config = FileUtil.stringFromFile(path.toFile(), StandardCharsets.UTF_8);
        JsonObject root_json = JsonUtil.parseJsonObject(config);
        JsonObject profile_info = root_json.getAsJsonObject("profile").getAsJsonObject("info_cache");
        JsonArray profiles_order = root_json.getAsJsonObject("profile").getAsJsonArray("profiles_order");
        Map<String, JsonElement> profile_map = profile_info.asMap();
        Map<String, BrowserProfile> browser_profile = new LinkedHashMap<>();
        for (int i = 0; i < profiles_order.size(); i++) {
            JsonElement profile_key_json = profiles_order.get(i);
            String profile_key = profile_key_json.getAsString();
            if (profile_key.startsWith("Profile ")) {
                JsonElement profile_entry = profile_map.get(profile_key);
                BrowserProfile prowserProfile = JsonUtil.jsonFromJsonElement(profile_entry, BrowserProfile.class, true);
                prowserProfile.setProfileKey(profile_key);
                browser_profile.put(profile_key, prowserProfile);
            }
        }
        return browser_profile;
    }

    public static class BrowserProfile {

        public final static BrowserProfile DEFAULT;
        public final static BrowserProfile GUEST;

        static {
            DEFAULT = new BrowserProfile();
            DEFAULT.profileKey = BROWSER_PROFILE_DEFAULT;
            DEFAULT.name = BROWSER_PROFILE_DEFAULT;
            GUEST = new BrowserProfile();
            GUEST.profileKey = BROWSER_PROFILE_GUEST;
            GUEST.name = BROWSER_PROFILE_GUEST;
        }

        private String profileKey;

        /**
         * @return the profile
         */
        public String getProfileKey() {
            return this.profileKey;
        }

        /**
         * @param profileKey the profile to set
         */
        public void setProfileKey(String profileKey) {
            this.profileKey = profileKey;
        }

        @Expose
        private String name;

        /**
         * @return the name
         */
        public String getName() {
            return this.name;
        }

        /**
         * @param name the name to set
         */
        public void setName(String name) {
            this.name = name;
        }

        @Override
        public String toString() {
            return this.name;
        }

    }

}
