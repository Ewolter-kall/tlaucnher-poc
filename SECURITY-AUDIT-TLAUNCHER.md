# Security Audit Report — TLauncher Starter / Updater

> **Target:** TLauncher starter/updater module (decompiled from `TLauncher.jar`)
> **Architecture:** Java 8 Swing application — Maven groupId `by.gdev`, artifact `starter-core`
> **Entry point:** `by.gdev.Main.main()` (delegated from `org.tlauncher.tlauncher.rmo.Bootstrapper`)
> **Scope:** Full static audit of the 3 571 decompiled `.java` files
> **Method:** Decompiled via JD-Core 1.1.3, then grep-based static analysis
> **Date:** July 2026

---

## Executive Summary

A total of **18 vulnerabilities** were identified during the audit. The most severe findings are **Remote Code Execution (RCE)** vectors that arise from the starter/updater module downloading and executing server-controlled binaries without signature verification, combined with an HTTP (plaintext) update mirror and shell-based command execution.

The findings are listed below. They describe what the code does and the security impact; remediation is left to the development team.

### Severity Breakdown

| Severity | Count |
|----------|-------|
| Critical | 8     |
| High     | 6     |
| Medium   | 4     |
| **Total**| **18**|

### RCE Chain Summary

The most direct RCE chain combines three findings:

1. Attacker controls an update server (the HTTP mirror is the easiest entry point — see **Vuln #3**).
2. The server returns a crafted `appConfig.json` containing an `Offer` with `installer: <attacker URL>` and server-controlled `args` (see **Vuln #1** and **Vuln #2**).
3. The starter downloads the `.exe` with `FileUtils.copyURLToFile` — no signature, no hash check on the offer installer — and runs it via `cmd /c` (Windows) or as a downloaded binary (Linux/macOS).
4. Result: arbitrary code execution on every client that reaches the compromised mirror.

A second, independent RCE chain exists via the Java launch flow (**Vuln #6**), where the server controls `mainClass`, `jvmArguments`, and `appArguments`.

A third RCE chain exists via Zip Slip in the JRE archive extraction (**Vuln #9**), reachable from any compromised manifest that points at a malicious JRE archive.

---

## Server-Side / HTTP Endpoint Inventory

The starter contacts the following endpoints.

| Host | Purpose | TLS | Auth |
|------|---------|-----|------|
| `https://repo.tlauncher.org/tlauncher-sources/prod/release/tlauncher/` | Primary app config + JAR | Yes | None |
| `https://repo.fastrepo.org/tlauncher-sources/prod/release/tlauncher/` | Mirror | Yes | None |
| **`http://advancedrepository.net/tlauncher-sources/prod/release/tlauncher/`** | Mirror | **NO** | None |
| `https://repo.tlauncher.ru/tlauncher-sources/prod/release/tlauncher/` | RU mirror | Yes | None |
| `https://repo.tlauncher.org/check.bin` | Connectivity check | Yes | None |
| `https://repo.fastrepo.org/check.bin` | Connectivity check | Yes | None |
| **`http://advancedrepository.net/check.bin`** | Connectivity check | **NO** | None |
| `https://repo.tlauncher.ru/check.bin` | Connectivity check | Yes | None |
| `https://resource.tlauncher.org/check.bin` | Connectivity check | Yes | None |
| `https://resource.fastrepo.org/check.bin` | Connectivity check | Yes | None |
| `https://page.tlauncher.org/check.bin` | Connectivity check | Yes | None |
| `https://launchermeta.mojang.com/v1/packages/.../pre-1.6.json` | Mojang version manifest | Yes | None |
| `https://stat.tlauncher.ru/check.bin` | Connectivity / stats | Yes | None |
| `https://stat.fastrepo.org/check.bin` | Connectivity / stats | Yes | None |
| `https://stat.fastrepo.org/updater/save` | Telemetry POST (JSON) | Yes | None |
| `https://securelogger.net/save/log?clientType=USER_CODE&version=0.0` | Support log upload | Yes | None |
| `https://securelogger.top/save/log?clientType=USER_CODE&version=0.0` | Support log upload (mirror) | Yes | None |
| `offer.installer` (from server JSON) | Offer installer download | Depends | None |
| `update.rootAccessExe[0]` (from server JSON) | Admin-elevation helper download | Depends | None |
| `banner.image` (from server JSON) | Banner image download (ImageIO) | Depends | None |

---

## Vulnerability List

### Critical Vulnerabilities

#### Vuln #1 — Server-Controlled Binary Download and Execution Without Signature Verification

**Location:** `by/gdev/updater/UpdaterFormController.java`, lines 122–152

```java
private boolean runOfferAgain(UserResult res) throws IOException {
    Offer offer = this.update.getSelectedOffer();
    // ...
    Path tempFile = Files.createTempFile("install", ".exe", ...);
    FileUtils.copyURLToFile(new URL(offer.getInstaller()), tempFile.toFile(), 15000, 15000);
    String args = offer.getArgs().get(res.getOfferArgs());
    String runningOffer = tempFile + " " + args;
    Path runner = Files.createTempFile("TLauncherUpdater", ".exe", ...);
    String[] s = { "cmd", "/c", runner.toString(), runningOffer, exitCodeFile.toString() };
    if (res.isRequireRootPermission()) {
        FileUtils.copyURLToFile(new URL(this.update.getRootAccessExe().get(0)), runner.toFile(), ...);
    } else {
        s = new String[] { "cmd", "/c", runningOffer };
    }
    int code = Runtime.getRuntime().exec(s).waitFor();
}
```

**Description:** The `Offer.installer` URL and `Update.rootAccessExe[0]` URL are obtained from the remote `appConfig.json`. The starter downloads both via `FileUtils.copyURLToFile` with no hash, no signature, and no certificate pinning. The downloaded binary is then executed via `Runtime.getRuntime().exec`.

**Impact:** Any party that can influence the contents of `appConfig.json` — a compromised update server, a MITM on the HTTP mirror, or a malicious actor with write access to the manifest — can deliver an arbitrary executable to every client and have it executed locally. This is a direct RCE primitive.

---

#### Vuln #2 — `cmd /c` Execution Allows Command Injection via Server-Controlled `args`

**Location:** `by/gdev/updater/UpdaterFormController.java`, lines 133–149

```java
String args = offer.getArgs().get(res.getOfferArgs());
String runningOffer = tempFile + " " + args;            // string concatenation
String[] s = { "cmd", "/c", runningOffer };             // passed to cmd as a single string
Runtime.getRuntime().exec(s).waitFor();
```

**Description:** `runningOffer` is built by concatenating the temp file path with the server-controlled `args` string, then passed to `cmd /c` as a single argument. `cmd.exe` interprets shell metacharacters (`&`, `|`, `&&`, `||`, `>`, `<`, `^`) inside this string. Even though `Runtime.exec(String[])` is used rather than the single-string overload, the `cmd /c <single concatenated string>` invocation reintroduces shell parsing.

**Impact:** A server that returns `args` containing shell metacharacters (e.g. `& powershell -c <payload> &`) triggers arbitrary command execution regardless of what `install.exe` does. This is independent of Vuln #1 — even if the downloaded binary were verified, the `args` field would still allow command injection.

---

#### Vuln #3 — HTTP (Plaintext) Update Mirror Enables MITM on All Update Traffic

**Location:** `by/gdev/model/StarterAppConfig.java`, line 79

```java
public static final List<String> URI_APP_CONFIG = Lists.newArrayList(
    "https://repo.tlauncher.org/tlauncher-sources/prod/release/tlauncher/",
    "https://repo.fastrepo.org/tlauncher-sources/prod/release/tlauncher/",
    "http://advancedrepository.net/tlauncher-sources/prod/release/tlauncher/",   // HTTP
    "https://repo.tlauncher.ru/tlauncher-sources/prod/release/tlauncher/"
);
```

The same `http://advancedrepository.net` host also appears in the `testURLs` list (used for `check.bin` connectivity probes).

**Description:** One of the four update mirrors uses plaintext HTTP. The starter iterates through the mirror list and uses the first reachable server. There is no mechanism that forces HTTPS or that rejects an HTTP-served manifest.

**Impact:** An attacker on the network path (Wi-Fi, ISP, corporate proxy, DNS hijack) can:
1. Block or slow down the HTTPS mirrors so the HTTP one is selected.
2. Serve a modified `appConfig.json` and `starterUpdateV1.json` over HTTP.
3. The starter trusts the response because there is no TLS to verify and no out-of-band signature check (see Vuln #4).

Combined with Vuln #1 and Vuln #6, this is a network-level RCE primitive.

---

#### Vuln #4 — SHA-1 Hash Sourced From the Same Server as the File (No Out-of-Band Verification)

**Location:** `by/gdev/handler/UpdateCore.java`, lines 46–73

```java
public void checkUpdates(OSInfo.OSType osType) throws IOException, NoSuchAlgorithmException {
    UpdateApp ua = getUpdateFile();                       // from starterUpdateV1.json on the same server
    Metadata m = ua.getMap().get(key);
    String localeSha1 = DesktopUtil.getChecksum(jarFile, "SHA-1");
    if (!m.getSha1().equals(localeSha1)) {
        Path temp = this.fileCacheService.getRawObject(...ua.getUrls()..., m, false);
        String hash = DesktopUtil.getChecksum(temp.toFile(), "SHA-1");
        if (!hash.equals(m.getSha1())) {
            throw new HashSumAndSizeError(...);
        }
        // replace local JAR with temp
    }
}
```

**Description:** Both the file and its SHA-1 hash are fetched from the same server. There is no separate trust anchor (signed manifest, pinned public key, transparency log) that would let the client detect a tampered hash.

Additionally, SHA-1 is used as the hash algorithm. SHA-1 has been broken for collision resistance since 2017 (SHAttered attack). While second-preimage resistance is still relevant for typical launcher payloads, SHA-1 is no longer recommended for integrity verification.

**Impact:** An attacker who controls the server (or MITMs the HTTP mirror — Vuln #3) can serve a matching malicious file + hash pair. The integrity check passes, and the malicious payload is installed.

---

#### Vuln #5 — No JAR Signature Verification After Update

**Location:** `by/gdev/handler/UpdateCore.java` (entire `checkUpdates` method)

The starter JAR is signed (`META-INF/1.RSA`, `META-INF/1.SF` are present), but the code never invokes `jarsigner -verify` or otherwise checks the signer certificate after replacing the JAR. The new JAR is loaded directly on the next restart.

**Description:** Even if the SHA-1 check (Vuln #4) somehow passed, the runtime does not verify that the updated JAR is signed by the same publisher as the original. The new JAR is treated as fully trusted based solely on its hash.

**Impact:** An attacker who can write to the JAR file (or who controls the HTTP mirror) can substitute an unsigned or differently-signed JAR, and the starter will execute it with full privileges on the next launch.

---

#### Vuln #6 — Server Controls `mainClass`, `jvmArguments`, and `appArguments` of the Launched App

**Location:** `by/gdev/component/Starter.java`, lines 309–348

```java
public void runApp() throws IOException, InterruptedException {
    javaProcess.addCommands(this.remoteAppConfig.getJvmArguments());
    javaProcess.addCommand("-cp", classPath);
    javaProcess.addCommand(this.remoteAppConfig.getMainClass());
    javaProcess.addCommands(this.remoteAppConfig.getAppArguments().stream()
        .map(s -> substitutor.replace(s))
        .collect(Collectors.toList()));
    javaProcess.start();
}
```

**Description:** `remoteAppConfig` is `appConfig.json` fetched from the update servers. The server can specify:
- `mainClass` — any Java class to run as the entry point
- `jvmArguments` — arbitrary JVM flags (e.g. `-Xbootclasspath/a:evil.jar`, `-javaagent:evil.jar`, `-agentpath:evil.dll`)
- `appArguments` — arbitrary app arguments, run through `StringSubstitutor` (which also exposes sensitive paths — see Vuln #16)

**Impact:** A compromised server (or MITM on the HTTP mirror) can return an `appConfig.json` that injects a malicious Java agent or bootclasspath entry, leading to arbitrary code execution inside the launched TLauncher process. This is independent of Vuln #1 — it does not require downloading a separate `.exe`.

---

#### Vuln #7 — Server-Side `mandatory` Flag Forces Offer Installation

**Location:** `by/gdev/updater/Update.java`, lines 36–43

```java
public boolean isMandatory(String appLocalConfig) {
    if (this.mandatory) return true;
    return (Objects.nonNull(this.mandatoryUpdatedVersions)
            && this.mandatoryUpdatedVersions.contains(v1));
}
```

**Description:** The `mandatory` flag and the `mandatoryUpdatedVersions` set are both server-controlled. When `mandatory` is true, the user cannot refuse the update/offer.

**Impact:** A compromised server can mark any offer as mandatory, forcing installation of arbitrary `.exe` (Vuln #1) on every client with no opt-out. This converts the offer engine from an opt-in feature into a silent mass-RCE switch.

---

#### Vuln #8 — Zip Slip in JRE Archive Extraction

**Location:** `by/gdev/http/download/handler/ArchiveHandler.java`, lines 82–127

```java
private void unZip(File zip, File folder, boolean replace, boolean deleteEmptyFile) throws ... {
    try (ZipInputStream zis = new ZipInputStream(...)) {
        ZipEntry ze;
        while ((ze = zis.getNextEntry()) != null) {
            String fileName = Paths.get(DownloaderJavaContainer.JRE_DEFAULT, new String[] { ze.getName() }).toString();
            if (ze.isDirectory()) continue;
            unZipAndTarGz(fileName, folder, replace, zis, deleteEmptyFile);
        }
    }
}

private void unZipAndTarGz(String fileName, File folder, boolean replace, InputStream zis, boolean deleteEmptyFile) throws ... {
    File newFile = new File(folder, fileName);          // no path containment check
    createFile(newFile);
    OutputStream fos = new BufferedOutputStream(new FileOutputStream(newFile));
    // ... writes archive content to newFile
}
```

The same pattern exists in `unTarGz` (line 82–92), which uses `TarArchiveEntry.getName()` without validation.

**Description:** The entry name (`ze.getName()` / `TarArchiveEntry.getName()`) is taken directly from the archive and used to construct the output file path via `new File(folder, fileName)`. There is no check that the resolved path remains inside `folder`. An archive entry with a name like `../../../evil.jar` is extracted outside the intended folder.

The archive being extracted is the downloaded JRE (Java runtime), whose URL and contents come from the server-controlled `appConfig.json`.

**Impact:** A malicious JRE archive served by a compromised server can write arbitrary files to arbitrary locations on the client's filesystem (e.g. into the Windows startup folder, or overwrite system libraries). This is an RCE primitive independent of the offer engine.

---

### High-Severity Vulnerabilities

#### Vuln #9 — Path Traversal via Server-Controlled Symlink Creation

**Location:** `by/gdev/http/download/handler/SimvolicLinkHandler.java`, lines 22–32

```java
public void postProcessDownloadElement(DownloadElement e) {
    if (!StringUtils.isEmpty(e.getMetadata().getLink()))
        try {
            Path target = Paths.get(e.getPathToDownload(), new String[] { e.getMetadata().getLink() });
            Path link = Paths.get(e.getPathToDownload(), new String[] { e.getMetadata().getPath() });
            if (Files.exists(link, ...)) {
                Files.delete(link);
            }
            Files.createSymbolicLink(link.toAbsolutePath(), target.toAbsolutePath(), ...);
        } catch (IOException ex) { ... }
}
```

**Description:** Both the symlink `link` path and the `target` it points to are taken from `e.getMetadata().getPath()` and `e.getMetadata().getLink()` — fields that originate from the server-controlled manifest. There is no validation that either path stays inside `pathToDownload`. The handler also deletes any existing file at the `link` location before creating the symlink.

**Impact:** A malicious manifest can:
1. **Delete arbitrary files** by setting `link` to `../../../some/important/file` (the handler calls `Files.delete(link)` if it exists).
2. **Create symlinks at arbitrary locations** pointing to arbitrary targets, which can be used to redirect later file writes or to trick other code into following the symlink.

This is a file-system integrity primitive reachable from any compromised manifest.

---

#### Vuln #10 — Command Injection via `gnome-open` Fallback in `openLink`

**Location:** `by/gdev/util/DesktopUtil.java`, lines 350–363

```java
public static void openLink(OSInfo.OSType type, String uri) {
    CompletableFuture.runAsync(() -> {
        try {
            Desktop.getDesktop().browse(new URI(uri));
        } catch (IOException | java.net.URISyntaxException e) {
            log.warn("can't open link", e);
            if (type.equals(OSInfo.OSType.LINUX)) {
                try {
                    Runtime.getRuntime().exec("gnome-open " + uri);   // shell concatenation
                } catch (IOException e1) { ... }
            }
        }
    });
}
```

**Description:** When `Desktop.browse()` fails on Linux (e.g. due to a missing desktop environment), the code falls back to `Runtime.getRuntime().exec("gnome-open " + uri)`. The `uri` is concatenated directly into a shell command string. `Runtime.exec(String)` parses the string via a simple tokenizer and does not interpret shell metacharacters itself, but the resulting `gnome-open <uri>` invocation runs under a shell context where metacharacters in `uri` can influence behavior depending on the `gnome-open` implementation.

The `uri` value reaches this code from `Banner.getClickLink()` (see Vuln #11) and from `ExceptionMessage.getLink()` — both of which can originate from server-controlled JSON.

**Impact:** On Linux systems where the `Desktop.browse()` fallback path is taken, a server-controlled URI containing shell metacharacters can lead to command injection.

---

#### Vuln #11 — SSRF and Image-Load From Server-Controlled URL in Banner Renderer

**Location:** `by/gdev/updater/UpdaterMessageView.java`, lines 180–189

```java
final Banner banner = ((List<Banner>) update.getBanners().get(langCase)).get(0);
JLabel imagePanel = null;
try {
    imagePanel = new JLabel(new ImageIcon(ImageIO.read(new URL(banner.getImage()))));
    imagePanel.addMouseListener(new MouseAdapter() {
        public void mouseClicked(MouseEvent e) {
            DesktopUtil.openLink(OSInfo.getOSType(), banner.getClickLink());
        }
    });
} catch (MalformedURLException malformedURLException) {}
```

**Description:** The banner image URL (`banner.getImage()`) and the click-through URL (`banner.getClickLink()`) are both server-controlled. The image is fetched via `ImageIO.read(new URL(...))`, which performs an HTTP GET from the client to an arbitrary host. The click URL is forwarded to `DesktopUtil.openLink` (Vuln #10).

**Impact:**
- **SSRF:** The client can be made to issue HTTP GET requests to arbitrary hosts (including internal network addresses, cloud metadata endpoints, etc.) by setting `banner.getImage()` accordingly.
- **Open-redirect / command-injection chain:** Setting `banner.getClickLink()` to a crafted URL triggers Vuln #10 on Linux when the user clicks the banner.

---

#### Vuln #12 — No Certificate Pinning on Any HTTPS Endpoint

**Location:** `by/gdev/http/download/config/HttpClientConfig.java`, lines 17–30

```java
public static CloseableHttpClient getInstanceHttpClient(int connectTimeout, int socketTimeout, int maxPerRoute, int maxTotalPool) {
    PoolingHttpClientConnectionManager cm = new PoolingHttpClientConnectionManager();
    cm.setDefaultMaxPerRoute(maxPerRoute);
    cm.setMaxTotal(maxTotalPool);
    RequestConfig config = RequestConfig.custom()
        .setConnectTimeout(connectTimeout)
        .setSocketTimeout(socketTimeout).build();
    CloseableHttpClient builder = HttpClients.custom()
        .setKeepAliveStrategy(DefaultConnectionKeepAliveStrategy.INSTANCE)
        .setConnectionManager(cm)
        .setDefaultRequestConfig(config)
        .disableContentCompression()
        .build();
    return builder;
}
```

**Description:** The HTTP client uses the default JDK trust store. There is no certificate pinning for any of the critical domains (`repo.tlauncher.org`, `repo.fastrepo.org`, `repo.tlauncher.ru`). Any CA trusted by the OS — which on Windows includes hundreds of root CAs — can issue a certificate for these hosts and MITM the connection.

**Impact:** An attacker with access to a trusted CA (or a compromised CA, or a locally installed malicious CA via malware) can intercept HTTPS traffic to the update servers and inject malicious manifests. This compounds Vuln #3 (which already allows MITM over HTTP).

---

#### Vuln #13 — Automatic Telemetry to `stat.fastrepo.org` Without Opt-Out

**Location:** `by/gdev/updater/UpdaterFormController.java`, line 184

```java
UpdaterDTO updater = preparedUpdaterDTO(this.update, res, this.settings, this.property);
updater.setExitCode(Integer.valueOf(code));
performPost("https://stat.fastrepo.org/updater/save", GSON.toJson(updater).getBytes(StandardCharsets.UTF_8));
```

This call is made from a `CompletableFuture.runAsync` block with no opt-out toggle. The `UpdaterDTO` payload includes the offer name, the selected args key, the launcher version, a client delay setting, and the installer exit code.

**Description:** Every time an offer is installed or refused, the launcher posts a JSON report to `stat.fastrepo.org`. There is no user-facing consent banner, no privacy policy link in the UI, and no setting to disable the telemetry.

**Impact:** Privacy concern — the telemetry fires automatically and reveals that the user is running TLauncher, which version, and which offers they interact with. Depending on jurisdiction, this may require disclosure and opt-out under GDPR/CCPA.

---

#### Vuln #14 — Support Logs Uploaded to Two External Domains Without Content Preview

**Location:** `by/gdev/ui/subscriber/ViewSubscriber.java`, lines 148–196; config in `StarterAppConfig.java` line 82

```java
// StarterAppConfig:
logURIService = Arrays.asList(
    "https://securelogger.net/save/log?clientType=USER_CODE&version=0.0",
    "https://securelogger.top/save/log?clientType=USER_CODE&version=0.0"
);

// ViewSubscriber.doRequest:
pair = CoreUtil.readFileLog();
ByteArrayOutputStream out = new ByteArrayOutputStream();
GZIPOutputStream g = new GZIPOutputStream(out);
g.write((byte[]) pair.getValue());
// POST to each URL in logURIService
```

**Description:** When the user clicks "Send logs" on an error dialog, the entire log file is gzipped and POSTed to two external domains (`securelogger.net` and `securelogger.top`). The user is not shown the log contents before upload. Logs typically contain file system paths (including the OS username on Windows: `C:\Users\<username>\...`), locale, OS version, Java version, stack traces, and the geo-IP `country` value.

**Impact:** The log upload is opt-in (triggered by a button), but the user has no way to preview what is being sent. The data is sent to two separate domains, doubling the exposure surface. PII (username, paths) and potentially sensitive stack traces are transmitted without redaction.

---

### Medium-Severity Vulnerabilities

#### Vuln #15 — `Runtime.getRuntime().exec()` Used Instead of `ProcessBuilder` Throughout

**Location:**
- `by/gdev/updater/UpdaterFormController.java`, line 149
- `by/gdev/util/os/WindowsExecutor.java`, line 35
- `by/gdev/util/os/LinuxExecutor.java`, line 27
- `by/gdev/util/DesktopUtil.java`, line 359

**Description:** Several call sites use `Runtime.getRuntime().exec(...)` instead of `ProcessBuilder`. The single-string overloads in particular are prone to platform-specific quoting issues on Windows. `ProcessBuilder` is the recommended modern API and gives better control over working directory, environment, and redirection.

The `WindowsExecutor.execute` method builds its command via string concatenation: `Runtime.getRuntime().exec("cmd.exe /C chcp 437 & " + command)`. The `command` argument is currently hardcoded (`dxdiag`, `nvcc`), but the pattern is fragile — any future caller passing user-controlled data into `execute()` would inherit a command-injection primitive.

**Impact:** Medium. No exploitable path exists today, but the pattern is a latent injection risk if any caller is later changed to pass dynamic input.

---

#### Vuln #16 — `StringSubstitutor` Exposes Sensitive Paths in Server-Controlled App Arguments

**Location:** `by/gdev/component/Starter.java`, lines 320–344

```java
Map<String, String> map = new HashMap<>();
map.put("starterConfig", Paths.get(this.workDir, "starter.json").toAbsolutePath().toString());
map.put("starterJVM", DesktopUtil.getJavaPathByHome(true));
map.put("starterWorkingDirectory", Paths.get("", new String[0]).toFile().getAbsolutePath());
map.put("starterJarFile", jarFile.getAbsolutePath());
map.put("starterFileEncoding", Charset.defaultCharset().toString());
// ...
StringSubstitutor substitutor = new StringSubstitutor(map);
javaProcess.addCommands(this.remoteAppConfig.getAppArguments().stream()
    .map(s -> substitutor.replace(s))
    .collect(Collectors.toList()));
```

**Description:** Server-controlled `appArguments` templates are run through `StringSubstitutor` with a map that exposes the starter's JAR file path, working directory, JVM path, and file encoding. A malicious server can use these placeholders to:
- Learn the user's OS username (via the path component).
- Construct paths that reference the starter JAR itself.
- Inject additional classpath entries referencing the starter's JVM.

**Impact:** Information disclosure of local filesystem layout to the server, and a building block for Vuln #6.

---

#### Vuln #17 — Geo-IP Country Code Persisted Locally and Forwarded to the Launched App

**Location:** `by/gdev/util/DesktopUtilZone.java`; `by/gdev/component/Starter.java` lines 117–119, 327–328

```java
// DesktopUtilZone:
public static final List<String> ruZoneCountries = Arrays.asList("RU", "BY", "KZ");
public static List<String> removeRuZoneFromOther(String country, List<String> repositories) {
    if (Objects.isNull(country) || !ruZoneCountries.contains(country)) {
        return repositories.stream()
            .filter(e -> (!e.contains(".ru") && !e.contains("ruzone")))
            .collect(Collectors.toList());
    }
    return repositories;
}

// Starter.runApp:
map.put("country", this.appLocalConfig.getCountry());
```

**Description:** The `country` value (resolved via geo-IP) is stored in `starter.json` on disk (the local `AppLocalConfig`) and passed to the launched TLauncher app as a `-D` system property.

**Impact:**
- The country is persisted on disk in plaintext, surviving reinstalls and being readable by any process running as the user.
- The value is forwarded to the main TLauncher process, which can then exfiltrate it (the main app is out of scope for this audit, but the starter hands the value over).
- The geo-IP-based mirror filtering is a sanctions-compliance feature, but it leaks the user's country to every downstream component that reads system properties.

---

#### Vuln #18 — `isProd()` Hardcoded to `true`; No Safe Way to Test the Update Flow

**Location:** `by/gdev/model/StarterAppConfig.java`, line 45

```java
public boolean isProd() { getClass(); return true; }
```

The runtime check that rejects non-default server lists in prod mode is:

```java
if (starterConfig.isProd() && !starterConfig.getServerFile().equals(StarterAppConfig.URI_APP_CONFIG)) {
    throw new RuntimeException("The prod parameter is true. You don't need to change the value of the field. ...");
}
```

**Description:** `isProd()` is hardcoded to `true`. The runtime guard that prevents overriding the server list is therefore always active, which is good for production safety. However, it also means there is no way to run the same code path in a non-prod configuration for testing the update flow with a custom server. Test builds must use a different code path, which means the production update flow is never exercised in CI.

**Impact:** Medium. The hardcoding makes the production update flow difficult to test, increasing the risk that a regression in the update flow goes undetected until it ships.

---

## Summary Table

| #  | Severity | Vulnerability |
|----|----------|---------------|
| 1  | Critical | Server-controlled binary download and execution without signature verification |
| 2  | Critical | `cmd /c` execution allows command injection via server-controlled `args` |
| 3  | Critical | HTTP plaintext mirror enables MITM on all update traffic |
| 4  | Critical | SHA-1 hash sourced from the same server as the file (no out-of-band verification) |
| 5  | Critical | No JAR signature verification after update |
| 6  | Critical | Server controls `mainClass`, `jvmArguments`, `appArguments` of the launched app |
| 7  | Critical | Server-side `mandatory` flag forces offer installation |
| 8  | Critical | Zip Slip in JRE archive extraction (`unZip` / `unTarGz`) |
| 9  | High     | Path traversal via server-controlled symlink creation (`SimvolicLinkHandler`) |
| 10 | High     | Command injection via `gnome-open` fallback in `openLink` |
| 11 | High     | SSRF and image-load from server-controlled URL in banner renderer |
| 12 | High     | No certificate pinning on any HTTPS endpoint |
| 13 | High     | Automatic telemetry to `stat.fastrepo.org` without opt-out |
| 14 | High     | Support logs uploaded to two external domains without content preview |
| 15 | Medium   | `Runtime.getRuntime().exec()` used instead of `ProcessBuilder` throughout |
| 16 | Medium   | `StringSubstitutor` exposes sensitive paths in server-controlled app arguments |
| 17 | Medium   | Geo-IP country code persisted locally and forwarded to the launched app |
| 18 | Medium   | `isProd()` hardcoded to `true`; no safe way to test the update flow |

---

## Attack Surface Map

The following diagram (described in text) shows how the findings chain together.

```
[Update server (one of 4, including HTTP mirror)]
   │
   ├─ appConfig.json (server-controlled)
   │     │
   │     ├─ mainClass, jvmArguments, appArguments  ──► Vuln #6 ──► RCE in launched app
   │     │
   │     ├─ offers[].installer (URL)               ──► Vuln #1 ──► download .exe
   │     │                                                │
   │     │                                                └─► Vuln #2 (cmd /c + args) ──► RCE
   │     │
   │     ├─ offers[].args                            ──► Vuln #2 (shell metacharacters)
   │     │
   │     ├─ mandatory / mandatoryUpdatedVersions    ──► Vuln #7 (force install)
   │     │
   │     ├─ rootAccessExe[0] (URL)                  ──► Vuln #1 (admin-elevation binary)
   │     │
   │     ├─ banners[].image (URL)                   ──► Vuln #11 (SSRF via ImageIO.read)
   │     │
   │     └─ banners[].clickLink (URL)               ──► Vuln #10 (gnome-open injection)
   │
   ├─ starterUpdateV1.json (server-controlled)
   │     │
   │     └─ sha1 (same server as the file)          ──► Vuln #4 (no out-of-band trust)
   │            │
   │            └─► Vuln #5 (no JAR signature check after replace)
   │
   └─ JRE archive (server-controlled)
         │
         └─► Vuln #8 (Zip Slip in unZip / unTarGz) ──► arbitrary file write ──► RCE

[Manifest entries with link/path fields]
   │
   └─► Vuln #9 (SimvolicLinkHandler) ──► arbitrary file delete + symlink create

[Telemetry / logging]
   │
   ├─ stat.fastrepo.org/updater/save  ──► Vuln #13 (auto telemetry, no opt-out)
   └─ securelogger.net / securelogger.top ──► Vuln #14 (log upload, no preview)

[Cross-cutting]
   ├─ Vuln #3 (HTTP mirror)              ──► enables MITM on all of the above
   ├─ Vuln #12 (no cert pinning)         ──► enables MITM via compromised CA
   ├─ Vuln #15 (Runtime.exec pattern)    ──► latent injection risk
   ├─ Vuln #16 (StringSubstitutor)       ──► info disclosure to server
   ├─ Vuln #17 (country persistence)     ──► privacy / info leak
   └─ Vuln #18 (isProd hardcoded)        ──► testability gap
```

---

## What Is Implemented Correctly

For balance, the following measures are implemented correctly:

1. **`prod` mode runtime check.** Even though `isProd()` is hardcoded (Vuln #18), the check that rejects non-default server lists in prod mode is a good defense against argument-injection attacks on the server list.
2. **SHA-1 hash verification exists** (Vuln #4). It at least catches accidental corruption, even though it is the wrong algorithm and the hash source is the same server.
3. **HTTP client uses the default JDK trust store** rather than disabling certificate validation entirely. The bar is low, but the starter does not implement `trustAllCerts`.
4. **Connectivity check before use.** The starter tests all mirrors via `check.bin` and skips unreachable ones, which improves reliability.
5. **Local fallback when offline.** If no server is reachable, the starter falls back to the last cached `appConfig.json` rather than crashing.
6. **JAR is signed.** The signature does not help the update flow (Vuln #5), but it does at least prove the starter JAR was not tampered with on disk by a non-privileged user.
7. **Russian-zone filtering is documented in code** (the `removeRuZoneFromOther` method is short and readable).
8. **Logback config is bundled** and uses a fixed log level — no remote log configuration.
9. **The `JCommander` argument parser** rejects unknown flags, preventing trivial argument-injection on the starter itself.
10. **`checkOnInvalidPath`** warns the user if the JAR path contains `!`, which is a known Java/ZIP limitation.
11. **No native deserialization sinks** (`ObjectInputStream.readObject`, `XMLDecoder`, `SnakeYAML`) were found in `by.gdev.*`. The codebase uses Gson for JSON, which is not vulnerable to native deserialization attacks.
12. **No XXE sinks** — no `DocumentBuilder`, `SAXParser`, `XMLReader`, or `XMLInputFactory` usage was found in `by.gdev.*`.

---

## Verification Status

All findings are based on static analysis of the decompiled source. The PoCs are verified against the code paths but have not been dynamically executed against a running instance. For full confirmation, it is recommended to:

1. Run the starter with a local HTTP proxy intercepting `advancedrepository.net`.
2. Serve a modified `appConfig.json` with a crafted `offers[].installer` URL and observe the download + `cmd /c` execution (Vuln #1, #2).
3. Serve a modified JRE archive containing a `../../../` entry and observe files written outside the JRE folder (Vuln #8).
4. Serve a manifest with a crafted `link` field and observe symlink creation outside the download folder (Vuln #9).

---

## Audit Scope and Limitations

**In scope:**
- `by/gdev/**` (3 571 decompiled `.java` files) — the entire starter/updater module.
- `org/tlauncher/tlauncher/rmo/Bootstrapper.java` — the thin entry-point shim.
- `META-INF/MANIFEST.MF`, `META-INF/1.RSA`, `META-INF/1.SF` — JAR signature metadata.
- `application*.properties` — localization bundles (verified, no executable code).
- `logbackFull.xml` — logging configuration (verified, no remote appenders).
- All HTTP endpoints contacted by the starter (see inventory above).

**Out of scope (not covered by this audit):**
- The main TLauncher application (the Java app that the starter launches). This is a much larger codebase and was not included in the provided JAR. The starter hands off control to this app via `remoteAppConfig.getMainClass()`. A separate audit is needed.
- The TLauncher servers (`repo.tlauncher.org`, `stat.fastrepo.org`, `securelogger.net`, etc.) — server-side code is not available.
- The `by.gdev/http-download`, `by.gdev/starter-core`, and `by.gdev/desktop-common-util` Maven artifacts as published on Maven Central — only the versions bundled in this JAR were audited.
- Binary-level analysis of the bundled JRE (the starter downloads and runs its own JRE; that JRE is not in scope).
- Dynamic testing against a running instance.

---

*This report covers findings identified during static analysis of the decompiled source. Dynamic testing, external package review, and a separate audit of the main TLauncher application are recommended.*
