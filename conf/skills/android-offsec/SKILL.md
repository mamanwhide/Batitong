---
name: android-offsec
description: Mobile offensive-security master skill — Android + iOS static & dynamic analysis, plus Cordova/Ionic, React Native, Flutter and Xamarin/.NET-MAUI hybrid runtimes. Distilled from OWASP MASTG/MASVS and HackTricks (android-app-pentesting, ios-pentesting, cordova-apps, xamarin-apps). Covers APK/IPA structure, manifest & Info.plist review, decompilation (jadx/apktool, class-dump/otool, dnSpy), secret/URL/Firebase mining, insecure storage, broken crypto, exported components & IPC, deeplink/URL-scheme abuse, WebView attacks, TLS/SSL-pinning bypass (objection/Frida/apk-mitm), traffic interception (mitmproxy/Burp), root/jailbreak & anti-instrumentation bypass, biometric bypass, keystore/keychain extraction, memory dump, logcat, tapjacking/task-hijacking, intent injection, drozer, and native-lib reversing. Maps every technique to batitong's native mobile_* MCP tools (adb/frida/jadx/apktool/objection/mitmproxy). Use for ANY Android/iOS/hybrid app assessment, APK/IPA triage, or when SURFACE=mobile / FOCUS=mobile.
sources: OWASP-MASTG, HackTricks
report_count: 0
---

## When to use this skill

Trigger when the target is a mobile application or device:
- Android package (`com.vendor.app`), `.apk` / `.aab` artifact, or ADB device serial
- iOS `.ipa` artifact or an installed iOS app bundle id
- Hybrid app (Cordova/Ionic, React Native, Flutter, Xamarin/.NET-MAUI)
- `SURFACE=mobile` or `FOCUS=mobile` on the launch, or the orchestrator dispatched the `mobile` agent

Pairs with **apk-redteam-pipeline** (APK acquisition + secret/endpoint mining). This skill is the
technique depth; apk-redteam-pipeline is the acquisition/recon front-end.

## Execution surface — batitong native mobile_* MCP tools

All device I/O runs through the batitong MCP (which docker-execs adb in the toolbox container that
shares the host adb server). Map techniques below to these:

| Need | Tool |
|---|---|
| List devices + root/frida status | `mobile_list_devices()` |
| Device model / Android ver / ABI | `mobile_device_info(serial)` |
| Static: decompile + secret/URL grep | `mobile_static_analysis(apk_path)` |
| iOS static triage | `mobile_ios_static(ipa_path)` |
| Install target/instrumented APK | `mobile_install_apk(serial, apk_path)` |
| Root check / gain root | `mobile_root_check`, `mobile_root_device` |
| Push+launch frida-server (ABI-matched) | `mobile_setup_frida(serial[, version])` |
| Run a Frida script (spawn/attach) | `mobile_run_frida_script(serial, target, script[, spawn])` |
| SSL-pinning bypass (objection) | `mobile_ssl_unpin(serial, package)` |
| Proxy on + intercept + off | `mobile_setup_proxy`, `mobile_dump_traffic`, `mobile_teardown_proxy` |
| App logs | `mobile_capture_logcat(serial[, package][, lines])` |
| Sandbox extraction (/data/data) | `mobile_pull_app_data(serial, package)` |

For raw adb one-liners not wrapped by a tool, use `batitong_execute_command(command="adb -s <serial> shell ...")`.

## OWASP MASVS / MASTG orientation (what to prove)

Test against the MASVS categories; each finding needs device-side proof:
- **MASVS-STORAGE** — data at rest (shared_prefs, sqlite, keychain, plist, external storage, backups, logs, clipboard, snapshots)
- **MASVS-CRYPTO** — hardcoded/predictable keys, deprecated algos (RC4/MD5/SHA1/DES), ECB, static IVs
- **MASVS-AUTH** — local auth / biometrics bypass, session handling, step-up
- **MASVS-NETWORK** — TLS validation, cleartext, weak ciphers, SSL pinning strength
- **MASVS-PLATFORM** — IPC (exported components, deeplinks, URL schemes, providers), WebView, pasteboard
- **MASVS-CODE** — injection sinks, insecure deserialization, outdated libs, debuggable
- **MASVS-RESILIENCE** — root/jailbreak detection, anti-debug, anti-tamper, obfuscation, integrity

---

# ANDROID

## Android — Static analysis

### 1. Unpack + decompile
```bash
# via MCP: mobile_static_analysis(apk) runs aapt badging + jadx decompile + secret/URL grep
adb shell pm list packages                     # find installed packages
adb shell pm path com.target.app               # locate base + split APKs
adb pull <path>/base.apk                        # or merge splits:
adb shell pm path com.target.app | cut -d: -f2 | xargs -n1 -I{} adb pull {} splits/
java -jar APKEditor.jar m -i splits/ -o merged.apk   # merge splits
jadx merged.apk -d out-jadx                      # Java
apktool d merged.apk -o out-apktool              # smali + resources (decoded manifest)
```
If tools crash / "APK looks empty" → suspect **parser-differential anti-analysis** (malformed
ZIP/manifest). Compare `unzip -l`, `zipinfo -v`, `jadx`, `apktool`; normalize with MalFixer before reversing.

### 2. AndroidManifest.xml review (the map of the attack surface)
- `android:debuggable="true"` → attach debugger / `chrome://inspect` on WebViews → full control.
- `android:allowBackup="true"` (default) → `adb backup` extraction of app data.
- `android:networkSecurityConfig` → check cleartext allowances + declared cert pins (`res/xml/`).
- `usesCleartextTraffic="true"` → plaintext HTTP.
- **Exported components**: `activity`/`service`/`receiver`/`provider` with `exported="true"` or an
  intent-filter and no permission → externally invokable (auth bypass, data leak, action injection).
- **Content providers / FileProviders**: exported or `grantUriPermissions` → SQLi / path traversal / data read.
- **URL schemes / deeplinks**: `<data android:scheme=...>` in intent-filters → entry points to `onNewIntent`.
- `minSdkVersion` low → legacy vulnerable APIs; `taskAffinity`/`launchMode=singleTask` → task hijacking.

### 3. Secrets, URLs, Firebase
- `strings.xml`, source, and `strings` on the APK → API keys, tokens, admin backdoors, hidden URLs.
- Tools: `apkleaks`, `apkurlgrep`, APKiD (compiler/packer/obfuscator fingerprint).
- **Firebase**: extract `*.firebaseio.com` → test `/.json` for open read/write.

### 4. Insecure storage (static indicators)
- `MODE_WORLD_READABLE` / `MODE_WORLD_WRITABLE` usage.
- Hardcoded keys used to "encrypt" shared_prefs/sqlite (recoverable → still a finding).
- Sensitive values written to `getExternalStorage*` (world-readable pre-scoped-storage).

### 5. Broken TLS (static)
- `ALLOW_ALL_HOSTNAME_VERIFIER`, custom `X509TrustManager.checkServerTrusted` that returns void,
  `SSLContext.init` with permissive TrustManager, `OkHttp CertificatePinner` presence.
- Map pinning locations statically (SSLPinDetect / grep smali) BEFORE planning a runtime bypass.

### 6. Client-side injection sinks & dangerous APIs
- SQLi in dynamic queries / providers (use parameterized queries).
- WebView: `setJavaScriptEnabled(true)` + `addJavascriptInterface` (RCE bridge), `setAllowFileAccess(true)` (LFI),
  `Intent.parseUri` → intent injection.
- Code exec: `Runtime.exec()`, `ProcessBuilder`, JNI `System.loadLibrary`/`load` (reverse native libs).

## Android — Dynamic analysis

### Setup (rooted device/emulator strongly recommended)
```
mobile_list_devices() → mobile_device_info(serial) → mobile_root_check(serial)
mobile_root_device(serial)   # AVD: adb root/remount. Physical: Magisk/Zygisk (DenyList+Shamiko to hide)
mobile_setup_frida(serial)   # ABI-matched frida-server pushed + launched
```

### SSL pinning bypass + traffic interception
```
mobile_ssl_unpin(serial, "com.target.app")     # objection: android sslpinning disable
mobile_setup_proxy(serial, "<mitm host>")       # mitmdump + device http_proxy (install CA first)
# ...exercise the app...
mobile_dump_traffic()                           # auth headers, IDOR ids, PII, cleartext
mobile_teardown_proxy(serial)                   # ALWAYS restore device proxy
```
Bypass alternatives: `apk-mitm` (repackage, no root), Frida universal-unpin scripts, iptables IP-forward
to Burp if some traffic still escapes. Flutter pins its own CA list → needs a Flutter-specific hook.

### Exploiting exported components (drozer or adb)
```bash
# Exported activity (auth bypass / sensitive screen / setResult leak)
adb shell am start -n com.target.app/.SecretActivity
# Content provider read / SQLi / path traversal
adb shell content query --uri content://com.target.provider/users
# Broadcast injection to an exported receiver
adb shell am broadcast -a com.target.ACTION --es cmd payload
```
Drozer modules: `app.activity.info/start`, `app.provider.query/read/finduri`, `app.service.*`,
`scanner.provider.injection`, `scanner.provider.traversal`.

### Deeplink / scheme abuse
```bash
adb shell am start -a android.intent.action.VIEW -d "scheme://host/path?param=val" com.target.app
```
Find code in the target activity's `onNewIntent`. Check for: sensitive data passed via URL params
(other apps can impersonate the scheme and steal it), path-parameter traversal
(`example://app/users?username=../../admin`), open-redirect / ATO when the param feeds a WebView or
network call, and `assetlinks.json` / App Links takeover.

### Runtime instrumentation (Frida via mobile_run_frida_script)
- Root-detection bypass, crypto/keystore hooking (WithSecure `tracer-cipher.js`), auth/token capture,
  string-comparison tracing, method tracing, class enumeration.
- **Keystore theft**: even KeyStore-backed data is reachable with root — hook Cipher to dump plaintext.
- **Biometric bypass** (Android): codeshare `krapgras/android-biometric-bypass-update-android-11`.
- **Memory dump**: Fridump → `strings dump/* | grep` for passwords/mnemonics/tokens.

### Storage & log extraction
```
mobile_pull_app_data(serial, "com.target.app")   # /data/data/<pkg>/{shared_prefs,databases,files}
mobile_capture_logcat(serial, "com.target.app")   # secrets/PII/stack traces (pidcat-style)
```
Also inspect: clipboard caching of sensitive fields, background snapshot at
`/data/system_ce/0/snapshots` (missing `FLAG_SECURE`), SQLite `.tables`/`.schema` for cleartext data.

### Tapjacking / task hijacking / intent injection
- Tapjacking: overlay on top of victim activity (missing `filterTouchesWhenObscured`).
- Task hijacking: `launchMode=singleTask` + no `taskAffinity`.
- Intent injection: proxy component forwards attacker-controlled Intent to `startActivity/sendBroadcast`
  → reach non-exported components / providers (web Open-Redirect analog).

### Automated helpers
MobSF (static + assisted dynamic with auto SSL-pinning/root/debugger bypass + API monitor), QARK,
Drozer, jadx-gui, objection explore.

---

# iOS  (static-first in this environment; dynamic needs a jailbroken device)

## iOS — Static analysis
### IPA structure
`unzip app.ipa` → `Payload/<App>.app/` contains: the Mach-O binary, `Info.plist`, `_CodeSignature/`,
`Assets.car`, `Frameworks/`, `PlugIns/` (`.appex`), embedded.mobileprovision.

### Info.plist review (`plutil -convert xml1 Info.plist` / `plistutil` on Linux)
- `CFBundleURLTypes` → custom URL schemes (IPC entry points).
- `NSAppTransportSecurity` → ATS exceptions / `NSAllowsArbitraryLoads` (cleartext).
- `*UsageDescription` permission strings; `UTExported/ImportedTypeDeclarations`.

### Binary protections & insecure APIs (otool)
```bash
otool -hv <bin> | grep PIE                       # PIE enabled?
otool -Iv <bin> | grep -w stack_chk_guard        # stack canaries
otool -Iv <bin> | grep objc_release              # ARC
otool -arch all -Vl <bin> | grep -A5 LC_ENCRYPT  # cryptid==1 → App Store encrypted
otool -Iv <bin> | grep -wE "_CC_MD5|_CC_SHA1|_srand|_rand|_memcpy|_strcpy|_sprintf|_gets"  # weak funcs
otool -L <bin>                                   # third-party dylibs
class-dump <bin>                                 # Obj-C headers; use Hopper/IDA/Ghidra/Malimite for depth
```
For encrypted App Store binaries, decrypt on a jailbroken device (frida-ios-dump / bagbak) before class-dump.

### iOS data storage (check after install, after use, after user switch)
- **plist / NSUserDefaults** → `Library/Preferences/<bundleID>.plist` (`ios plist cat` / `ios nsuserdefaults get`).
- **Keychain** → `ios keychain dump` (objection) / Keychain-Dumper (jailbroken).
- **Core Data / SQLite / Realm / YapDatabase / Couchbase** in `Documents/` & `Library/Application Support/`
  (`find . -name "*.sqlite" -o -name "*.realm" -o -name "*.db"`) — often unencrypted.
- **Cookies** `Library/Cookies/*.binarycookies` (`ios cookies get --json`).
- **URLCache** `Library/Caches/.../Cache.db` (tokens cached in HTTP responses).
- **Snapshots** `Library/Caches/Snapshots` / `SplashBoard` (sensitive screen persisted; missing overlay).
- **Keyboard cache** `Library/Keyboard/*-dynamic-text.dat`; backups (`NSURLIsExcludedFromBackupKey`).

## iOS — Dynamic (jailbroken)
- **objection**: `ios sslpinning disable`, `ios keychain dump`, `ios nsurlcredentialstorage dump`,
  `ios cookies get`, `ios monitor crypt`, `env` (app paths), plist/db browse.
- **Frida**: enumerate `frida-ps -Uai`; hook methods; memory analysis with r2frida / Fridump.
- **SSL pinning bypass**: SSL Kill Switch 2, Burp Mobile Assistant, or objection.
- **Biometric bypass (LocalAuthentication)**: hook `LAContext -evaluatePolicy:localizedReason:reply:`
  to force `success=1` (objection `ios ui biometrics_bypass` or a Frida script). These frameworks return
  a boolean only → inherently bypassable; the real control must be server-side crypto.
- **Jailbreak/anti-debug detection** to neutralize: file checks (`/Applications/Cydia.app`,
  MobileSubstrate), `canOpenURL("cydia://")`, `fork()/system()` calls, `ptrace(PT_DENY_ATTACH)`,
  `sysctl` debugger check, `csops` entitlements, `DYLD_INSERT_LIBRARIES`, integrity CRC/`LC_ENCRYPTION_INFO_64`.
  Hook the detection routines and force "clean" results; watch for layered/heartbeat re-checks and jetsam kills.
- **IPC**: custom URI handlers/deeplinks, Universal Links, UIActivity sharing, UIPasteboard, App Extensions, WebViews.

---

# HYBRID RUNTIMES

## Cordova / Ionic / PhoneGap
Cordova does **not** compile JS by default → full HTML/JS source lives in the package.
- Unzip APK → **`assets/www/`** = complete source; config in **`res/xml/config.xml`**.
- Static checks: `android:debuggable="true"`; permissive `<access origin="*">` / missing CSP meta;
  grep `www/` for `eval(`, `new Function(`, dynamic HTML (CSP-bypass → XSS); enumerate `plugins/` and
  run `npm audit`/`osv-scanner` (e.g. CVE-2023-2507 CleverTap deeplink XSS; malicious
  `cordova-plugin-acuant` MAL-2024-7845). `cordova-android ≤ 12` misses API-34 WebView hardening.
- **Remote WebView debugging** (debug builds / `setWebContentsDebuggingEnabled(true)`):
  ```bash
  adb forward tcp:9222 localabstract:chrome_devtools_remote
  google-chrome "chrome://inspect/#devices"   # live JS console → bypass client-side logic
  ```
- **Hook the JS⇄native bridge** with Frida on `org.apache.cordova.CordovaPlugin.execute(action,args,ctx)`
  to monitor/tamper plugin calls.
- App-cloning to strip tamper checks: rebuild via `cordova` CLI from the extracted `www/` (MobSecco automates).

## React Native
- JS lives in `assets/index.android.bundle` (Hermes bytecode or plain JS). De-hermes with `hbctool`/
  `hermes-dec`; for plain bundles beautify + grep for endpoints/keys. Metro source maps (if shipped) reconstruct source.

## Flutter
- Dart AOT in `libapp.so`; traffic bypass needs Flutter-specific hooks (reFlutter / patch
  `ssl_verify_peer_cert`) because Flutter ignores the system/user CA store.

## Xamarin / .NET-MAUI
- **Fingerprint runtime first**:
  ```bash
  unzip -l app.apk | grep -E "assemblies(/|\.blob)|libassemblies|libaot-|libmonosgen|libmonodroid|libcoreclr"
  ```
  - `assemblies/*.dll` or `assemblies.blob` → classic Xamarin/older MAUI.
  - `libassemblies.<abi>.blob.so` → MAUI 9+ assembly store hidden in an ELF `payload` section
    (dump with `llvm-objcopy --dump-section=payload=payload.bin`; store magic `XABA`; entries may be
    `XALZ` LZ4-compressed). Do NOT `strip` these `.so`. Tools: `pyxamstore`, `xamarin-decompress`,
    `pymauistore`, `xamarout`.
  - `libmonosgen-2.0.so`/`libmonodroid.so` → Mono present → `frida-mono-api`/Fridax viable.
  - Native-only, no Mono artifacts → NativeAOT/CoreCLR → reverse native libs + Frida native hooks.
- **Static**: analyze `.dll` with **dnSpyEx** / ILSpy (patch to bypass protections, then repack + re-sign
  with uber-apk-signer). iOS Xamarin `.dll` is readily decompilable, but AOT means IL bodies are empty
  placeholders → patch native stubs / hook with Frida.
- **Dynamic**: `Frida-xamarin-unpin` (hooks `HttpClient.SendAsync`), xamarin-antiroot / root-detect-bypass.
  Attach AFTER launch (early spawn unreliable until Mono init).
- **High-value storage**: grep assemblies for `Xamarin.Essentials`/`Microsoft.Maui.Storage` →
  `SecureStorage.GetAsync/SetAsync`, `Preferences.Get/Set` (API URLs, env selectors, feature flags,
  `LegacySecureStorage` migration leftovers). Android backing file
  `[package].microsoft.maui.essentials.preferences`; iOS Keychain service `[bundle-id].microsoft.maui.essentials.preferences`
  (survives uninstall → reinstall may inherit tokens).

---

## Proof discipline (align with the common harness)

Every finding needs device-side evidence, never theory:
- storage: the pulled file/db row with the secret
- network: the intercepted request/response (mitmproxy flow)
- instrumentation: the Frida hook output / bypassed check
- static: the decompiled snippet + exact class/method/manifest line
Backend endpoints discovered from the app → report them so the orchestrator also dispatches the
matching backend agent (nodejs / springboot / graphql / api-testing). Respect anti-bruteforce limits
on any auth/OTP endpoint the app calls.

## Key references
- OWASP MASTG / MASVS: https://mas.owasp.org/MASTG/  ·  https://mas.owasp.org/MASVS/
- HackTricks: android-app-pentesting, ios-pentesting, cordova-apps, xamarin-apps
- Tooling: jadx, apktool, APKEditor, uber-apk-signer, objection, Frida (+codeshare), drozer, MobSF,
  apk-mitm, apkleaks, APKiD, SSLPinDetect, Fridump, class-dump, Hopper/Ghidra/Malimite, dnSpyEx,
  pyxamstore/pymauistore, frida-ios-dump, SSL Kill Switch 2.
