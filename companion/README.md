# SUSFS Companion (development preview)

Native Android client for the LKM module. No WebView, network permission, background
service, module installer, kernel loader, automatic app-profile changes or root-grant
manipulation. Root approval is requested through the installed manager when the user
chooses an operation.

## Screens

- **Overview**: module state, active context hooks and a single module-details card.
- **Protection**: saved SELinux type list and opt-in policy-text views, with literal
  replacement editing and separate saved/runtime status.
- **Diagnostics**: checks and copy report. Kernel loading, boot guard and module
  updates remain in the root manager. Useful troubleshooting information is retained;
  repeated status panels and the second release installer are not duplicated.

The app never needs to run for boot protection. The module validates, saves and
restores configuration. Older modules without `policy_text.sh` are detected and the
corresponding controls are unavailable; existing custom rules are not migrated or
overwritten. This preview does not remove the existing WebUI fallback.

## Build

Requires Java 17 or newer and Android SDK platform 34, build-tools 36.0.0. Native-host
`aapt2`, `zipalign` and `apksigner` must be on PATH. On an arm64 Linux host, use native
Android packaging tools rather than Google's x86-64 binaries.

```sh
./companion/build.sh
```

Override `ANDROID_SDK_ROOT`, `COMPANION_ANDROID_JAR` or `COMPANION_D8_JAR` if needed.
The output is `companion/dist/susfs-companion-debug.apk`, signed with a locally
generated development key under ignored `.build/`. Neither the APK nor that key is
committed. This build has been compiled and signature-verified; on-device navigation,
root-approval and accessibility testing remain required before release.

## Policy-text backend

Configuration is off by default. The backend permits up to 32 different equal-length
ASCII-identifier replacements over these public files only:

- `/vendor/etc/selinux/vendor_sepolicy.cil`
- `/system_ext/etc/selinux/system_ext_sepolicy.cil`
- `/vendor/etc/selinux/vendor_file_contexts`

It preserves original files and never loads policy. It creates labeled public copies
outside `/data/adb`, registers app-scoped SUSFS redirects (scheme 3), and refuses to
overwrite another module's redirect. Disabling removes only its owned destinations.
Saved rules are under `/data/adb/susfs_guard_lkm/policy_text`; runtime copies are under
`/data/local/tmp/susfs-policy-text`. Both eligible app scope and the relevant kernel
hooks must work; the number of active files is not a banking-compatibility verdict.

Root CLI (examples are explicit configuration, not defaults):

```sh
sh /data/adb/modules/susfs_guard_lkm/policy_text.sh add lineage stockos
sh /data/adb/modules/susfs_guard_lkm/policy_text.sh add aospa aosp_
sh /data/adb/modules/susfs_guard_lkm/policy_text.sh enable
sh /data/adb/modules/susfs_guard_lkm/policy_text.sh status
# Rollback: stop reapplying and remove only these redirects.
sh /data/adb/modules/susfs_guard_lkm/policy_text.sh disable
```

A failed apply can leave saved settings pending or partially registered files. The
status includes both `active_files` and whether saved rules match the last fully
applied rules; the app flags this discrepancy. Kernel writes cannot form an atomic
multi-file transaction. A crash holding the configuration lock blocks further writes
for that boot rather than running conflicting mutations; the lock resets on reboot.

## Validation

```sh
python3 tools/test_saved_context_restore.py
python3 tools/test_policy_text.py
TEST_SHELL='busybox sh' python3 tools/test_policy_text.py
python3 .susfs-fork/pack_extra.py --check
python3 tools/test_pack_extra.py
```

Host tests cover validation, saved-versus-applied reporting, preservation of original
files and unrelated redirects, missing sources, literal transformations, and guarded
new/already-loaded restoration. They do not prove kernel acceptance or app UI behavior.
The generic backend has also been migrated onto an Android 16 zeus device: all three
redirects registered, saved/applied state matched, the common boot helper reapplied
successfully, and fresh K PLUS and Paotang launches reached their home activities.
That does not establish native app control/accessibility behavior or reboot success.
The existing QEMU/Android matrix and a fresh-device reboot remain release gates.
