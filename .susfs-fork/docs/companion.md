# Companion application and protection configuration

The Android companion is a native client of module-owned controls. Boot application,
validation, saved configuration and runtime reporting belong in the module, not in
an activity or a polling app service. Installing or opening the APK must not be
required for a configured boot to work.

## User flow

- Overview: module available/unavailable, settings applied/pending/failed, actionable
  failures. Do not report banking compatibility from module health alone.
- Protection: hidden SELinux type editor; opt-in policy-text filtering with explicit
  files and literal replacements. Distinguish saved and active state. Explain the
  KernelSU module-unmount eligibility requirement. No automatic root grants or
  automatic changes to banking app profiles.
- Diagnostics: refresh, checks, share a sanitized report. Full kernel/hook details,
  mount lists, load timing and boot guard scope belong under Advanced.

## Existing WebUI inventory

| Existing element | Companion treatment |
| --- | --- |
| Module state and failures | Overview, keep |
| Kernel/version/features repeated across views | One expandable details area |
| Hidden SELinux types | Protection, editable list with validation |
| Mount prefix list | Advanced; it does not provide file-content filtering |
| Kernel/AVC log switches | Diagnostics Advanced; respect external ownership |
| Load early | Advanced, with saved/next-boot state |
| Bootloop guard | Retain under Advanced; never remove guard behavior |
| Checks and capture/copy report | One diagnostics flow; retain useful failure detail |
| In-app release installer | Prefer manager module updates initially; avoid a second updater |
| Read-only 'handled elsewhere' note | Contextual explanation when relevant |

Do not delete the existing WebUI before the native client has equivalent controls,
accessibility coverage, error handling and device verification. A minimal WebUI can
remain a fallback for people who do not install the companion APK. Propose that
migration to maintainers separately from the protection backend contribution.

## Module backend requirements

1. Context rules must be restored after both a new load and an already-loaded path.
2. Policy-text filtering is off by default, generic, and explicit. No baked-in bank
   allowlist or guarantee. Rules must be literal equal-byte-length substitutions;
   no arbitrary shell, regex, policy loading or changes to the enforced policy.
3. Generate copies before registering redirects. Clone labels, preserve public-file
   readability, and use app-scoped redirects that survive module unmounting.
4. Validate the entire configuration before changing anything. Atomic saved writes;
   record failures and distinguish configured rules from accepted runtime rules.
5. Disabling removes owned runtime redirects and stops reapplying them. Never clear
   another module's rules. Rollback ownership must survive app/process termination.
6. Shell arguments are structured/validated, not evaluated. Root interaction runs
   off the UI thread, captures exit status/stderr, times out and offers retry.
7. Root grant is requested normally through the installed root manager. The app has
   no exported privileged service, no arbitrary command bridge, no network updater.

## Device evidence for the initial contribution

On zeus/Requiem, K PLUS 6.2.1 raised native flag5 through a socket security.selinux
fsetxattr context-existence comparison for ksu_file/ksu. Enabling the installed
context hook and eligible app profile cleared it. File-content flag25 subsequently
remained after module replacement/reboot. Bind views were absent in an app-equivalent
mount namespace; app-scoped open redirects produced zero matching ROM markers and
K PLUS reached HomeActivity. The user confirmed both K PLUS and Paotang worked
end to end before the reboot regression. Do not claim a current configuration
works across reboot until it has been checked after that reboot.

Generic-module updates overwrote an exact-kernel artifact and loader configuration
on this phone. That compatibility issue is separate from UI and content filtering;
this proposal does not force an incompatible KMI or distribute a phone-specific KO.
