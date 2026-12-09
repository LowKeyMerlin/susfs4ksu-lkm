#!/usr/bin/env python3
"""Host-side tests for the findings of the 6020cd5..de14a15 review.  Nothing here boots a kernel.

  python tools/test_review_findings.py [--src DIR]

DIR is a susfs4ksu-lkm checkout (default: the one this file is in).  Run it on an unfixed tree and
the tests named below fail, which is the evidence of each finding; on a tree with
tools/review_fixes.patch applied all of them pass.

  test_listmount_tail_cleared     F1  sus_mount_listmount_ret() leaves hidden ids in the caller's array
                                      past the count it returns.  The function is cut out of
                                      kernel/sus_mount.c as it is, compiled against user-space stand-ins
                                      for the few kernel helpers it uses, and run on every position the
                                      hidden ids can be in, across the 32-id chunk boundary, with and
                                      without a fault in the caller's buffer.
  test_listmount_prefix_correct         the shorter page is still the kept ids, in order (guards the fix)
  test_listmount_untouched_if_none      nothing is written when none of the ids is ours
  test_fstatfs_uses_fget_raw          F2  fstatfs on an O_PATH descriptor: fs/statfs.c's fd_statfs() uses
                                      fdget_raw(); fget() rejects FMODE_PATH files (see the comment in
                                      kernel/susfs_opath.c, which makes the same point)
  test_no_fget_on_user_fd_anywhere      the same mistake nowhere else in kernel/
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)

HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
/* LP64 as in the kernel: a host where long is 32 bits (Windows) gets the same widths */
#define long long long

typedef uint64_t u64;
typedef uint32_t u32;
#define __user
#define READ_ONCE(x) (x)
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
typedef struct { int v; } atomic_t;
#define ATOMIC_INIT(i) { (i) }
static void atomic_inc(atomic_t *a) { a->v++; }
static void atomic_add(int i, atomic_t *a) { a->v += i; }
struct kretprobe_instance { char data[64]; };
struct pt_regs { unsigned long regs[31]; };
#define regs_return_value(r) ((r)->regs[0])
#define SUS_MOUNT_LM_CHUNK 32

/* user memory is host memory, fault_at counts user accesses and fails exactly that one */
static int accesses, fault_at = -1;
static int fault(void) { return accesses++ == fault_at; }
static unsigned long copy_from_user(void *to, const void __user *from, unsigned long n)
{ if (fault()) return n; memcpy(to, from, n); return 0; }
static unsigned long copy_to_user(void __user *to, const void *from, unsigned long n)
{ if (fault()) return n; memcpy(to, from, n); return 0; }
static unsigned long clear_user(void __user *to, unsigned long n)
{ if (fault()) return n; memset(to, 0, n); return 0; }

#define BASE 1000
static bool hidden[256];
static bool sus_mount_uniq_has(u64 id) { return id >= BASE && id < BASE + 256 && hidden[id - BASE]; }
static bool sus_mount_req_id(unsigned long req, u64 *id) { (void)req; (void)id; return false; }
static bool kr_mntroot_ok = true;

struct sus_mount_sc_state { unsigned long req, ubuf, len; };
static atomic_t n_listmount_ret = ATOMIC_INIT(0), n_listmount_dropped = ATOMIC_INIT(0),
		n_listmount_full = ATOMIC_INIT(0), n_listmount_parent = ATOMIC_INIT(0),
		n_listmount_tailfail = ATOMIC_INIT(0);

#include "listmount_ret.inc"

#define SENT 0xdeadbeefULL
static unsigned rng = 12345;
static unsigned rnd(void) { rng = rng * 1103515245u + 12345u; return (rng >> 8) & 0xffff; }

static long tail_leaks, prefix_errors, writes_when_none, scenarios, fault_leaks;

/* one scenario: ret ids built by the kernel in a buffer of len slots, hidden[] marks ours */
static void run(int ret, int len, int fault_k)
{
	u64 buf[300] = {0}, orig[300], kept[300];
	int i, nk = 0, nh = 0, mid_full;
	struct kretprobe_instance ri;
	struct sus_mount_sc_state *st = (struct sus_mount_sc_state *)ri.data;
	struct pt_regs regs;
	long got;

	for (i = 0; i < len; i++)
		buf[i] = i < ret ? BASE + i : SENT;
	memcpy(orig, buf, sizeof(buf));
	for (i = 0; i < ret; i++) {
		if (hidden[i]) nh++; else kept[nk++] = orig[i];
	}
	st->req = 0; st->ubuf = (unsigned long)buf; st->len = (unsigned long)len;
	memset(&regs, 0, sizeof(regs));
	regs.regs[0] = (unsigned long)ret;
	accesses = 0; fault_at = fault_k;
	sus_mount_listmount_ret(&ri, &regs);
	fault_at = -1;
	got = (long)regs.regs[0];
	scenarios++;

	mid_full = (nh == ret && ret == len);	/* the documented page-entirely-ours case: unchanged */
	if (!nh) {
		if (memcmp(buf, orig, sizeof(buf))) writes_when_none++;
		return;
	}
	if (got == ret) {			/* the original answer stands (fault, or full page) */
		if (!mid_full && fault_k < 0) prefix_errors++;
		return;
	}
	/* a shorter page: its prefix must be the kept ids, in order */
	if (got != nk && fault_k < 0) prefix_errors++;
	for (i = 0; i < got; i++)
		if (buf[i] != kept[i]) { prefix_errors++; break; }
	/* and no hidden id may be anywhere in the array, not past the count either */
	for (i = 0; i < len; i++) {
		if (buf[i] >= BASE && buf[i] < BASE + 256 && hidden[buf[i] - BASE]) {
			if (fault_k < 0) tail_leaks++; else if (i < got) fault_leaks++;
			break;
		}
	}
}

int main(void)
{
	int ret, k, i, extra, f;

	for (ret = 1; ret <= 70; ret++) {
		for (extra = 0; extra <= 3; extra += 3) {
			/* each single position */
			for (k = 0; k < ret; k++) {
				memset(hidden, 0, sizeof(hidden)); hidden[k] = true;
				run(ret, ret + extra, -1);
			}
			/* the last d positions: the newest mounts hidden */
			for (k = 1; k <= ret; k++) {
				memset(hidden, 0, sizeof(hidden));
				for (i = ret - k; i < ret; i++) hidden[i] = true;
				run(ret, ret + extra, -1);
			}
			/* random subsets, with and without a fault at every access */
			for (k = 0; k < 40; k++) {
				memset(hidden, 0, sizeof(hidden));
				for (i = 0; i < ret; i++) hidden[i] = (rnd() % 5) == 0;
				run(ret, ret + extra, -1);
				for (f = 0; f < 8; f++) run(ret, ret + extra, f);
			}
			/* nothing hidden */
			memset(hidden, 0, sizeof(hidden));
			run(ret, ret + extra, -1);
		}
	}
	printf("scenarios=%lld tail_leaks=%lld prefix_errors=%lld writes_when_none=%lld fault_leaks=%lld\n",
	       scenarios, tail_leaks, prefix_errors, writes_when_none, fault_leaks);
	return 0;
}
"""


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def read(rel):
    with open(os.path.join(SRC, rel), encoding="utf-8") as f:
        return f.read()


def extract_listmount_ret():
    text = read("kernel/sus_mount.c")
    m = re.search(r"static int sus_mount_listmount_ret\(.*?\n\}\n", text, flags=re.S)
    if not m:
        raise AssertionError(
            "sus_mount_listmount_ret() not found in kernel/sus_mount.c"
        )
    return m.group(0)


class ListmountCompaction(unittest.TestCase):
    result = None

    @classmethod
    def setUpClass(cls):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            raise unittest.SkipTest("no C compiler on PATH")
        tmp = tempfile.mkdtemp(prefix="susfs_lm_")
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "listmount_ret.inc"), "w", encoding="utf-8") as f:
            f.write(extract_listmount_ret())
        with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
            f.write(HARNESS)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run(
            [
                gcc,
                "-O1",
                "-Wall",
                "-Wno-unused-function",
                "-Wno-unused-variable",
                "-I",
                tmp,
                "-o",
                exe,
                os.path.join(tmp, "h.c"),
            ],
            check=True,
        )
        out = subprocess.run([exe], check=True, capture_output=True, text=True).stdout
        cls.result = dict(re.findall(r"(\w+)=(\d+)", out))
        cls.raw = out.strip()

    def num(self, key):
        return int(self.result[key])

    def test_listmount_tail_cleared(self):
        self.assertGreater(self.num("scenarios"), 10000)
        self.assertEqual(
            self.num("tail_leaks"),
            0,
            "hidden ids left in the caller's array past the returned count: "
            + self.raw,
        )
        self.assertEqual(self.num("fault_leaks"), 0, self.raw)

    def test_listmount_prefix_correct(self):
        self.assertEqual(self.num("prefix_errors"), 0, self.raw)

    def test_listmount_untouched_if_none(self):
        self.assertEqual(self.num("writes_when_none"), 0, self.raw)


class FstatfsRawFd(unittest.TestCase):
    def test_fstatfs_uses_fget_raw(self):
        text = strip_comments(read("kernel/susfs_kstat.c"))
        body = re.search(r"susfs_kstatfs_answer\(.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(body, "susfs_kstatfs_answer() not found")
        self.assertIn(
            "fget_raw(",
            body.group(0),
            "fstatfs by fd must accept O_PATH like fdget_raw()",
        )
        self.assertNotRegex(body.group(0), r"\bfget\(")

    def test_no_fget_on_user_fd_anywhere(self):
        bad = []
        kdir = os.path.join(SRC, "kernel")
        for name in sorted(os.listdir(kdir)):
            if name.endswith(".c"):
                for n, line in enumerate(
                    strip_comments(read(f"kernel/{name}")).splitlines(), 1
                ):
                    if re.search(r"(?<![\w.])fget\(", line):
                        bad.append(f"{name}:{n}: {line.strip()}")
        self.assertEqual(
            bad,
            [],
            "fget() rejects O_PATH descriptors; the syscalls these stand in for "
            "use fdget_raw() or fdget(): check each",
        )


class FdinfoArm(unittest.TestCase):
    def test_fdinfo_arm_is_attempted_once(self):
        """When no seq_show can be probed, every later rule add used to repeat the kallsyms scan and
        the warnings; the attempt is made once."""
        text = strip_comments(read("kernel/susfs_kstat.c"))
        body = re.search(
            r"static void kstat_fdinfo_arm\(void\)\n\{.*?\n\}\n", text, flags=re.S
        )
        self.assertIsNotNone(body)
        self.assertRegex(
            body.group(0),
            r"if \(kstat_maps_exiting \|\| n_kstat_fdinfo \|\| kstat_fdinfo_tried\)",
        )
        self.assertRegex(body.group(0), r"kstat_fdinfo_tried = true;")


class BuildHygiene(unittest.TestCase):
    def test_log_macro_users_include_susfs_log_h(self):
        """de14a15 used SUSFS_LOGI in susfs_selinux_hide.c without the header: every DDK build failed
        with -Wimplicit-function-declaration (CI run 41182120881).  A unit that uses a SUSFS_LOG*
        macro includes susfs_log.h itself, as every other unit does, instead of relying on the
        include order of another header."""
        missing = []
        kdir = os.path.join(SRC, "kernel")
        for name in sorted(os.listdir(kdir)):
            if not name.endswith(".c"):
                continue
            text = read(f"kernel/{name}")
            if re.search(r"\bSUSFS_LOG[A-Z]\(", strip_comments(text)) and not re.search(
                r'#\s*include\s+"susfs_log\.h"', text
            ):
                missing.append(name)
        self.assertEqual(missing, [])

    def test_layer_enum_table_and_plan_agree(self):
        """susfs_main.c keeps three parallel lists: enum susfs_layer_id, susfs_layers[] and
        susfs_load_plan[].  Adding a layer to the table alone broke the BUILD_BUG_ON on all eight
        kernels (CI run 41219355188, selinux_ctx; 04f78a9 did the same with selinux_hide).  The same
        names must appear in the same order in all three."""
        text = strip_comments(read("kernel/susfs_main.c"))

        enum = re.search(r"enum susfs_layer_id \{(.*?)\};", text, flags=re.S).group(1)
        ids = re.findall(r"SUSFS_L_(\w+)", enum)
        self.assertEqual(ids[-1], "COUNT")
        ids = ids[:-1]

        table = re.search(r"susfs_layers\[\] = \{(.*?)\n\};", text, flags=re.S).group(1)
        names = re.findall(r'\{\s*"(\w+)"\s*,', table)

        plan = re.search(r"susfs_load_plan\[\] = \{(.*?)\n\};", text, flags=re.S).group(
            1
        )
        planned = re.findall(r"\{\s*SUSFS_L_(\w+)\s*,", plan)

        self.assertEqual([i.lower() for i in ids], names)
        self.assertEqual(ids, planned)

    def test_selinux_ctx_hooks_the_upstream_dispatchers_not_the_callbacks(self):
        """A KernelSU fork's selinux_hide replaces sel_write_access/sel_write_context in the
        selinuxfs write dispatch and selinux_setprocattr in the LSM static-call slot, but only for
        app uids - so a kprobe on any of those three (or on security_compute_av_user, which it never
        calls for an app) registers and never fires for the caller that matters.  Measured on a 6.12
        device, selinux_transaction_write and security_setprocattr, the kernel's own upstream entry
        points, fire for every caller.  This feature must key off those two and never regress to the
        bypassed callbacks, or it silently stops hiding anything from apps again."""
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))

        self.assertRegex(text, r'\.symbol_name\s*=\s*"selinux_transaction_write"')
        self.assertRegex(text, r'\.symbol_name\s*=\s*"security_setprocattr"')

        for bypassed in (
            "sel_write_access",
            "sel_write_context",
            "selinux_setprocattr",
            "security_compute_av_user",
        ):
            self.assertNotRegex(
                text,
                r'\.symbol_name\s*=\s*"%s"' % bypassed,
                "selinux_ctx must not hook %s: a fork's selinux_hide bypasses it for apps"
                % bypassed,
            )

    def test_adbd_service_property_is_corrected_by_the_event_driven_watcher(self):
        """Xiaomi's /system_ext/bin/adb_root runs adbd as root under its own service, leaving
        init.svc.adbd reading stopped while adbd is live and still holds /dev/socket/adbd and the
        @jdwp-control listener.  Duck Detector reads that disagreement as an ADB runtime
        contradiction.  init owns init.svc.adbd and rewrites it on every adbd transition, so the
        correction has to follow each change, not run once at boot: service.sh starts susfs_propwait
        to block on the property and re-run adbd_guard.sh when it changes.  The guard still conditions
        on adbd actually being up (pidof adbd), so it only ever reports reality, never fakes a state
        adbd is not in.  A sync that drops the guard's pidof check would fake adbd-running where adb
        is off; one that drops the watcher lets the contradiction return on the next toggle."""
        guard = read(".susfs-fork/module/adbd_guard.sh")
        self.assertIn("pidof adbd", guard)
        self.assertRegex(guard, r"\bresetprop\b")
        self.assertRegex(guard, r"init\.svc\.adbd running")

        # service.sh launches the watcher on init.svc.adbd, pointed at the guard, backgrounded.
        service = read(".susfs-fork/module/service.sh")
        self.assertIn("bin/susfs_propwait", service)
        self.assertRegex(service, r'init\.svc\.adbd\s+"\$MODDIR/adbd_guard\.sh"')
        # The watcher never exits, so it must not run in a subshell wrapper and must detach every
        # inherited fd: a held stdout keeps service.sh's output open and stalls whoever reads it
        # (ksud at boot, adbd under the android test).  Background the binary directly, fds pinned.
        self.assertNotRegex(service, r'\(\s*"\$WATCH"')
        self.assertRegex(service, r'"\$WATCH"[^\n]*</dev/null[^\n]*>>[^\n]*adbd_watch\.log[^\n]*2>&1\s*&')

        # The old one-shot is gone from boot-completed.sh: it could not hold across a toggle.
        self.assertNotRegex(read(".susfs-fork/module/boot-completed.sh"), r"\bresetprop\b")

    def test_adbd_watcher_blocks_on_the_property_serial_not_a_poll(self):
        """The watcher must be event driven: it blocks in a shared futex (FUTEX_WAIT, no PRIVATE
        flag, so init's cross-process wake reaches it) on the prop_info serial bionic bumps, and
        runs the guard only on a change - so it costs nothing while idle and never polls.  It locates
        the property through the shared prop_area trie reader and execs a shell guard on each wake."""
        daemon = strip_comments(read("tools/susfs_propwait.c"))

        self.assertIn('"prop_area_parse.h"', daemon)
        self.assertRegex(daemon, r"#define\s+FUTEX_WAIT\s+0\b")
        self.assertIn("pa_find_prop_offset", daemon)
        # The steady-state loop waits on the serial, then runs the guard. No sleep-based polling.
        self.assertIn("futex_wait(serial, last)", daemon)
        self.assertRegex(daemon, r"run_guard\(")
        self.assertIn("SYS_execve", daemon)

    def test_selinux_ctx_hooks_disarm_when_the_list_empties(self):
        """Both hooks must come down whenever the list goes to empty or the module exits - both
        reach ctx_probes_unregister_locked().  The query node is a kretprobe when its drop helper
        resolved and a kprobe otherwise, so the disarm has to cover whichever is live plus the
        setprocattr kprobe.  A refactor that drops any of them leaves a probe armed after the
        admin's list is cleared."""
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))

        body = re.search(
            r"static void ctx_probes_unregister_locked\(void\)\n\{(.*?)\n\}\n",
            text,
            flags=re.S,
        )
        self.assertIsNotNone(body)
        # Whichever txn variant is live is unregistered, and the setprocattr kprobe always is.
        self.assertRegex(body.group(1), r"unregister_kretprobe\(&krp_ctx_txn\)")
        self.assertRegex(body.group(1), r"unregister_kprobe\(&kp_ctx_txn\)")
        self.assertRegex(body.group(1), r"unregister_kprobe\(&kp_ctx_attr\)")


class ModuleUx(unittest.TestCase):
    """Static checks on the module scripts and WebUI for the compat/UX work.  Nothing boots a
    kernel or a device; each test pins a behavior a later edit could silently drop."""

    def test_selinux_ctx_seeds_adbroot_by_default(self):
        """adbroot is the adb-root domain stock ROMs add and detectors probe for, so the hide list
        ships with it on.  seed() writes only when the list file is absent, so a user who removes
        adbroot keeps it removed across later runs."""
        text = read(".susfs-fork/module/selinux_ctx.sh")
        seed = re.search(r"seed\(\)\s*\{(.*?)\n\}", text, flags=re.S)
        self.assertIsNotNone(seed)
        body = seed.group(1)
        self.assertRegex(body, r'\[ -f "\$LIST" \]\s*&&\s*return 0')
        # adbroot is a printf argument (single-quoted), not one of the comment lines above it
        self.assertIn("'adbroot'", body)

    def test_early_load_defaults_on_with_opt_out_marker(self):
        """A config manager that sends its SUSFS settings in post-fs-data needs this module already
        up, so early load is on out of the box.  A user who turns it off leaves an early_off marker
        a module update preserves, so the next update does not reset the choice to on.
        """
        cust = read("module/customize.sh")
        self.assertRegex(cust, r'\[ -f "\$INSTALLED/early_off" \]')
        self.assertRegex(cust, r'touch "\$MODPATH/early_off"')
        self.assertRegex(cust, r'touch "\$MODPATH/early_load"')
        early = read(".susfs-fork/module/early.sh")
        # on clears the opt-out and arms, off records the opt-out and disarms
        self.assertRegex(early, r'rm -f "\$MODDIR/early_off"')
        self.assertRegex(early, r': >"\$MODDIR/early_load"')
        self.assertRegex(early, r': >"\$MODDIR/early_off"')

    def test_status_reports_toggle_owner_and_external_source(self):
        """The Controls tab must tell a toggle this module set from one another tool set.  status.sh
        names the owning module from what its boot scripts ship (no name hardcoded) and marks a
        toggle live in the kernel but owned by neither this module nor a found module as external.
        """
        text = read(".susfs-fork/module/status.sh")
        self.assertRegex(text, r'echo "owner_\$_k=\$_owner"')
        self.assertRegex(text, r'echo "external_\$_k=1"')
        self.assertRegex(text, r"toggle_ours\(\)")
        # external only when no owner was found and the setting is not one of ours
        self.assertRegex(text, r'-z "\$_owner" \] && toggle_on "\$_k" && ! toggle_ours')

    def test_card_description_is_decorated_once_and_digit_gated(self):
        """One function adds the per-segment glyphs and guard_describe writes through it, so the card
        the manager shows and the WebUI parses stay in step.  The version glyph keys off a digit
        after SUSFS so a status reason that opens with the word is not mistaken for a version.
        """
        text = read(".susfs-fork/module/guard.sh")
        self.assertRegex(text, r"guard_decorate\(\)")
        self.assertRegex(text, r"description=\$\(guard_decorate ")
        # the digit gate: only a version-shaped word after SUSFS earns the version emoji
        self.assertRegex(text, r"v\[0-9\]\*\) +_d_seg=")
        self.assertRegex(text, r"\[0-9\]\*\) +_d_seg=")
        # the separator is quoted inside ${..%%..}: bare, Android's /system/bin/sh reads the | as
        # pattern alternation and cuts the card at every space
        self.assertNotRegex(text, r"\$\{[A-Za-z_0-9]+(%%?|##?)[^}\"']*\|")
        self.assertRegex(text, r'_d_sep=\' \| \'')
        # the robot emoji was rejected as the kernel/KMI glyph
        self.assertNotIn("\U0001f916", text)

    def test_card_emoji_need_no_variation_selector(self):
        """The module card is drawn by whatever manager is installed, in the device's fonts.  The
        emoji it uses are single code points with default emoji presentation, so the emoji font
        every Android ships draws them as they are.  An emoji that needs U+FE0F to leave text style
        (a gear, a shield, a warning sign) or a joiner is dropped by a font or manager that does not
        know it, which is how the card once lost fields and showed bare separators."""
        for path in (".susfs-fork/module/guard.sh", "module/load.sh"):
            text = read(path)
            self.assertNotIn("\ufe0f", text, f"{path} holds a variation selector")
            self.assertNotIn("\u200d", text, f"{path} holds a zero-width joiner")
            for ch in "\u26a0\u2699\U0001f6e1":
                self.assertNotIn(ch, text, f"{path} writes U+{ord(ch):04X}, which needs U+FE0F")

    def test_capture_script_is_read_only_and_packaged(self):
        """The one-button log capture writes a single report and nothing else, reachable under
        /sdcard/Download to share, and prints its path for the WebUI.  It is in the packed set so a
        build ships and lints it."""
        text = read(".susfs-fork/module/capture.sh")
        self.assertIn("/sdcard/Download", text)
        self.assertRegex(text, r'echo "path=\$OUT"')
        # it reads the device state. It must not write to the live kernel nodes it dumps
        self.assertNotRegex(text, r">\s*/proc/")
        self.assertNotRegex(text, r">\s*/sys/")
        self.assertRegex(read(".susfs-fork/pack_extra.py"), r'"capture\.sh"')

    def test_webui_shows_primary_author_only_not_the_fork_credit(self):
        """The masthead names the author from module.prop's author field, first entry only, so the
        fork-origin credit after the comma stays in module.prop and never renders in the WebUI.  No
        author name is hardcoded in the page."""
        text = read("module/webroot/index.html")
        self.assertIn('id="by"', text)
        self.assertRegex(text, r'String\(f\.author \|\| ""\)\.split\(","\)\[0\]')
        self.assertNotIn("inforcqb", text)

    def test_webui_tints_header_by_state_and_exposes_actions(self):
        """The top bar carries a state-tinted background so Active reads apart from a fault at a
        glance, and the status footer exposes Refresh and Capture as production actions.
        """
        text = read("module/webroot/index.html")
        self.assertRegex(text, r"var HEAD_BG = \{")
        self.assertRegex(text, r'setProperty\("--head-bg"')
        self.assertIn('id="refresh"', text)
        self.assertIn('id="capture"', text)

    def test_webui_buttons_show_a_busy_state_while_running(self):
        """Run check and the refresh/capture buttons mark themselves busy while their script runs,
        so a press is visibly acknowledged instead of looking inert."""
        text = read("module/webroot/index.html")
        self.assertRegex(text, r'classList\.add\("busy"\)')
        self.assertRegex(text, r'classList\.remove\("busy"\)')


CTX_HARNESS = r"""
#include <stdio.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

/* Stand-in for the kernel list check: the test hides exactly "adbroot", the one privileged type a
 * device's live policy actually carries (Xiaomi adb_root).  The extracted tokenizer decides WHICH
 * bytes reach this, which is what we are testing. */
static bool ctx_type_hidden(const char *type, size_t type_len)
{
    static const char hidden[] = "adbroot";
    return type_len == strlen(hidden) && !memcmp(type, hidden, type_len);
}

#include "ctx_fns.inc"

static int fails;
static void check(const char *label, int got, int want)
{
    if (got != want) { fails++; printf("FAIL %s got=%d want=%d\n", label, got, want); }
}

int main(void)
{
    const char *edge, *sc, *clean, *nonctx;
    char buf[32];

    /* a bare context whose type is hidden: the /sys/fs/selinux/context and attr/current oracle */
    check("bare_hidden", ctx_buf_has_hidden_type("u:r:adbroot:s0", 14), 1);
    /* the adbd -> adbroot access-query edge: adbroot is the tcontext, second token */
    edge = "u:r:adbd:s0 u:r:adbroot:s0 binder call";
    check("access_tcontext", ctx_buf_has_hidden_type(edge, strlen(edge)), 1);
    /* adbroot as the scontext, first token */
    sc = "u:r:adbroot:s0 u:r:foo:s0 binder call";
    check("access_scontext", ctx_buf_has_hidden_type(sc, strlen(sc)), 1);
    /* an access query naming no hidden type stays visible */
    clean = "u:r:adbd:s0 u:r:system_server:s0 binder call";
    check("access_clean", ctx_buf_has_hidden_type(clean, strlen(clean)), 0);
    /* the trailing class number and permission name have no 3rd colon field, so they are skipped */
    nonctx = "1 2 binder call";
    check("non_context_tokens", ctx_buf_has_hidden_type(nonctx, strlen(nonctx)), 0);
    /* a privileged type NOT in the list (absent in this policy) is not touched */
    check("absent_type", ctx_buf_has_hidden_type("u:r:magisk:s0", 13), 0);
    /* the buffer is sized by the caller's write, not NUL-terminated: bytes past len must not leak */
    memcpy(buf, "u:r:adbroot:s0GARBAGE", 21);
    check("len_bound", ctx_buf_has_hidden_type(buf, 14), 1);
    /* a len that cuts the type short must not match the full hidden name */
    check("len_short", ctx_buf_has_hidden_type(buf, 8), 0);

    /* a security.selinux value, which setfattr and setfilecon() send with the NUL: a bare three-field
     * context ends in the type, so the NUL would hide it from the scan */
    check("xattr_nul_hidden", ctx_xattr_value_hidden("u:object_r:adbroot", 19), 1);
    check("xattr_nul_hidden_full", ctx_xattr_value_hidden("u:object_r:adbroot:s0", 22), 1);
    check("xattr_no_nul_hidden", ctx_xattr_value_hidden("u:object_r:adbroot:s0", 21), 1);
    check("xattr_nul_clean", ctx_xattr_value_hidden("u:object_r:app_data_file:s0", 28), 0);
    check("xattr_empty", ctx_xattr_value_hidden("", 0), 0);
    check("xattr_only_nul", ctx_xattr_value_hidden("", 1), 0);

    printf("fails=%d\n", fails);
    return 0;
}
"""


def extract_ctx_fns():
    text = read("kernel/susfs_selinux_ctx.c")
    out = []
    for name in ("ctx_extract_type", "ctx_buf_has_hidden_type", "ctx_xattr_value_hidden"):
        m = re.search(r"static bool %s\(.*?\n\}\n" % name, text, flags=re.S)
        if not m:
            raise AssertionError(name + "() not found in kernel/susfs_selinux_ctx.c")
        out.append(m.group(0))
    return "\n".join(out)


JOIN_HARNESS = r"""
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#define ENAMETOOLONG 36

#include "join_fn.inc"

static int fails;
static void check(const char *label, int rc, const char *got, int want_rc, const char *want)
{
    if (rc != want_rc || (!rc && strcmp(got, want))) {
        fails++;
        printf("FAIL %s rc=%d got=%s want_rc=%d want=%s\n", label, rc, rc ? "-" : got, want_rc, want);
    }
}

int main(void)
{
    char buf[16];
    int rc;

    rc = create_join_path("/data/adb", "hid", 3, buf, sizeof(buf));
    check("plain", rc, buf, 0, "/data/adb/hid");
    /* d_path of the root is "/", which must not become "//hid" */
    rc = create_join_path("/", "hid", 3, buf, sizeof(buf));
    check("root", rc, buf, 0, "/hid");
    /* the last component is not NUL-terminated, only its length counts */
    rc = create_join_path("/a", "hidXXX", 3, buf, sizeof(buf));
    check("last_len", rc, buf, 0, "/a/hid");
    /* exactly fitting: 15 characters and the NUL in 16 bytes */
    rc = create_join_path("/aaaaaaaaaa", "bbb", 3, buf, sizeof(buf));
    check("fits", rc, buf, 0, "/aaaaaaaaaa/bbb");
    rc = create_join_path("/aaaaaaaaaa", "bbbb", 4, buf, sizeof(buf));
    check("one_over", rc, buf, -ENAMETOOLONG, "");
    rc = create_join_path("/", "aaaaaaaaaaaaaaaa", 16, buf, sizeof(buf));
    check("last_too_long", rc, buf, -ENAMETOOLONG, "");

    printf("fails=%d\n", fails);
    return 0;
}
"""


class CreateAbsentPath(unittest.TestCase):
    """The create family answers a name that does not exist yet when a pending sus_path rule waits for
    it, by comparing the path the create names with the path the rule was added with.  The join of the
    resolved parent and the last component is cut from the kernel source and run, because a slash too
    many or too few, or a write past the buffer, would make the rule silently never match."""

    result = None

    @classmethod
    def setUpClass(cls):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            raise unittest.SkipTest("no C compiler on PATH")
        text = read("kernel/susfs_create_vfs.c")
        m = re.search(r"static int create_join_path\(.*?\n\}\n", text, flags=re.S)
        if not m:
            raise AssertionError("create_join_path() not found in kernel/susfs_create_vfs.c")
        tmp = tempfile.mkdtemp(prefix="susfs_join_")
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "join_fn.inc"), "w", encoding="utf-8") as f:
            f.write(m.group(0))
        with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
            f.write(JOIN_HARNESS)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        out = subprocess.run([exe], check=True, capture_output=True, text=True).stdout
        cls.result = dict(re.findall(r"(\w+)=(-?\d+)", out))
        cls.raw = out.strip()

    def test_join_handles_root_length_and_bounds(self):
        self.assertEqual(self.result.get("fails"), "0", self.raw)

    def test_resolves_the_parent_and_not_the_string(self):
        text = strip_comments(read("kernel/susfs_create_vfs.c"))
        body = re.search(r"susfs_create_vfs_absent_path\(.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(body)
        self.assertRegex(body.group(0), r"create_parentat\(dfd, name")
        self.assertRegex(body.group(0), r"type != LAST_NORM")
        # last.name lives in the filename, so the name is released after the join.
        self.assertLess(body.group(0).index("create_join_path("), body.group(0).rindex("create_putname(name)"))

    def test_pre_5_15_parentat_returns_the_filename_and_puts_it_on_error(self):
        # Through 5.14 filename_parentat() returns the filename; read as an int it came out as an error and the
        # name was put twice. 5.15 is the first tree where it returns an int (verified against fs/namei.c).
        text = strip_comments(read("kernel/susfs_create_vfs.c"))
        self.assertRegex(text, r"#if LINUX_VERSION_CODE < KERNEL_VERSION\(5, 15, 0\)\s*\n#define CREATE_PARENTAT_PUTS_ON_ERROR 1")
        wrap = re.search(r"static __nocfi noinline int create_parentat\(.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(wrap)
        self.assertRegex(wrap.group(0), r"struct filename \*ret = \(\(struct filename \*\(\*\)\(")
        self.assertRegex(wrap.group(0), r"if \(IS_ERR\(ret\)\)\s*\n\s*return PTR_ERR\(ret\);")
        absent = re.search(r"susfs_create_vfs_absent_path\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(absent, r"if \(!CREATE_PARENTAT_PUTS_ON_ERROR\)\s*\n\s*create_putname\(name\);")

    def test_every_parentat_call_goes_through_the_version_wrapper(self):
        # The mkdirat takeover once called the pointer directly, which is wrong on every tree before 5.15.
        text = strip_comments(read("kernel/susfs_create_vfs.c"))
        self.assertEqual(len(re.findall(r"create_filename_parentat_fn\(", text)), 1)
        mkdirat = re.search(r"susfs_create_vfs_mkdirat\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(mkdirat, r"err = create_parentat\(dfd, name, &path, &last, &type\);\s*\n\s*if \(err\) \{\s*\n\s*if \(!CREATE_PARENTAT_PUTS_ON_ERROR\)")

    def test_a_resolver_on_the_wrong_symbol_is_refused(self):
        # Upstream b71a5c3 and a08a2fe: a symbol returning int gave 0xFFFFFFFE as a filename (boot loop on
        # 6.6) or success without a parent (NULL mount in mnt_want_write on 5.15.220).
        text = strip_comments(read("kernel/susfs_create_vfs.c"))
        getname = re.search(r"static __nocfi noinline struct filename \*create_getname\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(getname, r"if \(!create_kernel_ptr\(ret\)\)")
        self.assertRegex(getname, r"return ERR_PTR\(-EOPNOTSUPP\);")
        self.assertRegex(text, r"static bool create_kernel_ptr\(const void \*p\)\s*\n\{\s*\n\s*return \(long\)p < 0;")
        wrap = re.search(r"static __nocfi noinline int create_parentat\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(wrap, r"parent->mnt = NULL;\s*\n\s*parent->dentry = NULL;")
        self.assertRegex(wrap, r"if \(!parent->mnt \|\| !parent->dentry\)")
        # The empty parent is cleared before the call, so a symbol that writes nothing cannot leave
        # stale values behind.
        self.assertLess(wrap.index("parent->mnt = NULL;"), wrap.index("create_filename_parentat_fn"))

    def test_only_a_missing_name_is_asked_about_pending_rules(self):
        text = strip_comments(read("kernel/susfs_create_policy.c"))
        self.assertRegex(text, r"return rc == -ENOENT && create_absent_hidden\(dfd, path\);")
        self.assertRegex(text, r"if \(!sus_path_pending_present\(\)\)\s*\n\s*return false;")

LSM_SCAN_HARNESS = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Simulated kernel memory: reads outside the arena fail, as copy_from_kernel_nofault() would. */
static void *arena[64];

static bool ksu_lsm_kptr_plausible(const void *p)
{
    return p != NULL;
}

static int ksu_lsm_read_ptr(const void *addr, void *out)
{
    const char *a = addr;

    memset(out, 0, sizeof(void *));
    if (a < (const char *)arena || a + sizeof(void *) > (const char *)(arena + 64))
        return -1;
    memcpy(out, a, sizeof(void *));
    return 0;
}

#include "scan_fns.inc"

static int fails;
static void check(const char *label, int ok)
{
    if (!ok) {
        fails++;
        printf("FAIL %s\n", label);
    }
}

int main(void)
{
    void **head = &arena[0];            /* the list we look for */
    void **other = &arena[1];           /* another hook's list head */
    void **e1 = &arena[8];              /* next, pprev, head, fn */
    void **e2 = &arena[16];
    void **decoy = &arena[24];          /* words that look like pointers but name no head */
    void *fn = &arena[60], *unknown = &arena[61];

    e1[0] = e2; e1[1] = head; e1[2] = head; e1[3] = fn;
    e2[0] = NULL; e2[1] = &e1[0]; e2[2] = head; e2[3] = unknown;
    decoy[0] = &arena[40]; decoy[1] = &arena[41]; decoy[2] = &arena[42];

    check("an entry belongs to the list it names", ksu_lsm_entry_belongs(head, e1));
    check("an entry does not belong to another list", !ksu_lsm_entry_belongs(other, e1));
    check("a word that names no head is not an entry", !ksu_lsm_entry_belongs(head, decoy));
    check("a read outside the arena is refused", !ksu_lsm_entry_belongs(head, (void *)(uintptr_t)0x1000000018ULL));

    check("the slot holding the target is found", ksu_lsm_entry_slot(e1, fn) == &e1[3]);
    check("a target the entry lacks gives no slot", ksu_lsm_entry_slot(e1, &arena[50]) == NULL);

    uintptr_t addrs[2] = { (uintptr_t)&arena[50], (uintptr_t)fn };
    check("an entry holding one of the addresses matches", ksu_lsm_entry_has_fn(e1, addrs, 2));
    check("an entry holding none of them does not", !ksu_lsm_entry_has_fn(e2, addrs, 2));

    check("the next entry follows the list", ksu_lsm_entry_next(head, e1) == e2);
    check("a word outside the arena ends the walk", ksu_lsm_entry_next(head, (void *)(uintptr_t)0x1000000018ULL) == NULL);
    check("an entry of another list is not followed", ksu_lsm_entry_next(other, e1) == NULL);

    printf("fails=%d\n", fails);
    return fails;
}
"""


class LsmHookScan(unittest.TestCase):
    """The < 6.12 identity scan reads kernel words it did not place. Its helpers are cut from the kernel
    source and run on simulated memory: an entry counts only when it names the list head back, and a read
    that fails or a word that names another list ends the walk instead of being followed."""

    result = None

    @classmethod
    def setUpClass(cls):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            raise unittest.SkipTest("no C compiler on PATH")
        text = read("kernel/lsm_hook.c")
        start = text.index("#define KSU_LSM_ENTRY_WORDS")
        end = text.index("/* Find the list head for @hook by IDENTITY")
        tmp = tempfile.mkdtemp(prefix="susfs_lsm_")
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "scan_fns.inc"), "w", encoding="utf-8") as f:
            # An address is a pointer-sized integer; unsigned long is 32 bits on a Windows host.
            f.write(text[start:end].replace("unsigned long", "uintptr_t"))
        with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
            f.write(LSM_SCAN_HARNESS)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        proc = subprocess.run([exe], capture_output=True, text=True)
        cls.raw = proc.stdout.strip()
        cls.result = dict(re.findall(r"(\w+)=(-?\d+)", proc.stdout))

    def test_helpers_accept_only_entries_that_name_the_head(self):
        self.assertEqual(self.result.get("fails"), "0", self.raw)

    def test_the_scan_is_not_bounded_by_the_member_count(self):
        text = strip_comments(read("kernel/lsm_hook.c"))
        self.assertNotIn("sizeof(struct security_hook_heads)", text)
        self.assertRegex(text, r"miss_run < KSU_LSM_EMPTY_RUN_STOP")


class UnsignedCounters(unittest.TestCase):
    """atomic_t is a signed int. A counter that gates a log line or picks a slot wraps negative after
    about 2^31 hits, and then `<= N` is true forever and `% N` indexes before the array (the kstat
    UBSAN panic reported upstream in issues #110 and #201). Every such counter is read as unsigned."""

    # patch_memory's cpu_count lives in one ksu_patch_text() call and is compared with the CPU count.
    LOCAL = {"kernel/patch_memory.c"}

    def test_every_gating_counter_is_read_as_unsigned(self):
        kernel = os.path.join(SRC, "kernel")
        for name in sorted(os.listdir(kernel)):
            rel = "kernel/" + name
            if not name.endswith(".c") or rel in self.LOCAL:
                continue
            text = strip_comments(read(rel))
            for m in re.finditer(r"atomic_inc_return\(", text):
                head = text[max(0, m.start() - len("(unsigned int)")):m.start()]
                self.assertEqual(head, "(unsigned int)", rel + ": atomic_inc_return() read as a signed int")

    def test_the_kstat_slot_is_unsigned(self):
        text = strip_comments(read("kernel/susfs_kstat.c"))
        body = re.search(r"static void kstat_note_unlisted\(.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(body)
        self.assertRegex(body.group(0), r"unsigned int slot;")
        self.assertRegex(body.group(0), r"slot = \(unsigned int\)atomic_inc_return\(&kstat_unlisted_next\) - 1;")


HIDE_NAMES_HARNESS = r"""
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

#include "susfs_hide_names.h"
#include "listed_fn.inc"

int main(void)
{
    int fails = 0;
    size_t i;
    char probe[128];

    for (i = 0; i < ARRAY_SIZE(hide_names); i++) {
        if (!hide_names_listed(hide_names[i])) {
            printf("FAIL listed %s\n", hide_names[i]);
            fails++;
        }
        /* Whole names only: a longer or a shorter name is not a hit. */
        snprintf(probe, sizeof(probe), "%sx", hide_names[i]);
        if (hide_names_listed(probe)) {
            printf("FAIL longer %s\n", probe);
            fails++;
        }
        if (strlen(hide_names[i]) > 1) {
            snprintf(probe, sizeof(probe), "%.*s", (int)strlen(hide_names[i]) - 1, hide_names[i]);
            if (hide_names_listed(probe) && !strcmp(probe, hide_names[i])) {
                printf("FAIL shorter %s\n", probe);
                fails++;
            }
        }
    }
    if (hide_names_listed("") || hide_names_listed("schedule") || hide_names_listed("zzzz")) {
        printf("FAIL unrelated\n");
        fails++;
    }
    printf("fails=%d\n", fails);
    return fails;
}
"""


class HideNames(unittest.TestCase):
    """name_should_hide() also hides KernelSU names that carry neither "ksu" nor "susfs", from a table taken
    from simonpunk's kernel patches. The lookup is a binary search, so the table has to stay sorted, and a
    name must match whole."""

    @classmethod
    def setUpClass(cls):
        text = read("kernel/susfs_hide_syms.c")
        m = re.search(r"static bool hide_names_listed\(.*?\n\}\n", text, flags=re.S)
        if not m:
            raise AssertionError("hide_names_listed() not found in kernel/susfs_hide_syms.c")
        cls.listed = m.group(0)
        cls.names = re.findall(r'^\t"([^"]+)",$', read("kernel/susfs_hide_names.h"), flags=re.M)

    def test_the_table_is_sorted_and_unique(self):
        self.assertGreater(len(self.names), 100)
        self.assertEqual(self.names, sorted(set(self.names), key=lambda s: s.encode()))

    def test_the_fastbootd_pair_is_listed_beside_its_safemode_and_volumedown_siblings(self):
        # KernelSU-Next defines both (supercall/dispatch.c, runtime/ksud_integration.c); neither name says "ksu".
        for name in ("do_check_fastbootd", "volumeup_pressed_count", "do_check_safemode", "volumedown_pressed_count"):
            self.assertIn(name, self.names)

    def test_no_entry_is_already_covered_by_the_pattern_rules(self):
        text = read("kernel/susfs_hide_syms.c")
        prefixes = re.findall(r'"([^"]+)"', re.search(r"hide_prefixes\[\] = \{(.*?)\};", text, flags=re.S).group(1))
        for name in self.names:
            self.assertFalse(any(name.startswith(p) for p in prefixes) or "ksu" in name or "susfs" in name, name)

    def test_lookup_matches_whole_names_only(self):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            self.skipTest("no C compiler on PATH")
        tmp = tempfile.mkdtemp(prefix="susfs_names_")
        self.addCleanup(shutil.rmtree, tmp, True)
        shutil.copy(os.path.join(SRC, "kernel", "susfs_hide_names.h"), tmp)
        with open(os.path.join(tmp, "listed_fn.inc"), "w", encoding="utf-8") as f:
            f.write(self.listed)
        with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
            f.write(HIDE_NAMES_HARNESS)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        proc = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout)


class CmdlinePublish(unittest.TestCase):
    """saved_boot_config can sit in read-only memory (__ro_after_init), where a plain store is a permission
    fault (upstream 2def410, a 5.15 device). Every write goes through ksu_patch_text(), and a string that
    could not be published is freed while one that could not be taken back is not."""

    def test_the_pointer_is_only_written_through_the_text_patcher(self):
        text = strip_comments(read("kernel/spoof_cmdline.c"))
        self.assertNotRegex(text, r"\bsaved_boot_config\s*=[^=]")
        body = re.search(r"static int spoof_publish\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertIn("ksu_patch_text(&saved_boot_config, &value, sizeof(value), 0)", body)

    def test_a_failed_publish_frees_only_the_unpublished_string(self):
        text = strip_comments(read("kernel/spoof_cmdline.c"))
        setter = re.search(r"static int spoof_set\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(setter, r"rc = spoof_publish\(dup\);\s*\n\s*if \(rc\) \{\s*\n\s*mutex_unlock\(&spoof_lock\);\s*\n\s*kfree\(dup\);")
        # The previous string is retired only after the new one is live.
        self.assertLess(setter.index("spoof_publish(dup)"), setter.index("spoof_retire(fake_boot_config)"))
        exit_fn = re.search(r"void susfs_spoof_cmdline_exit\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(exit_fn, r"if \(spoof_publish\(orig_boot_config\)\)")


class SusPathReregister(unittest.TestCase):
    """Registering a path again after its inode changed must retire the old rule. Kept, it pinned the old
    inode and filled the table until -ENOSPC (upstream bdfbee9, seen on /proc/sys/net/*/conf/*). The boot
    check is sus_path_rereg_rules in .susfs-fork/smoke."""

    def test_publish_retires_a_same_path_rule_for_another_inode(self):
        text = strip_comments(read("kernel/sus_path.c"))
        body = re.search(r"static int sus_path_publish_entry\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertRegex(body, r"list_for_each_entry_safe\(cur, next, &sus_path_list, list\)")
        # Same class only: an ordinary rule never retires one of the module's own control nodes.
        self.assertRegex(body, r"cur->self_protect == e->self_protect\s*&&\s*!strcmp\(cur->path, e->path\)")
        self.assertRegex(body, r"sus_path_retire_entry\(cur, &stale\);")
        # The mode goes back under the lifecycle lock, the inode is released after it is dropped.
        self.assertLess(body.index("sus_path_restore_mode(cur)"), body.index("mutex_unlock(&sus_path_lifecycle_lock);\n    sus_path_free_retired"))

    def test_the_boot_check_counts_the_rules(self):
        self.assertIn('sus_path_rereg_rules=', read(".susfs-fork/smoke/init.sh"))
        self.assertIn('"sus_path_rereg_rules", "1"', read(".susfs-fork/smoke/check.py"))


class SusPathInodeReuse(unittest.TestCase):
    """sus_path's identity-fallback match (same dev+ino, a different inode object than the one the
    rule pinned) confirms i_generation, so an inode number reclaimed by a new file in the same
    superblock stops matching the rule.  Every site that records an entry's ino must record its
    generation too, or the fallback would compare a zero/stale generation and lose the guard."""

    def test_entry_carries_a_generation_field(self):
        text = strip_comments(read("kernel/sus_path.c"))
        self.assertRegex(text, r"struct sus_path_entry \{[^}]*\bu64 generation;")

    def test_identity_fallback_confirms_generation(self):
        text = strip_comments(read("kernel/sus_path.c"))
        body = re.search(
            r"static bool sus_path_inode_hidden\(struct inode \*inode\)\n\{.*?\n\}\n",
            text,
            flags=re.S,
        )
        self.assertIsNotNone(body)
        self.assertRegex(body.group(0), r"e->generation && inode->i_generation")
        self.assertRegex(body.group(0), r"e->generation != \(u64\)inode->i_generation")

    def test_every_ino_capture_also_captures_generation(self):
        lines = strip_comments(read("kernel/sus_path.c")).splitlines()
        missing = []
        for i, line in enumerate(lines):
            m = re.search(r"(\w+)->ino = \(u64\)inode->i_ino;", line)
            if m:
                want = "%s->generation = (u64)inode->i_generation;" % m.group(1)
                nxt = lines[i + 1] if i + 1 < len(lines) else ""
                if want not in nxt:
                    missing.append("%d: %s" % (i + 1, line.strip()))
        self.assertEqual(missing, [], "ino captured without generation: " + "; ".join(missing))

    def test_entry_copy_also_copies_generation(self):
        lines = strip_comments(read("kernel/sus_path.c")).splitlines()
        missing = []
        for i, line in enumerate(lines):
            m = re.search(r"(\w+)->ino = (\w+)->ino;", line)
            if m:
                want = "%s->generation = %s->generation;" % (m.group(1), m.group(2))
                nxt = lines[i + 1] if i + 1 < len(lines) else ""
                if want not in nxt:
                    missing.append("%d: %s" % (i + 1, line.strip()))
        self.assertEqual(missing, [], "entry ino copied without generation: " + "; ".join(missing))


class SelinuxCtxTokenizer(unittest.TestCase):
    """The selinux_ctx layer answers an app's context-validity oracle (writes to selinuxfs
    context/access and attr/current) with -EINVAL for a hidden type, so a real type like adbroot
    reads as absent (report: adbroot write_errno flips 13->22; the adbd->adbroot access edge flips
    to INVALID).  ctx_buf_has_hidden_type is what decides a write carries a hidden type; it is cut
    from the kernel source and run on the exact shapes the detector sends."""

    result = None

    @classmethod
    def setUpClass(cls):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            raise unittest.SkipTest("no C compiler on PATH")
        tmp = tempfile.mkdtemp(prefix="susfs_ctx_")
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(tmp, "ctx_fns.inc"), "w", encoding="utf-8") as f:
            f.write(extract_ctx_fns())
        with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
            f.write(CTX_HARNESS)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run(
            [
                gcc,
                "-O1",
                "-Wall",
                "-Wno-unused-function",
                "-I",
                tmp,
                "-o",
                exe,
                os.path.join(tmp, "h.c"),
            ],
            check=True,
        )
        out = subprocess.run([exe], check=True, capture_output=True, text=True).stdout
        cls.result = dict(re.findall(r"(\w+)=(-?\d+)", out))
        cls.raw = out.strip()

    def test_hidden_type_caught_in_every_query_shape(self):
        self.assertEqual(self.result.get("fails"), "0", self.raw)


class SelinuxCtxTimingDefuse(unittest.TestCase):
    """The query node runs the real selinuxfs write_op before redacting, so a hidden type is
    rejected with the same cost a genuinely-absent type shows, closing the pre-reject timing tell.
    That is only safe if the return handler (a) drops the answer the body staged for a follow-up
    read, or the -EINVAL would be belied by a readable canonical context, and (b) only drops it when
    the body succeeded, so the drop cannot fault on an unset private_data.  setprocattr must stay a
    pre-reject (its body commits the transition), and the whole thing must fall back to the
    pre-reject kprobe when the drop helper cannot be resolved, or an unresolvable KMI would leak."""

    def kret(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        body = re.search(r"static int (?:__nocfi )?ctx_txn_ret\([^)]*\)\n\{.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(body, "ctx_txn_ret not found")
        return text, body.group(0)

    def test_query_node_is_a_kretprobe_on_the_dispatcher(self):
        text, _ = self.kret()
        krp = re.search(r"static struct kretprobe krp_ctx_txn = \{.*?\};", text, flags=re.S)
        self.assertIsNotNone(krp, "krp_ctx_txn not found")
        self.assertRegex(krp.group(0), r'\.kp\.symbol_name = "selinux_transaction_write"')
        self.assertRegex(krp.group(0), r"\.entry_handler = ctx_txn_entry")
        self.assertRegex(krp.group(0), r"\.handler = ctx_txn_ret")

    def test_return_handler_drops_staged_answer_only_on_success(self):
        _, ret = self.kret()
        # The drop is guarded on the body having succeeded (rv > 0) AND the helper being resolved,
        # so it can never run on an unset private_data nor when nothing was staged.
        self.assertRegex(ret, r"if \(rv > 0 && ctx_txn_set\)\s*\n\s*ctx_txn_set\(st->file, 0\);")

    def test_return_handler_normalises_errno_to_einval(self):
        _, ret = self.kret()
        self.assertRegex(ret, r"regs_set_return_value\(regs, \(unsigned long\)\(long\)-EINVAL\);")

    def test_return_handler_is_nocfi(self):
        # The drop is an indirect call through a kallsyms-resolved pointer. A CFI-checked indirect
        # call to a resolver-found address panics at run time, so the enclosing function must be
        # __nocfi (the build's cfi_sites gate fails the module otherwise).
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        self.assertRegex(text, r"static int __nocfi ctx_txn_ret\(")

    def test_drop_helper_is_resolved_not_linked(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        self.assertRegex(
            text,
            r'(?s)ctx_txn_set =.*?find_kernel_symbol_exact\("simple_transaction_set"\)',
        )
        self.assertNotRegex(
            text,
            r"EXPORT_SYMBOL|extern void simple_transaction_set",
        )

    def test_fallback_to_pre_reject_when_helper_unresolved(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        reg = re.search(r"static int ctx_probes_register\(void\)\n\{.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(reg)
        # kretprobe only when the drop helper resolved, otherwise the leak-safe pre-reject kprobe.
        self.assertRegex(reg.group(0), r"if \(ctx_txn_set\) \{\s*\n\s*rc = register_kretprobe\(&krp_ctx_txn\);")
        self.assertRegex(reg.group(0), r"\} else \{\s*\n\s*rc = register_kprobe\(&kp_ctx_txn\);")

    def test_setxattr_is_a_pre_reject_and_not_fatal(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        xattr = re.search(r"static struct kprobe kp_ctx_xattr = \{.*?\};", text, flags=re.S)
        self.assertIsNotNone(xattr)
        self.assertRegex(xattr.group(0), r'\.symbol_name = "security_inode_setxattr"')
        self.assertRegex(xattr.group(0), r"\.pre_handler = ctx_xattr_pre")
        reg = re.search(r"static int ctx_probes_register\(void\)\n\{.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(reg)
        # The other two hooks stand on their own, so a KMI without this symbol must not turn them off.
        self.assertRegex(reg.group(0), r"rc = register_kprobe\(&kp_ctx_xattr\);\s*\n\s*if \(rc\) \{[^}]*\} else \{\s*\n\s*ctx_xattr_live = true;")
        self.assertRegex(read("kernel/susfs_selinux_ctx.c"), r"#if LINUX_VERSION_CODE >= KERNEL_VERSION\(5, 12, 0\)\n#define CTX_XATTR_ARG0\s+2")

    def test_setprocattr_stays_a_pre_reject(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        attr = re.search(r"static struct kprobe kp_ctx_attr = \{.*?\};", text, flags=re.S)
        self.assertIsNotNone(attr)
        self.assertRegex(attr.group(0), r"\.pre_handler = ctx_attr_pre")
        # There must be no kretprobe on setprocattr: letting its body run commits the transition.
        self.assertNotRegex(text, r'\.kp\.symbol_name = "security_setprocattr"')

    def test_entry_gate_discards_instance_for_callers_it_leaves_alone(self):
        text = strip_comments(read("kernel/susfs_selinux_ctx.c"))
        entry = re.search(r"static int ctx_txn_entry\([^)]*\)\n\{.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(entry)
        # Gate misses return non-zero (instance discarded, return trap skipped). Only a hit returns 0.
        self.assertRegex(entry.group(0), r"if \(ctx_hide_empty\(\) \|\| !ubuf \|\| !size\)\s*\n\s*return 1;")
        self.assertRegex(entry.group(0), r"if \(!susfs_is_current_proc_umounted_app\(\)\)\s*\n\s*return 1;")
        self.assertRegex(entry.group(0), r"if \(!ctx_buf_has_hidden_type\(kbuf, n\)\)\s*\n\s*return 1;")


class CompatSyscallNumbers(unittest.TestCase):
    """The 32-bit syscall table has its own numbering (arch/arm/tools/syscall.tbl). A hook that carries the
    asm-generic number instead lands on an unrelated syscall: 33/34/36/37 are access/nice/sync/kill there, and
    the create gate patched those instead of mkdirat/mknodat/symlinkat/linkat."""

    AARCH32 = {
        "open": 5, "stat": 106, "lstat": 107, "fstat": 108, "statfs": 99, "fstatfs": 100,
        "stat64": 195, "lstat64": 196, "fstat64": 197, "statfs64": 266, "fstatfs64": 267,
        "getpriority": 96, "setpriority": 97, "ioprio_set": 314, "ioprio_get": 315,
        "openat": 322, "mkdirat": 323, "mknodat": 324, "linkat": 330, "symlinkat": 331,
        "fstatat64": 327, "statx": 397, "openat2": 437,
    }

    def test_every_compat_number_is_the_aarch32_one(self):
        seen = {}
        for name in sorted(os.listdir(os.path.join(SRC, "kernel"))):
            if not name.endswith((".c", ".h")):
                continue
            for pat in (r"#define\s+COMPAT_(\w+?)_NR\s+(\d+)", r"#define\s+SUSFS_COMPAT_NR_(\w+)\s+(\d+)"):
                for sc, nr in re.findall(pat, read("kernel/" + name)):
                    seen[sc.lower()] = (name, int(nr))
        self.assertGreaterEqual(len(seen), 20, seen)
        for sc, (name, nr) in seen.items():
            self.assertIn(sc, self.AARCH32, "%s: no AArch32 number on record for %s" % (name, sc))
            self.assertEqual(nr, self.AARCH32[sc], "%s: %s" % (name, sc))


DPATH_HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
/* LP64 as in the kernel: a host where long is 32 bits (Windows) gets the same widths */
#define long long long
#define OR_PATH_MAX 256
#define IS_ERR(p) ((unsigned long)(p) >= (unsigned long)-4095)
struct kretprobe_instance { union { char data[512]; void *align; }; };
struct pt_regs { unsigned long regs[31]; };
/* the kernel's strscpy(): truncates and always terminates, so the pre-fix code can be run as well */
static long strscpy(char *d, const char *s, size_t n)
{
	size_t k = strnlen(s, n);

	if (!n)
		return -E2BIG;
	if (k == n)
		k = n - 1;
	memcpy(d, s, k);
	d[k] = '\0';
	return (long)k;
}
#include "dpath_struct.inc"
#include "dpath_fn.inc"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static int contains(const char *hay, size_t n, const char *needle)
{
	size_t k = strlen(needle), i;

	for (i = 0; i + k <= n; i++)
		if (!memcmp(hay + i, needle, k))
			return 1;
	return 0;
}

/* d_path() output the way the kernel lays it out: the name ends at the last byte of the buffer */
static char *kernel_d_path(char *tmp, int buflen, const char *real)
{
	char *p = tmp + buflen - 1 - strlen(real);

	memset(tmp, 0xAA, (size_t)buflen);
	memcpy(p, real, strlen(real) + 1);
	return p;
}

int main(void)
{
	static char tmp[4096];
	const char *real = "/data/local/tmp/real_secret_path";
	const char *target = "/system/etc/target";
	struct kretprobe_instance ri;
	struct or_dpath_args *a = (struct or_dpath_args *)ri.data;
	struct pt_regs regs;
	char *ret;
	long len;

	/* the readlink case: what do_proc_readlink() copies to the app is ret[0 .. buf + buflen - 1 - ret) */
	memset(&ri, 0, sizeof(ri));
	a->buf = tmp;
	a->buflen = (int)sizeof(tmp);
	strcpy(a->target, target);
	regs.regs[0] = (unsigned long)kernel_d_path(tmp, (int)sizeof(tmp), real);
	or_dpath_ret(&ri, &regs);
	ret = (char *)regs.regs[0];
	len = (long)(tmp + sizeof(tmp) - 1 - ret);
	CHECK(len == (long)strlen(target), "length handed to the caller is the target's, not the buffer's");
	CHECK(!memcmp(ret, target, strlen(target) + 1), "the caller reads the target name, NUL-terminated");
	CHECK(!contains(ret, (size_t)len, real), "the real path is not in what is copied out");
	CHECK(!memchr(ret, 0xAA, (size_t)len), "no stale buffer bytes are in what is copied out");

	/* a name that fills the buffer exactly (n == buflen - 1) still fits, and starts at buf */
	a->buflen = (int)strlen(target) + 1;
	regs.regs[0] = (unsigned long)(tmp + 3);
	or_dpath_ret(&ri, &regs);
	CHECK((char *)regs.regs[0] == tmp && !strcmp(tmp, target), "a name that exactly fits starts at buf");

	/* one byte short: the name the kernel produced stays untouched */
	a->buflen = (int)strlen(target);
	memset(tmp, 0x55, 32);
	regs.regs[0] = (unsigned long)(tmp + 5);
	or_dpath_ret(&ri, &regs);
	CHECK((char *)regs.regs[0] == tmp + 5 && tmp[0] == 0x55 && tmp[20] == 0x55, "a name that does not fit leaves the buffer and the pointer alone");

	/* d_path() failed: the error pointer reaches the caller unchanged */
	a->buflen = (int)sizeof(tmp);
	regs.regs[0] = (unsigned long)-ENAMETOOLONG;
	or_dpath_ret(&ri, &regs);
	CHECK(regs.regs[0] == (unsigned long)-ENAMETOOLONG, "an error return is kept");

	printf("fails=%d\n", fails);
	return fails;
}
"""


class RedirectedReadlink(unittest.TestCase):
    """readlink(/proc/self/fd/N) on a redirected file: or_dpath_ret() rewrites what d_path() returned. The
    caller takes the length from the returned pointer to the end of the buffer, so the name has to sit at the
    end the way d_path() puts it. Written at the start, the app received the target name followed by
    stale kernel bytes and the real path the rule hides."""

    def test_the_rewritten_name_ends_at_the_buffer_end(self):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            self.skipTest("no C compiler on PATH")
        text = read("kernel/susfs_open_redirect.c")
        fn = re.search(r"static int or_dpath_ret\(.*?\n\}\n", text, flags=re.S)
        st = re.search(r"struct or_dpath_args \{.*?\n\};\n", text, flags=re.S)
        self.assertTrue(fn and st, "or_dpath_ret() or struct or_dpath_args not found")
        tmp = tempfile.mkdtemp(prefix="susfs_dpath_")
        self.addCleanup(shutil.rmtree, tmp, True)
        for name, body in (("dpath_fn.inc", fn.group(0)), ("dpath_struct.inc", st.group(0)), ("h.c", DPATH_HARNESS)):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(body)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        proc = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout)


MAPS_REPLACE_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#define long long long
struct seq_file { char *buf; size_t size; size_t count; };
#include "replace_fn.inc"

#define REPLACE(m, from, old, new) FN((m), (from), (old), strlen(old), (new), strlen(new))

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

static void load(struct seq_file *m, char *store, size_t size, const char *text)
{
	memset(store, 0, size);
	memcpy(store, text, strlen(text));
	m->buf = store;
	m->size = size;
	m->count = strlen(text);
}

int main(void)
{
	static char store[1024];
	struct seq_file m;
	/* two lines of one read: a longer inode first, whose digits start with the shorter one's */
	const char *first = "7f00-7f01 r--p 00000000 fe:30 12345     /data/a\n";
	const char *second = "7f02-7f03 r--p 00000000 fe:30 1234      /data/b\n";
	char both[256];
	size_t start;

	snprintf(both, sizeof(both), "%s%s", first, second);
	start = strlen(first);

	load(&m, store, sizeof(store), both);
	CHECK(REPLACE(&m, start, "fe:30 1234", "fe:4b 777 "), "the line's own run is found");
	CHECK(!strncmp(store, first, strlen(first)), "the earlier line is left alone");
	CHECK(!strncmp(store + start + 24, "fe:4b 777 ", 10), "the line itself is rewritten in place");
	CHECK(m.count == strlen(both), "a same-length rewrite keeps the count");

	/* a run that is only in an earlier line is not touched from a later start */
	load(&m, store, sizeof(store), both);
	CHECK(!REPLACE(&m, start, "fe:30 12345", "fe:4b 777  "), "a run found only before the start is not edited");
	CHECK(!strcmp(store, both), "and the buffer is unchanged");

	/* from == 0 keeps the whole-buffer behaviour the fdinfo callers rely on */
	load(&m, store, sizeof(store), both);
	CHECK(REPLACE(&m, 0, "fe:30 12345", "fe:4b 777  "), "from 0 searches the whole buffer");

	/* a start past the data, and growth without room, both refuse and change nothing */
	load(&m, store, sizeof(store), both);
	CHECK(!REPLACE(&m, m.count + 1, "fe:30", "fe:4b"), "a start past the end is refused");
	load(&m, store, sizeof(store), both);
	m.size = m.count;
	CHECK(!REPLACE(&m, start, "fe:30 1234", "fe:4b 7777777"), "growth without room is refused");
	CHECK(!strcmp(store, both), "and the buffer is unchanged");

	printf("fails=%d\n", fails);
	return fails;
}
"""


class MapsLineRewrite(unittest.TestCase):
    """seq_file keeps every earlier line of a read in its buffer, and a shorter inode number on the same device
    is the prefix of a longer one. The maps rewrite searched from the start of the buffer, so it edited an
    earlier line and left its own alone. It now starts where its line began."""

    FUNCS = (("kernel/susfs_kstat.c", "kstat_buf_replace"), ("kernel/susfs_open_redirect.c", "or_buf_replace"))

    def test_the_rewrite_stays_inside_its_own_line(self):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            self.skipTest("no C compiler on PATH")
        for rel, name in self.FUNCS:
            with self.subTest(name):
                fn = re.search(r"static bool %s\(.*?\n\}\n" % name, read(rel), flags=re.S)
                self.assertIsNotNone(fn, name)
                tmp = tempfile.mkdtemp(prefix="susfs_replace_")
                self.addCleanup(shutil.rmtree, tmp, True)
                with open(os.path.join(tmp, "replace_fn.inc"), "w", encoding="utf-8") as f:
                    f.write(fn.group(0))
                with open(os.path.join(tmp, "h.c"), "w", encoding="utf-8") as f:
                    f.write("#define FN %s\n%s" % (name, MAPS_REPLACE_HARNESS))
                exe = os.path.join(tmp, "h.exe")
                subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
                proc = subprocess.run([exe], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_both_callers_pass_the_line_start_recorded_at_entry(self):
        for rel in ("kernel/susfs_kstat.c", "kernel/susfs_open_redirect.c"):
            text = strip_comments(read(rel))
            self.assertRegex(text, r"a->start = susfs_ptr_plausible\(a->m\) \? a->m->count : 0;", rel)
        self.assertRegex(strip_comments(read("kernel/susfs_kstat.c")),
                         r"kstat_buf_replace\(m, a->start, old,")
        o = strip_comments(read("kernel/susfs_open_redirect.c"))
        self.assertRegex(o, r"or_buf_replace\(m, a->start, old,")
        self.assertRegex(o, r"or_buf_replace\(m, a->start, e->redirected_pathname,")


STATX_SEC_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
/* LP64 as in the kernel: a host where long is 32 bits (Windows) gets the same widths */
#define long long long
typedef int64_t s64;
#define __user
struct cnt { int uaccess; };
struct call_state { struct cnt *cnt; };
static void atomic_inc(int *p) { (*p)++; }
static unsigned long copy_to_user(void *to, const void *from, unsigned long n) { memcpy(to, from, n); return 0; }
#include "macro.inc"

static bool put(struct call_state *st, unsigned long sbuf, unsigned int eff, long val)
{
	bool rewrote = false;

	STATX_FIELD_S64(0, val, 1u);
	return rewrote;
}

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FAIL: %s\n", msg); fails++; } } while (0)

int main(void)
{
	struct cnt c = { 0 };
	struct call_state st = { &c };
	/* a statx_timestamp: __s64 tv_sec, __u32 tv_nsec, __s32 reserved */
	unsigned char ts[16];
	s64 got;
	static const int64_t vals[] = { -1, 0, 1700000000, 4294967295LL, 4294967296LL, 0x7fffffffffffLL, -2208988800LL };
	size_t i;

	for (i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
		memset(ts, 0xEE, sizeof(ts));	/* the real value is something else entirely */
		CHECK(put(&st, (unsigned long)ts, 1u, vals[i]), "the field is written");
		memcpy(&got, ts, sizeof(got));
		if (got != vals[i])
			printf("FAIL: seconds %lld read back as %lld\n", (int64_t)vals[i], (int64_t)got), fails++;
		CHECK(ts[8] == 0xEE && ts[15] == 0xEE, "tv_nsec and the reserved word are left alone");
	}
	memset(ts, 0xEE, sizeof(ts));
	CHECK(!put(&st, (unsigned long)ts, 0u, 5) && ts[0] == 0xEE, "nothing is written when the mask lacks the field");

	printf("fails=%d\n", fails);
	return fails;
}
"""


class StatxSeconds(unittest.TestCase):
    """statx_timestamp.tv_sec is an __s64. The spoofed seconds were stored as 4 bytes, which left the real
    upper half in place, so a negative second or one of 2^32 or more read back as another number than stat()."""

    def test_seconds_are_stored_as_64_bits(self):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            self.skipTest("no C compiler on PATH")
        macro = re.search(r"#define STATX_FIELD_S64\(off, val, mbit\).*?\} while \(0\)\n", read("kernel/susfs_kstat.c"), flags=re.S)
        self.assertIsNotNone(macro, "STATX_FIELD_S64 not found")
        tmp = tempfile.mkdtemp(prefix="susfs_statx_")
        self.addCleanup(shutil.rmtree, tmp, True)
        for name, body in (("macro.inc", macro.group(0)), ("h.c", STATX_SEC_HARNESS)):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(body)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        proc = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_every_seconds_field_uses_it(self):
        text = strip_comments(read("kernel/susfs_kstat.c"))
        self.assertNotIn("STATX_FIELD_S32", text)
        self.assertEqual(len(re.findall(r"STATX_FIELD_S64\(o->[acm]time_sec,", text)), 3)


def split_top_level_commas(text):
    """The comma-separated items of a C argument list, not splitting inside (), [] or a string."""
    items, depth, cur, in_str = [], 0, [], False
    for i, ch in enumerate(text):
        if in_str:
            cur.append(ch)
            if ch == '"' and text[i - 1] != "\\":
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


class SusMountFixes(unittest.TestCase):
    @staticmethod
    def fn(name):
        m = re.search(r"static (?:int|void|bool) %s\([^;{]*\)\n\{.*?\n\}\n" % name, read("kernel/sus_mount.c"), flags=re.S)
        assert m, name
        return m.group(0)

    def stat_show(self, new_kernel):
        """sus_mount_stat_show() flattened for one kernel side of its 6.12 #if: (labels, args)."""
        kept, skipping = [], False
        for line in self.fn("sus_mount_stat_show").splitlines():
            s = line.strip()
            if s.startswith("#if"):
                self.assertIn(">= KERNEL_VERSION(6, 12, 0)", s)
                skipping = not new_kernel
            elif s.startswith("#endif"):
                skipping = False
            elif s.startswith("#"):
                self.fail("unhandled directive in sus_mount_stat_show: " + s)
            elif not skipping:
                kept.append(line)
        call = "\n".join(kept)
        call = call[call.index("scnprintf("):]
        lits = list(re.finditer(r'"((?:[^"\\]|\\.)*)"', call))
        fmt = "".join(x.group(1) for x in lits)
        rest = call[lits[-1].end():].strip().lstrip(",").strip().rstrip("}").strip()
        self.assertTrue(rest.endswith(");"))
        args = split_top_level_commas(rest[:-2])
        labels = [m.group(1) for m in re.finditer(r"(?:(\w+)=)?%(?:l|ll)?[du]", fmt)]
        return labels, args

    def test_stat_counters_sit_under_their_own_labels(self):
        for new_kernel in (False, True):
            labels, args = self.stat_show(new_kernel)
            self.assertEqual(len(labels), len(args), "format and arguments disagree (6.12+: %s)" % new_kernel)
            j = labels.index("learned")
            self.assertEqual(labels[j + 1], "probe")
            self.assertIn("kr_clone_ns_ok", args[j + 1])
            if new_kernel:
                q = labels.index("queued")
                self.assertIn("n_clone_queued", args[q])
                self.assertEqual(labels[q + 1], "dropped")
                self.assertIn("n_clone_dropped", args[q + 1])

    def test_a_marked_mount_is_recorded_for_listmount_again_after_a_reload(self):
        body = self.fn("sus_mount_scan_ns")
        branch = re.search(r"if \(\(unsigned int\)r->mnt_id >= SUS_MOUNT_KSU_ID_MIN\) \{(.*?)continue;", body, flags=re.S)
        self.assertIsNotNone(branch)
        self.assertRegex(branch.group(1), r"#if LINUX_VERSION_CODE >= KERNEL_VERSION\(6, 12, 0\)\s*\n[^#]*sus_mount_uniq_add\(r->mnt_id_unique\);\s*\n\s*#endif")

    def locked_region(self, body, lock, unlock):
        self.assertEqual(body.count("mutex_lock(&%s)" % lock), 1)
        self.assertEqual(body.count("mutex_unlock(&%s)" % lock), 1)
        region = body[body.index("mutex_lock(&%s)" % lock):body.index("mutex_unlock(&%s)" % lock)]
        self.assertNotRegex(strip_comments(region), r"\breturn\b", "a return between the lock and its unlock")
        self.assertNotRegex(strip_comments(region), r"\bgoto\b(?! out;)")
        return region

    def test_the_scan_driver_runs_one_scan_at_a_time(self):
        region = self.locked_region(self.fn("sus_mount_mark_ksu_mounts"), "sus_mount_scan_lock", None)
        self.assertIn("sus_mount_scan_ns(", region)

    def test_list_commands_hold_one_lock_from_read_to_commit(self):
        body = self.fn("sus_mount_keep_command")
        region = self.locked_region(body, "sus_mount_keep_cmd_lock", None)
        self.assertIn("sus_mount_keep_commit(staged, n);", region)
        self.assertRegex(body, r"out:\n\tmutex_unlock\(&sus_mount_keep_cmd_lock\);")
        # every early exit after the lock goes through out:, none returns with it held
        after = strip_comments(body[body.index("mutex_lock(&sus_mount_keep_cmd_lock)"):])
        self.assertEqual(len(re.findall(r"\breturn\b", after)), 1)


def c_function(rel, name):
    """The text of function `name` in kernel/<rel> (definition, not a declaration), from signature to closing brace."""
    m = re.search(r"^[A-Za-z_][\w \t\*]*\b%s\([^;{]*\)\n\{.*?\n\}\n" % re.escape(name), read(rel), flags=re.S | re.M)
    assert m, "%s not found in %s" % (name, rel)
    return m.group(0)


class SusPathFixes(unittest.TestCase):
    def test_the_i_op_swap_is_armed_only_where_the_live_entry_is_decided(self):
        publish = strip_comments(c_function("kernel/sus_path.c", "sus_path_publish_entry"))
        self.assertEqual(len(re.findall(r"sus_path_iop_arm\(", publish)), 2, "the plain add and the merged pending rule")
        self.assertNotIn("orig_iop", publish, "no hand-over of an arm made elsewhere")
        for name in ("sus_path_add_hidden_ex", "sus_path_supercall"):
            body = strip_comments(c_function("kernel/sus_path.c", name))
            self.assertNotIn("sus_path_iop_arm(", body, name)
            self.assertNotIn("sus_path_iop_restore(", body, name + ": nothing was armed on its behalf")

    def test_the_arm_runs_inside_the_lifecycle_and_table_locks(self):
        publish = strip_comments(c_function("kernel/sus_path.c", "sus_path_publish_entry"))
        lock = publish.index("mutex_lock(&sus_path_lifecycle_lock)")
        spin = publish.index("spin_lock(&sus_path_lock)")
        unlock = publish.index("spin_unlock(&sus_path_lock)")
        for m in re.finditer(r"sus_path_iop_arm\(", publish):
            self.assertTrue(lock < spin < m.start() < unlock)

    def test_the_lazy_scratch_buffer_has_one_winner(self):
        body = strip_comments(c_function("kernel/sus_path.c", "sus_path_supercall"))
        self.assertIn("cmpxchg(&dirent_tmp, NULL, tmp)", body)
        self.assertNotRegex(body, r"dirent_tmp\s*=\s*kvmalloc")
        self.assertIn("kvfree(tmp)", body)
        self.assertRegex(strip_comments(c_function("kernel/sus_path.c", "sus_path_filter")), r"tmp = READ_ONCE\(dirent_tmp\);")

    def test_a_path_longer_than_an_entry_can_hold_is_refused(self):
        body = strip_comments(c_function("kernel/sus_path.c", "sus_path_command"))
        refuse = body.index("strlen(arg) >= SUS_PATH_LEN")
        self.assertRegex(body[refuse:refuse + 80], r"return -ENAMETOOLONG;")
        self.assertLess(refuse, body.index("sus_path_add_hidden(arg)"))
        self.assertLess(refuse, body.index("sus_path_del_path(arg)"))


KSU_WORD_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "word_fn.inc"

static int fails;
static void expect(const char *name, bool want)
{
	if (name_has_ksu_word(name) != want) {
		printf("FAIL: %s should %sbe matched\n", name, want ? "" : "not ");
		fails++;
	}
}

int main(void)
{
	/* the tells the substring rule exists for: every one is a word boundary */
	expect("ksu_handle_execveat", true);
	expect("ksud_notify", true);
	expect("__ksu_handler", true);
	expect("anon_ksu_fops", true);
	expect("anon_ksu_ioctl.cfi_jt", true);
	expect("setup_ksu_cred", true);
	expect("is_task_ksu_domain", true);
	expect("__cfi_ksu_release", true);
	expect("x.ksu_y", true);
	expect("abcksu_x_ksu_y", true);	/* the second occurrence is a word */

	/* kernel symbols that only contain the three letters */
	expect("skb_checksum", false);
	expect("__skb_checksum_complete", false);
	expect("skb_checksum_help", false);
	expect("crc32_checksum", false);
	expect("blk_checksum", false);
	expect("nfs_checksum", false);
	expect("tcp_v4_checksum", false);
	expect("cksum", false);
	expect("", false);
	expect("ksu", true);
	expect("k", false);

	printf("fails=%d\n", fails);
	return fails;
}
"""


class KsuWordMatch(unittest.TestCase):
    """name_should_hide() hid every symbol with "ksu" anywhere in its name. skb_checksum has them in the middle of
    "checksum", so a stock kernel's own entries went missing from /proc/kallsyms. The match is now a word."""

    def test_only_a_word_boundary_counts(self):
        gcc = shutil.which("gcc") or shutil.which("cc")
        if not gcc:
            self.skipTest("no C compiler on PATH")
        fn = re.search(r"static bool name_has_ksu_word\(.*?\n\}\n", read("kernel/susfs_hide_syms.c"), flags=re.S)
        self.assertIsNotNone(fn, "name_has_ksu_word() not found")
        tmp = tempfile.mkdtemp(prefix="susfs_ksuword_")
        self.addCleanup(shutil.rmtree, tmp, True)
        for name, body in (("word_fn.inc", fn.group(0)), ("h.c", KSU_WORD_HARNESS)):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(body)
        exe = os.path.join(tmp, "h.exe")
        subprocess.run([gcc, "-O1", "-Wall", "-I", tmp, "-o", exe, os.path.join(tmp, "h.c")], check=True)
        proc = subprocess.run([exe], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_name_should_hide_uses_the_word_rule(self):
        text = strip_comments(read("kernel/susfs_hide_syms.c"))
        body = re.search(r"static bool name_should_hide\(.*?\n\}\n", text, flags=re.S).group(0)
        self.assertIn("name_has_ksu_word(name)", body)
        self.assertNotIn('strstr(name, "ksu")', body)


class SelfHiddenNodes(unittest.TestCase):
    """A control node answers ENOENT to open() for an app, but stat() and readdir() are answered by the
    filesystem unless sus_path hides the path as well. Every /proc/susfs_* node the module creates has to be
    in susfs_self_hide_paths[]; /proc/susfs_selinux_status was created and never listed."""

    def test_every_created_node_is_in_the_self_hide_list(self):
        defines, created = {}, {}
        for name in sorted(os.listdir(os.path.join(SRC, "kernel"))):
            if not name.endswith((".c", ".h")):
                continue
            text = strip_comments(read("kernel/" + name))
            for macro, path in re.findall(r'#define\s+(\w+)\s+"(/proc/susfs_\w+)"', text):
                defines[macro] = path
            if name.endswith(".c"):
                for node in re.findall(r'proc_create\w*\(\s*"(susfs_\w+)"', text):
                    created["/proc/" + node] = name
        self.assertGreaterEqual(len(created), 12, created)
        body = re.search(r"susfs_self_hide_paths\[\] = \{(.*?)\};", strip_comments(read("kernel/susfs_main.c")), flags=re.S)
        self.assertIsNotNone(body)
        listed = set()
        for literal, macro in re.findall(r'"(/proc/susfs_\w+)"|\b(\w+_NODE)\b', body.group(1)):
            listed.add(literal or defines[macro])
        for path, src in sorted(created.items()):
            self.assertIn(path, listed, "%s creates %s, which is not in susfs_self_hide_paths[]" % (src, path))


class HideSymsReportsFailure(unittest.TestCase):
    """The layer's feature bit is armed for any init that returns 0. When the kallsyms probe could not be
    registered the init only logged, returned 0, and the supercall listed the symbol hiding as on while
    /proc/kallsyms was unfiltered."""

    def test_init_fails_when_the_kallsyms_probe_is_not_armed(self):
        text = strip_comments(read("kernel/susfs_hide_syms.c"))
        init = re.search(r"int susfs_hide_syms_init\(void\)\n\{.*?\n\}\n", text, flags=re.S)
        self.assertIsNotNone(init, "susfs_hide_syms_init() not found")
        tail = init.group(0).rstrip().splitlines()[-4:]
        self.assertEqual([l.strip() for l in tail],
                         ["if (!hide_registered)", "return -ENODEV;", "return 0;", "}"])

    def test_a_failed_init_leaves_the_exit_path_to_the_loader(self):
        # A non-fatal layer that fails is logged and kept armed, and its exit still runs at unload.
        main = strip_comments(read("kernel/susfs_main.c"))
        self.assertRegex(main, r'\{ "hide_syms",\s*susfs_hide_syms_init,\s*susfs_hide_syms_exit,\s*false,')
        load = re.search(r"static int susfs_load_layer\(.*?\n\}\n", main, flags=re.S).group(0)
        self.assertRegex(load, r"l->armed = true;")
        self.assertRegex(load, r"init failed %d - that feature stays off")


class OpenRedirectInputAndExit(unittest.TestCase):
    """add_open_redirect parsed the scheme with kstrtol and cast it to int, so 4294967297 became scheme 1 and
    passed the range check. The exit also nulled the table while a reader that had seen a non-zero rule count
    could still be walking it."""

    def test_scheme_is_parsed_as_an_int(self):
        text = strip_comments(read("kernel/susfs_open_redirect.c"))
        write = re.search(r"static ssize_t or_proc_write\([^;{]*\)\n\{.*?\n\}\n", text, flags=re.S).group(0)
        self.assertIn("kstrtoint(argv[3], 10, &scheme)", write)
        self.assertNotIn("kstrtol(", write)
        self.assertNotIn("(int)scheme", write)

    def test_exit_waits_for_readers_before_the_table_goes(self):
        text = strip_comments(read("kernel/susfs_open_redirect.c"))
        body = re.search(r"void susfs_open_redirect_exit\(void\)\n\{.*?\n\}\n", text, flags=re.S).group(0)
        count = body.index("WRITE_ONCE(susfs_open_redirect_rules, 0)")
        wait = body.index("synchronize_rcu()")
        drop = body.index("rcu_assign_pointer(or_tbl, NULL)")
        self.assertLess(count, wait)
        self.assertLess(wait, drop)


class SusPathUnloadDrain(unittest.TestCase):
    """The i_op copies are freed at unload. A task that read i_op before the restore is inside
    sus_path_inode_readlink(), which walks the copy list and is module text, so the free needs a drain first."""

    def test_readers_are_drained_between_the_restore_and_the_free(self):
        text = strip_comments(read("kernel/sus_path.c"))
        body = re.search(r"void sus_path_exit\(void\)\n\{.*?\n\}\n", text, flags=re.S).group(0)
        released = body.index("wait_event(sus_path_release_wait")
        drain = body.index("susfs_wait_for_readers()")
        free = body.index("sus_path_iops_free()")
        self.assertLess(released, drain)
        self.assertLess(drain, free)


class ModuleScriptFixes(unittest.TestCase):
    """update.sh checks a downloaded zip and then installs it as root, so the zip cannot sit where the shell
    user can replace it. The installer reads the old guard scope back on a reinstall and dropped none."""

    @staticmethod
    def code_lines(name):
        return [l for l in read(name).splitlines() if not l.lstrip().startswith("#")]

    def test_update_files_are_not_in_a_shell_writable_directory(self):
        lines = self.code_lines(".susfs-fork/module/update.sh")
        self.assertFalse([l for l in lines if "/data/local/tmp" in l])
        self.assertIn("ZIP=${UPDATE_ZIP:-$MODDIR/update.zip}", lines)
        self.assertIn("LIST=${UPDATE_LIST:-$MODDIR/releases.json}", lines)

    def test_reinstall_keeps_a_guard_scope_of_none(self):
        text = "\n".join(self.code_lines(".susfs-fork/module/customize.sh"))
        case = re.search(r'case \$\(cat "/data/adb/modules/\$MODULE/guard\.scope".*?esac', text, flags=re.S)
        self.assertIsNotNone(case, "the scope read-back is gone")
        self.assertRegex(case.group(0), r"none\) scope=none ;;")
        self.assertRegex(case.group(0), r"self\) scope=self ;;")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=SRC)
    args, rest = ap.parse_known_args()
    SRC = os.path.abspath(args.src)
    unittest.main(argv=[sys.argv[0]] + rest, verbosity=2)
