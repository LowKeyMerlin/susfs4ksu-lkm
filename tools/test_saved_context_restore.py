#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real guarded wrapper in isolated fake load/restore scenarios."""
import os
import shlex
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / '.susfs-fork/module/load.sh'


class RestoreTests(unittest.TestCase):
    def run_case(self, loaded=False, node=True, restore_failure=False, disabled=False):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            module = base / 'module'
            module.mkdir()
            proc = base / 'proc'
            proc.mkdir()
            loaded_dir = base / 'loaded'
            if loaded:
                loaded_dir.mkdir()
            if node:
                (proc / 'susfs_selinux_ctx').touch()
            shutil.copyfile(WRAPPER, module / 'load.sh')
            (module / 'guard.sh').write_text('''GUARD_SH=sh
GUARD_SYS_MODULE="$CASE_ROOT/loaded"
guard_boot_id() { echo test; }
guard_check() { return 0; }
guard_probe() { [ -d "$GUARD_SYS_MODULE" ]; }
guard_card() { :; }
guard_arm() { :; }
guard_status() { :; }
guard_kernel() { :; }
guard_trip() { :; }
''')
            (module / 'kmi.sh').write_text(':\n')
            (module / 'load.upstream.sh').write_text('mkdir "$CASE_ROOT/loaded"\n')
            (module / 'selinux_ctx.sh').write_text(
                'echo "$1" >> "$CASE_ROOT/calls"\nexit ' + ('3\n' if restore_failure else '0\n'))
            if disabled:
                (module / 'disable').touch()
            bindir = base / 'bin'
            bindir.mkdir()
            getprop = bindir / 'getprop'
            getprop.write_text('#!/bin/sh\necho 0\n')
            getprop.chmod(0o755)
            env = dict(os.environ, CASE_ROOT=str(base), SUSFS_PROC=str(proc),
                       PATH=str(bindir)+os.pathsep+os.environ['PATH'])
            result = subprocess.run(shlex.split(os.environ.get('TEST_SHELL', 'sh')) + [str(module / 'load.sh')], env=env,
                                    capture_output=True, text=True, timeout=10)
            calls = (base/'calls').read_text() if (base/'calls').exists() else ''
            log = (module/'guard.log').read_text() if (module/'guard.log').exists() else ''
            return result.returncode, calls, log

    def test_already_loaded_restores(self):
        code, calls, _ = self.run_case(loaded=True)
        self.assertEqual((code, calls), (0, 'apply\n'))

    def test_new_load_restores(self):
        code, calls, _ = self.run_case()
        self.assertEqual((code, calls), (0, 'apply\n'))

    def test_unavailable_interface_skips(self):
        code, calls, _ = self.run_case(loaded=True, node=False)
        self.assertEqual((code, calls), (0, ''))

    def test_failed_restore_is_reported_without_unloading(self):
        code, calls, log = self.run_case(loaded=True, restore_failure=True)
        self.assertEqual((code, calls), (0, 'apply\n'))
        self.assertIn('could not be applied', log)

    def test_disabled_module_does_not_apply(self):
        code, calls, _ = self.run_case(loaded=True, disabled=True)
        self.assertEqual((code, calls), (0, ''))


if __name__ == '__main__':
    unittest.main()
