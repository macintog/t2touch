# SPDX-License-Identifier: GPL-2.0-only
"""Exercise Ubuntu installation preflights without touching the host."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "tools/installer-ubuntu.sh"


class UbuntuInstallerTests(unittest.TestCase):
    def run_helper(self, command, argument):
        return subprocess.run(
            ["bash", "-euc", 'source "$1"\n' + command, "fixture", str(HELPER), argument],
            capture_output=True, text=True, check=False,
        )

    def test_process_fd_is_required(self):
        for reply, accepted in (
            ('a{sv} 3 "UnixUserID" u 0 "ProcessID" u 1 "ProcessFD" h 0', True),
            ('a{sv} 2 "UnixUserID" u 0 "ProcessID" u 1', False),
            ('a{sv} 1 "ProcessFD" u 0', False),
            ("", False),
        ):
            with self.subTest(reply=reply):
                result = self.run_helper(r'''
reply=$2
busctl() { [[ -n $reply ]] && printf '%s\n' "$reply"; }
ubuntu_require_process_fd
''', reply)
                self.assertEqual(result.returncode, 0 if accepted else 1)

    def test_blacklist_precedes_the_applesmc_stage(self):
        installer = (ROOT / "install.sh").read_text()
        self.assertLess(installer.index("ubuntu_require_process_fd"),
                        installer.index("require_t2_hardware ||"))
        self.assertLess(installer.index("require_t2_hardware ||"),
                        installer.index('"$source_dir/modprobe.d/t2-sep-transport-autoload.conf"'))
        self.assertLess(installer.index('"$source_dir/modprobe.d/t2-sep-transport-autoload.conf"'),
                        installer.index('check_applesmc_prerequisite "$'))

    def test_pam_lookup_rejects_missing_ambiguous_or_foreign_paths(self):
        for files in ("", "/tmp/security/pam_unix.so",
                      "/lib/a/security/pam_unix.so\n/lib/b/security/pam_unix.so"):
            with self.subTest(files=files):
                result = self.run_helper(r'''
fixture_files=$2
dpkg() { echo amd64; }
dpkg-query() { printf '%s\n' "$fixture_files"; }
ubuntu_pam_directory
''', files)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")

    def test_ubuntu_reboot_instructions_point_to_the_ubuntu_installer(self):
        result = self.run_helper(r'''
source "$2"
installer_command='sudo ./install.sh'
applesmc_boot_result() { echo disabled; }
ensure_applesmc_on_disk() { :; }
enable_applesmc_next_boot() { :; }
check_applesmc_prerequisite
''', str(ROOT / "tools/installer-kernel.sh"))
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("sudo ./install.sh", result.stdout)
        self.assertNotIn("omarchy", result.stdout)

    def test_ubuntu_keeps_pam_activation_manual(self):
        installer = (ROOT / "install.sh").read_text()
        self.assertIn('if is_ubuntu; then\n    echo "Ubuntu PAM integration is manual', installer)
        self.assertIn('else\n    "$source_dir/tools/install-pam.sh"', installer)
        self.assertNotIn("pam-auth-update", installer)
