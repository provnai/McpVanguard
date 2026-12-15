import unittest
import platform
import tempfile
from unittest.mock import patch, MagicMock
from core.jail import (
    check_path_jail,
    RESOLVE_BENEATH,
    _block_windows_bypass_patterns,
    _get_final_path_windows,
)
from pathlib import Path


class TestJailLogic(unittest.TestCase):

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    def test_allow_within_zone(self, mock_final_path, mock_system):
        """Test that a path within an allowed prefix is accepted (string check)."""
        mock_system.return_value = "Windows"
        # Simulate handle canonicalization while keeping this test portable.
        mock_final_path.side_effect = lambda p: (p, False)
        allowed = ["C:/Users/test/projects", "/home/user/project"]
        self.assertTrue(check_path_jail("C:/Users/test/projects/file.txt", allowed))
        self.assertTrue(check_path_jail("/home/user/project/sub/dir", allowed))

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    def test_block_outside_zone(self, mock_final_path, mock_system):
        """Test that a path outside all allowed prefixes is blocked."""
        mock_system.return_value = "Windows"
        # Mock so canonicalization returns the paths as-is (deterministic)
        mock_final_path.side_effect = lambda p: (p, False)
        allowed = ["C:\\Users\\test\\projects"]
        self.assertFalse(check_path_jail("C:\\Windows\\System32\\config", allowed))

    @patch("os.path.exists")
    @patch("platform.system")
    @patch("core.jail._is_openat2_available")
    @patch("ctypes.CDLL")
    @patch("os.open")
    @patch("os.close")
    def test_linux_openat2_success(self, mock_close, mock_os_open, mock_cdll, mock_openat2_av, mock_system, mock_exists):
        """Test the Linux openat2 path where the syscall succeeds."""
        mock_exists.return_value = True
        mock_system.return_value = "Linux"
        mock_openat2_av.return_value = True
        mock_libc = mock_cdll.return_value
        mock_libc.syscall.return_value = 10  # Mocked FD for success
        mock_os_open.return_value = 5

        allowed = ["/home/user/project"]
        self.assertTrue(check_path_jail("/home/user/project/file.txt", allowed))
        self.assertEqual(mock_libc.syscall.call_args[0][0], 437)
        self.assertEqual(mock_libc.syscall.call_args[0][2], b"file.txt")

    @patch("os.path.exists")
    @patch("platform.system")
    @patch("core.jail._is_openat2_available")
    @patch("ctypes.CDLL")
    @patch("os.open")
    @patch("os.close")
    def test_linux_openat2_failure(self, mock_close, mock_os_open, mock_cdll, mock_openat2_av, mock_system, mock_exists):
        """Test the Linux openat2 path where the syscall fails (jail breach)."""
        mock_exists.return_value = True
        mock_system.return_value = "Linux"
        mock_openat2_av.return_value = True
        mock_libc = mock_cdll.return_value
        mock_libc.syscall.return_value = -1  # Failure
        mock_os_open.return_value = 5

        allowed = ["/home/user/project"]
        self.assertFalse(check_path_jail("/home/user/project/../../../etc/passwd", allowed))

    @unittest.skipUnless(platform.system() == "Linux", "Linux-only real filesystem test")
    def test_linux_absolute_path_within_zone_real_fs(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file.txt"
            path.write_text("ok", encoding="utf-8")
            self.assertTrue(check_path_jail(str(path), [root]))


    @unittest.skipUnless(platform.system() == "Linux", "requires Linux")
    def test_create_checks_existing_parent_under_real_root(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "allowed"
            root.mkdir()
            new = root / "new"
            allowed = [str(root)]
            self.assertTrue(check_path_jail(str(new), allowed, allow_create=True))
            self.assertFalse(check_path_jail(str(root.parent / "other"), allowed, allow_create=True))
            with patch("core.jail._is_openat2_available", return_value=True), \
                 patch("core.jail._check_path_jail_linux", return_value=False) as kernel:
                self.assertFalse(check_path_jail(str(new), allowed, allow_create=True))
                kernel.assert_called_once_with(".", root)
                self.assertFalse(check_path_jail(str(new / "nested"), allowed, allow_create=True))
                new.symlink_to(root / "absent")
                self.assertFalse(check_path_jail(str(new), allowed, allow_create=True))
                self.assertEqual(kernel.call_args.args[0], "absent")


class TestWindowsHardening(unittest.TestCase):
    """Task 2: Windows-specific bypass pattern detection."""

    def test_block_dos_device_namespace(self):
        self.assertTrue(_block_windows_bypass_patterns("\\\\.\\C:\\Windows\\System32"))

    def test_block_extended_length_bypass(self):
        self.assertTrue(_block_windows_bypass_patterns("\\\\?\\C:\\Windows\\System32"))

    def test_block_local_unc_localhost(self):
        self.assertTrue(_block_windows_bypass_patterns("\\\\localhost\\C$\\secret"))

    def test_block_local_unc_loopback_ip(self):
        self.assertTrue(_block_windows_bypass_patterns("\\\\127.0.0.1\\C$\\secret"))

    def test_allow_normal_windows_path(self):
        self.assertFalse(_block_windows_bypass_patterns("C:\\Users\\test\\project\\file.txt"))

    def test_allow_forward_slash_path(self):
        self.assertFalse(_block_windows_bypass_patterns("C:/Users/test/project/file.txt"))

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    @patch("core.jail.os.path.abspath", side_effect=lambda path: path)
    def test_windows_canonical_resolution(self, _mock_abspath, mock_final_path, mock_system):
        """Test that GetFinalPathNameByHandleW result is used for prefix matching."""
        mock_system.return_value = "Windows"
        # Simulate: 8.3 shortname PROGRA~1 resolves to 'Program Files'
        mock_final_path.side_effect = lambda p: ({
            "C:\\PROGRA~1\\App\\file.txt": "C:\\Program Files\\App\\file.txt",
            "C:\\Program Files\\App": "C:\\Program Files\\App",
        }.get(p, p), False)

        allowed = ["C:\\Program Files\\App"]
        # Even though the agent used 8.3 shortname, it resolves to the right place
        self.assertTrue(check_path_jail("C:\\PROGRA~1\\App\\file.txt", allowed))

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    @patch("core.jail.os.path.abspath", side_effect=lambda path: path)
    def test_windows_shortname_outside_zone_blocked(self, _mock_abspath, mock_final_path, mock_system):
        """Test that a 8.3 shortname resolving OUTSIDE the zone is blocked."""
        mock_system.return_value = "Windows"
        # Simulate: shortname resolves to a completely different path
        mock_final_path.side_effect = lambda p: ({
            "C:\\WINDOW~1\\sys.txt": "C:\\Windows\\System32\\sys.txt",
            "C:\\Users\\project": "C:\\Users\\project",
        }.get(p, p), False)

        allowed = ["C:\\Users\\project"]
        self.assertFalse(check_path_jail("C:\\WINDOW~1\\sys.txt", allowed))

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    @patch("core.jail.os.path.abspath", side_effect=lambda path: path)
    def test_windows_missing_target_uses_canonical_existing_parent(
        self, _mock_abspath, mock_final_path, mock_system
    ):
        """A missing file under an 8.3 root must compare in canonical form."""
        mock_system.return_value = "Windows"
        short_root = r"C:\Users\RUNNER~1\AppData\Local\Temp\job\output"
        new_file = short_root + r"\report.txt"
        long_root = r"C:\Users\runneradmin\AppData\Local\Temp\job\output"
        mock_final_path.side_effect = lambda path: (
            (None, True) if path == new_file else (long_root, False)
        )

        self.assertTrue(check_path_jail(new_file, [short_root], allow_create=True))

    @patch("platform.system")
    @patch("core.jail._get_final_path_windows_status")
    @patch("core.jail.os.path.abspath", side_effect=lambda path: path)
    def test_windows_existing_uncanonicalizable_path_fails_closed(
        self, _mock_abspath, mock_final_path, mock_system
    ):
        mock_system.return_value = "Windows"
        mock_final_path.return_value = (None, False)

        self.assertFalse(
            check_path_jail(r"C:\Users\project\file.txt", [r"C:\Users\project"])
        )


    @unittest.skipUnless(platform.system() == "Windows", "Windows-only real handle test")
    def test_get_final_path_windows_resolves_existing_synthetic_paths(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            file_path = directory / "synthetic.txt"
            file_path.write_text("synthetic fixture", encoding="utf-8")

            for path in (directory, file_path):
                with self.subTest(path=path):
                    actual = _get_final_path_windows(str(path))
                    self.assertIsNotNone(actual)
                    self.assertEqual(actual.casefold(), str(path.resolve()).casefold())

            self.assertIsNone(_get_final_path_windows(str(directory / "missing.txt")))
            self.assertTrue(
                check_path_jail(
                    str(directory / "new-subdir" / "new-file.txt"),
                    [str(directory)],
                    allow_create=True,
                )
            )


if __name__ == "__main__":
    unittest.main()
