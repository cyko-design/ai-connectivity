"""Mock-only cleanup/failure guards; never launches XPC or reads a real process/credential."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("fixture_driver", Path(__file__).with_name("run.py"))
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)

class DriverGuards(unittest.TestCase):
    def test_exit_between_path_status_and_liveness_checks_is_safe(self):
        library = Mock()
        library.proc_pidpath.return_value = 0
        with patch.object(driver.ctypes, "CDLL", return_value=library), patch.object(driver.os, "kill", side_effect=[None, ProcessLookupError]) as kill, patch.object(driver.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "")), patch.object(driver.time, "sleep"):
            self.assertIsNone(driver.executable_path(123))
            self.assertTrue(all(c.args == (123, 0) for c in kill.call_args_list))

    def test_unverifiable_live_process_never_becomes_permission_to_kill(self):
        library = Mock()
        library.proc_pidpath.return_value = 0
        with patch.object(driver.ctypes, "CDLL", return_value=library), patch.object(driver.os, "kill") as kill, patch.object(driver.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "S", "")), patch.object(driver.time, "sleep"):
            with self.assertRaises(RuntimeError):
                driver.stop_owned(123, Path("/private/tmp/fixture"))
            self.assertTrue(all(c.args == (123, 0) for c in kill.call_args_list))

    def test_reused_foreign_pid_is_never_terminated(self):
        with patch.object(driver, "executable_path", return_value=Path("/private/tmp/unrelated")), patch.object(driver.os, "kill") as kill:
            self.assertEqual(driver.stop_owned(123, Path("/private/tmp/fixture")), "different_executable_not_touched")
            kill.assert_not_called()

    def test_failed_attempt_replaces_stale_pass_evidence(self):
        with tempfile.TemporaryDirectory(prefix="xpc-driver-guard-") as directory:
            source = Path(directory)
            report = source / "batch20-results.json"
            report.write_text('{"status":"PASSED"}')
            with patch.object(driver, "SOURCE", source), patch.object(driver.platform, "system", return_value="Darwin"), patch.object(driver.os, "geteuid", return_value=501), patch.object(driver, "bridge_executable", side_effect=RuntimeError("fixture build unavailable")), patch("sys.argv", ["run.py", "--execute-disposable-xpc"]):
                with self.assertRaises(RuntimeError):
                    driver.main()
            self.assertEqual(json.loads(report.read_text())["status"], "FAILED")

    def test_default_does_not_build_or_activate_anything(self):
        with patch("sys.argv", ["run.py"]), patch.object(driver, "bridge_executable") as build:
            self.assertEqual(driver.main(), 0)
            build.assert_not_called()

if __name__ == "__main__":
    unittest.main()
