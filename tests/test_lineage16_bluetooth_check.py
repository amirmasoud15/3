"""Runs the on-box Bluetooth check against stand-ins for the Android commands."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "config/lineage16-bluetooth-check/bt-check.sh"
SAMPLE = "bf01fb9d4ef3bc36d874f5394138684c"
OTHER = "[11:22:33:44:55:66]\nName = Neighbour TV\nDevType = 1\n"
REMOTE = "[7C:EC:79:AA:BB:CC]\n{keys}DevType = 2\nName = Bluetooth remote\n"


class BluetoothCheck(unittest.TestCase):
    def run_check(self, after, state="ON", connected=True, lost=False, uid="0"):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "conf").write_text("[Info]\nFileSource = Empty\n[Adapter]\nName = Box\n" + OTHER)
            (root / "after").write_text("[Info]\n" + OTHER + after)
            (root / "lost").write_text("[Info]\n" + OTHER)
            commands = {
                "id": f"echo {uid}", "am": f"cp {root}/after {root}/conf; echo Starting",
                "getprop": "echo value", "settings": "echo 1", "lsmod": "echo 'btmtksdio 100 0'", "dmesg": "echo btmtk ok",
                "sleep": f"echo x >> {root}/count; [ $(wc -l < {root}/count) -lt 8 ] || " +
                         (f"cp {root}/lost {root}/conf" if lost else "true"),
                "dumpsys": 'if [ "$1" = input ]; then ' + ("echo '  3: Bluetooth remote'" if connected else "true") +
                           f"; else echo 'Bluetooth Status'; echo '  state: {state}'; echo 'Bluetooth crashed 2 times'; fi",
                "logcat": f"echo 'D/bt_btif: 7C:EC:79:AA:BB:CC bonded'; echo 'D/other: unrelated'",
            }
            (root / "bin").mkdir()
            for name, body in commands.items():
                (root / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
                (root / "bin" / name).chmod(0o755)
            result = subprocess.run(["sh", SCRIPT, root / "conf", root / "report", "3", "0"], text=True,
                                    capture_output=True, env={"PATH": f"{root}/bin:/usr/bin:/bin"})
            self.assertEqual(result.stderr, "")
            report = root / "report"
            return result.stdout, report.read_text() if report.exists() else ""

    def expect(self, number, *args, **kwargs):
        shown, report = self.run_check(*args, **kwargs)
        self.assertIn(f"RESULT {number}:", shown)
        self.assertIn(f"RESULT {number}:", report)
        for text in (shown, report):
            self.assertNotIn("0123456789abcdef", text)
            self.assertNotIn(SAMPLE, text)
            self.assertNotIn("AA:BB:CC", text)
        return shown, report

    def test_every_result(self):
        good = REMOTE.format(keys="LE_KEY_PENC = 0123456789abcdef00\n")
        self.expect(1, "", state="OFF")
        self.expect(2, "")
        self.expect(3, REMOTE.format(keys=""))
        self.expect(4, REMOTE.format(keys=f"LE_KEY_PENC = {SAMPLE}000010\n"))
        self.expect(5, good, lost=True)
        self.expect(6, good, connected=False)
        self.expect(7, good)

    def test_report_keeps_useful_lines_only(self):
        shown, report = self.expect(2, "")
        self.assertIn("Neighbour TV (type 1)", shown)
        self.assertNotIn("Box (type", shown)
        self.assertIn("7C:EC:79:xx:xx:xx bonded", report)
        self.assertNotIn("unrelated", report)

    def test_needs_root(self):
        shown, report = self.run_check("", uid="2000")
        self.assertIn("STOPPED: root is needed", shown)
        self.assertEqual(report, "")


if __name__ == "__main__":
    unittest.main()
