"""Exercise the installed Core0 controller, including each cut in the stage graph (WSL)."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from native.driver.control import Controller
from w5.support import Fault, sha


STEPS = ("pin", "frontend", "semantic", "oir", "mir", "backend", "assemble", "link", "elf", "publish")


class ControllerTests(unittest.TestCase):
    def test_success(self):
        with Controller() as driver:
            self.assertEqual(driver.verdict, "Pending")
            self.assertTrue(all(state == "Pending" for state in driver.statuses().values()))
            for stage in STEPS:
                self.assertEqual(driver.next(), stage)
                self.assertEqual(driver.next(), stage)
                self.assertEqual(driver.statuses()[stage], "Running")
                self.assertEqual(driver.verdict, "Running")
                driver.finish(stage)
                self.assertEqual(driver.last_accepted, stage)
            self.assertEqual(driver.verdict, "Accepted")
            self.assertIsNone(driver.next())
            self.assertTrue(all(state == "Accepted" for state in driver.statuses().values()))

    def test_failure_frontier(self):
        for position, stage in enumerate(STEPS):
            for outcome in ("Rejected", "Unknown"):
                with self.subTest(stage=stage, outcome=outcome), Controller() as driver:
                    for previous in STEPS[:position]:
                        self.assertEqual(driver.next(), previous)
                        driver.finish(previous)
                    self.assertEqual(driver.next(), stage)
                    driver.finish(stage, outcome)
                    self.assertEqual(driver.verdict, outcome)
                    self.assertIsNone(driver.next())
                    self.assertEqual(driver.last_accepted, STEPS[position-1] if position else None)
                    self.assertEqual(list(driver.statuses().values()),
                                     ["Accepted"] * position + [outcome] + ["Skipped"] * (len(STEPS)-position-1))

    def test_target(self):
        for target, profile in (("linux-x64", "core1"), ("linux-x65", "core0"), ("linux-x64x", "core0"),
                                ("linux-x64", "core0x"), ("linux-\0" + "64", "core0")):
            with self.subTest(target=target, profile=profile), Controller(target, profile) as driver:
                self.assertIsNone(driver.next())
                self.assertEqual(driver.verdict, "Rejected")
                self.assertEqual(driver.statuses()["pin"], "Rejected")
                self.assertTrue(all(driver.statuses()[stage] == "Skipped" for stage in STEPS[1:]))

    def test_misordered_and_reused(self):
        key = sha(b"rc1")
        with Controller() as driver:
            with self.assertRaises(Fault):
                driver.finish("pin")
            self.assertEqual(driver.next(), "pin")
            with self.assertRaises(Fault):
                driver.finish("elf")
            self.assertTrue(driver.can_reuse("pin", key, key))
            different = key[:-1] + ("0" if key[-1] != "0" else "1")
            self.assertFalse(driver.can_reuse("pin", key, different))
            with self.assertRaises(Fault):
                driver.finish("pin", reused=True)
            self.assertTrue(driver.can_reuse("pin", key, key))
            driver.finish("pin", reused=True)
            self.assertEqual(driver.reused, ["pin"])
            with self.assertRaises(Fault):
                driver.finish("pin", reused=True)
            self.assertEqual(driver.next(), "frontend")
            self.assertFalse(driver.can_reuse("pin", key, key))
            with self.assertRaises(Fault):
                driver.finish("frontend", reused=True)

    def test_hosted_entry(self):
        with Controller() as driver:
            self.assertIsNone(driver.hosted_entry(True, 0, True, False))
            for facts in ((False, 0, True, False), (True, 1, True, False), (True, 0, False, True)):
                self.assertEqual(driver.hosted_entry(*facts), "HostedEntrySignature")
            self.assertEqual(driver.hosted_entry(True, 0, True, True), "HostedEntryRegion")


if __name__ == "__main__":
    unittest.main(verbosity=2)
