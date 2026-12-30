"""Mock tests for R85HE Stock Restore. No keyboard contacted.
Run: python tests/run_tests.py"""
import hashlib
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import stock_restore as sr                     # noqa: E402
from restore_core import device as dev_mod     # noqa: E402
from restore_core import flasher               # noqa: E402


def scripted(answers):
    it = iter(answers)
    prompts = []
    def ask(prompt=""):
        prompts.append(prompt)
        return next(it)
    return ask, prompts


class TestImage(unittest.TestCase):
    def test_pinned_stock_image(self):
        image = sr.load_restore_image()
        self.assertEqual(
            hashlib.sha256(image).hexdigest(), sr.RESTORE_SHA256)
        self.assertEqual(len(image), 0x23000)

    def test_pacing_is_audited_5ms(self):
        self.assertEqual(flasher.DATA_FRAME_DELAY_S, 0.005)


class TestFlows(unittest.TestCase):
    def run_flow(self, device, answers):
        ask, prompts = scripted(answers)
        logs = []
        ok, headline = sr.run_restore(
            device, ask=ask, log=logs.append)
        return ok, headline, prompts, "\n".join(logs)

    def test_normal_restore_success(self):
        device = dev_mod.MockDevice(patched=True, stream=True,
                                    loader=False)
        ok, headline, prompts, log = self.run_flow(device, ["yes"])
        self.assertTrue(ok, headline)
        self.assertIn("SUCCESS", headline)
        self.assertIn("dev_id 3123", log)
        state, info = sr.classify(device)
        self.assertEqual(state, "normal")
        self.assertFalse(info.patched)  # back to stock

    def test_normal_cancel_sends_nothing(self):
        device = dev_mod.MockDevice()
        ok, headline, _, _ = self.run_flow(device, ["no"])
        self.assertFalse(ok)
        state, _ = sr.classify(device)
        self.assertEqual(state, "normal")

    def test_dfu_stuck_restore_success(self):
        device = dev_mod.MockDevice(start_in_dfu=True)
        ok, headline, prompts, log = self.run_flow(
            device, ["", "yes"])  # Enter after replug, then yes
        self.assertTrue(ok, headline)
        self.assertIn("recovery (DFU) mode", log)
        self.assertIn("unplug", log.lower())
        state, info = sr.classify(device)
        self.assertEqual(state, "normal")
        self.assertEqual(info.dev_id, 3123)

    def test_wrong_device_refused(self):
        device = dev_mod.MockDevice(dev_id=9999)
        ok, headline, prompts, _ = self.run_flow(device, [])
        self.assertFalse(ok)
        self.assertIn("not the R85HE", headline)
        self.assertEqual(prompts, [])  # never even asked

    def test_not_found_guidance(self):
        class Gone(dev_mod.MockDevice):
            def detect(self):
                return dev_mod.DeviceInfo(found=False)
        device = Gone()
        ok, headline, prompts, _ = self.run_flow(device, [])
        self.assertFalse(ok)
        self.assertIn("No R85HE found", headline)
        self.assertEqual(prompts, [])


if __name__ == "__main__":
    unittest.main()
