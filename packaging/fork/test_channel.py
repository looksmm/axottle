import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import channel


class InstalledCoreTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.state = Path(work.name)
        state_patch = patch.object(channel, "STATE", self.state)
        state_patch.start()
        self.addCleanup(state_patch.stop)

    def test_check_refreshes_status_for_both_link_formats(self):
        core = self.state / "core-96"
        core.touch()
        link = self.state / "current"
        for target in (str(core), core.name):
            with self.subTest(target=target):
                link.symlink_to(target)
                channel.state(74, "available")
                with patch.object(channel, "manifest", return_value=(96, "flow-96", "")):
                    channel.main("check")
                status = json.loads((self.state / "status.json").read_text())
                self.assertEqual(status, {"latest": 96, "status": "current", "base": channel.BASE})
                self.assertEqual(os.readlink(link), target)
                link.unlink()

    def test_only_direct_numbered_builds_are_accepted(self):
        link = self.state / "current"
        for target in ("/other/core-96", "../core-96", f"{self.state}/../core-96",
                       f"{self.state}/sub/core-96", f"{self.state}/core-096"):
            with self.subTest(target=target):
                link.symlink_to(target)
                with self.assertRaisesRegex(ValueError, "unexpected installed Core"):
                    channel.installed()
                link.unlink()
