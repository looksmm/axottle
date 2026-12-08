import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'source_agent_update', Path(__file__).with_name('update.py')
)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class RecoveryTest(unittest.TestCase):
    def test_interrupted_rollback_restores_previous_binary(self):
        old = 'releases/source-000000000001'
        new = 'agent-releases/source-000000000001/source-000000000002'
        with tempfile.TemporaryDirectory() as path:
            base = Path(path)
            current = base / 'current'
            current.symlink_to(new)
            j = {
                'state': 'restoring',
                'previous': 'source-000000000001',
                'target': 'source-000000000002',
                'old': old,
                'new': new,
            }
            with (
                patch.multiple(updater, BASE=base, CURRENT=current, JOURNAL=base / 'job'),
                patch.object(updater, 'restart') as restart,
                patch.object(updater, 'healthy', return_value=True),
            ):
                updater.reconcile(j)
                self.assertEqual(current.readlink(), Path(old))
                self.assertEqual(json.loads((base / 'job').read_text())['state'], 'rolled_back')
                restart.assert_called_once()

    def test_report_retried_without_reinstall_after_network_loss(self):
        receipt = {'id': 'test-job', 'state': 'done', 'reason': ''}
        with tempfile.TemporaryDirectory() as path:
            base = Path(path)
            journal = base / 'job'
            journal.write_text(json.dumps(receipt))
            with (
                patch.multiple(
                    updater, BASE=base, JOURNAL=journal, INSTALL_LOCK=base / 'lock', ARCH='amd64'
                ),
                patch.object(updater, 'prepare') as prepare,
                patch.object(updater, 'restart') as restart,
            ):
                with (
                    patch.object(updater, 'call', side_effect=RuntimeError('offline')),
                    self.assertRaises(RuntimeError),
                ):
                    updater.run()
                self.assertTrue(journal.exists())
                with patch.object(updater, 'call', return_value={}) as call:
                    updater.run()
                    call.assert_called_once_with('result', receipt)
                self.assertFalse(journal.exists())
                prepare.assert_not_called()
                restart.assert_not_called()
