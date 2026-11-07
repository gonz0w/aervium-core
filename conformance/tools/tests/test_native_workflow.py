# SPDX-License-Identifier: BSD-3-Clause
"""Guard the credential and evidence boundaries of the private native lane."""
import unittest
from pathlib import Path

import yaml


class NativeWorkflowTests(unittest.TestCase):
    def test_secret_is_confined_and_only_exact_reports_are_published(self):
        path = Path(__file__).resolve().parents[2] / '.github/workflows/bsd-smoke.yml'
        workflow = yaml.safe_load(path.read_text())
        for job in workflow['jobs'].values():
            self.assertNotIn('env', job)
            checkouts = [step for step in job['steps'] if step.get('uses', '').startswith('actions/checkout@')]
            self.assertEqual(len(checkouts), 3)
            for step in checkouts:
                self.assertIs(step['with']['persist-credentials'], False)
            cores = [step for step in checkouts if step['with'].get('repository') == 'gonz0w/aervium-core']
            self.assertEqual(len(cores), 2)
            self.assertEqual({step['with']['ref'] for step in cores},
                             {'${{ inputs.core_sha }}', '${{ inputs.previous_core_sha }}'})
            for core in cores:
                self.assertEqual(core['with']['token'], '${{ secrets.AERVIUM_CORE_READ_TOKEN || secrets.BSDCLOUD_CORE_READ_TOKEN }}')
            stage = next(step for step in job['steps'] if step['name'] == 'Stage clean candidates')
            self.assertIn('--previous-core', stage['run'])
            vm = [step for step in job['steps'] if step.get('uses', '').startswith('vmactions/')][0]
            self.assertNotIn('envs', vm['with'])
            self.assertNotIn('env', vm)
            self.assertEqual(vm['with']['sync'], 'no')
            self.assertNotIn('run', vm['with'])
            self.assertNotIn('prepare', vm['with'])
            self.assertIs(vm['with']['copyback'], False)
            self.assertIs(vm['with']['disable-cache'], True)
            upload = [step for step in job['steps'] if step.get('uses', '').startswith('actions/upload-artifact@')][0]
            self.assertIn(upload['with']['path'], ['.tools/core-source/.tools/native-report/freebsd.json',
                                                 '.tools/core-source/.tools/native-report/openbsd.json'])
            self.assertEqual(upload['with']['if-no-files-found'], 'error')
            self.assertNotIn('if', upload)


if __name__ == '__main__':
    unittest.main()
