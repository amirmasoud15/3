"""Consistency checks for the assessment; NOT kernel build or device tests."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Arm64FeasibilityTests(unittest.TestCase):
    def setUp(self):
        self.evidence = json.loads((ROOT/'config/arm64-feasibility-evidence.json').read_text())

    def test_report_does_not_promote_source_research_to_flash_approval(self):
        conclusion = self.evidence['conclusion']
        self.assertEqual(conclusion['arm64_android_prototype'], 'conditional-go')
        self.assertEqual(conclusion['feature_parity_release'], 'no-go-until-gates-pass')
        self.assertFalse(conclusion['flashable_arm64_deliverable_created'])
        self.assertFalse(conclusion['existing_dump_modified'])
        self.assertFalse(self.evidence['baseline']['independent_new_hardware_measurements'])
        self.assertTrue(self.evidence['baseline']['user_reports_all_previous_problems_resolved'])

    def test_graphics_blocker_matches_actual_audited_elf_records(self):
        hardware = json.loads((ROOT/'config/stock-hardware-profile.json').read_text())
        vendor = hardware['images']['vendor.img']['evidence']
        for path in ('/lib/hw/gralloc.amlogic.so', '/lib/egl/libGLES_mali.so'):
            self.assertEqual(vendor['elf_probes'][path]['bits'], 32)
        self.assertNotIn('lib64', vendor['inventory']['/'])
        self.assertEqual(self.evidence['hard_gates'][0]['id'], 'G1')

    def test_baseline_hashes_match_reported_network_image(self):
        baseline = self.evidence['baseline']
        self.assertEqual(baseline['gzip_sha256_user_report'],
                         '5d681e56de036db74339676a8e1eaaae082355cffda4027afb30d1aabb125869')
        self.assertEqual(baseline['raw_sha256_user_report'],
                         'a868712cae5e96917aea79ae4295051af98e793e064a51317e348dab40fe8745')
        self.assertTrue(baseline['must_remain_rollback_baseline'])

    def test_sources_are_pinned_and_content_hashes_are_well_formed(self):
        self.assertEqual(len(self.evidence['sources']), 10)
        for source in self.evidence['sources']:
            self.assertRegex(source['commit'], r'^[0-9a-f]{40}$')
            self.assertRegex(source['downloaded_text_sha256'], r'^[0-9a-f]{64}$')
            self.assertIn('/blob/'+source['commit']+'/', source['url'])
            self.assertTrue(source['url'].startswith('https://github.com/'))

    def test_plan_retains_all_hard_gates(self):
        self.assertEqual({g['id'] for g in self.evidence['hard_gates']},
                         {'G1', 'G2', 'G3', 'G4', 'G5', 'G6'})
        report = (ROOT/'docs/arm64-feasibility.fa.md').read_text()
        for source in self.evidence['sources']:
            self.assertIn(source['url'], report)
        self.assertIn('CONFIG_COMPAT', report)
        self.assertIn('NO-GO', report)
