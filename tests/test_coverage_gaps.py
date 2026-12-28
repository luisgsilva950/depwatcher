import io
import json
import runpy
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

command = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/coverage-gaps'))
inventory = command['inventory']


class CoverageGaps(unittest.TestCase):
    def setUp(self):
        self.name = 'src/depwatcher/sample.py'
        counts = {
            'num_statements': 3259,
            'covered_lines': 3259,
            'missing_lines': 0,
            'num_branches': 1166,
            'covered_branches': 1165,
            'missing_branches': 1,
            'percent_covered_display': '100',
        }
        self.report = {
            'meta': {'branch_coverage': True},
            'files': {
                self.name: {'missing_lines': [], 'missing_branches': [[3, -1]], 'summary': counts}
            },
            'totals': counts.copy(),
        }

    def run_command(self, *options):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'coverage.json'
            path.write_text(json.dumps(self.report), encoding='utf-8')
            output = io.StringIO()
            git_results = ['a' * 40, self.name.encode() + b'\0']
            with patch('subprocess.check_output', side_effect=git_results), redirect_stdout(output):
                status = command['main']([*options, 'HEAD', str(path)])
            return status, json.loads(output.getvalue())['gaps']

    def cover_exit(self):
        item = self.report['files'][self.name]
        item['missing_branches'] = []
        for counts in (item['summary'], self.report['totals']):
            counts.update(covered_branches=1166, missing_branches=0)

    def test_rounded_branch_gap_fails_gate_but_not_audit(self):
        gaps = {self.name: {'lines': [], 'branches': [[3, -1]]}}
        self.assertEqual(self.run_command(), (0, gaps))
        self.assertEqual(self.run_command('--require-complete'), (1, gaps))

    def test_rounded_statement_gap_fails_gate(self):
        self.cover_exit()
        item = self.report['files'][self.name]
        item['missing_lines'] = [7]
        for counts in (item['summary'], self.report['totals']):
            counts.update(covered_lines=3258, missing_lines=1)
        gaps = {self.name: {'lines': [7], 'branches': []}}
        self.assertEqual(self.run_command('--require-complete'), (1, gaps))

    def test_complete_measurement_passes_gate(self):
        self.cover_exit()
        self.assertEqual(self.run_command('--require-complete'), (0, {}))

    def test_empty_denominators_fail_gate(self):
        self.cover_exit()
        summary = self.report['files'][self.name]['summary']
        for kind, covered in [
            ('num_statements', 'covered_lines'),
            ('num_branches', 'covered_branches'),
        ]:
            empty = {kind: 0, covered: 0}
            with (
                self.subTest(kind=kind),
                patch.dict(summary, empty),
                patch.dict(self.report['totals'], empty),
            ):
                errors = io.StringIO()
                with redirect_stderr(errors), self.assertRaises(SystemExit) as exit_status:
                    self.run_command('--require-complete')
                self.assertEqual(exit_status.exception.code, 1)
                self.assertIn(f'{kind} must be positive', errors.getvalue())

    def test_statement_complete_file_keeps_missing_exit_arc(self):
        self.assertEqual(
            inventory(self.report, {self.name}), {self.name: {'lines': [], 'branches': [[3, -1]]}}
        )

    def test_missing_module_is_not_a_clean_measurement(self):
        with self.assertRaisesRegex(ValueError, 'source inventory'):
            inventory(self.report, {self.name, 'src/depwatcher/never_imported.py'})

    def test_no_arcs_or_inconsistent_totals_are_not_clean(self):
        self.report['meta']['branch_coverage'] = False
        with self.assertRaisesRegex(ValueError, 'did not measure branches'):
            inventory(self.report, {self.name})
        self.report['meta']['branch_coverage'] = True
        self.report['totals']['missing_branches'] = 0
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            inventory(self.report, {self.name})
