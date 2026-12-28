import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from depwatcher import osv
from depwatcher.alerts import AlertStore
from depwatcher.cli import main

LOCK = Path(__file__).parent / 'fixtures/monorepo/frontend/package-lock.json'


class FilterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.alerts = AlertStore(tmp.name)
        store = patch('depwatcher.cli.AlertStore', return_value=self.alerts)
        store.start()
        self.addCleanup(store.stop)

    def invoke(self, *args, text=False, detail=None):
        def batch(queries):
            ids = ['MAL-1', 'GHSA-test']
            return {
                'results': [
                    {'vulns': [{'id': i} for i in ids]}
                    if q['package']['name'] == 'demo-leaf'
                    else {}
                    for q in queries
                ]
            }

        out = io.StringIO()
        with (
            redirect_stdout(out),
            redirect_stderr(io.StringIO()),
            patch.object(osv, 'request_batch', side_effect=batch),
            patch.object(osv, 'advisory_detail', side_effect=detail) as get,
        ):
            code = main(['scan', str(LOCK), '--format', 'text' if text else 'json', *args])
        return code, out.getvalue() if text else json.loads(out.getvalue()), get

    def test_combined_filters_json_and_text(self):
        for text in (False, True):
            with self.subTest(text=text):
                code, report, get = self.invoke(
                    '--type',
                    'vulnerability',
                    '--severity',
                    'low',
                    '--severity',
                    'high',
                    text=text,
                    detail=lambda _: {'database_specific': {'severity': 'HIGH'}},
                )
                get.assert_called_once_with('GHSA-test')
                self.assertEqual(code, 1)
                self.assertEqual(self.alerts.pending()[0]['malware'], 2)
                if text:
                    self.assertIn('Severity: high', report)
                    self.assertIn('showing 2/4', report)
                    self.assertNotIn('MAL-1', report)
                else:
                    self.assertEqual(report['filters']['malware'], 2)
                    self.assertEqual(
                        [(f['id'], f['severity']) for f in report['findings']],
                        [('GHSA-test', 'high')] * 2,
                    )
                    self.assertNotEqual(*[f['path'] for f in report['findings']])

    def test_type_only_needs_no_details(self):
        code, report, get = self.invoke('--type', 'malware')
        self.assertEqual(code, 1)
        self.assertEqual({f['id'] for f in report['findings']}, {'MAL-1'})
        get.assert_not_called()

    def test_missing_rating_is_not_a_failed_request(self):
        code, report, _ = self.invoke('--severity', 'unknown', detail=lambda _: {})
        self.assertEqual(code, 1)
        self.assertEqual(len(report['findings']), 4)
        self.assertTrue(report['coverage']['complete'])
        code, text, _ = self.invoke('--severity', 'critical', text=True, detail=lambda _: {})
        self.assertEqual(code, 1)
        self.assertIn('No findings match', text)

        def partial(identifier):
            if identifier.startswith('MAL-'):
                raise TimeoutError
            return {}

        code, report, _ = self.invoke('--severity', 'unknown', detail=partial)
        self.assertEqual(code, 2)
        self.assertEqual({f['id'] for f in report['findings']}, {'GHSA-test'})
        self.assertEqual(report['errors'][0]['id'], 'MAL-1')

    def test_explicit_versions_in_paginated_scan(self):
        for reverse in (False, True):
            for selected, expected in (('high', '2.0.0'), ('low', '1.0.0')):
                with self.subTest(reverse=reverse, selected=selected):
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        packages = {
                            '': {'dependencies': {'demo-leaf': '2.0.0', 'other': '1.0.0'}},
                            'node_modules/demo-leaf': {
                                'version': '2.0.0',
                                'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
                            },
                            'node_modules/other/node_modules/demo-leaf': {
                                'version': '1.0.0',
                                'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-1.0.0.tgz',
                            },
                            'node_modules/other': {
                                'version': '1.0.0',
                                'resolved': 'https://registry.npmjs.org/other/-/other-1.0.0.tgz',
                                'dependencies': {'demo-leaf': '1.0.0'},
                            },
                        }
                        if reverse:
                            packages['']['dependencies']['demo-leaf'] = '1.0.0'
                            packages['node_modules/other']['dependencies']['demo-leaf'] = '2.0.0'
                            for path, version in (
                                ('node_modules/demo-leaf', '1.0.0'),
                                ('node_modules/other/node_modules/demo-leaf', '2.0.0'),
                            ):
                                packages[path]['version'] = version
                                packages[path]['resolved'] = (
                                    'https://registry.npmjs.org/demo-leaf/-/'
                                    f'demo-leaf-{version}.tgz'
                                )
                        lock = root / 'package-lock.json'
                        lock.write_text(json.dumps({'lockfileVersion': 3, 'packages': packages}))
                        detail = {
                            'affected': [
                                {
                                    'package': {'ecosystem': 'npm', 'name': 'demo-leaf'},
                                    'versions': [version],
                                    'database_specific': {'severity': level},
                                }
                                for version, level in (('1.0.0', 'LOW'), ('2.0.0', 'HIGH'))
                            ]
                        }

                        def batch(queries):
                            rows = []
                            for query in queries:
                                if query['package']['name'] != 'demo-leaf':
                                    rows.append({})
                                elif query.get('page_token') == 'p2':
                                    rows.append({'vulns': [{'id': 'MAL-2099-912'}]})
                                else:
                                    rows.append({'next_page_token': 'p2'})
                            return {'results': rows}

                        out = io.StringIO()
                        store = AlertStore(root / 'alerts')
                        with (
                            patch('depwatcher.cli.AlertStore', return_value=store),
                            patch.object(osv, 'request_batch', side_effect=batch),
                            patch.object(osv, 'advisory_detail', return_value=detail),
                            redirect_stdout(out),
                            redirect_stderr(io.StringIO()),
                        ):
                            code = main(
                                ['scan', str(lock), '--format', 'json', '--severity', selected]
                            )
                        report = json.loads(out.getvalue())
                        self.assertEqual(code, 1)
                        self.assertTrue(report['coverage']['complete'])
                        self.assertEqual(
                            [(f['version'], f['severity']) for f in report['findings']],
                            [(expected, selected)],
                        )
                        self.assertEqual(store.pending()[0]['malware'], 2)

    def test_single_version_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / 'package-lock.json'
            lock.write_text(
                json.dumps(
                    {
                        'lockfileVersion': 3,
                        'packages': {
                            '': {'dependencies': {'demo-leaf': '2.0.0'}},
                            'node_modules/demo-leaf': {
                                'version': '2.0.0',
                                'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
                            },
                        },
                    }
                )
            )
            detail = {
                'affected': [
                    {
                        'package': {'ecosystem': 'npm', 'name': 'demo-leaf'},
                        'versions': [version],
                        'database_specific': {'severity': level},
                    }
                    for version, level in (('1.0.0', 'LOW'), ('2.0.0', 'HIGH'))
                ]
            }
            for identifier, mode in (
                ('MAL-2099-912', 'plain'),
                ('MAL-2099-912', 'high'),
                ('MAL-2099-912', 'timeout'),
                ('MAL-2099-912', 'malformed'),
                ('GHSA-example', 'high'),
            ):
                with self.subTest(identifier=identifier, mode=mode):
                    store = AlertStore(root / (identifier + mode))

                    def batch(queries, identifier=identifier):
                        return {
                            'results': [
                                {'vulns': [{'id': identifier}]}
                                if q.get('page_token') == 'p2'
                                else {'next_page_token': 'p2'}
                                for q in queries
                            ]
                        }

                    bad = {
                        'affected': [
                            {'package': {'ecosystem': 'npm', 'name': 'demo-leaf'}, 'versions': 42}
                        ]
                    }
                    out = io.StringIO()
                    with (
                        patch('depwatcher.cli.AlertStore', return_value=store),
                        patch.object(osv, 'request_batch', side_effect=batch),
                        patch.object(
                            osv,
                            'advisory_detail',
                            side_effect=TimeoutError if mode == 'timeout' else None,
                            return_value=bad if mode == 'malformed' else detail,
                        ),
                        redirect_stdout(out),
                        redirect_stderr(io.StringIO()),
                    ):
                        args = [] if mode == 'plain' else ['--severity', 'high']
                        code = main(['scan', str(lock), '--format', 'json', *args])
                    report = json.loads(out.getvalue())
                    failed = mode in ('timeout', 'malformed')
                    self.assertEqual(
                        code, 2 if failed else (1 if identifier.startswith('MAL-') else 0)
                    )
                    self.assertEqual(report['coverage']['complete'], not failed)
                    self.assertEqual(bool(store.pending()), identifier.startswith('MAL-'))
                    if identifier.startswith('MAL-'):
                        self.assertEqual(store.pending()[0]['malware'], 1)
                    if failed:
                        self.assertEqual(report['errors'][0]['id'], identifier)
                    else:
                        (finding,) = report['findings']
                        self.assertEqual(finding['path'], ['package-lock.json', 'demo-leaf'])
                        self.assertEqual(finding['occurrence'], 'node_modules/demo-leaf')
                        if mode == 'high':
                            self.assertEqual(finding['severity'], 'high')

    def test_severity_provenance(self):
        vector = {'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}
        detail = {
            'database_specific': {'severity': 'MODERATE'},
            'affected': [{'package': {'ecosystem': 'npm', 'name': 'a'}, 'severity': [vector]}],
        }
        self.assertEqual(osv.severity(detail, 'npm', 'a'), 'critical')
        self.assertEqual(osv.severity(detail, 'PyPI', 'a'), 'medium')
        with self.assertRaises(ValueError):
            osv.severity({'severity': [{'type': 'CVSS_V3', 'score': 'bad'}]}, 'npm', 'a')
