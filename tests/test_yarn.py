import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from depwatcher.alerts import AlertStore
from depwatcher.cli import main
from depwatcher.core import exit_code, scan

FIXTURES = Path(__file__).parent / 'fixtures' / 'yarn'


class YarnScan(unittest.TestCase):
    def report(self, path, ids):
        queries = []

        def batch(rows):
            queries.extend(rows)
            return {
                'results': [
                    {'vulns': [{'id': item} for item in ids]}
                    if row['package']['name'] == 'helper'
                    else {}
                    for row in rows
                ]
            }

        with patch('depwatcher.osv.request_batch', side_effect=batch):
            report = scan(path, tree=True)
        return report, queries

    def test_modern_and_classic_transitive_occurrences(self):
        for name in ('public', 'classic'):
            with self.subTest(name=name):
                report, queries = self.report(FIXTURES / name, ['MAL-demo', 'GHSA-demo'])
                self.assertEqual(exit_code(report), 1, report)
                self.assertEqual(len(queries), 3 if name == 'public' else 2)
                self.assertEqual(len(report['findings']), 4)
                self.assertEqual(len({tuple(f['path']) for f in report['findings']}), 2)
                report, _ = self.report(FIXTURES / name / 'yarn.lock', ['GHSA-demo'])
                self.assertEqual(exit_code(report), 0, report)

    def test_identical_coordinate_does_not_transfer_provenance(self):
        report, queries = self.report(FIXTURES / 'mixed', ['MAL-demo'])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(
            queries, [{'package': {'ecosystem': 'npm', 'name': 'helper'}, 'version': '2.0.0'}]
        )
        self.assertEqual(len(report['findings']), 1)
        self.assertEqual(len(report['coverage']['skipped']), 2)

    def test_classic_workspace_and_standalone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'packages' / 'lib').mkdir(parents=True)
            (root / 'package.json').write_text(
                '{"workspaces":["packages/*"],"dependencies":{"lib":"*"}}'
            )
            (root / 'packages' / 'lib' / 'package.json').write_text(
                '{"name":"lib","version":"1.0.0","dependencies":{"helper":"^2.0.0"}}'
            )
            (root / 'yarn.lock').write_text(
                '# yarn lockfile v1\nhelper@^2.0.0:\n'
                '  version "2.0.0"\n'
                '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
            )
            report, queries = self.report(root, ['MAL-demo'])
            self.assertEqual(exit_code(report), 1, report)
            self.assertEqual(len(queries), 1)
            self.assertEqual(len(report['findings']), 1)
            (root / 'package.json').unlink()
            report, queries = self.report(root / 'yarn.lock', ['MAL-demo'])
            self.assertEqual(exit_code(report), 2)
            self.assertEqual(len(queries), 1)
            self.assertEqual(report['projects'][0]['edges'], {})

    def test_unsafe_workspace_does_not_hide_behind_a_valid_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, 'project')
            packages = root / 'packages'
            safe = packages / 'safe'
            safe.mkdir(parents=True)
            (safe / 'package.json').write_text('{"name":"safe"}')
            (packages / 'README').touch()
            (root / 'package.json').write_text('{"workspaces":["packages/*"]}')
            external = Path(tmp, 'external')
            external.mkdir()
            (external / 'package.json').write_text(
                '{"name":"external","dependencies":{"helper":"^2"}}'
            )
            (packages / 'linked').symlink_to(external, target_is_directory=True)
            lock = root / 'yarn.lock'
            lock.write_text(
                '# yarn lockfile v1\nhelper@^2:\n  version "2.0.0"\n'
                '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
            )
            report, queries = self.report(lock, ['MAL-demo'])
            self.assertEqual((exit_code(report), queries), (2, []))
            self.assertIn('symlink', report['coverage']['skipped'][0]['reason'])
            self.assertIn('safe', report['projects'][0]['nodes'].values())

    def test_modern_direct_tarball_and_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            path.write_text(
                '__metadata:\n  version: 8\n'
                '"root@workspace:.":\n  resolution: "root@workspace:."\n'
                '  dependencies:\n    lib: "workspace:packages/lib"\n'
                '"lib@workspace:packages/lib":\n'
                '  resolution: "lib@workspace:packages/lib"\n'
                '  dependencies:\n    helper: "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
                '"helper@https://registry.npmjs.org/helper/-/helper-2.0.0.tgz":\n'
                '  version: 2.0.0\n'
                '  resolution: "helper@https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
            )
            report, queries = self.report(path, ['MAL-demo'])
            self.assertEqual(exit_code(report), 1, report)
            self.assertEqual(len(queries), 1)
            self.assertEqual(len(report['findings']), 1)

    def test_untrusted_sources_never_become_public(self):
        public = 'https%3A%2F%2Fregistry.npmjs.org%2Fhelper%2F-%2Fhelper-2.0.0.tgz'
        cases = [
            (
                'helper@npm:^2',
                {
                    'resolution': 'helper@npm:2.0.0',
                    '__archiveUrl': 'https://registry.npmjs.org/helper/-/helper-2.0.0.tgz',
                },
            ),
            (
                'helper@npm:^2',
                {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}', 'private': True},
            ),
            (
                'helper@patch:helper@npm:^2#x',
                {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'},
            ),
            ('helper@git:repository', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('helper@owner/repository', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('helper@../local', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('helper@file:../helper', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('helper@portal:../helper', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('alias@npm:other@^2', {'resolution': f'helper@npm:2.0.0::__archiveUrl={public}'}),
            ('helper@npm:^2', {'resolution': f'helper@npm:1.0.0::__archiveUrl={public}'}),
            ('helper@npm:^2', {'resolution': 'helper@npm:2.0.0::unknown=x'}),
            (
                'helper@npm:^2',
                {
                    'resolution': 'helper@npm:2.0.0::__archiveUrl=https%3A%2F%2Fprivate.example%2Fhelper.tgz'
                },
            ),
            ('helper@npm:^2', {'resolution': 'helper@patch:helper@npm:2.0.0'}),
            ('helper@npm:^2', {'resolution': 'invalid'}),
        ]
        for descriptor, fields in cases:
            with (
                self.subTest(descriptor=descriptor, fields=fields),
                tempfile.TemporaryDirectory() as tmp,
            ):
                name, ref = descriptor.split('@', 1)
                lock = {
                    '__metadata': {'version': 8},
                    'root@workspace:.': {
                        'resolution': 'root@workspace:.',
                        'dependencies': {name: ref},
                    },
                    descriptor: {'version': '2.0.0', **fields},
                }
                path = Path(tmp, 'yarn.lock')
                path.write_text(yaml.safe_dump(lock))
                report, queries = self.report(path, ['MAL-demo'])
                self.assertEqual(exit_code(report), 2, report)
                self.assertEqual(queries, [])
                self.assertEqual(report['findings'], [])

    def test_malformed_inputs_are_incomplete(self):
        cases = [
            'root@workspace:.: {resolution: "root@workspace:."}\n',
            '# yarn lockfile v1\na@1:\na@1:\n',
            '# yarn lockfile v1\na@1:\n  version\n',
            '__metadata: {version: 8}\n',
            '__metadata: {version: 99}\nroot@workspace:.: {resolution: "root@workspace:."}\n',
            '__metadata: {version: 8}\n"a@1, a@2": {}\na@2: {}\n',
            '# yarn lockfile v1\n  version "1.0.0"\n',
            '# yarn lockfile v1\ninvalid\n',
            '# yarn lockfile v1\na@1:\n  version "1.0.0"\n  version "2.0.0"\n',
            '# yarn lockfile v1\na@1:\n  dependencies:\n    x "1"\n    x "2"\n',
            '# yarn lockfile v1\na@1:\n  dependencies:\n    x\n',
            '# yarn lockfile v1\na@1:\n     invalid\n',
            '__metadata: {version: 8}\nnot-a-descriptor: {}\n',
            '__metadata: {version: 8}\na@npm:1: []\n',
            '__metadata: {version: 8}\na@npm:1: {}\n',
            '__metadata: {version: 8}\n__metadata: {version: 8}\n',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            for text in cases:
                with self.subTest(text=text):
                    path.write_text(text)
                    report, queries = self.report(path, [])
                    self.assertEqual(exit_code(report), 2)
                    self.assertEqual(queries, [])

    def test_unsupported_classic_version_or_indentation_never_queries_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            path.with_name('package.json').write_text('{"dependencies":{"helper":"^2"}}')
            for version, indent in (('v10', '  '), ('v1', '   ')):
                with self.subTest(version=version, indent=indent):
                    path.write_text(
                        f'# yarn lockfile {version}\nhelper@^2:\n{indent}version "2.0.0"\n'
                        '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
                    )
                    report, queries = self.report(path, ['MAL-demo'])
                    self.assertEqual((exit_code(report), queries), (2, []))

    def test_classic_manifest_safety_and_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'yarn.lock'
            manifest = root / 'package.json'
            manifest.write_text('{"dependencies":{"helper":"^2"}}')
            for source in (
                'https://registry.npmjs.org/helper/-/helper-2.0.0.tgz#bad',
                'https://private.example/helper/-/helper-2.0.0.tgz',
            ):
                path.write_text(
                    f'# yarn lockfile v1\nhelper@^2:\n  version "2.0.0"\n  resolved "{source}"\n'
                )
                report, queries = self.report(path, ['MAL-demo'])
                self.assertEqual(exit_code(report), 2)
                self.assertEqual(queries, [])
            manifest.unlink()
            manifest.mkdir()
            report, _ = self.report(path, [])
            self.assertEqual(exit_code(report), 2)

    def test_workspace_invalid_patterns_and_duplicate_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'yarn.lock').write_text(
                '# yarn lockfile v1\nhelper@^2:\n  version "2.0.0"\n'
                '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
            )
            manifest = root / 'package.json'
            for patterns in (['../outside'], ['packages/**'], ['missing/*'], [1], 'packages', {}):
                with self.subTest(patterns=patterns):
                    manifest.write_text(json.dumps({'workspaces': patterns}))
                    report, queries = self.report(root / 'yarn.lock', [])
                    self.assertEqual(exit_code(report), 2)
                    self.assertEqual(queries, [])
            manifest.write_text('{"workspaces":{"packages":["packages/*"]}}')
            workspace = root / 'packages' / 'one'
            workspace.mkdir(parents=True)
            report, queries = self.report(root / 'yarn.lock', [])
            self.assertEqual((exit_code(report), queries), (2, []))
            (workspace / 'package.json').write_text('[]')
            report, queries = self.report(root / 'yarn.lock', [])
            self.assertEqual((exit_code(report), queries), (2, []))
            for part in ('one', 'two'):
                workspace = root / 'packages' / part
                workspace.mkdir(parents=True, exist_ok=True)
                (workspace / 'package.json').write_text('{"name":"same","version":"1.0.0"}')
            manifest.write_text('{"workspaces":["packages/*"],"dependencies":{"same":"*"}}')
            report, queries = self.report(root / 'yarn.lock', [])
            self.assertEqual(exit_code(report), 2)
            self.assertEqual(queries, [])

    def test_classic_alias_targets_actual_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'package.json').write_text('{"dependencies":{"alias":"npm:helper@^2.0.0"}}')
            (root / 'yarn.lock').write_text(
                '# yarn lockfile v1\n"alias@npm:helper@^2.0.0":\n'
                '  version "2.0.0"\n'
                '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
            )
            report, queries = self.report(root, ['MAL-demo'])
            self.assertEqual(exit_code(report), 1, report)
            self.assertEqual(
                queries, [{'package': {'ecosystem': 'npm', 'name': 'helper'}, 'version': '2.0.0'}]
            )

    def test_cli_discovery_filters_and_alerts(self):
        def invoke(args):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(args)
            return code, out.getvalue(), err.getvalue()

        code, text, err = invoke(['ecosystems'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('📦  Yarn (yarn.lock, npm)', text)
        with tempfile.TemporaryDirectory() as tmp:
            store = AlertStore(Path(tmp) / 'alerts')

            def batch(rows):
                return {
                    'results': [
                        {'vulns': [{'id': 'MAL-demo'}, {'id': 'GHSA-demo'}]}
                        if row['package']['name'] == 'helper'
                        else {}
                        for row in rows
                    ]
                }

            with (
                patch('depwatcher.cli.AlertStore', return_value=store),
                patch('depwatcher.osv.request_batch', side_effect=batch),
                patch(
                    'depwatcher.osv.advisory_detail',
                    return_value={'database_specific': {'severity': 'HIGH'}},
                ),
            ):
                args = [
                    'scan',
                    str(FIXTURES / 'public'),
                    '--type',
                    'vulnerability',
                    '--severity',
                    'high',
                    '--tree',
                ]
                code, text, _ = invoke(args)
                self.assertEqual(code, 1)
                self.assertIn('GHSA-demo', text)
                self.assertNotIn('MAL-demo', text)
                code, out, err = invoke(args + ['--format', 'json'])
                self.assertEqual(code, 1)
                report = json.loads(out)
                self.assertEqual(report['filters']['malware'], 2)
                self.assertEqual({f['id'] for f in report['findings']}, {'GHSA-demo'})
                self.assertIn('Scan finished', err)
                self.assertEqual(store.pending()[0]['malware'], 2)

    def test_invalid_and_failed_query_are_incomplete(self):
        report, queries = self.report(FIXTURES / 'invalid', [])
        self.assertEqual(exit_code(report), 2)
        self.assertEqual(queries, [])
        with patch('depwatcher.osv.request_batch', side_effect=OSError('offline')):
            self.assertEqual(exit_code(scan(FIXTURES / 'public')), 2)

    def test_invalid_manifest_and_unresolved_active_dependency(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            path.write_text('# yarn lockfile v1\nhelper@^2:\n  version "2.0.0"\n')
            for manifest in (
                [],
                {'dependencies': []},
                {'dependencies': {'helper': 2}},
                {'dependencies': {'helper': '^1'}},
                {'dependencies': {'helper': '^2'}},
            ):
                with self.subTest(manifest=manifest):
                    path.with_name('package.json').write_text(json.dumps(manifest))
                    report, queries = self.report(path, ['MAL-demo'])
                    self.assertEqual((exit_code(report), queries), (2, []))

    def test_private_or_conflicting_classic_source_stays_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            for entry in (
                'helper@^2:\n  private true',
                '"helper@https://private.example/helper.tgz":',
            ):
                with self.subTest(entry=entry):
                    path.write_text(
                        f'# yarn lockfile v1\n{entry}\n  version "2.0.0"\n'
                        '  resolved "https://registry.npmjs.org/helper/-/helper-2.0.0.tgz"\n'
                    )
                    report, queries = self.report(path, ['MAL-demo'])
                    self.assertEqual((exit_code(report), queries), (2, []))

    def test_workspace_descriptors_share_one_root_and_resolve_bare_ranges(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'yarn.lock')
            path.write_text(
                '__metadata: {version: 6}\n'
                '"app@workspace:., app@workspace:*":\n'
                '  resolution: "app@workspace:."\n  dependencies:\n    helper: "^2"\n'
                '"helper@npm:^2":\n  version: 2.0.0\n'
                '  resolution: "helper@npm:2.0.0::__archiveUrl=https%3A%2F%2Fregistry.npmjs.org%2Fhelper%2F-%2Fhelper-2.0.0.tgz"\n'
            )
            report, queries = self.report(path, ['MAL-demo'])
            self.assertEqual(exit_code(report), 1, report)
            self.assertEqual(len(queries), 1)
            self.assertEqual(
                [f['path'] for f in report['findings']],
                [['yarn.lock', 'app@workspace:.', 'helper@2.0.0']],
            )
