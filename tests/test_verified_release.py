import hashlib
import importlib.machinery
import importlib.util
import io
import shutil
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

if sys.version_info < (3, 11):
    raise unittest.SkipTest('release verifier requires Python 3.11 or newer')

loader = importlib.machinery.SourceFileLoader(
    'verified_release', str(Path(__file__).resolve().parents[1] / 'scripts/verified-release')
)
spec = importlib.util.spec_from_loader(loader.name, loader)
verified = importlib.util.module_from_spec(spec)
loader.exec_module(verified)


class VerifiedReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tag = 'v1.2.3'
        self.sha = 'a' * 40
        self.source = 'b' * 40
        self.lock = b'[[package]]\nname = "depwatcher"\nversion = "1.2.3"\n'
        self.names = ['depwatcher-1.2.3-py3-none-any.whl', 'depwatcher-1.2.3.tar.gz']
        metadata = b'Metadata-Version: 2.3\nName: depwatcher\nVersion: 1.2.3\n\n'
        with zipfile.ZipFile(self.root / self.names[0], 'w') as archive:
            archive.writestr('depwatcher-1.2.3.dist-info/METADATA', metadata)
        with tarfile.open(self.root / self.names[1], 'w:gz') as archive:
            entry = tarfile.TarInfo('depwatcher-1.2.3/PKG-INFO')
            entry.size = len(metadata)
            archive.addfile(entry, io.BytesIO(metadata))
        sums = ''.join(
            f'{hashlib.sha256((self.root / name).read_bytes()).hexdigest()}  {name}\n'
            for name in self.names
        ).encode()
        (self.root / 'SHA256SUMS').write_bytes(sums)
        self.digest = hashlib.sha256(sums).hexdigest()
        self.release = {
            'tag_name': self.tag,
            'draft': False,
            'prerelease': False,
            'author': {'login': 'github-actions[bot]'},
            'body': f'Source merge: https://github.com/{verified.REPO}/commit/{self.source}',
            'assets': [
                {
                    'name': n,
                    'state': 'uploaded',
                    'uploader': {'login': 'github-actions[bot]'},
                    'digest': 'sha256:' + hashlib.sha256((self.root / n).read_bytes()).hexdigest(),
                }
                for n in self.names + ['SHA256SUMS']
            ],
        }
        self.runs = [
            {
                'workflow_runs': [
                    {
                        'head_sha': self.source,
                        'head_branch': 'master',
                        'event': 'push',
                        'status': 'completed',
                        'conclusion': 'success',
                    }
                ]
            }
        ]

    def execute(self):
        def command(*args):
            if args[1:3] == ('rev-parse', f'refs/tags/{self.tag}^{{commit}}'):
                return self.sha
            if '--format=%P' in args:
                return self.source
            if '--format=%s' in args:
                return f'chore(release): stamp {self.tag}'
            if '--format=%an <%ae>' in args:
                return 'github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>'
            if args[1] == 'diff':
                return 'pyproject.toml\nuv.lock'
            if args[1] == 'rev-list':
                return self.source
            raise AssertionError(args)

        def run(args, **kwargs):
            if args[:3] == ['gh', 'release', 'download']:
                destination = Path(args[-1])
                for name in self.names + ['SHA256SUMS']:
                    (destination / name).write_bytes((self.root / name).read_bytes())

        def output(args):
            if args[-1].endswith(':pyproject.toml'):
                return b'[project]\nname = "depwatcher"\nversion = "1.2.3"\n'
            if args[-1] == f'{self.sha}:uv.lock':
                return self.lock
            return b'[[package]]\nname = "depwatcher"\nversion = "0.5.0"\n'

        with (
            patch.object(verified, 'command', side_effect=command),
            patch.object(
                verified,
                'api',
                side_effect=lambda path, *args: self.runs if '/actions/' in path else self.release,
            ),
            patch.object(verified.subprocess, 'run', side_effect=run),
            patch.object(verified.subprocess, 'check_output', side_effect=output),
        ):
            verified.verify(self.tag, self.sha, self.digest, self.root / 'result')

    def test_release_stamp_cannot_change_locked_dependencies(self):
        self.lock += b'[[package]]\nname = "unexpected"\nversion = "1.0"\n'
        with self.assertRaisesRegex(ValueError, 'stamp changed more than the version in uv.lock'):
            self.execute()

    def test_tagged_lock_must_agree_with_built_version(self):
        self.lock = self.lock.replace(b'1.2.3', b'1.2.4')
        with self.assertRaisesRegex(ValueError, 'tag version mismatch in uv.lock'):
            self.execute()

    def test_tag_directly_on_tested_source(self):
        self.source = self.sha
        self.release['body'] = f'Source merge: https://github.com/{verified.REPO}/commit/{self.sha}'
        self.runs[0]['workflow_runs'][0]['head_sha'] = self.sha
        self.execute()
        self.assertEqual({p.name for p in (self.root / 'result/dist').iterdir()}, set(self.names))

    def test_direct_tag_with_wrong_release_source_is_rejected(self):
        self.source = self.sha
        self.runs[0]['workflow_runs'][0]['head_sha'] = self.sha
        with self.assertRaisesRegex(ValueError, 'release source'):
            self.execute()

    def test_valid_release_and_counterexample_rebuilt_wheel(self):
        self.execute()
        self.assertEqual({p.name for p in (self.root / 'result/dist').iterdir()}, set(self.names))
        shutil.rmtree(self.root / 'result')
        with (self.root / self.names[0]).open('ab') as wheel:
            wheel.write(b'rebuilt')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.execute()

    def test_untrusted_release_and_wrong_manifest_are_rejected(self):
        self.release['author']['login'] = 'someone-else'
        with self.assertRaisesRegex(ValueError, 'release author'):
            self.execute()
        self.release['author']['login'] = 'github-actions[bot]'
        self.digest = '0' * 64
        with self.assertRaisesRegex(ValueError, 'manifest asset digest'):
            self.execute()

    def test_release_source_and_asset_provenance_are_required(self):
        self.release['body'] = 'Source merge: https://github.com/other/repo/commit/' + self.source
        with self.assertRaisesRegex(ValueError, 'release source'):
            self.execute()
        self.release['body'] = (
            f'Source merge: https://github.com/{verified.REPO}/commit/{self.source}'
        )
        self.release['assets'][0]['uploader']['login'] = 'someone-else'
        with self.assertRaisesRegex(ValueError, 'uploader'):
            self.execute()
        self.release['assets'][0]['uploader']['login'] = 'github-actions[bot]'
        self.release['assets'][0]['digest'] = 'sha256:' + '0' * 64
        with self.assertRaisesRegex(ValueError, 'distribution asset digest'):
            self.execute()

    def test_draft_and_failed_native_coverage_are_rejected(self):
        self.release['draft'] = True
        with self.assertRaisesRegex(ValueError, 'not published'):
            self.execute()
        self.release['draft'] = False
        self.runs[0]['workflow_runs'][0]['conclusion'] = 'failure'
        with self.assertRaisesRegex(ValueError, 'native coverage'):
            self.execute()
