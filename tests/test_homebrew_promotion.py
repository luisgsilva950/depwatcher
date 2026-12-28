import hashlib
import importlib.machinery
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if sys.version_info >= (3, 11):
    loader = importlib.machinery.SourceFileLoader(
        'homebrew_promote', str(ROOT / 'scripts/homebrew-promote')
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    promotion = importlib.util.module_from_spec(spec)
    loader.exec_module(promotion)


@unittest.skipIf(sys.version_info < (3, 11), 'promotion requires tomllib')
class HomebrewPromotionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.formula = self.root / 'formula.rb'
        self.formula.write_text(
            'class Depwatcher < Formula\n'
            '  url "https://github.com/luisgsilva950/depwatcher/releases/download/v0.13.2/depwatcher-0.13.2-py3-none-any.whl", using: :nounzip\n'
            f'  sha256 "{"b" * 64}"\n\n'
            '  resource "cvss" do\n'
            '    url "https://example.invalid/cvss.whl"\n'
            f'    sha256 "{"c" * 64}"\n'
            '  end\n\n'
            '  def install\n'
            '  end\n'
            'end\n'
        )
        (self.root / 'dist').mkdir()
        (self.root / 'pyproject.toml').write_text('[project]\nversion = "0.14.0"\n')
        (self.root / 'dist/depwatcher-0.14.0-py3-none-any.whl').write_bytes(b'verified wheel')
        names = [
            'cvss',
            'packaging',
            'pip',
            'poetry-core',
            'pyobjc-framework-cocoa',
            'pyyaml',
            'tomli',
        ]
        deps = ', '.join(
            '{ name = "%s"%s }'
            % (
                n,
                ', marker = "sys_platform == \'darwin\'"'
                if n == 'pyobjc-framework-cocoa'
                else ', marker = "python_full_version < \'3.11\'"'
                if n == 'tomli'
                else '',
            )
            for n in names
        )
        lock = (
            '[[package]]\nname = "depwatcher"\nversion = "0.14.0"\ndependencies = [' + deps + ']\n'
        )
        for n in names[:-1] + ['pyobjc-core']:
            lock += '\n[[package]]\nname = "%s"\nversion = "1.0"\n' % n
            if n == 'pyobjc-core':
                lock += 'resolution-markers = ["python_full_version >= \'3.11\'"]\n'
            if n == 'pyobjc-framework-cocoa':
                lock += 'dependencies = [{name = "pyobjc-core", version = "1.0", marker = "python_full_version >= \'3.11\'"}, {name = "pyobjc-core", marker = "python_full_version < \'3.11\'"}]\n'
            lock += (
                'wheels = [{url = "https://files.pythonhosted.org/packages/%s-1.0-py3-none-any.whl", hash = "sha256:%s"}]\n'
                % (n.replace('-', '_'), 'a' * 64)
            )
        (self.root / 'uv.lock').write_text(lock)

    def test_prepares_release_and_repeats_without_changes(self):
        promotion.prepare(self.root, self.formula)
        result = self.formula.read_text()
        self.assertIn('v0.14.0/depwatcher-0.14.0-py3-none-any.whl', result)
        self.assertIn(hashlib.sha256(b'verified wheel').hexdigest(), result)
        self.assertIn('pyobjc_framework_cocoa-1.0-py3-none-any.whl', result)
        promotion.prepare(self.root, self.formula)
        self.assertEqual(result, self.formula.read_text())

    def test_refuses_mismatched_or_nonliteral_wheel_urls(self):
        lock = self.root / 'uv.lock'
        valid = lock.read_text()
        original = self.formula.read_bytes()
        for component in ('other-1.0', 'cvss-1.1', 'unverified#fragment/cvss-1.0'):
            with self.subTest(component=component):
                lock.write_text(valid.replace('/cvss-1.0-', f'/{component}-'))
                with self.assertRaisesRegex(ValueError, 'invalid resource'):
                    promotion.prepare(self.root, self.formula)
                self.assertEqual(self.formula.read_bytes(), original)

    def test_rejects_changed_dependency_graph_without_modifying_formula(self):
        lock = self.root / 'uv.lock'
        lock.write_text(lock.read_text().replace('name = "cvss"', 'name = "unexpected"', 1))
        original = self.formula.read_bytes()
        with self.assertRaises(ValueError):
            promotion.prepare(self.root, self.formula)
        self.assertEqual(original, self.formula.read_bytes())

    def test_rejects_same_version_with_different_bytes(self):
        (self.root / 'pyproject.toml').write_text('[project]\nversion = "0.13.2"\n')
        (self.root / 'dist/depwatcher-0.13.2-py3-none-any.whl').write_bytes(b'wrong wheel')
        with self.assertRaises(ValueError):
            promotion.prepare(self.root, self.formula)
