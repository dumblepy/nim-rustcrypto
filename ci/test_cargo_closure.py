#!/usr/bin/env python3
"""Regression tests for Cargo package graph validation."""
import unittest
import pathlib
import subprocess
import sys
import tempfile
from cargo_closure import validate, validate_inverse

class ClosureTests(unittest.TestCase):
    def test_graph_command_fail_closed(self):
        helper = pathlib.Path(__file__).with_name('cargo_graph.py')
        with tempfile.TemporaryDirectory() as tmp:
            output = pathlib.Path(tmp) / 'graph'
            for code in ('import sys; sys.exit(7)', 'pass', "print('root v1.0')"):
                result = subprocess.run([sys.executable, str(helper), str(output),
                                         sys.executable, '-c', code], capture_output=True)
                self.assertEqual(result.returncode == 0, code.startswith('print'))
    def test_package_names_are_exact(self):
        self.assertEqual(validate('root v1.0\n├── ark-bn254-extra v1.0\n', False), [])
        self.assertTrue(validate('root v1.0\n└── ark-bn254 v0.5\n', False))

    def test_retires_and_empty_are_rejected(self):
        self.assertTrue(validate('', False))
        self.assertTrue(validate('root v1.0\n└── genshi-core v1.0\n', True))

    def test_standalone_requires_packages(self):
        self.assertTrue(validate('root v1.0\n', True))
        self.assertEqual(validate('root v1.0\n├── ark-bn254 v0.5\n├── ark-ff v0.5\n└── ark-ec v0.5\n', True), [])

    def test_inverse_dependency_direction(self):
        self.assertEqual(validate_inverse('ark-bn254 v0.5\n└── rustcrypto-ffi v0.4\n'), [])
        self.assertTrue(validate_inverse('ark-bn254 v0.5\n└── other-backend v1.0\n    └── rustcrypto-ffi v0.4\n'))
        self.assertTrue(validate_inverse(''))

    def test_contamination_independent_of_graph_depth(self):
        for edge in ('direct', 'transitive', 'target-only', 'dev', 'build'):
            with self.subTest(edge=edge):
                self.assertTrue(validate('root v1.0\n├── shared v1.0\n│   └── ark-bn254 v0.5\n', False))

    def test_real_cargo_edges(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in ('root', 'middle', 'ark-bn254'):
                package = root / name
                (package / 'src').mkdir(parents=True)
                (package / 'src/lib.rs').write_text('')
                (package / 'Cargo.toml').write_text(
                    f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n')
            (root / 'middle/Cargo.toml').write_text(
                '[package]\nname="middle"\nversion="0.1.0"\nedition="2021"\n'
                '[dependencies]\nark-bn254={path="../ark-bn254"}\n')
            manifest = root / 'root/Cargo.toml'
            header = manifest.read_text()
            for section, dep in (('dependencies', 'ark-bn254'),
                                 ('dependencies', 'middle'),
                                 ('dev-dependencies', 'ark-bn254'),
                                 ('build-dependencies', 'ark-bn254'),
                                 ("target.'cfg(unix)'.dependencies", 'ark-bn254')):
                with self.subTest(section=section, dep=dep):
                    manifest.write_text(header + f'\n[{section}]\n{dep}={{path="../{dep}"}}\n')
                    result = subprocess.run(['cargo', 'tree', '--offline', '--target',
                        'x86_64-unknown-linux-gnu', '--manifest-path', str(manifest),
                        '-e', 'normal,build,dev,features'],
                        cwd=pathlib.Path(__file__).resolve().parent.parent / 'rustcrypto-ffi',
                        capture_output=True, text=True, check=True)
                    self.assertTrue(validate(result.stdout, False), result.stdout)

if __name__ == '__main__':
    unittest.main()
