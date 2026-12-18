#!/usr/bin/env python3
"""Validate package names from cargo tree output; feature names are not packages."""
import re
import sys

RETIRED = {'genshi-core', 'genshi-math', 'snark-verifier', 'halo2-axiom', 'light-poseidon'}
PACKAGE = re.compile(r'(?:^|[ ─│├└])([A-Za-z0-9_-]+) v[0-9]')

def validate(graph, bn254):
    packages = set(PACKAGE.findall(graph))
    errors = []
    if not packages:
        errors.append('empty package graph')
    forbidden = RETIRED | (set() if bn254 else {'ark-bn254'})
    errors.extend('forbidden package: ' + p for p in sorted(packages & forbidden))
    if bn254:
        errors.extend('missing package: ' + p for p in sorted({'ark-bn254', 'ark-ff', 'ark-ec'} - packages))
    return errors

def validate_inverse(graph):
    packages = set(PACKAGE.findall(graph))
    if packages != {'ark-bn254', 'rustcrypto-ffi'}:
        return ['unexpected inverse dependency graph: ' + ', '.join(sorted(packages))]
    return []

def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ('standalone', 'non-bn254', 'inverse'):
        raise SystemExit('usage: cargo_closure.py standalone|non-bn254|inverse graph')
    with open(sys.argv[2], encoding='utf-8') as f:
        graph = f.read()
    errors = validate_inverse(graph) if sys.argv[1] == 'inverse' else validate(graph, sys.argv[1] == 'standalone')
    if errors:
        raise SystemExit('; '.join(errors))

if __name__ == '__main__':
    main()
