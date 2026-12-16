# SPDX-License-Identifier: BSD-3-Clause
"""SDK versions shown in M1 reports, in the existing report order."""
from pathlib import Path
import re

ROOT = 'github.com/aws/aws-sdk-go-v2'
MODULES = [('root', ROOT), ('IAM', ROOT + '/service/iam'), ('STS', ROOT + '/service/sts')]
CLIENT_MODULES = MODULES + [('credentials', ROOT + '/credentials')]


def pinned_label(modules, build=None):
    manifest = (Path(__file__).resolve().parents[1] / 'go.mod').read_text()
    labels = []
    for name, path in modules:
        pins = re.findall(r'^\s*(?:require\s+)?' + re.escape(path) + r'[ \t]+(v1\.[0-9]+\.[0-9]+)[ \t]*$',
                          manifest, re.MULTILINE)
        if len(pins) != 1:
            raise ValueError('missing or ambiguous SDK pin')
        if build is not None:
            deps = [d for d in build['Deps'] if d['Path'] == path]
            if len(deps) != 1 or 'Replace' in deps[0] or deps[0]['Version'] != pins[0]:
                raise ValueError('linked SDK does not match go.mod')
        labels.append(f'{name} {pins[0]}')
    return ' / '.join(labels)
