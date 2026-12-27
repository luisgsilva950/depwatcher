"""Controlled external services for the installed-command Windows check only."""

import os

from packaging.markers import default_environment

from depwatcher import osv
from depwatcher.adapters import python


def resolve(*args, **kwargs):
    def item(name):
        return {
            'download_info': {
                'url': f'https://files.pythonhosted.org/packages/{name}-1.0-py3-none-any.whl'
            },
            'is_direct': False,
            'metadata': {'name': name, 'version': '1.0', 'requires_dist': []},
        }

    return {
        'version': '1',
        'environment': default_environment(),
        'install': [item('win-demo'), item('linux-demo')],
    }


def batch(queries):
    mode = os.environ['DEPWATCHER_WINDOWS_CASE']
    results = []
    for query in queries:
        package = query['package']
        coordinate = (package['ecosystem'], package['name'], query['version'])
        if coordinate == ('PyPI', 'win-demo', '1.0') and mode in ('malware', 'incomplete'):
            results.append({'vulns': [{'id': 'MAL-2099-101'}]})
        elif coordinate == ('npm', 'demo-leaf', '2.0.0') and mode == 'incomplete':
            results.append({'error': {'code': 500}})
        elif coordinate == ('npm', 'demo-leaf', '2.0.0') and mode == 'vulnerability':
            results.append({'vulns': [{'id': 'GHSA-aaaa-bbbb-cccc'}]})
        else:
            results.append({})
    return {'results': results}


python.resolve = resolve
osv.request_batch = batch
