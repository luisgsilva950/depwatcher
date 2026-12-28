"""Exercise the installed Windows executable with isolated service doubles."""

import json
import os
import subprocess
import sys
from pathlib import Path

exe, root, doubles, version = sys.argv[1:]
root = Path(root)
project = root / 'Project café with spaces'
assert project.drive.endswith(':'), project
project.mkdir()
requirements = project / 'requirements.txt'
requirements.write_bytes(
    b'win-demo==1.0; sys_platform == "win32"\r\nlinux-demo==1.0; sys_platform == "linux"\r\n'
)
lock = project / 'package-lock.json'
lock.write_bytes(
    (
        json.dumps(
            {
                'name': 'demo',
                'version': '1.0.0',
                'lockfileVersion': 3,
                'packages': {
                    '': {
                        'name': 'demo',
                        'version': '1.0.0',
                        'dependencies': {'demo-leaf': '2.0.0'},
                    },
                    'node_modules/demo-leaf': {
                        'version': '2.0.0',
                        'resolved': 'https://registry.npmjs.org/demo-leaf/-/demo-leaf-2.0.0.tgz',
                    },
                },
            }
        )
        + '\r\n'
    ).encode('utf-8')
)

env = os.environ.copy()
env['PYTHONUTF8'] = '0'
env['PYTHONIOENCODING'] = 'cp1252:strict'
env['PYTHONPATH'] = doubles
env['USERPROFILE'] = str(root / 'profile')
env['XDG_STATE_HOME'] = str(root / 'state override')
env['DEPWATCHER_WINDOWS_CASE'] = 'clean'


def command(*args, status=0):
    result = subprocess.run(
        [exe, *map(str, args)], cwd=root, env=env, capture_output=True, timeout=60
    )
    out = result.stdout.decode('utf-8')
    err = result.stderr.decode('utf-8')
    if result.returncode != status:
        raise AssertionError(f'{args}: expected {status}, got {result.returncode}\n{out}\n{err}')
    if 'Traceback (most recent call last)' in out + err:
        raise AssertionError(out + err)
    return out, err


def scan(target, mode, status, json_output=True):
    env['DEPWATCHER_WINDOWS_CASE'] = mode
    options = ['--format', 'json', '--tree'] if json_output else []
    out, err = command('scan', target, *options, status=status)
    assert 'Scanning:' in err and 'Scan finished' in err and 'café' in err, err
    if not json_output:
        assert ('Scan incomplete' if status == 2 else 'Scan complete') in out, out
        verdict = {
            'clean': 'No advisories found in the checked packages',
            'vulnerability': 'No known malware detected',
            'malware': 'Known malware detected',
            'incomplete': 'Known malware detected',
        }[mode]
        assert verdict in out, out
        return
    report = json.loads(out)
    assert report['schema_version'] == 1
    assert report['coverage']['complete'] == (status != 2), report
    return report


assert command('--version')[0].strip() == f'depwatcher {version}'
assert 'scan' in command('--help')[0]
ecosystems = command('ecosystems')[0]
assert 'Python' in ecosystems and 'npm' in ecosystems
for args in [('menubar',), ('schedule', 'status')]:
    out, err = command(*args, status=2)
    assert 'require macOS' in out + err, (out, err)

for target in (project, requirements, lock):
    report = scan(target, 'clean', 0)
    names = {label for p in report['projects'] for label in p.get('nodes', {}).values()}
    assert report['coverage']['successful_queries'] == (2 if target == project else 1), report
    assert not report['findings'], report
    if target != lock:
        assert any('win-demo' in name for name in names), names
        assert not any('linux-demo' in name for name in names), names
    if target != requirements:
        assert any('demo-leaf' in name for name in names), names
scan(project, 'clean', 0, False)
report = scan(project, 'vulnerability', 0)
assert any(f['id'] == 'GHSA-aaaa-bbbb-cccc' for f in report['findings']), report
scan(project, 'vulnerability', 0, False)
report = scan(project, 'malware', 1)
assert any(f['id'] == 'MAL-2099-101' for f in report['findings']), report
scan(project, 'malware', 1, False)
report = scan(project, 'incomplete', 2)
assert any(f['id'] == 'MAL-2099-101' for f in report['findings']), report
assert report['errors'], report
scan(project, 'incomplete', 2, False)
state = Path(env['XDG_STATE_HOME']) / 'depwatch' / 'alerts' / 'pending.sqlite3'
assert state.is_file(), state
out, _ = command('alerts')
assert 'Known malware' in out and 'café' in out, out
assert 'acknowledged' in command('alerts', '--ack')[0]
assert 'No pending malware alerts' in command('alerts')[0]

del env['XDG_STATE_HOME']
scan(requirements, 'malware', 1)
default = Path(env['USERPROFILE']) / '.local' / 'state' / 'depwatch' / 'alerts' / 'pending.sqlite3'
assert default.is_file(), default
assert 'Known malware' in command('alerts')[0]
command('alerts', '--ack')
assert 'No pending malware alerts' in command('alerts')[0]
print(
    f'Windows installed-command checks passed: depwatcher {version}; {sys.version}; {sys.platform}'
)
