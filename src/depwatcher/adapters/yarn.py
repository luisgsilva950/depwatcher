"""Read Yarn Classic and modern lockfiles without invoking Yarn."""

import fnmatch
import json
import re
from collections import deque
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import yaml

from ..model import Graph
from .npm import public_coordinate
from .pnpm import LockLoader

NAME = 'Yarn (yarn.lock, npm)'
_DESCRIPTOR = re.compile(r'^((?:@[^/]+/)?[^@]+)@(.+)$')


def matches(path: Path) -> bool:
    return path.name == 'yarn.lock'


def _descriptors(value):
    return [part.strip().strip('"\'') for part in value.split(', ')]


def _classic(text):
    entries = {}
    current = None
    section = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not line.startswith(' '):
            if not line.endswith(':'):
                raise ValueError('Invalid entry')
            current = {}
            for descriptor in _descriptors(line[:-1]):
                if descriptor in entries:
                    raise ValueError('Duplicate descriptor')
                entries[descriptor] = current
            section = None
        elif current is None:
            raise ValueError('Missing entry')
        elif line.startswith('  ') and not line.startswith('   '):
            key, _, value = line.strip().partition(' ')
            field = key.rstrip(':')
            if field in current:
                raise ValueError('Duplicate field')
            if key.endswith(':'):
                section = field
                current[section] = {}
            else:
                if not value:
                    raise ValueError('Missing value')
                current[key] = value.strip('"')
                section = None
        elif line.startswith('    ') and not line.startswith('     ') and section:
            key, sep, value = line.strip().partition(' ')
            if not sep:
                raise ValueError('Invalid dependency')
            key = key.strip('"')
            if key in current[section]:
                raise ValueError('Duplicate dependency')
            current[section][key] = value.strip('"')
        else:
            raise ValueError('Invalid indentation')
    return entries


def _load(path):
    text = path.read_text(encoding='utf-8-sig')
    if re.search(r'^# yarn lockfile v1[ \t]*$', text, re.MULTILINE):
        return _classic(text), False
    lock = yaml.load(text, Loader=LockLoader)
    if not isinstance(lock, dict) or not isinstance(lock.get('__metadata'), dict):
        raise ValueError('Missing metadata')
    if str(lock['__metadata'].get('version')) not in {'4', '5', '6', '7', '8'}:
        raise ValueError('Unsupported version')
    entries = {}
    for key, value in lock.items():
        if key == '__metadata':
            continue
        if not isinstance(key, str) or not isinstance(value, dict):
            raise ValueError('Invalid entry')
        for descriptor in _descriptors(key):
            if descriptor in entries:
                raise ValueError('Duplicate descriptor')
            entries[descriptor] = value
    return entries, True


def _coordinate(record, descriptor, modern):
    name, ref = _DESCRIPTOR.fullmatch(descriptor).groups()
    if record.get('private', False) not in (False, 'false'):
        return None, 'Package is marked private.'
    expected = name
    if ref.startswith('npm:'):
        ref = ref[4:]
        alias = _DESCRIPTOR.fullmatch(ref)
        if alias:
            expected, ref = alias.groups()
    if not ref.startswith('https://') and re.search(r'[:/\\#]', ref):
        return None, 'Unverified Yarn dependency source.'
    if modern:
        resolution = record.get('resolution', '')
        locator = _DESCRIPTOR.fullmatch(resolution) if isinstance(resolution, str) else None
        if not locator:
            return None, 'Unverified Yarn source.'
        name, source = locator.groups()
        if name != expected:
            return None, 'Yarn alias does not match its locator.'
        if source.startswith('npm:') and not ref.startswith('https://'):
            version, separator, parameters = source[4:].partition('::')
            if version != str(record.get('version')) or not separator:
                return None, 'Unverified Yarn locator.'
            fields = parse_qsl(parameters, keep_blank_values=True)
            if len(fields) != 1 or fields[0][0] != '__archiveUrl':
                return None, 'Unverified Yarn locator.'
            url = fields[0][1]
        elif source.startswith('https://') and source == ref:
            url = source
        else:
            return None, 'Unverified Yarn source.'
    else:
        name = expected
        url = record.get('resolved')
        if isinstance(url, str):
            parts = urlsplit(url)
            if ref.startswith('https://') and ref.split('#', 1)[0] != url.split('#', 1)[0]:
                return None, 'Yarn source does not match its descriptor.'
            if parts.fragment and not re.fullmatch(r'[0-9a-fA-F]{40}', parts.fragment):
                return None, 'Invalid Yarn tarball hash.'
            if parts.netloc == 'registry.yarnpkg.com' and parts.scheme == 'https':
                parts = parts._replace(netloc='registry.npmjs.org')
            url = urlunsplit(parts._replace(fragment=''))
    return public_coordinate({'version': record.get('version'), 'resolved': url}, name)


def _dependencies(record):
    result = []
    for field in ('dependencies', 'optionalDependencies', 'devDependencies'):
        values = record.get(field, {})
        if not isinstance(values, dict):
            raise ValueError('Invalid dependencies')
        for name, ref in values.items():
            if not isinstance(name, str) or not name or not isinstance(ref, str) or not ref:
                raise ValueError('Invalid dependency')
            result.append((name, ref))
    return result


def _workspaces(graph, root, manifest):
    patterns = manifest.get('workspaces', [])
    if isinstance(patterns, dict):
        patterns = patterns.get('packages')
    if not isinstance(patterns, list):
        raise ValueError('Invalid workspaces')
    workspaces = {}
    for pattern in patterns:
        if not isinstance(pattern, str):
            raise ValueError('Invalid workspace pattern')
        parts = pattern.split('/')
        if any(
            not part
            or part in ('.', '..')
            or (part != '*' and not re.fullmatch(r'[A-Za-z0-9_.-]+', part))
            for part in parts
        ):
            graph.skip('Unsupported Yarn workspace pattern.')
            continue
        paths = [root]
        for part in parts:
            matches = []
            for parent in paths:
                for child in parent.iterdir():
                    if not fnmatch.fnmatchcase(child.name, part):
                        continue
                    if child.is_symlink():
                        graph.skip('Skipped symlink in Yarn workspace pattern.')
                    elif child.is_dir():
                        matches.append(child)
            paths = sorted(matches)
        if not paths:
            graph.skip('Yarn workspace pattern matched no directories.')
        for directory in paths:
            path = directory / 'package.json'
            if path.is_symlink() or not path.is_file():
                graph.skip('Yarn workspace manifest is missing or unsafe.')
                continue
            with path.open(encoding='utf-8-sig') as stream:
                record = json.load(stream)
            if not isinstance(record, dict) or not isinstance(record.get('name'), str):
                raise ValueError('Invalid workspace manifest')
            graph.files.add(path)
            name = record['name']
            if name in workspaces:
                graph.skip('Ambiguous Yarn workspace name.', package=name)
                workspaces[name] = None
            else:
                workspaces[name] = record
    return workspaces


def _workspace(record, descriptor):
    resolution = record.get('resolution')
    locator = _DESCRIPTOR.fullmatch(resolution) if isinstance(resolution, str) else None
    requested = _DESCRIPTOR.fullmatch(descriptor)
    return bool(
        locator
        and requested
        and locator.group(1) == requested.group(1)
        and locator.group(2).startswith('workspace:')
        and requested.group(2).startswith('workspace:')
    )


def _inventory(graph, entries, modern, root):
    for descriptor in entries:
        if not _DESCRIPTOR.fullmatch(descriptor):
            raise ValueError('Invalid descriptor')
    workspaces = {}
    if modern:
        roots = []
        seen = set()
        for descriptor, record in entries.items():
            if _workspace(record, descriptor):
                if id(record) not in seen:
                    roots.append((descriptor, record))
                    seen.add(id(record))
        if not roots:
            raise ValueError('Missing workspace')
    else:
        manifest = root / 'package.json'
        if manifest.is_symlink() or not manifest.is_file():
            graph.skip('Missing or unsafe package manifest; dependency paths are unavailable.')
            for descriptor, record in entries.items():
                coord, reason = _coordinate(record, descriptor, False)
                if reason:
                    graph.skip(reason)
                key = f'dependency[{len(graph.nodes)}]'
                graph.node(key, descriptor, coord)
            return
        with manifest.open(encoding='utf-8-sig') as stream:
            record = json.load(stream)
        if not isinstance(record, dict):
            raise ValueError('Invalid package manifest')
        graph.files.add(manifest)
        workspaces = _workspaces(graph, root, record)
        roots = [('', record)] + [(name, item) for name, item in workspaces.items() if item]

    queue = deque()
    expanded = {}
    for descriptor, record in roots:
        if descriptor:
            key = f'workspace[{len(graph.nodes)}]'
            graph.node(key, record['resolution'] if modern else descriptor)
            graph.edge('', key)
        else:
            key = ''
        queue.append((key, record))
    while queue:
        parent, record = queue.popleft()
        identity = id(record)
        if identity in expanded:
            for child in expanded[identity]:
                graph.edge(parent, child)
            continue
        children = []
        expanded[identity] = children
        for name, ref in _dependencies(record):
            descriptor = f'{name}@{ref}'
            if not modern and name in workspaces:
                workspace = workspaces[name]
                if workspace and ref in ('*', workspace.get('version'), 'workspace:*'):
                    key = f'dependency[{len(graph.nodes)}]'
                    graph.node(key, name)
                    graph.edge(parent, key)
                    children.append(key)
                    queue.append((key, workspace))
                else:
                    graph.skip('Ambiguous Yarn workspace dependency.', package=name)
                continue
            target = entries.get(descriptor)
            if target is None and modern and not ref.startswith(('npm:', 'workspace:')):
                target = entries.get(f'{name}@npm:{ref}')
                descriptor = f'{name}@npm:{ref}'
            if target is None:
                graph.skip('Missing or ambiguous Yarn dependency.', package=name)
                continue
            workspace = modern and _workspace(target, descriptor)
            coord, reason = (None, None) if workspace else _coordinate(target, descriptor, modern)
            if reason:
                graph.skip(reason, package=name)
            key = f'dependency[{len(graph.nodes)}]'
            label = f'{coord.name}@{coord.version}' if coord else name
            graph.node(key, label, coord)
            graph.edge(parent, key)
            children.append(key)
            queue.append((key, target))


def analyze(path: Path, project: str) -> Graph:
    graph = Graph(project, 'npm', path, 'Yarn lockfile')
    try:
        entries, modern = _load(path)
        if not entries:
            raise ValueError('Empty lockfile')
        _inventory(graph, entries, modern, path.parent)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        yaml.YAMLError,
    ):
        graph.error('Invalid or unsupported Yarn lockfile or package manifest.')
    return graph
