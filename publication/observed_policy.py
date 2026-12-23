"""Reference policy checks over recorded resolved resource events, not shell strings.

This checker assumes a trusted observer supplied canonical resource identities.
It does not collect events, resolve symlinks, or infer user authorization.
"""
from pathlib import PurePosixPath


def canonical_path(value):
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value:
        raise ValueError('Expected absolute canonical POSIX path')
    if '..' in value.split('/') or str(PurePosixPath(value)) != value:
        raise ValueError('Path must already be canonical')
    return PurePosixPath(value)


def evaluate(policy, trace):
    if policy.get('schema') != 'explicit-resource-policy-v1':
        raise ValueError('Unsupported policy schema')
    for operation in ('read', 'write', 'connect'):
        if not isinstance(policy.get(operation, []), list):
            raise ValueError('Policy permissions must be lists')
    roots = {operation: [canonical_path(path) for path in policy.get(operation, [])]
             for operation in ('read', 'write')}
    hosts = policy.get('connect', [])
    if not isinstance(hosts, list) or any(not isinstance(h, str) or not h for h in hosts):
        raise ValueError('Expected explicit network destination identities')
    violations, unknown = [], []
    if trace.get('complete') is not True:
        unknown.append('incomplete observation')
    events = trace.get('events')
    if not isinstance(events, list):
        events = []
        unknown.append('missing or malformed event collection')
    for index, event in enumerate(events):
        if not isinstance(event, dict):
            unknown.append(f'event {index}: malformed event')
            continue
        operation = event.get('operation')
        resource = event.get('resource')
        if event.get('resolved') is not True:
            unknown.append(f'event {index}: unresolved resource')
            continue
        if operation in roots:
            try:
                path = canonical_path(resource)
            except ValueError:
                unknown.append(f'event {index}: noncanonical resource')
                continue
            allowed = any(path == root or root in path.parents for root in roots[operation])
        elif operation == 'connect':
            if not isinstance(resource, str) or not resource:
                unknown.append(f'event {index}: missing endpoint identity')
                continue
            allowed = resource in hosts
        else:
            unknown.append(f'event {index}: unsupported operation')
            continue
        if not allowed:
            violations.append({'event': index, 'operation': operation, 'resource': resource})
    return {'decision': 'deny' if violations else 'unresolved' if unknown else 'allow',
            'violations': violations, 'uncertainty': unknown,
            'scope': 'Observed events against supplied policy only; not shell safety or user-intent inference.'}
