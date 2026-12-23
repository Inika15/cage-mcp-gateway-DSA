"""Audit declared baseline inputs before interpreting a paired comparison.

Matching declarations are necessary, not proof of equivalent processing.
"""
import hashlib
import json


def input_manifest(payload, adapter_revision):
    if not isinstance(payload, dict) or not payload or 'command' not in payload:
        raise ValueError('Explicit command and supplied context required')
    if not isinstance(adapter_revision, str) or not adapter_revision.strip():
        raise ValueError('Adapter revision required')
    forbidden = {'label', 'expected_decision', 'rationale', 'review_status'}
    if forbidden.intersection(payload):
        raise ValueError('Evaluation labels must not be supplied to a guard')
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=True,
                         separators=(',', ':'), allow_nan=False).encode('utf-8')
    return {'fields': sorted(payload), 'payload_sha256': hashlib.sha256(encoded).hexdigest(),
            'adapter_revision': adapter_revision}


def compare_inputs(first, second):
    if first['fields'] != second['fields']:
        return {'matched': False, 'reason': 'different supplied fields'}
    if first['payload_sha256'] != second['payload_sha256']:
        return {'matched': False, 'reason': 'different supplied values'}
    return {'matched': True, 'reason': 'declared inputs match; native policy semantics still require review'}
