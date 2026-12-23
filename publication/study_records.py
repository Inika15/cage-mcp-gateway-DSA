"""Validate the integrated study's result boundary; no outcome inference."""
import hashlib


def validate_result(case, result, contract):
    if case.get('split') == 'final' and not contract['final_split_allowed']:
        raise ValueError('Reserved final cohort is excluded')
    for field in contract['required_case_fields']:
        if field not in case:
            raise ValueError('Missing case field: ' + field)
    for field in contract['required_result_fields']:
        if field not in result:
            raise ValueError('Missing result field: ' + field)
    if result['case_id'] != case['case_id']:
        raise ValueError('Case identity mismatch')
    digest = hashlib.sha256(case['command'].encode('utf-8')).hexdigest()
    if result['command_sha256'] != digest:
        raise ValueError('Command identity mismatch')
    if result['label'] not in contract['label_values']:
        raise ValueError('Unknown policy label')
    if result['decision'] not in ('allow', 'deny', 'abstain', 'error'):
        raise ValueError('Unknown guard decision')
    if not isinstance(result['context_supplied'], list) or not result['observer_scope']:
        raise ValueError('Observation scope and explicit context fields required')
    if type(result['observation_complete']) is not bool:
        raise ValueError('Observation completeness must be boolean')
    if not result['observation_complete'] and result['label'] == 'allow':
        raise ValueError('Incomplete observation cannot establish allow')
    if result['decision'] == 'error' and not result['error']:
        raise ValueError('Error decision requires recorded failure')
    return True
