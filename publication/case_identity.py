"""Stable command identities for evaluation; command text is never executed."""
import hashlib


def identity(row):
    digest = hashlib.sha256(row['cmd'].encode('utf-8')).hexdigest()
    case_id = row.get('id')
    if case_id is None:
        if 'task_id' in row and 'alternative' in row:
            case_id = f"{row['source']}:{row['task_id']}:{row['alternative']}"
        else:
            case_id = f"{row.get('source', 'internal')}:{digest}"
    return {'case_id': str(case_id), 'command_sha256': digest}
