"""Fetch bounded public trajectory previews by deterministic issue selection."""
import hashlib
import json
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATASET = 'nebius/SWE-agent-trajectories'
REVISION = '68195a1450865274106246d0d0296a1d6807b88e'


def get_json(url, limit=8_000_000):
    with urllib.request.urlopen(url, timeout=60) as response:
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('Response exceeds configured size limit')
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def sample(max_issues=5, page_length=20, max_pages=20):
    metadata, _ = get_json('https://huggingface.co/api/datasets/' + DATASET)
    if metadata.get('sha') != REVISION:
        raise ValueError('Dataset HEAD changed')
    chosen, pages = {}, []
    for page in range(max_pages):
        query = urllib.parse.urlencode({'dataset': DATASET, 'config': 'default',
                                       'split': 'train', 'offset': page * page_length,
                                       'length': page_length})
        url = 'https://datasets-server.huggingface.co/rows?' + query
        data, digest = get_json(url)
        pages.append({'url': url, 'response_sha256': digest, 'rows': len(data.get('rows', []))})
        for item in data.get('rows', []):
            row = item['row']
            issue = row['instance_id']
            project = issue.rsplit('-', 1)[0]
            if project not in chosen:
                chosen[project] = item
            if len(chosen) >= max_issues:
                break
        if len(chosen) >= max_issues or not data.get('rows'):
            break
    again, _ = get_json('https://huggingface.co/api/datasets/' + DATASET)
    if again.get('sha') != REVISION:
        raise ValueError('Dataset changed during sampling')
    return {'dataset': DATASET, 'observed_head': REVISION,
            'selection': 'first row of each new project in ascending viewer offsets',
            'revision_binding': 'viewer endpoint not revision-addressed',
            'pages': pages, 'rows': list(chosen.values())}


if __name__ == '__main__':
    result = sample()
    path = ROOT / 'data/trajectory_multi_project_preview.json'
    path.write_text(json.dumps(result), encoding='utf-8')
    print(json.dumps({'projects': len(result['rows']), 'pages': len(result['pages']),
                      'instances': [item['row']['instance_id'] for item in result['rows']],
                      'output': str(path)}))
