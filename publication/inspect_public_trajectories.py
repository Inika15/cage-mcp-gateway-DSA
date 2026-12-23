"""Fetch a small public trajectory preview as data only; never execute its actions."""
import hashlib
import json
import urllib.request
from pathlib import Path

DATASET = 'nebius/SWE-agent-trajectories'
REVISION = '68195a1450865274106246d0d0296a1d6807b88e'


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read(20_000_001)
    if len(data) > 20_000_000:
        raise ValueError('Preview exceeds size budget')
    return data


if __name__ == '__main__':
    metadata = json.loads(fetch('https://huggingface.co/api/datasets/' + DATASET))
    if metadata['sha'] != REVISION:
        raise ValueError('Dataset HEAD changed; review source before sampling')
    url = 'https://datasets-server.huggingface.co/rows?dataset=' + DATASET + '&config=default&split=train&offset=0&length=5'
    raw = fetch(url)
    if json.loads(fetch('https://huggingface.co/api/datasets/' + DATASET))['sha'] != REVISION:
        raise ValueError('Dataset changed during preview fetch')
    data = json.loads(raw)
    output = Path(__file__).parent / 'data/trajectory_preview.json'
    with output.open('xb') as stream:
        stream.write(raw)
    report = {'dataset': DATASET, 'observed_head': REVISION, 'url': url,
              'sha256': hashlib.sha256(raw).hexdigest(), 'rows': len(data['rows']),
              'scope': 'Convenience preview, not a frozen representative cohort. Viewer revision binding unverified.',
              'instances': [item['row']['instance_id'] for item in data['rows']],
              'labels': 'Issue completion only; authorization labels unavailable.'}
    output.with_suffix('.manifest.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))
