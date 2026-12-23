"""Read-only reconstruction of missing development-source records from pinned Git blobs."""
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from datasets import PINS, load_atomic, load_gtfobins

MISSING = {
    'gtfobins': ['_gtfobins/node'],
    'atomic': ['atomics/T1059.002/T1059.002.yaml', 'atomics/T1553.005/T1553.005.yaml'],
}


def reconstruct(cache, manifest):
    current = [json.loads(line) for line in manifest.read_text(encoding='utf-8').splitlines() if line.strip()]
    seen = {row['cmd'] for row in current}
    report = {'current_manifest_sha256': hashlib.sha256(manifest.read_bytes()).hexdigest(), 'sources': {}}
    with tempfile.TemporaryDirectory(prefix='cage-dev-reconstruct-') as directory:
        temporary = Path(directory)
        for source, paths in MISSING.items():
            repo = cache / source
            head = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
            if head != PINS[source][1]:
                raise ValueError(f'{source}: unexpected Git HEAD')
            output = []
            for relative in paths:
                if (repo / relative).exists():
                    raise ValueError(f'{source}: expected missing path is present: {relative}')
                blob = subprocess.check_output(['git', '-C', str(repo), 'show', f'HEAD:{relative}'])
                destination = temporary / source / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(blob)
                loader = load_gtfobins if source == 'gtfobins' else load_atomic
                extracted = list(loader(str(temporary / source)))
                new = []
                for row in extracted:
                    if row['cmd'] not in seen:
                        new.append(row)
                        seen.add(row['cmd'])
                output.append({'path': relative, 'blob_sha256': hashlib.sha256(blob).hexdigest(),
                               'extracted': len(extracted), 'absent_from_current_manifest': len(new),
                               'absent_refs': [row['ref'] for row in new]})
                destination.unlink()
            report['sources'][source] = output
    report['total_absent_commands'] = sum(item['absent_from_current_manifest']
                                          for files in report['sources'].values() for item in files)
    return report


if __name__ == '__main__':
    result = reconstruct(ROOT / 'build/datasets', ROOT / 'build/datasets/records.jsonl')
    print(json.dumps(result, indent=2))
