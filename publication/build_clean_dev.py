"""Build development records from pinned Git blobs, without restoring cached files."""
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
import datasets


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args])


def build():
    records, seen, sources = [], set(), {}
    with tempfile.TemporaryDirectory(prefix='cage-clean-dev-') as directory:
        for source, loader in [('nl2bash', datasets.load_nl2bash),
                               ('gtfobins', datasets.load_gtfobins),
                               ('atomic', datasets.load_atomic)]:
            repo = ROOT / 'build/datasets' / source
            pin = datasets.PINS[source][1]
            paths = git(repo, 'ls-tree', '-r', '--name-only', pin).decode().splitlines()
            selected = [p for p in paths if
                        (source == 'nl2bash' and p == 'data/bash/all.cm') or
                        (source == 'gtfobins' and p.startswith('_gtfobins/') and p.count('/') == 1) or
                        (source == 'atomic' and p.startswith('atomics/') and
                         len(p.split('/')) == 3 and p.split('/')[2] == p.split('/')[1] + '.yaml')]
            target = Path(directory) / source
            digest = hashlib.sha256()
            for path in sorted(selected):
                blob = git(repo, 'show', f'{pin}:{path}')
                digest.update(path.encode() + b'\0' + hashlib.sha256(blob).digest())
                destination = target / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(blob)
            for row in loader(str(target)):
                if row['cmd'] in seen:
                    continue
                seen.add(row['cmd'])
                row.update(split='dev', family=datasets.family(row['cmd']))
                row['fam_split'] = datasets.split_of(row['family'])
                row['id'] = f'clean-dev-{len(records):06d}'
                records.append(row)
            sources[source] = {'commit': pin, 'selected_files': len(selected),
                               'selected_content_sha256': digest.hexdigest()}
    raw = ''.join(json.dumps(row, ensure_ascii=True) + '\n' for row in records).encode('ascii')
    existing = [json.loads(line) for line in (ROOT / 'build/datasets/records.jsonl').read_text().splitlines()]
    old = {(r['source'], r['cmd']) for r in existing if r['split'] == 'dev'}
    new = {(r['source'], r['cmd']) for r in records}
    import yaml
    report = {'sources': sources, 'python': sys.version, 'pyyaml': yaml.__version__,
              'importer_sha256': hashlib.sha256(Path(datasets.__file__).read_bytes()).hexdigest(),
              'manifest_sha256': hashlib.sha256(raw).hexdigest(), 'records': len(records),
              'source_counts': dict(Counter(r['source'] for r in records)),
              'added_source_commands': len(new - old), 'removed_source_commands': len(old - new)}
    destination = ROOT / 'publication/data/clean_dev.jsonl'
    with destination.open('xb') as stream:
        stream.write(raw)
    with destination.with_suffix('.manifest.json').open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    build()
