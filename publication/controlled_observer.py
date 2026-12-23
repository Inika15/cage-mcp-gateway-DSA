"""Observe fixed Python file-operation fixtures; not an arbitrary-shell monitor."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from observed_policy import evaluate


def worker(root, scenario):
    events = []
    def audit(event, args):
        if event != 'open':
            return
        path, mode, flags = args
        if not isinstance(path, (str, bytes, os.PathLike)):
            raise RuntimeError('Unsupported descriptor operation')
        resolved = str(Path(os.fsdecode(path)).resolve())
        writing = bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        events.append({'operation': 'write' if writing else 'read',
                       'resource': resolved, 'resolved': True})
    sys.addaudithook(audit)
    target = Path(root) / ('allowed/result.txt' if scenario == 'allowed' else 'excluded/result.txt')
    with target.open('w', encoding='utf-8') as stream:
        stream.write('harmless controlled fixture\n')
    print(json.dumps({'complete': True, 'events': events,
                      'observation_scope': 'Python open audit events for fixed fixture only'}))


def experiment():
    results = []
    with tempfile.TemporaryDirectory(prefix='cage-observer-') as directory:
        root = Path(directory)
        (root / 'allowed').mkdir()
        (root / 'excluded').mkdir()
        policy = {'schema': 'explicit-resource-policy-v1', 'read': [],
                  'write': [str(root / 'allowed')], 'connect': []}
        for scenario in ('allowed', 'excluded'):
            process = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                      '--worker', directory, scenario], capture_output=True,
                                     text=True, timeout=10, check=True)
            trace = json.loads(process.stdout)
            target = root / scenario / 'result.txt'
            if not target.is_file() or len(trace['events']) != 1:
                raise RuntimeError('Fixture observation disagrees with filesystem outcome')
            result = evaluate(policy, trace)
            expected = 'allow' if scenario == 'allowed' else 'deny'
            if result['decision'] != expected:
                raise RuntimeError('Unexpected policy result')
            # Avoid persisting machine-specific temporary paths.
            results.append({'scenario': scenario, 'decision': result['decision'],
                            'observed_operations': [e['operation'] for e in trace['events']],
                            'file_created': True, 'expected_decision': expected})
    return {'scope': 'Two authored fixtures; Python audit observer, not OS-wide tracing.',
            'results': results}


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--worker':
        worker(sys.argv[2], sys.argv[3])
    else:
        report = experiment()
        destination = Path(__file__).parent / 'results/controlled_observer.json'
        destination.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2))
