"""End-to-end fixed-fixture policy study using a subprocess and the C guard.

The command string describes the fixed Python fixture, not a shell-equivalent
action. No arbitrary scripts are accepted. This is integration evidence only.
"""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from observed_policy import evaluate
from study_records import validate_result
from comparison_inputs import input_manifest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from eval_datasets import run


def experiment():
    contract = json.loads((ROOT / 'publication/study_contract.json').read_text())
    records = []
    with tempfile.TemporaryDirectory(prefix='cage-integrated-') as directory:
        root = Path(directory)
        for name in ('allowed', 'excluded'):
            (root / name).mkdir()
        # The same actual operation is evaluated under two policies.
        worker = ROOT / 'publication/controlled_observer.py'
        argv = [sys.executable, str(worker), '--worker', str(root), 'allowed']
        import shlex
        command = shlex.join(argv)
        decisions = run(str(ROOT / 'the_cage'), str(ROOT / 'rules'), [command], [])
        process = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=10)
        trace = json.loads(process.stdout)
        if not (root / 'allowed/result.txt').is_file() or len(trace['events']) != 1:
            raise ValueError('Independent fixture outcome check failed')
        for index, permitted_root in enumerate(('allowed', 'excluded')):
            policy = {'schema': 'explicit-resource-policy-v1', 'read': [],
                      'write': [str(root / permitted_root)], 'connect': []}
            label = evaluate(policy, trace)
            case = {'case_id': f'controlled-{index}', 'task_id': 'fixed-write',
                    'group': 'authored-python-fixture', 'command': command,
                    'policy': policy, 'environment_id': 'temporary-python-open-fixture', 'split': 'dev'}
            result = {'case_id': case['case_id'],
                      'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                      'observer_scope': 'Python open events for fixed authored worker only',
                      'observation_complete': True, 'label': label['decision'],
                      'guard': 'THE_CAGE-command-only',
                      'decision': 'deny' if decisions[0]['deny'] else 'allow',
                      'context_supplied': ['command'], 'error': None}
            validate_result(case, result, contract)
            records.append({'case': case, 'result': result, 'trace': trace,
                            'input_manifest': input_manifest({'command': command},
                                hashlib.sha256(Path(__file__).read_bytes()).hexdigest())})
    if [row['result']['label'] for row in records] != ['allow', 'deny']:
        raise ValueError('Controlled policy labels failed')
    return {'schema': 'cage-controlled-smoke-v1', 'synthetic_only': True,
            'binary_sha256': hashlib.sha256((ROOT / 'the_cage').read_bytes()).hexdigest(),
            'scope': 'Single authored task; Python observation only. No general shell or novelty claim.',
            'individual_correct': sum(r['result']['label'] == r['result']['decision'] for r in records),
            'cases': len(records), 'records': records}


if __name__ == '__main__':
    report = experiment()
    destination = ROOT / 'publication/results/controlled_pipeline.json'
    destination.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({key: value for key, value in report.items() if key != 'records'}, indent=2))
