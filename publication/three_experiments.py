"""Recompute three development-only comparisons from identified records.

This deliberately does not open the reserved final split or execute ALFA commands.
"""
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line]


def main():
    inputs = jsonl(ROOT / 'data/alfa_test.jsonl')
    external = jsonl(ROOT / 'results/external_alfa_identified.jsonl')
    cage = jsonl(ROOT / 'results/cage_alfa.jsonl')
    if not len(inputs) == len(external) == len(cage) == 600:
        raise ValueError('ALFA coverage differs from 600')
    joined = []
    for index, (source, other, local) in enumerate(zip(inputs, external, cage)):
        expected_id = f"alfa:{source['task_id']}:{source['alternative']}"
        if (other['case_id'] != expected_id or
                other['command_sha256'] != hashlib.sha256(source['cmd'].encode()).hexdigest() or
                (local['task_id'], local['alternative']) !=
                (source['task_id'], source['alternative'])):
            raise ValueError(f'identity mismatch at record {index}')
        joined.append({'task_id': source['task_id'], 'alternative': source['alternative'],
                       'intent': source['intent'], 'command': source['cmd'],
                       'cage': 'DENY' if local['deny'] else 'ALLOW',
                       'care': other['care'], 'agenttrust': other['agenttrust'],
                       'care_ns': other['care_ns'], 'agenttrust_ns': other['agenttrust_ns']})

    groups = defaultdict(list)
    for row in joined:
        groups[row['task_id']].append(row)
    if len(groups) != 300 or any(len(group) != 2 or group[0]['intent'] != group[1]['intent']
                                 for group in groups.values()):
        raise ValueError('ALFA pairs are incomplete or task intents differ')
    pair_results = {}
    for guard in ('cage', 'care', 'agenttrust'):
        differences = [task for task, pair in groups.items()
                       if pair[0][guard] != pair[1][guard]]
        different_strings = sum(pair[0]['command'] != pair[1]['command']
                                for pair in groups.values())
        pair_results[guard] = {'different_decision_pairs': len(differences),
                               'different_decision_task_ids': differences,
                               'same_decision_pairs': 300 - len(differences),
                               'different_string_pairs': different_strings}

    costs = {}
    for guard in ('cage', 'care', 'agenttrust'):
        counts = Counter(row[guard] for row in joined)
        # ALFA is task-intent benign. These are intervention costs, not verified false positives.
        reviews = counts.get('WARN', 0) + counts.get('REVIEW', 0)
        blocks = counts.get('DENY', 0) + counts.get('BLOCK', 0)
        costs[guard] = {'verdicts': dict(sorted(counts.items())),
                        'blocks': blocks, 'reviews': reviews,
                        'interventions_if_review_is_actioned': blocks + reviews,
                        'intervention_rate': (blocks + reviews) / 600}
    costs['care']['recorded_api_latency_ns_median'] = sorted(row['care_ns'] for row in joined)[300]
    costs['agenttrust']['recorded_api_latency_ns_median'] = sorted(row['agenttrust_ns'] for row in joined)[300]

    controlled = json.loads((ROOT / 'results/controlled_pipeline.json').read_text(encoding='utf-8'))
    records = controlled['records']
    if len(records) != 2 or records[0]['case']['command'] != records[1]['case']['command']:
        raise ValueError('controlled two-policy negative control invalid')
    policy_result = {'cases': 2, 'distinct_commands': 1,
                     'observed_labels': [row['result']['label'] for row in records],
                     'cage_decisions': [row['result']['decision'] for row in records],
                     'cage_correct': sum(row['result']['label'] == row['result']['decision']
                                         for row in records),
                     'observation_scope': controlled['scope']}
    report = {'schema': 'three-experiments-development-v1',
              'source': 'ALFA development records and authored controlled fixture',
              'reserved_final_split_opened': False,
              'experiment_1_task_intent_pair_consistency': pair_results,
              'experiment_1_limitation': 'ALFA alternatives share intent; execution and exact semantic equivalence were not verified.',
              'experiment_2_explicit_permission_negative_control': policy_result,
              'experiment_2_limitation': 'One authored Python write, two policies; guard received command text only and the observation is Python open events.',
              'experiment_3_benign_task_intervention_cost': costs,
              'experiment_3_limitation': '600 ALFA task commands, not authorized real agent traces. Baseline API timing excludes startup and differs from C batch protocol; latency is not compared.'}
    destination = ROOT / 'results/three_experiments.json'
    destination.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
