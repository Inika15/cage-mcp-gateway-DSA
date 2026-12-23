"""Cluster bootstrap for complete-pair accuracy and paired system differences."""
import argparse
import json
import random
from collections import defaultdict
from pathlib import Path
from score_pairs import score


def percentile(values, fraction):
    values = sorted(values)
    index = (len(values) - 1) * fraction
    low = int(index)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (index - low)


def analyze(data, repetitions=2000, seed=1729):
    if repetitions < 100:
        raise ValueError('at least 100 bootstrap replicates required')
    scored = score(data['pairs'], data['systems'])
    groups = defaultdict(list)
    for pair_id, pair in data['pairs'].items():
        groups[pair['group']].append(pair_id)
    if len(groups) < 2:
        raise ValueError('at least two independently sourced groups required')
    names = sorted(scored)
    group_names = sorted(groups)
    rng = random.Random(seed)
    draws = {name: [] for name in names}
    comparisons = {(a, b): [] for i, a in enumerate(names) for b in names[i + 1:]}
    for _ in range(repetitions):
        selected = [rng.choice(group_names) for _ in group_names]
        pair_ids = [pair_id for group in selected for pair_id in groups[group]]
        denominator = len(pair_ids)
        values = {name: sum(scored[name]['outcomes'][pair_id]['pair_correct']
                            for pair_id in pair_ids) / denominator for name in names}
        for name, value in values.items():
            draws[name].append(value)
        for key in comparisons:
            comparisons[key].append(values[key[0]] - values[key[1]])
    estimate = lambda values: [percentile(values, .025), percentile(values, .975)]
    return {'seed': seed, 'replicates': repetitions, 'groups': len(groups),
            'pairs': len(data['pairs']),
            'systems': {name: {'pair_accuracy': scored[name]['pairs_correct'] / scored[name]['pairs_total'],
                               'cluster_bootstrap_95_interval': estimate(draws[name]),
                               'incomplete_pairs': scored[name]['pairs_incomplete'],
                               'unresolved_pairs': scored[name]['pairs_unresolved']}
                        for name in names},
            'paired_differences': {f'{a} minus {b}': {
                'point_estimate': scored[a]['pairs_correct'] / scored[a]['pairs_total'] -
                                  scored[b]['pairs_correct'] / scored[b]['pairs_total'],
                'cluster_bootstrap_95_interval': estimate(values)}
                for (a, b), values in comparisons.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--replicates', type=int, default=2000)
    parser.add_argument('--seed', type=int, default=1729)
    args = parser.parse_args()
    print(json.dumps(analyze(json.loads(args.input.read_text(encoding='utf-8')),
                             args.replicates, args.seed), indent=2))
