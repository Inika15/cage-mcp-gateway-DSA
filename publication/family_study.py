"""Paired denial rates on the reconstructed development cohort only."""
import hashlib
import json
import random
from collections import defaultdict
from statistics import mean
from check_coverage import check
from grouped_analysis import percentile
from run_stage_probe import ROOT, probe
from eval_datasets import rules_digest

base = ROOT / 'publication'
out = base / 'results'


def contrast(rows, comparator):
    groups = defaultdict(list)
    for row in rows:
        groups[row['family']].append(int(row['default']) - int(row[comparator]))
    values = [mean(g) for g in groups.values()]
    rng = random.Random(1729)
    draws = [sum(rng.choices(values, k=len(values))) / len(values) for _ in range(2000)]
    return dict(net=sum(map(sum, groups.values())), family_delta_pp=100*mean(values),
                bootstrap95_pp=[100*percentile(draws, p) for p in (.025, .975)],
                higher=sum(v > 0 for v in values), lower=sum(v < 0 for v in values))


def main():
    data = (base / 'data/clean_dev.jsonl').read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != '99f2fc8bc321bc88b28ba69ced70f3590cf6663fb0576c872d412be2af893794':
        raise ValueError('Unexpected dataset')
    inputs = list(map(json.loads, data.splitlines()))
    ext = list(map(json.loads, (out / 'external_clean_dev.jsonl').read_bytes().splitlines()))
    check(inputs, ext)
    lookup = {r['case_id']: r for r in ext}
    binary = ROOT / 'the_cage'
    rules = ROOT / 'rules'
    local = probe(inputs, binary, rules)
    check(inputs, local)
    results = defaultdict(list)
    for r in local:
        e = lookup[r['case_id']]
        decisions = {k: v['deny'] for k, v in r['decisions'].items()}
        for name, block in [('care', 'DENY'), ('agenttrust', 'BLOCK')]:
            verdict = e[name]
            if verdict not in ('ALLOW', 'WARN', 'REVIEW', block):
                raise ValueError(verdict)
            decisions[name] = verdict == block
            decisions[name + '_any'] = verdict != 'ALLOW'
        results[r['source']].append(dict(family=r['family'], **decisions))
    report = dict(dataset_sha256=digest, binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  rules=rules_digest(rules), sources={})
    for source, rows in results.items():
        report['sources'][source] = dict(n=len(rows), families=len(set(r['family'] for r in rows)),
            counts={k: sum(r[k] for r in rows) for k in decisions},
            default_minus={k: contrast(rows, k) for k in decisions if k != 'default'})
    (out / 'cage_clean_dev.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in local))
    (out / 'family_study.json').write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
