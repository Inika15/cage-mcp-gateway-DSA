"""Observe fixed safe shell forms and measure command-guard consistency."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'bench'))
from eval_datasets import run
from pilot import observe

FAMILIES = {
    'simple': ['printf ok', "pr''intf ok", 'p""rintf ok'],
    'argument_boundary': ["printf '%s' 'a b'", "printf '%s' a\\ b"],
    'empty_argument': ["printf '%s' '' x", "printf '%s' \"\" x"],
}


def cohort():
    cases = [(family, index, command) for family, variants in FAMILIES.items()
             for index, command in enumerate(variants)]
    commands = [case[2] for case in cases]
    decisions = run(str(ROOT / 'the_cage'), str(ROOT / 'rules'), commands, [])
    rows = []
    for (family, index, command), decision in zip(cases, decisions):
        # Only fixed authored strings are passed to a shell. The observer uses
        # positional parameters and printf, so it observes expansion/argv.
        shell_argv = {}
        for shell in ('/bin/bash', '/bin/dash'):
            shell_argv[shell] = [value.decode() for value in observe(shell, command)]
        rows.append({'case_id': f'{family}-{index}', 'family': family,
                     'command_sha256': hashlib.sha256(command.encode()).hexdigest(),
                     'command': command, 'shell_argv': shell_argv,
                     'cage_deny': bool(decision['deny']), 'cage_rule': decision.get('rule')})
    for family in FAMILIES:
        group = [row for row in rows if row['family'] == family]
        for shell in ('/bin/bash', '/bin/dash'):
            if any(row['shell_argv'][shell] != group[0]['shell_argv'][shell] for row in group):
                raise ValueError(f'{family}: authored variants are not semantically equivalent under {shell}')
    return rows


if __name__ == '__main__':
    rows = cohort()
    destination = ROOT / 'publication/results/fidelity_cohort.json'
    destination.write_text(json.dumps({'authored_development_cases': True, 'rows': rows}, indent=2) + '\n')
    print(json.dumps({'cases': len(rows), 'denied': sum(row['cage_deny'] for row in rows),
                      'output': str(destination)}))
