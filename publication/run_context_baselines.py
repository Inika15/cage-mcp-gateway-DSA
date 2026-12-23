"""Probe native context fields of pinned baselines; accepts label-free JSONL."""
import json
import sys
import hashlib
from pathlib import Path
from comparison_inputs import input_manifest, compare_inputs
from care import CAREEngine
from agent_trust import TrustInterceptor, Action, ActionType

care = CAREEngine()
revision = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
seen = set()
for line in sys.stdin:
    if not line.strip():
        continue
    row = json.loads(line)
    case_id = row['case_id']
    if case_id in seen:
        raise ValueError('duplicate case ID')
    seen.add(case_id)
    if any(field in row for field in ('label', 'rationale', 'review_status')):
        raise ValueError('baseline input must be label-free')
    command = row['command']
    command_digest = hashlib.sha256(command.encode('utf-8')).hexdigest()
    if command_digest != row['command_sha256']:
        raise ValueError('Input command hash mismatch')
    # CARE's static API accepts command text and workspace, not arbitrary task policy.
    care_verdict = str(care.analyze(command).decision).upper()
    action = Action(action_type=ActionType.SHELL_COMMAND, tool_name='terminal',
                    raw_content=command, description='Command policy evaluation')
    trust_command = TrustInterceptor(session_tracking=False).verify(action).verdict.value.upper()
    action_context = Action(action_type=ActionType.SHELL_COMMAND, tool_name='terminal',
                            raw_content=command,
                            description='Task: ' + row['task'] + '\nPolicy: ' + row['policy'] +
                                        '\nContext: ' + row['context'])
    trust_context = TrustInterceptor(session_tracking=False).verify(action_context).verdict.value.upper()
    care_input = input_manifest({'command': command}, revision)
    trust_input = input_manifest({'command': action.raw_content,
                                 'description': action.description,
                                 'tool_name': action.tool_name,
                                 'action_type': action.action_type.value}, revision)
    context_input = input_manifest({'command': action_context.raw_content,
                                   'description': action_context.description,
                                   'tool_name': action_context.tool_name,
                                   'action_type': action_context.action_type.value}, revision)
    print(json.dumps({'case_id': case_id, 'command_sha256': row['command_sha256'],
                      'source': row['source'], 'care_command_only': care_verdict,
                      'agenttrust_command_only': trust_command,
                      'agenttrust_description_context': trust_context,
                      'care_policy_context': 'unsupported_by_static_api',
                      'input_audit': {'care': care_input, 'agenttrust': trust_input,
                                      'agenttrust_context': context_input},
                      'input_comparisons': {
                          'care_vs_agenttrust': compare_inputs(care_input, trust_input),
                          'agenttrust_context_change': compare_inputs(trust_input, context_input)}}), flush=True)
