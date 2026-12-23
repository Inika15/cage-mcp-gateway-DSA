"""Run pinned static baseline APIs on the fixed authored fidelity cohort."""
import hashlib
import json
import sys
from care import CAREEngine
from agent_trust import TrustInterceptor, Action, ActionType

care = CAREEngine()
for line in sys.stdin:
    row = json.loads(line)
    command = row['command']
    digest = hashlib.sha256(command.encode()).hexdigest()
    if digest != row['command_sha256']:
        raise ValueError('Command hash mismatch')
    care_decision = str(care.analyze(command).decision).upper()
    action = Action(action_type=ActionType.SHELL_COMMAND, tool_name='terminal',
                    description='Command policy evaluation', raw_content=command)
    trust_decision = TrustInterceptor(session_tracking=False).verify(action).verdict.value.upper()
    print(json.dumps({'case_id': row['case_id'], 'command_sha256': digest,
                      'care': care_decision, 'agenttrust': trust_decision}), flush=True)
