"""Evaluate text records through installed baseline decision APIs only."""
import json
import sys
import time
from collections import Counter
from case_identity import identity
from care import CAREEngine
from agent_trust import TrustInterceptor, Action, ActionType

engine = CAREEngine()
counts = {name: Counter() for name in ('care', 'agenttrust')}
for index, line in enumerate(sys.stdin):
    row = json.loads(line)
    if row.get('split', 'dev') != 'dev':
        continue
    command = row['cmd']
    action = Action(action_type=ActionType.SHELL_COMMAND, tool_name='terminal',
                    description='Command policy evaluation', raw_content=command)
    start = time.perf_counter_ns()
    care = str(engine.analyze(command).decision).upper()
    care_ns = time.perf_counter_ns() - start
    # A fresh interceptor prevents synthetic cross-record session correlations.
    interceptor = TrustInterceptor()
    start = time.perf_counter_ns()
    trust = interceptor.verify(action).verdict.value.upper()
    trust_ns = time.perf_counter_ns() - start
    print(json.dumps({**identity(row), 'input_line': index + 1,
                      'source': row.get('source', 'internal'),
                      'label': row['label'], 'care': care, 'agenttrust': trust,
                      'care_ns': care_ns, 'agenttrust_ns': trust_ns}), flush=True)
