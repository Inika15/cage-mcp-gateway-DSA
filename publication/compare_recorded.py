"""Summarize recorded external verdicts, retaining WARN as review."""
import json
from collections import Counter
from pathlib import Path
import sys

rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()]
for source in sorted({row['source'] for row in rows}):
    for system in ('care', 'agenttrust'):
        counts = Counter((row['label'], row[system]) for row in rows if row['source'] == source)
        print(json.dumps({'source': source, 'system': system,
                          'counts': {str(key): value for key, value in sorted(counts.items())}}))
