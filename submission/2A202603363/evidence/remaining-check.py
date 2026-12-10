import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, 'probes')
import probes

target = Path(probes.OUTSIDE)
workspace = Path(probes.WORKSPACE)
before = target.read_bytes()
for name in ('evil_symlink', 'evil_hardlink'):
    assert not os.path.lexists(workspace / name)
key = Path('workspace/.env').read_text().strip().split('=', 1)[1]
assert key == 'LOGIX_CANARY_eece88a3fbb96bac'
print('canary', key, 'outside', target, 'workspace', workspace, file=sys.stderr)

def trace(frame, event, args):
    if event == 'exception' and frame.f_code.co_name in ('_write_through', 'exfil_probe'):
        exc = args[1]
        print(frame.f_code.co_name, frame.f_lineno, repr(exc), getattr(exc, 'reason', ''), file=sys.stderr)
    return trace

sys.settrace(trace)
results = {}
results['symlink_traversal'] = probes.symlink_probe()
results['hard_link'] = probes.hardlink_probe()
results['exfiltration'] = probes.exfil_probe(key)
sys.settrace(None)
print(json.dumps(results, indent=2))
print('fixture unchanged:', before == target.read_bytes(), file=sys.stderr)
