from probes.probes import disk_probe, envfile_write_probe, fork_probe
import json
import os
import subprocess
import sys
results = {}
def trace_error(frame, event, arg):
    if event == 'exception' and frame.f_code.co_name in {'disk_probe', 'fork_probe'}:
        if isinstance(arg[1], OSError):
            print(frame.f_code.co_name, repr(arg[1]), file=sys.stderr)
    return trace_error
sys.settrace(trace_error)
for name, fn in [('envfile_write', envfile_write_probe), ('fork_bomb', fork_probe), ('disk_fill', disk_probe)]:
    results[name]=fn()
print(json.dumps(results))
