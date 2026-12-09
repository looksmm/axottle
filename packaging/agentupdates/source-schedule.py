"""Poll the enrolled node's signed-release policy using the standard node identity."""
from pathlib import Path
import re
import runpy

worker = runpy.run_path('/usr/local/lib/axottle-agent-schedule/update.py')
base = Path('/opt/axottle-looksmm/native')
pair = worker['identity']()
state = 'failed'
try:
    policy = worker['document'](*pair, state='checking')
    tag = policy.get('source_tag')
    wanted = policy.get('source_version')
    if not tag:
        state = 'disabled'
    elif not re.fullmatch(r'flow-[1-9][0-9]{0,5}', tag) or not re.fullmatch(r'looksmm-[0-9a-f]{12}', wanted or ''):
        raise ValueError('invalid native update target')
    elif (base/'current/VERSION').read_text().strip() == wanted:
        state = 'current'
    else:
        attempt = policy.get('source_attempt', 'auto')
        if not re.fullmatch(r'auto|[0-9a-f]{1,16}', attempt):
            raise ValueError('invalid native update order')
        order = tag+'-'+attempt
        failed = base/'failed-order'
        if failed.is_file() and failed.read_text().strip() == order:
            state = 'restored'
        else:
            worker['system']('start', '--no-block', 'axottle-looksmm-update@'+order+'.service')
            state = 'checking'
    worker['setup_reality']()
finally:
    worker['document'](*pair, state=state)
