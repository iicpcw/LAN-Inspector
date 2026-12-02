import sys
sys.path.insert(0,'outputs/LAN-Inspector')
from inventory import Inventory
m=Inventory()
a=m.add('192.0.2.1');a['watch_failure']=True
b=m.add('192.0.2.2');b['watch_failure']=True
r={a['id']:'未确认',b['id']:'仅缓存记录'}
assert len(m.check_watches(r))==2
assert not m.check_watches(r)
assert not m.check_watches({a['id']:'在线'})
assert len(m.check_watches(r))==1
print('watch transitions passed')
from tempfile import TemporaryDirectory
from pathlib import Path
with TemporaryDirectory(dir='work') as d:
 m.save(Path(d)/'a.json')
 restored=Inventory.load(Path(d)/'a.json').find(a['ip'])
 assert [e['event'] for e in restored['watch_history']]==['未响应','恢复响应','未响应']
 assert len(b['watch_history'])==1
