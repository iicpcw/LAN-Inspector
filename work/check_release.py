import sys,threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,'outputs/LAN-Inspector')
from scan_batches import adapter_target,scan_batches
from inventory import Inventory
from lan_inspector import targets
from network_tools import adapter_rank
from ip_conflict import normalize_mac
for prefix in (16,20,22,23,24):
 target='10.0.0.0/'+str(prefix)
 a=targets(target)
 assert a==Inventory().add_networks(target) and len(a)==2**(32-prefix)-2
assert adapter_target({'network':'10.0.0.0/8','ip':'10.7.2.3'})=='10.7.0.0/16'
assert adapter_rank(dict(name='Ethernet',hardware=True))<adapter_rank(dict(name='VPN',hardware=False,gateways=['10.0.0.1']))
assert normalize_mac('0011.2233.4455')=='00:11:22:33:44:55'
stop=threading.Event()
with ThreadPoolExecutor(2) as pool:
 def probe(ip):
  stop.set()
  return ip
 assert len(list(scan_batches(pool,probe,range(65536),stop)))<=64
print('scope, adapter ranking, MAC and cancellation checks passed')
