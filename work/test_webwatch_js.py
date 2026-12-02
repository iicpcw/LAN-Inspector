from pathlib import Path
import sys
sys.path.insert(0,'outputs/LAN-Inspector')
from browser_topology import PAGE
js=PAGE.split('<script>')[1].split('window.updateTopology=')[0]
js+='''const nodes={alarms:{},notice:{},historyLog:{}};
const document={getElementById:id=>nodes[id]};
const row={IP:'192.0.2.4','名称':'网关','告警':'未响应'};
data=[['192.0.2.0/24',[row]]];
updateAlarms();
if(nodes.alarms.hidden||!nodes.notice.textContent.includes(row.IP))throw Error('missing alert');
updateAlarms();
if(nodes.notice.textContent)throw Error('duplicate');
row['告警']='已关注';updateAlarms();if(!nodes.alarms.hidden)throw Error('stale');
row['告警']='未响应';updateAlarms();if(!nodes.notice.textContent)throw Error('missing recurrence');
console.log('browser alert transitions passed');'''
Path('work/web_watch_check.js').write_text(js,encoding='utf-8')
