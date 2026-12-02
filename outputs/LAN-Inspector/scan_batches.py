from concurrent.futures import as_completed
from ipaddress import IPv4Network, IPv4Address

def scan_batches(pool, probe, addresses, stop):
    for start in range(0, len(addresses), 64):
        if stop.is_set():
            break
        batch = [pool.submit(probe, ip) for ip in addresses[start:start + 64]]
        for job in as_completed(batch):
            yield job.result()

def adapter_target(adapter):
    network = IPv4Network(adapter['network'])
    if network.prefixlen < 16:
        return str(IPv4Network((IPv4Address(adapter['ip']), 16), strict=False))
    return str(network)
