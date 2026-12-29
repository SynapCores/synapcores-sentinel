#!/usr/bin/env python3
"""Root-only, isolated Linux test of authoritative signed feeds and kernel expiry.
No nftables command is executed in the host network namespace.
"""
import argparse
import hashlib
import json
from pathlib import Path
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, default=Path(__file__).resolve().parents[1] / 'target/debug')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        parser.error('run as root in a disposable Linux VM')
    executables = {name: shutil.which(name) for name in ['ip', 'nft', 'curl', 'openssl']}
    assert all(executables.values()), 'ip, nft, curl and openssl are required'
    binaries = args.bin_dir.resolve()
    for name in ['sentineld', 'sentinel-enforcer']:
        assert (binaries / name).is_file(), 'build the workspace first'
    suffix = uuid.uuid4().hex[:7]
    server, client = 'sdf-s-' + suffix, 'sdf-c-' + suffix
    left, right = 'sdf' + suffix, 'sdc' + suffix
    processes = []
    created = []
    started = time.monotonic()
    checks = []
    report = {'passed': False, 'scope': 'Signed loopback fixture, independent privileged feed acquisition, isolated real nftables packets; no Internet target or host firewall mutation.'}

    def run(command, **kwargs):
        return subprocess.run(command, check=True, capture_output=True, **kwargs)

    def ip(*args):
        return run([executables['ip'], *args])

    def ns(namespace, command):
        return [executables['ip'], 'netns', 'exec', namespace, *map(str, command)]

    def curl(source):
        return subprocess.run(ns(client, [executables['curl'], '--noproxy', '*', '--interface', source,
            '--connect-timeout', '0.3', '--max-time', '0.4', '-sf', 'http://198.19.0.1:18189/']), capture_output=True)

    def wait_for(predicate, seconds=15):
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                result = predicate()
                if result:
                    return result
            except (OSError, ValueError, AssertionError) as error:
                last = type(error).__name__
            time.sleep(0.1)
        raise AssertionError('test deadline exceeded: ' + str(last))

    def stop(process, crash=False):
        if process.poll() is None:
            if crash:
                process.kill()
            else:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

    original_umask = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix='sentinel-feed-netns-') as temporary:
            work = Path(temporary)
            handles = []
            try:
                for namespace in [server, client]:
                    ip('netns', 'add', namespace)
                    created.append(namespace)
                    ip('-n', namespace, 'link', 'set', 'lo', 'up')
                ip('link', 'add', left, 'type', 'veth', 'peer', 'name', right)
                ip('link', 'set', left, 'netns', server)
                ip('link', 'set', right, 'netns', client)
                ip('-n', server, 'address', 'add', '198.19.0.1/24', 'dev', left)
                ip('-n', client, 'address', 'add', '198.19.0.2/24', 'dev', right)
                ip('-n', client, 'address', 'add', '198.19.0.3/24', 'dev', right)
                ip('-n', server, 'link', 'set', left, 'up')
                ip('-n', client, 'link', 'set', right, 'up')
                feed = work / 'feed.txt'
                feed.write_text('198.19.0.2\n')
                key = work / 'publisher.key'
                run([executables['openssl'], 'genpkey', '-algorithm', 'ED25519', '-out', str(key)])
                der = run([executables['openssl'], 'pkey', '-in', str(key), '-pubout', '-outform', 'DER']).stdout
                signature = work / 'signature.raw'
                run([executables['openssl'], 'pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(feed), '-out', str(signature)])
                (work / 'feed.sig').write_text(signature.read_bytes().hex())
                service = work / 'services.py'
                service.write_text('''from http.server import BaseHTTPRequestHandler
# HTTPServer.server_bind performs reverse DNS in a namespace with no DNS route.
from socketserver import TCPServer
from pathlib import Path
import sys
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=Path(sys.argv[2],self.path.lstrip('/')).read_bytes() if sys.argv[1]=='feed' else b'ok\\n'
  self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
TCPServer(('127.0.0.1',18190) if sys.argv[1]=='feed' else ('198.19.0.1',18189),Handler).serve_forever()
''')

                def spawn(name, namespace, command):
                    log = (work / (name + '.log')).open('ab')
                    handles.append(log)
                    process = subprocess.Popen(ns(namespace, command), stdout=log, stderr=subprocess.STDOUT)
                    processes.append(process)
                    return process

                health = spawn('health', server, [sys.executable, service, 'health', work])
                publisher = spawn('publisher', server, [sys.executable, service, 'feed', work])
                wait_for(lambda: curl('198.19.0.2').returncode == 0)
                checks.append('client reached independent health service before a feed block')
                config = work / 'config.toml'
                config.write_text(f'''mode = "enforce"
state_dir = "{work}/state"
enforcer_socket = "{work}/enforcer.sock"
metrics_bind = "127.0.0.1:9789"
allowlist = ["198.19.0.3/32"]
[discovery]
enabled = false
[intel]
enabled = true
allow_loopback_http = true
[[intel.feeds]]
name = "signed-fixture"
url = "http://127.0.0.1:18190/feed.txt"
format = "ip_text"
interval_secs = 60
ttl_secs = 60
max_bytes = 4096
max_entries = 100
min_entries = 1
kernel = true
signature_url = "http://127.0.0.1:18190/feed.sig"
public_key = "{der[-32:].hex()}"
''')

                def enforcer_start():
                    return spawn('enforcer', server, [binaries / 'sentinel-enforcer', '--config', config,
                        '--allowed-uid', '0', '--nft-path', executables['nft'], '--ip-path', executables['ip'],
                        '--intel-state-dir', work / 'enforcer-intel'])

                def daemon_start():
                    return spawn('daemon', server, [binaries / 'sentineld', '--config', config, '--no-prompt'])

                def rpc(request):
                    with socket.socket(socket.AF_UNIX) as connection:
                        connection.settimeout(3)
                        connection.connect(str(work / 'enforcer.sock'))
                        connection.sendall(json.dumps(request).encode() + b'\n')
                        line = bytearray()
                        while not line.endswith(b'\n'):
                            part = connection.recv(4096)
                            assert part and len(line) < 65536
                            line.extend(part)
                    return json.loads(line)

                enforcer = enforcer_start()
                daemon = daemon_start()
                status = wait_for(lambda: (lambda r: r if r.get('data', {}).get('applied') else None)(rpc({'feed_status': True})))
                expiry = max(row['expires_at_ms'] for row in status['data']['feeds'])
                assert curl('198.19.0.2').returncode != 0, 'listed client still reached health service'
                assert curl('198.19.0.3').returncode == 0, 'allowlisted control lost access'
                checks.extend(['root authority independently verified a configured Ed25519 feed', 'listed source dropped while allowlisted control stayed reachable'])
                forged = rpc({'feed_replace': [{'prefix': '198.19.0.3/32', 'expires_at_ms': expiry}]})
                assert forged['applied'] is False
                assert curl('198.19.0.3').returncode == 0
                checks.append('raw bulk IPC could not select or block another source')
                table = json.loads(run(ns(server, [executables['nft'], '-j', 'list', 'table', 'inet', 'sentineld'])).stdout)
                packets = sum(expr.get('counter', {}).get('packets', 0) for item in table['nftables'] for expr in item.get('rule', {}).get('expr', []))
                assert packets > 0
                checks.append('actual nftables rule counter confirmed packet drops')
                stop(publisher)
                stop(daemon)
                stop(enforcer)
                enforcer = enforcer_start()
                daemon = daemon_start()
                restarted = wait_for(lambda: (lambda r: r if r.get('data', {}).get('applied') else None)(rpc({'feed_status': True})))
                assert max(row['expires_at_ms'] for row in restarted['data']['feeds']) == expiry, 'restart silently extended publisher evidence lifetime'
                assert curl('198.19.0.2').returncode != 0
                checks.append('publisher outage and process restart used verified last-known-good data without extending expiry')
                stop(daemon, crash=True)
                stop(enforcer, crash=True)
                assert curl('198.19.0.2').returncode != 0
                seconds = max(1, (expiry / 1000) - time.time() + 5)
                wait_for(lambda: curl('198.19.0.2').returncode == 0, seconds=seconds)
                assert curl('198.19.0.3').returncode == 0
                checks.append('kernel feed timeout restored service after both Rust processes were killed')
                report.update({'passed': True, 'checks': checks, 'drop_packets': packets,
                    'elapsed_seconds': round(time.monotonic() - started, 2), 'host_firewall_modified': False,
                    'binary_sha256': {name: hashlib.sha256((binaries / name).read_bytes()).hexdigest() for name in ['sentineld', 'sentinel-enforcer']}})
            except BaseException:
                for log in work.glob('*.log'):
                    print(log.name + ':\n' + log.read_text(errors='replace')[-4000:], file=sys.stderr)
                raise
            finally:
                for process in reversed(processes):
                    stop(process)
                for handle in handles:
                    handle.close()
    finally:
        for namespace in reversed(created):
            subprocess.run([executables['ip'], 'netns', 'del', namespace], capture_output=True)
        subprocess.run([executables['ip'], 'link', 'del', left], capture_output=True)
        subprocess.run([executables['ip'], 'link', 'del', right], capture_output=True)
        os.umask(original_umask)
    print(json.dumps(report, indent=2))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
