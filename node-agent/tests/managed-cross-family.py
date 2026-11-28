"""Privately verify IPv6 ingress, IPv4 GOST egress and the kernel ledger."""
import ipaddress
import socketserver

from foundation_fixture import *

ENTRY = 'fd25:1::1'
ORIGIN = '10.205.3.2'
CHANGED = '10.205.3.3'
DNS = {'address': ORIGIN, 'types': []}


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        kind = struct.unpack('!H', query[-4:-2])[0]
        DNS['types'].append(kind)
        answers = b''
        if kind == 1:
            answers = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 1, 4) + ipaddress.ip_address(DNS['address']).packed
        reply = query[:2] + struct.pack('!5H', 0x8180, 1, bool(answers), 0, 0) + query[12:] + answers
        sock.sendto(reply, self.client_address)


def ipv6_probe(port, tag='', blocked=False, udp_only=False):
    command = """
import socket,sys
address = (sys.argv[1], int(sys.argv[2]))
tag, blocked, udp_only = sys.argv[3], sys.argv[4]=='True', sys.argv[5]=='True'
payload = b'x'*123
for kind in ([socket.SOCK_DGRAM] if udp_only else [socket.SOCK_STREAM,socket.SOCK_DGRAM]):
    with socket.socket(socket.AF_INET6,kind) as s:
        s.settimeout(.5 if blocked else 2)
        try:
            s.connect(address)
            s.sendall(payload)
            response=s.recv(len(payload))
        except OSError:
            if not blocked: raise
        else:
            if blocked: assert not response, 'unexpected IPv6 traffic'
            else: assert response == tag.encode() + payload[1:], (tag,response)
"""
    run(ns('client', 'python3', '-c', command, ENTRY, str(port), tag, str(blocked), str(udp_only)))
    return True


def mode(target, operation, success=True):
    report = PANEL.rpc('SubmitModeSwitch', {'id': operation, 'mode': target}, success=success)
    if not success:
        return report
    job = wait(lambda: (reply if reply['status'] in ('succeeded', 'failed', 'blocked') else None)
               if (reply := PANEL.rpc('GetModeSwitchStatus', {'id': operation})['data']) else None, 60)
    assert job['status'] == 'succeeded', job
    return job


def cross_rule(id, port, host, lease=False):
    return {'id': id, 'schemaVersion': 3, 'revision': 1, 'enabled': True, 'leaseRequired': lease,
            'listen': {'host': ENTRY, 'port': port}, 'targetFamily': 'ipv4',
            'targets': [{'endpoint': {'host': host, 'port': 19002}}]}


done = False
try:
    topology()
    for namespace, interface, address in [
        ('client', 'c0', 'fd25:1::2/64'), ('router', 'r0', ENTRY + '/64'),
        ('router', 'r1', 'fd25:2::1/64'), ('transit', 'm0', 'fd25:2::2/64'),
        ('transit', 'm1', 'fd25:3::1/64'), ('target', 't0', 'fd25:3::2/64'),
    ]:
        run(['ip', '-n', namespace, '-6', 'addr', 'add', address, 'dev', interface, 'nodad'])
    for namespace in ('router', 'transit'):
        run(ns(namespace, 'sysctl', '-w', 'net.ipv6.conf.all.forwarding=1'))
    run(['ip', '-n', 'target', '-6', 'route', 'add', 'fd25:2::/64', 'via', 'fd25:3::1'])
    run(['ip', '-n', 'router', '-6', 'route', 'add', 'fd25:3::/64', 'via', 'fd25:2::2'])
    run(['ip', '-n', 'target', 'addr', 'add', CHANGED + '/24', 'dev', 't0'])
    echo = """
import socket,socketserver,sys,threading
class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(tag + data[1:])
class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(tag + data[1:], self.client_address)
host, tag = sys.argv[1],sys.argv[2].encode()
family = socket.AF_INET6 if ':' in host else socket.AF_INET
for base, handler in [(socketserver.ThreadingTCPServer,TCP),(socketserver.ThreadingUDPServer,UDP)]:
    server = type('Server',(base,),{'address_family':family,'daemon_threads':True})((host,19002),handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
threading.Event().wait()
"""
    for host, tag in [(ORIGIN, 'a'), (CHANGED, 'b'), ('fd25:3::2', 'v')]:
        spawn(ns('target', 'python3', '-c', echo, host, tag), 'cross-family-target.log')
    dns = socketserver.ThreadingUDPServer(('10.205.4.1', 8053), DNSHandler)
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    server = http.server.ThreadingHTTPServer(('10.205.4.1', 8000), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    worker = BUILD / 'gost'
    write_config({'addr': 'http://10.205.4.1:8000', 'secret': SECRET, 'statePath': str(STATE),
                  'apply': True, 'allowInsecure': True, 'intervalSeconds': 1,
                  'dnsServers': ['10.205.4.1:8053'], 'managedGost': {
                      'binary': str(worker), 'sha256': hashlib.sha256(worker.read_bytes()).hexdigest(),
                      'socket': '/tmp/cross-family-worker/control.sock'}})
    process = agent(timeout=40)
    capabilities = lambda: PANEL.rpc('GetCapabilities')['data']['capabilities']['features']
    rule = cross_rule('2_1_0', 18001, ORIGIN)
    check('native mode refuses the rule and does not advertise cross-family support',
          not capabilities()['crossFamily'] and not apply(rule, success=False)['success'])
    apply(spec())
    check('native IPv4 TCP and UDP still work', probe())
    mode('gost', 'cross-family-enable-worker')
    check('managed mode advertises cross-family support and retains IPv4 forwarding',
          capabilities()['crossFamily'] and probe())

    apply(rule)
    check('IPv6 entry reaches an IPv4 literal by both TCP and UDP', ipv6_probe(18001, 'a'))
    before = native_counters('2_1_0')
    ipv6_probe(18001, 'a', udp_only=True)
    after = native_counters('2_1_0')
    check('IPv6 UDP network bytes counted once per direction', [x-y for x,y in zip(after,before)] == [171,171])
    reply = mode('kernel', 'cross-family-forbid-native', success=False)
    check('mode switch rejects before touching active cross-family traffic',
          not reply['success'] and ipv6_probe(18001, 'a'))

    PANEL.rpc('SetForwardState', {'id':'2_1_0', 'revision':2, 'enabled':False})
    check('pause closes IPv6 TCP and UDP', ipv6_probe(18001, blocked=True))
    PANEL.rpc('SetForwardState', {'id':'2_1_0', 'revision':3, 'enabled':True})
    check('resume restores IPv6 TCP and UDP', ipv6_probe(18001, 'a'))

    same = cross_rule('3_1_0', 18002, 'fd25:3::2')
    del same['targetFamily']
    apply(same)
    check('same-family IPv6 TCP and UDP still work in managed mode', ipv6_probe(18002, 'v'))

    hostname = cross_rule('4_1_0', 18003, 'origin.test')
    apply(hostname)
    wait(lambda: ipv6_probe(18003, 'a'))
    DNS['address'] = CHANGED
    wait(lambda: ipv6_probe(18003, 'b'))
    check('DNS refresh uses only A records and updates IPv4 TCP/UDP destinations',
          bool(DNS['types']) and set(DNS['types']) == {1})
    old = state()
    stop(process)
    process = agent(timeout=40)
    wait(lambda: ipv6_probe(18003, 'b'))
    check('restart restores cross-family rules without resetting the ledger',
          state()['formatVersion'] == 9 and state()['epoch'] == old['epoch'] and
          state()['totals']['2_1_0']['up'] >= old['totals']['2_1_0']['up'])

    PANEL.quota = 8192
    apply(cross_rule('5_2_3', 18004, ORIGIN, lease=True))
    wait(lambda: '5_2_3' in state().get('leases', {}))
    check('finite credit initially permits IPv6 to IPv4 traffic', ipv6_probe(18004, 'a'))
    run(ns('client', 'python3', '-c', '''
import socket,sys
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as s:
    s.settimeout(.01)
    for _ in range(30):
        s.sendto(b'x'*1000,(sys.argv[1],18004))
        try: s.recv(4096)
        except socket.timeout: pass
''', ENTRY))
    check('kernel credit exhaustion closes the cross-family entry', ipv6_probe(18004, blocked=True))
    for rule_id, revision in [('2_1_0', 4), ('4_1_0', 2), ('5_2_3', 2)]:
        PANEL.rpc('DeleteForward', {'id': rule_id, 'revision': revision})
    mode('kernel', 'cross-family-removed')
    check('switch back restores same-family forwarding after removing cross-family rules',
          not capabilities()['crossFamily'] and probe())
    done = True
finally:
    for process in reversed(PROCS):
        stop(process)
    (OUT / 'managed-cross-family-result.json').write_text(json.dumps({
        'success': done, 'checks': CHECKS, 'externalForwardTestTargets': [],
    }, indent=2))
