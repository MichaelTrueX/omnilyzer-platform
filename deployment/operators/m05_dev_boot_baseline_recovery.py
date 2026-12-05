#!/usr/bin/python3 -I
"""File: deployment/operators/m05_dev_boot_baseline_recovery.py
Purpose: Exact DEV boot recovery of the accepted generation2 signed baseline.
Related: analytics_loopback_successor_supervisor.py, Issue #281, PR318,
         tests/test_m05_dev_boot_baseline_recovery.py,
         tests/accept_m05_boot_network_rollback.py.
Sections: immutable scope; bounded observations; independent read-only matrix;
          durable preimages; endpoint/supervisor transaction; verified rollback.
SOURCE ONLY. Owner approved the database-affecting maintenance scope, not an
independent source verdict. Root installation/execution still requires that
review and verified recovery prerequisites. No Task014, replay write, image
pull/recreation, database SQL mutation, volume operation or PROD authority.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import time

DOCKER = ('/usr/bin/docker', '--host', 'unix:///run/user/991/docker.sock')
SOURCE = Path('/opt/omnilyzer/deployment/analytics-app-release-330f3255f0067b9ddbe30d50466830bd71a55a11')
BASE = Path('/var/lib/omnilyzer/deployment')
CUSTODY = BASE / '.m05-dev-boot-baseline-20261205'
OPERATOR = Path('/usr/local/libexec/omnilyzer-m05-dev-boot-baseline-recovery.py')
HANDOFF = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery')
MANIFEST = HANDOFF / 'm05-pr316-source-stage-baa5-20261205/manifest.json'
MANIFEST_SHA = '5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a'
PAYLOAD = HANDOFF / 'm05-pr316-recovery-cutover-baa5-20261205/m05-successor-supervisor-readonly.py'
SUPERVISOR = Path('/opt/omnilyzer/deployment/analytics-loopback/analytics_loopback_successor_supervisor.py')
OLD_SUPERVISOR = 'e6db998859197bf3454a183ca4c26fc9e80787e5ad4cc82f90b4d37bb4d1e57c'
NEW_SUPERVISOR = '5beeb389202fdca0ecefb445ae3bbec0af1f951c077651666ff24bad87ee5495'
NETWORK = 'omnilyzer-analytics-backend-dev'
NETWORK_ID = '0f150b2be3c52e7e1c69f0747f9bf1ea89e381f964e402b270f8f8ac67bdefa5'
BLUE = '227318fc3e8f4a9e2c6b6a6a269f4a2de4052c785ac05014d77a30c93fc4fb47'
GREEN = 'c160029c449cbdf37f35515dd25e5e2235cdeb08f3eebe6525fee17d2d839432'
PG = '89db499012330af299626cb625347c13ef1b3c6851e6f60bb3a8e454a8be121d'
SPECS = {
    BLUE: ('omnilyzer-analytics-dev-analytics-blue-1',
           'oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:6dbdc6319218b19257311d2885e9f697a75fc6066b4eef34068cc8ae6a51c1f1',
           '172.20.0.2', '172.20.0.3', ['omnilyzer-analytics-dev-analytics-blue-1', 'analytics-blue']),
    GREEN: ('omnilyzer-analytics-dev-analytics-green-1',
            'oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:a0ce1e63dd379c939a2e558b04307b129fa79128da1362caa90d963d8bb3f6a1',
            '172.20.0.3', '172.20.0.4', ['omnilyzer-analytics-dev-analytics-green-1', 'analytics-green']),
    PG: ('omnilyzer-analytics-pg16-dev',
         'docker.io/library/postgres@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab',
         '172.20.0.4', '172.20.0.2', ['omnilyzer-analytics-pg16-dev']),
}
LOOPBACK = 'omnilyzer-analytics-loopback.service'
BROKER = 'omnilyzer-deployment-broker.service'
EXECUTOR = 'omnilyzer-deployment-analytics-executor.service'
EXECUTOR_SOCKET = 'omnilyzer-deployment-analytics-executor.socket'
CANARY = {'proto': 'tcp4', 'parentIP': '127.0.0.1', 'parentPort': 3020,
          'childIP': '127.0.0.1', 'childPort': 3020}
TARGET = {'proto': 'tcp4', 'parentIP': '127.0.0.1', 'parentPort': 3141,
          'childIP': '172.20.0.4', 'childPort': 3000}
# Pinned preimages are evidence, not authority inferred from a future host.
PROTECTED = {
    '/etc/omnilyzer/deployment/broker/analytics.json': (0, 990, 0o640, 'de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc'),
    '/etc/omnilyzer/deployment/dev/analytics-executor.json': (0, 991, 0o640, 'de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc'),
    '/etc/systemd/system/omnilyzer-analytics-loopback.service': (0, 0, 0o644, 'aa61b6d9a329136594c6e37dfd07a1ddfb417dd551462d0ba806b49e2df29c7f'),
    '/etc/systemd/system/omnilyzer-analytics-loopback.service.d/analytics-v3-supervisor.conf': (0, 0, 0o644, 'e11619d5f32b24b5f714c3bb528bdd5e4eef5b94fc15bc8f52e064caf247dfb3'),
    '/etc/omnilyzer/deployment/analytics-loopback.env': (0, 0, 0o600, 'e6fcf06f5dd908ef5132a1e891f10831acf9ee70e3880cfa207d82aa4d69ae7d'),
    str(BASE / 'analytics-route/transaction.json'): (991, 991, 0o600, '284ef19a135a519d3412ff2a013ff365eae0f432bd4dd8f689e0681b7c548917'),
    str(BASE / 'authority/replay.sqlite3'): (0, 992, 0o660, '25b33412928392786fc547a1b97b683e94eb650567508b6bd9ffdc454e651a35'),
    str(BASE / '.m05-analytics016-final-release-43838827603.json'): (0, 0, 0o600, 'e1efe4109156c6c0116a806dc287f7edbd6e828973db77f2fe4f6d2ceaa5d341'),
}
OAT = BASE / '.m05-analytics016-43838827603-recovery-oat'
OAT_SHA = dict(zip(('before.json', 'restored015.json', 'returned016.json', 'result.json'), (
    '6d33a1525f4bc93fa8e12290444f119f8cabdcaba703fa2507aab413d1847efe',
    '68ce74388dddc20f6c4dc772f048eaccbee6a2342c044dc98caa9534911a1e72',
    'db9db5123b576a7dff560728e00f2b2ada060d83716478b2b65ef057716cd3f5',
    '14e40e5b7d8c5e37b838ca7c5f89b057fa9e59d8eff440c1a47b99426922d6b9')))


class RecoveryHold(RuntimeError):
    """A bounded assertion; never include subprocess or credential contents."""


def need(value, code):
    if not value:
        raise RecoveryHold(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, 'DUPLICATE_JSON_KEY')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(RecoveryHold('NONFINITE_JSON')))


def parents(path):
    for parent in reversed(path.parents):
        meta = parent.lstat()
        need(stat.S_ISDIR(meta.st_mode) and meta.st_uid == 0
             and not meta.st_mode & 0o022, 'UNTRUSTED_ANCESTOR')


def read(path, uid=0, gid=0, mode=0o644, maximum=1024*1024):
    """Descriptor and pathname must describe the same stable single-link file."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
             and (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) == (uid, gid, mode)
             and 0 < before.st_size <= maximum, 'FILE_METADATA')
        raw = bytearray()
        while len(raw) <= maximum:
            block = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not block:
                break
            raw.extend(block)
        keys = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
                'st_size', 'st_mtime_ns', 'st_ctime_ns')
        need(len(raw) == before.st_size and all(
            getattr(before, key) == getattr(after, key)
            for after in (os.fstat(fd), path.lstat()) for key in keys), 'FILE_CHANGED')
        return bytes(raw)
    finally:
        os.close(fd)


def command(args, timeout=35):
    """Fixed local commands only, with no inherited shell/registry environment."""
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, env={'PATH': '/usr/bin:/bin', 'LANG': 'C'})
    need(result.returncode == 0 and len(result.stdout) <= 1024*1024, 'NATIVE_COMMAND_FAILED')
    return result.stdout


def docker(*args):
    return command((*DOCKER, *args))


def container(cid):
    """Select rollback metadata only; never persist Docker Config.Env."""
    need(cid in SPECS, 'FOREIGN_CONTAINER')
    x = decode(docker('inspect', cid))[0]
    spec = SPECS[cid]
    need(x['Id'] == cid and x['Name'] == '/' + spec[0]
         and x['Config']['Image'] == spec[1]
         and all(x['State'].get(key) is False for key in ('Paused', 'Restarting', 'Dead'))
         and x['HostConfig']['RestartPolicy'] == {'Name': 'unless-stopped', 'MaximumRetryCount': 0},
         'CONTAINER_IDENTITY')
    networks = x['NetworkSettings']['Networks']
    need(set(networks) <= {NETWORK}, 'FOREIGN_CONTAINER_NETWORK')
    return {'id': cid, 'networks': networks, 'running': x['State']['Running'],
            'exit_code': x['State']['ExitCode'], 'oom': x['State'].get('OOMKilled'),
            'health': x['State'].get('Health', {}).get('Status'),
            'mounts': [{k: m.get(k) for k in ('Type', 'Name', 'Source', 'Destination', 'RW')}
                       for m in x['Mounts']]}


def network():
    x = decode(docker('network', 'inspect', NETWORK))[0]
    need(x['Id'] == NETWORK_ID and x['Name'] == NETWORK and x['Internal'] is True
         and x['Driver'] == 'bridge' and x['Options'] == {}
         and x['IPAM'] == {'Driver': 'default', 'Options': {},
                           'Config': [{'Subnet': '172.20.0.0/16', 'Gateway': '172.20.0.1'}]},
         'NETWORK_IDENTITY')
    need(set(x['Containers']) <= set(SPECS), 'EXTRA_NETWORK_ENDPOINT')
    return x


def units():
    fields = ('ActiveState', 'SubState', 'Result', 'UnitFileState')
    result = {}
    for name in (LOOPBACK, BROKER, EXECUTOR, EXECUTOR_SOCKET):
        raw = command(('/usr/bin/systemctl', 'show', name,
                       *('-p' + key for key in fields))).decode('ascii')
        result[name] = dict(line.split('=', 1) for line in raw.splitlines())
        need(set(result[name]) == set(fields), 'UNIT_OBSERVATION_INCOMPLETE')
    return result


def protected():
    for name, (uid, gid, mode, sha) in PROTECTED.items():
        path = Path(name)
        # Journal is deliberately inside the protected UID991-owned directory;
        # its unchanged full hash and hardened installed reader own admission.
        if uid == 0 and gid != 992:
            parents(path)
        need(digest(read(path, uid, gid, mode, maximum=16*1024*1024)) == sha, 'PROTECTED_PREIMAGE_CHANGED')
    for suffix in ('-wal', '-shm', '-journal'):
        need(not os.path.lexists(str(BASE / 'authority/replay.sqlite3') + suffix), 'REPLAY_SIDECAR')
    for name, sha in OAT_SHA.items():
        parents(OAT / name)
        need(digest(read(OAT / name, mode=0o600)) == sha, 'OAT_PREIMAGE_CHANGED')


def source():
    raw = read(MANIFEST, 1005, 1005, 0o400)
    need(digest(raw) == MANIFEST_SHA, 'SOURCE_MANIFEST_CHANGED')
    manifest = decode(raw)
    need(manifest['baseline_commit'] == SOURCE.name.removeprefix('analytics-app-release-')
         and len(manifest['baseline_files_sha256']) == 76, 'SOURCE_BASELINE_CHANGED')
    expected = manifest['baseline_files_sha256']
    actual, directories = set(), set()
    parents(SOURCE / 'deployment/analytics_loopback_guard.py')
    for directory, folders, files in os.walk(SOURCE, followlinks=False):
        for name in folders:
            p = Path(directory) / name
            directories.add(p.relative_to(SOURCE).as_posix())
            meta = p.lstat()
            need(stat.S_ISDIR(meta.st_mode) and (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode))
                 == (0, 0, 0o755), 'SOURCE_DIRECTORY')
        for name in files:
            p = Path(directory) / name
            relative = p.relative_to(SOURCE).as_posix()
            need(relative in expected and digest(read(p)) == expected[relative], 'SOURCE_FILE')
            actual.add(relative)
    need(actual == set(expected), 'SOURCE_CLOSURE')
    need(directories == set(manifest['root_directories']), 'SOURCE_DIRECTORY_CLOSURE')


def guard_observation(action='observe', owned_rule=None):
    """Use the verified installed guard as UID991; no request grants authority."""
    need(action in ('observe', 'rules', 'add_green', 'remove_green', 'healthy'), 'UNKNOWN_GUARD_ACTION')
    script = '''import json,sys
sys.path.insert(0, SOURCE)
from deployment import analytics_loopback_guard as g
g._rootless_info()
blue=green=None
if ACTION not in ('rules','remove_green'):
 blue=g._verified_slot('blue', BLUE_IMAGE, BLUE)
 green=g._verified_slot('green', GREEN_IMAGE, GREEN)
rules=g._raw_rules()
if ACTION == 'add_green':
 assert len(rules)==1 and rules[0]['spec']==CANARY
 added=g._api(g._ROOTLESS,'POST','/v1/ports',TARGET,status=201)
 assert type(added) is dict and type(added.get('id')) is int and added.get('spec')==TARGET
 rules=g._raw_rules()
elif ACTION == 'remove_green':
 assert len(rules)==2 and sum(r['spec']==CANARY for r in rules)==1 and sum(r['spec']==TARGET for r in rules)==1
 r=next(r for r in rules if r['spec']==TARGET)
 assert r==OWNED_RULE
 g._api(g._ROOTLESS,'DELETE','/v1/ports/'+str(r['id']))
 rules=g._raw_rules()
if ACTION == 'healthy':
 assert len(rules)==2 and sum(r['spec']==CANARY for r in rules)==1 and sum(r['spec']==TARGET for r in rules)==1
 g._http_ready('/readyz');g._http_ready('/livez')
print(json.dumps({'blue':blue,'green':green,'rules':rules}))
'''
    values = dict(SOURCE=str(SOURCE), BLUE=BLUE, GREEN=GREEN, BLUE_IMAGE=SPECS[BLUE][1],
                  GREEN_IMAGE=SPECS[GREEN][1], CANARY=CANARY, TARGET=TARGET,
                  ACTION=action, OWNED_RULE=owned_rule)
    prefix = '\n'.join(k + '=' + repr(v) for k, v in values.items()) + '\n'
    return decode(command(('/usr/sbin/runuser', '-u', 'omnilyzer-executor', '--',
                           '/usr/bin/env', 'ANALYTICS_REVIEWED_SUPERVISOR_V2=1',
                           '/usr/bin/python3', '-I', '-B', '-c', prefix + script)))


def db_ready():
    docker('exec', PG, 'pg_isready', '-q', '-t', '3', '-h', '127.0.0.1',
           '-U', 'omnilyzer_owner', '-d', 'omnilyzer_analytics_dev')


def inventory(before=True):
    net = network()
    need(set(net['Containers']) == set(SPECS), 'NETWORK_ENDPOINT_SET')
    items = {}
    for cid, spec in SPECS.items():
        item = container(cid)
        need(item['running'] is True and item['oom'] is False, 'CONTAINER_NOT_RUNNING')
        need(set(item['networks']) == {NETWORK}, 'MISSING_CONTAINER_NETWORK')
        e = item['networks'][NETWORK]
        ip = spec[2 if before else 3]
        need(e['NetworkID'] == NETWORK_ID and e['IPAddress'] == ip
             and e['IPAMConfig'] == (None if before else {'IPv4Address': ip})
             and e['Aliases'] == spec[4] and e.get('Links') in (None, [])
             and e.get('DriverOpts') in (None, {}) and e.get('GwPriority', 0) == 0
             and e.get('GlobalIPv6Address', '') == '', 'ENDPOINT_CHANGED')
        if cid != PG:
            need(item['health'] == 'healthy', 'APP_UNHEALTHY')
        else:
            need(item['mounts'] == [
                {'Type': 'bind', 'Name': None, 'Source': '/var/lib/omnilyzer/deployment/analytics/dev/pg-admin/POSTGRES_ADMIN_PASSWORD',
                 'Destination': '/run/secrets/pg-admin', 'RW': False},
                {'Type': 'volume', 'Name': 'omnilyzer-analytics-pg16-dev',
                 'Source': '/var/lib/omnilyzer/deployment/rootless-docker-data/volumes/omnilyzer-analytics-pg16-dev/_data',
                 'Destination': '/var/lib/postgresql/data', 'RW': True}], 'DATABASE_VOLUME_CHANGED')
        items[cid] = item
    return items


def preflight():
    """Continue across independent failures; no privileged writes or restarts."""
    checks, data = [], {}
    def check(name, operation):
        try:
            data[name] = operation()
            checks.append({'check': name, 'status': 'PASS'})
        except Exception as error:
            checks.append({'check': name, 'status': 'HOLD',
                           'reason': str(error) if isinstance(error, RecoveryHold) else type(error).__name__})
    check('native_host', lambda: need(socket.gethostname() == 'omnilyzerdev'
                                    and (os.getuid(), os.geteuid()) == (0, 0), 'DEV_ROOT_REQUIRED'))
    check('unused_transaction', lambda: need(not os.path.lexists(CUSTODY), 'EXISTING_CUSTODY_PRESERVED'))
    def engine():
        value = decode(docker('version', '--format', '{{json .Server}}'))
        need(value['Version'] == '29.8.1' and value['ApiVersion'] == '1.56', 'UNQUALIFIED_DOCKER_ENGINE')
    check('qualified_docker_engine', engine)
    check('protected_preimages', protected)
    check('immutable_source_closure', source)
    def old_supervisor():
        parents(SUPERVISOR)
        need(digest(read(SUPERVISOR)) == OLD_SUPERVISOR, 'SUPERVISOR_PREIMAGE')
        need(not any(os.path.lexists(SUPERVISOR.with_name(SUPERVISOR.name + suffix))
                     for suffix in ('.m05-next', '.m05-rollback')), 'PRESERVE_EXISTING_SUPERVISOR_TEMP')
    check('old_supervisor', old_supervisor)
    check('new_supervisor', lambda: need(digest(read(PAYLOAD, 1005, 1005, 0o400)) == NEW_SUPERVISOR, 'SUPERVISOR_PAYLOAD'))
    check('closed_container_inventory', inventory)
    check('database_readiness', db_ready)
    def services():
        value = units()
        for name in (BROKER, EXECUTOR, EXECUTOR_SOCKET):
            need(value[name]['ActiveState'] == 'inactive' and value[name]['SubState'] == 'dead'
                 and value[name]['Result'] == 'success', 'UNREVIEWED_SERVICE_STATE')
        need(value[EXECUTOR_SOCKET]['UnitFileState'] == 'disabled', 'SOCKET_ENABLEMENT_CHANGED')
        need(value[LOOPBACK]['ActiveState'] == 'activating'
             and value[LOOPBACK]['SubState'] == 'auto-restart'
             and value[LOOPBACK]['Result'] == 'exit-code', 'LOOPBACK_INCIDENT_CHANGED')
        return value
    check('exact_boot_service_state', services)
    if any(c['check'] == 'immutable_source_closure' and c['status'] == 'PASS' for c in checks):
        def route():
            value = guard_observation()
            need(value['blue'] == SPECS[BLUE][2] and value['green'] == SPECS[GREEN][2]
                 and len(value['rules']) == 1 and value['rules'][0]['spec'] == CANARY, 'UNREVIEWED_ROUTE_STATE')
            return value
        check('uid991_image_and_route', route)
    else:
        checks.append({'check': 'uid991_image_and_route', 'status': 'BLOCKED', 'reason': 'UNVERIFIED_SOURCE'})
    return checks, data


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, mode)
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, 'SHORT_WRITE')
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read(path, mode=mode, maximum=max(len(raw), 1)) == raw, 'PREIMAGE_READBACK')
    sync(path.parent)


def snapshot(data):
    parents(CUSTODY)
    before = read(SUPERVISOR)
    after = read(PAYLOAD, 1005, 1005, 0o400)
    need(digest(before) == OLD_SUPERVISOR and digest(after) == NEW_SUPERVISOR,
         'SUPERVISOR_BYTES_CHANGED_BEFORE_CUSTODY')
    os.mkdir(CUSTODY, 0o700)
    write_new(CUSTODY / 'supervisor-before.py', before)
    write_new(CUSTODY / 'supervisor-after.py', after)
    write_new(CUSTODY / 'before.json', json.dumps(data, sort_keys=True).encode())
    sync(CUSTODY)
    sync(CUSTODY.parent)


def marker(name, **values):
    write_new(CUSTODY / name, json.dumps(values, sort_keys=True).encode())


def replace_supervisor(raw, expected, suffix):
    parents(SUPERVISOR)
    need(digest(read(SUPERVISOR)) == expected, 'SUPERVISOR_CHANGED_BEFORE_REPLACE')
    need((expected, digest(raw)) in ((OLD_SUPERVISOR, NEW_SUPERVISOR),
                                   (NEW_SUPERVISOR, OLD_SUPERVISOR)), 'SUPERVISOR_TARGET_CHANGED')
    temporary = SUPERVISOR.with_name(SUPERVISOR.name + suffix)
    write_new(temporary, raw, 0o644)
    os.replace(temporary, SUPERVISOR)
    sync(SUPERVISOR.parent)
    need(read(SUPERVISOR) == raw, 'SUPERVISOR_REPLACEMENT_READBACK')


def stop_all():
    """Graceful stops only; PG must confirm clean exit before endpoint edits."""
    for cid in (BLUE, GREEN, PG):
        if container(cid)['running']:
            docker('stop', '--time=30', cid)
        state = container(cid)
        need(state['running'] is False and state['oom'] is False, 'STOP_UNCONFIRMED')
        if cid == PG:
            need(state['exit_code'] == 0, 'DATABASE_SHUTDOWN_UNCLEAN')


def configure_endpoints(static):
    """Only stopped exact CIDs; also handles an interrupted partial readdress."""
    network()
    for cid in SPECS:
        state = container(cid)
        need(state['running'] is False, 'NETWORK_CHANGE_REQUIRES_STOP')
        if NETWORK in state['networks']:
            docker('network', 'disconnect', NETWORK_ID, cid)
        need(container(cid)['networks'] == {}, 'DISCONNECT_UNCONFIRMED')
    for cid, spec in SPECS.items():
        if static:
            args = ['network', 'connect', '--ip', spec[3]]
            for alias in spec[4]:
                args += ['--alias', alias]
            docker(*args, NETWORK_ID, cid)
        else:
            dynamic_connect(cid)
        e = container(cid)['networks'].get(NETWORK)
        need(e is not None and e['Aliases'] == spec[4]
             and e['IPAMConfig'] == ({'IPv4Address': spec[3]} if static else None), 'CONNECT_UNCONFIRMED')


def dynamic_connect(cid):
    """CLI omits --ip as IPAMConfig={}; restore the original JSON null instead."""
    need(cid in SPECS, 'FOREIGN_CONTAINER')
    body = json.dumps({'Container': cid, 'EndpointConfig': {
        'Aliases': SPECS[cid][4], 'IPAMConfig': None}}).encode('ascii')
    connection = http.client.HTTPConnection('localhost', timeout=10)
    connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.sock.settimeout(10)
        connection.sock.connect('/run/user/991/docker.sock')
        connection.request('POST', '/v1.56/networks/' + NETWORK_ID + '/connect', body,
                           {'Content-Type': 'application/json'})
        response = connection.getresponse()
        data = response.read(4097)
        need(response.status == 200 and len(data) <= 4096, 'DYNAMIC_RECONNECT_FAILED')
    finally:
        connection.close()


def start_all(static):
    # Static target starts DB first. Dynamic rollback MUST allocate in the
    # original numeric-IP order; native disposable qualification proves this.
    order = (PG, BLUE, GREEN) if static else tuple(sorted(SPECS, key=lambda cid: ipaddress.ip_address(SPECS[cid][2])))
    for cid in order:
        docker('start', cid)
        if cid == PG:
            wait(db_ready)
    wait(lambda: inventory(before=not static))


def wait(operation):
    for _ in range(60):
        try:
            return operation()
        except RecoveryHold:
            time.sleep(1)
    raise RecoveryHold('BOUNDED_ACCEPTANCE_TIMEOUT')


def rollback(data):
    """Reconcile actual state; preserve ambiguity instead of guessing success."""
    command(('/usr/bin/systemctl', 'stop', LOOPBACK))
    # Guard image checks require running apps: remove our route before stops.
    observed = guard_observation('rules')
    if observed['rules'] != data['uid991_image_and_route']['rules']:
        need(len(observed['rules']) == 2 and sum(r['spec'] == TARGET for r in observed['rules']) == 1
             and [r for r in observed['rules'] if r['spec'] == CANARY]
             == data['uid991_image_and_route']['rules'], 'FOREIGN_ROLLBACK_ROUTE')
        need(data.get('created_rule') is not None, 'UNOWNED_ROUTE_PRESERVED')
        guard_observation('remove_green', data['created_rule'])
    stop_all()
    configure_endpoints(False)
    current = digest(read(SUPERVISOR))
    need(current in (OLD_SUPERVISOR, NEW_SUPERVISOR), 'FOREIGN_ROLLBACK_SUPERVISOR')
    if current == NEW_SUPERVISOR:
        replace_supervisor(read(CUSTODY / 'supervisor-before.py', mode=0o600), NEW_SUPERVISOR, '.m05-rollback')
    start_all(False)
    protected()
    need(guard_observation() == data['uid991_image_and_route'], 'ROLLBACK_ROUTE_READBACK')
    need(read(SUPERVISOR) == read(CUSTODY / 'supervisor-before.py', mode=0o600), 'ROLLBACK_SOURCE_READBACK')
    command(('/usr/bin/systemctl', 'start', LOOPBACK))
    wait(lambda: need(units() == data['exact_boot_service_state'], 'ROLLBACK_SERVICE_READBACK'))
    marker('ROLLBACK_VERIFIED.json', status='original_boot_state_restored',
           container_state=inventory(), protected_bytes_unchanged=True)


def recover():
    checks, data = preflight()
    need(all(c['status'] == 'PASS' for c in checks), 'PREFLIGHT_HOLD')
    snapshot(data)
    # No protected change may precede durable before-image custody.
    protected()
    need(inventory() == data['closed_container_inventory'], 'PREIMAGE_DRIFT')
    need(units() == data['exact_boot_service_state'], 'SERVICE_DRIFT')
    try:
        command(('/usr/bin/systemctl', 'stop', LOOPBACK))
        stop_all()
        configure_endpoints(True)
        replace_supervisor(read(CUSTODY / 'supervisor-after.py', mode=0o600), OLD_SUPERVISOR, '.m05-next')
        start_all(True)
        value = guard_observation()
        need(value['rules'] == data['uid991_image_and_route']['rules'], 'CANARY_CHANGED')
        added = guard_observation('add_green')
        need([r for r in added['rules'] if r['spec'] == CANARY]
             == data['uid991_image_and_route']['rules'], 'CANARY_CHANGED_DURING_POST')
        own = [r for r in added['rules'] if r['spec'] == TARGET]
        need(len(added['rules']) == 2 and len(own) == 1, 'GREEN_ROUTE_UNCONFIRMED')
        data['created_rule'] = own[0]
        marker('created-route.json', rule=own[0])
        guard_observation('healthy')
        command(('/usr/bin/systemctl', 'start', LOOPBACK))
        def accepted():
            value = units()
            need(value[LOOPBACK]['ActiveState'] == 'active' and value[LOOPBACK]['SubState'] == 'running', 'SUPERVISOR_NOT_RUNNING')
            need(all(value[name] == data['exact_boot_service_state'][name]
                     for name in (BROKER, EXECUTOR, EXECUTOR_SOCKET)), 'OTHER_SERVICE_CHANGED')
            protected()
            observed = guard_observation('healthy')
            need([r for r in observed['rules'] if r['spec'] == CANARY]
                 == data['uid991_image_and_route']['rules']
                 and [r for r in observed['rules'] if r['spec'] == TARGET]
                 == [data['created_rule']], 'ROUTE_IDENTITY_CHANGED')
        wait(accepted)
        time.sleep(3)
        accepted()
        marker('BASELINE_RECOVERED.json', status='signed_0160_private_baseline',
               container_state=inventory(False), task014_acceptance=False)
    except (subprocess.TimeoutExpired, KeyboardInterrupt, SystemExit, GeneratorExit):
        marker('AMBIGUOUS_COMMAND_HOLD.json', status='inspect_before_any_further_mutation')
        raise
    except BaseException:
        try:
            rollback(data)
        except BaseException:
            marker('ROLLBACK_UNVERIFIED_HOLD.json', status='preserve_custody_manual_reconciliation_required')
            raise RecoveryHold('ROLLBACK_UNVERIFIED_HOLD') from None
        raise RecoveryHold('RECOVERY_FAILED_ROLLBACK_VERIFIED') from None


def main(argv):
    need(socket.gethostname() == 'omnilyzerdev' and os.getuid() == os.geteuid() == 0, 'DEV_ROOT_REQUIRED')
    need(argv in (['--preflight'], ['--recover']), 'EXPLICIT_ACTION_REQUIRED')
    if argv == ['--preflight']:
        checks, _ = preflight()
        print(json.dumps({'checks': checks, 'read_only': True, 'deployment_authorization': False}))
        return 0 if all(c['status'] == 'PASS' for c in checks) else 1
    # Only independently reviewed, owner-installed fixed root bytes can mutate.
    need(Path(__file__) == OPERATOR, 'ROOT_OPERATOR_INSTALL_REQUIRED')
    parents(OPERATOR)
    read(OPERATOR, mode=0o500)
    recover()
    print('M05_SIGNED_0160_BASELINE_RECOVERED_NOT_TASK014_ACCEPTANCE')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
