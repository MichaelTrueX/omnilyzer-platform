#!/usr/bin/env python3
"""File: deployment/tests/accept_m05_boot_network_rollback.py
Purpose: Qualify stopped-container endpoint changes and dynamic-IP rollback on
         DEV's existing rootless Docker, using disposable empty fixtures only.
Related: ../operators/m05_dev_boot_baseline_recovery.py, Issue #281.
Never connects fixtures to the Analytics network, mounts data/secrets, pulls
an image or binds a host port. Its only mount is empty disposable tmpfs,
overriding the image's declared VOLUME. This is Docker lifecycle evidence, not a live
Analytics/PostgreSQL recovery, independent review or deployment permission.
"""
from __future__ import annotations

import ipaddress
import http.client
import json
import os
import socket
import subprocess
import sys
import uuid

DOCKER = ('/usr/bin/docker', '--host', 'unix:///run/user/991/docker.sock')
IMAGE = ('docker.io/library/postgres@sha256:'
         '0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab')


def run(*args):
    """Bound all fixture output; Docker inspects contain no real credentials."""
    result = subprocess.run((*DOCKER, *args), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=20, check=False)
    if result.returncode or len(result.stdout) > 65536:
        raise RuntimeError('fixture command failed: ' + args[0])
    return result.stdout.decode().strip()


def main():
    if (sys.argv[1:] != ['--qualify-disposable']
            or socket.gethostname() != 'omnilyzerdev'
            or (os.getuid(), os.getgid()) != (991, 991)):
        raise PermissionError('explicit DEV UID991 fixture mode required')
    prefix = 'm05-boot-qual-' + uuid.uuid4().hex[:12]
    network = prefix + '-net'
    identifiers = []
    created = False
    try:
        # Existing locally cached immutable image only; no registry request.
        run('image', 'inspect', IMAGE)
        run('network', 'create', '--internal', '--label',
            'ai.omnilyzer.purpose=m05-disposable-qualification', network)
        created = True
        metadata = json.loads(run('network', 'inspect', network))[0]
        assert metadata['Internal'] is True and not metadata['Containers']
        subnet = ipaddress.ip_network(metadata['IPAM']['Config'][0]['Subnet'])
        for slot in ('blue', 'green', 'database'):
            cid = run('create', '--pull=never', '--name', prefix + '-' + slot,
                      '--label', 'ai.omnilyzer.purpose=m05-disposable-qualification',
                      '--network', network, '--network-alias', 'qual-' + slot,
                      '--read-only', '--cap-drop=ALL', '--security-opt',
                      'no-new-privileges:true', '--user', '10001:10001',
                      '--tmpfs', '/var/lib/postgresql/data:rw,noexec,nosuid,size=1m',
                      '--pids-limit=16', '--memory=32m', '--cpus=0.1',
                      '--entrypoint', '/bin/sh', IMAGE, '-c', 'exec sleep 300')
            assert len(cid) == 64 and cid.isalnum()
            identifiers.append(cid)
            run('start', cid)
        def snapshot():
            result = []
            for cid in identifiers:
                doc = json.loads(run('inspect', cid))[0]
                assert doc['Id'] == cid
                assert all(m['Type'] == 'tmpfs' for m in doc['Mounts'])
                assert doc['HostConfig']['PortBindings'] in ({}, None)
                assert set(doc['NetworkSettings']['Networks']) == {network}
                endpoint = doc['NetworkSettings']['Networks'][network]
                result.append({'ip': endpoint['IPAddress'],
                               'ipam': endpoint['IPAMConfig'],
                               'aliases': endpoint['Aliases']})
            return result
        before = snapshot()
        assert [x['ip'] for x in before] == [str(subnet.network_address + n) for n in (2, 3, 4)]
        assert all(x['ipam'] is None for x in before)
        def stop_all():
            for cid in identifiers:
                run('stop', '--time=1', cid)
        def disconnect_all():
            for cid in identifiers:
                doc = json.loads(run('inspect', cid))[0]
                if network in doc['NetworkSettings']['Networks']:
                    run('network', 'disconnect', network, cid)
        def connect(index, ip=None):
            if ip is None:
                # Docker CLI sends IPAMConfig={} even without --ip. Preserve
                # the original null using the existing local Engine API.
                connection = http.client.HTTPConnection('localhost', timeout=10)
                connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    connection.sock.settimeout(10)
                    connection.sock.connect('/run/user/991/docker.sock')
                    payload = json.dumps({'Container': identifiers[index], 'EndpointConfig': {
                        'Aliases': before[index]['aliases'], 'IPAMConfig': None}})
                    connection.request('POST', '/v1.56/networks/' + metadata['Id'] + '/connect',
                                       payload, {'Content-Type': 'application/json'})
                    response = connection.getresponse()
                    assert response.status == 200 and len(response.read(4097)) <= 4096
                finally:
                    connection.close()
                return
            args = ['network', 'connect']
            if ip is not None:
                args += ['--ip', ip]
            for alias in before[index]['aliases']:
                args += ['--alias', alias]
            run(*args, network, identifiers[index])
        def restore():
            stop_all()
            disconnect_all()
            # Restore dynamic IPAM, then exact observed allocation by original
            # numeric-IP startup order; do not leave a static rollback config.
            for index in range(3):
                connect(index)
            for index in sorted(range(3), key=lambda i: ipaddress.ip_address(before[i]['ip'])):
                run('start', identifiers[index])
            restored = snapshot()
            if restored != before:
                raise RuntimeError(json.dumps({'before': before, 'restored': restored}))
        target = [str(subnet.network_address + n) for n in (3, 4, 2)]
        stop_all()
        disconnect_all()
        for index in range(3):
            connect(index, target[index])
        for index in (2, 0, 1):
            run('start', identifiers[index])
        switched = snapshot()
        assert [x['ip'] for x in switched] == target
        assert [x['aliases'] for x in switched] == [x['aliases'] for x in before]
        assert [x['ipam'] for x in switched] == [{'IPv4Address': x} for x in target]
        restore()
        print('NATIVE_DISPOSABLE_FULL_STATIC_SWITCH_AND_DYNAMIC_ROLLBACK_PASS')
        stop_all()
        disconnect_all()
        connect(0, target[0])
        # Simulate interruption after only one endpoint configuration changed.
        restore()
        print('NATIVE_DISPOSABLE_PARTIAL_ENDPOINT_ROLLBACK_PASS')
    finally:
        failures = []
        for cid in reversed(identifiers):
            try:
                doc = json.loads(run('inspect', cid))[0]
                assert doc['Name'].startswith('/' + prefix + '-')
                assert doc['Config']['Labels'].get('ai.omnilyzer.purpose') == 'm05-disposable-qualification'
                run('rm', '--force', '--volumes', cid)
            except Exception:
                failures.append('container')
        if created:
            try:
                doc = json.loads(run('network', 'inspect', network))[0]
                assert doc['Name'] == network and doc['Containers'] == {}
                assert doc['Labels'].get('ai.omnilyzer.purpose') == 'm05-disposable-qualification'
                run('network', 'rm', network)
            except Exception:
                failures.append('network')
        if failures:
            raise RuntimeError('fixture cleanup unverified: ' + ','.join(failures))
        print('NATIVE_DISPOSABLE_CLEANUP_PASS_NO_APP_DATA_NO_HOST_PORTS')


if __name__ == '__main__':
    main()
