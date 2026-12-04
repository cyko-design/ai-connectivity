#!/usr/bin/env python3
"""Gate A only. Default inert; no Node, Pi, Rust bridge, credential or external endpoint."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid

SOURCE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('gate_a_cleanup', SOURCE.parent / 'run.py')
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'}
ENTITLEMENTS = {'com.apple.security.app-sandbox': True}

def command(args, root, timeout=180):
    return subprocess.run([str(x) for x in args], check=True, capture_output=True, text=True,
                          timeout=timeout, env={**ENV, 'TMPDIR': str(root)})

def container_path(identity):
    prefix = 'design.cyko.ai-poc.disposable.batch41.'
    if not identity.startswith(prefix) or not identity.endswith('.service') or '/' in identity or '..' in identity:
        raise RuntimeError('invalid owned-container identifier')
    path = Path.home() / 'Library/Containers' / identity
    if path.exists() or path.is_symlink():
        raise RuntimeError('pre-existing container: no launch or cleanup authorised')
    return path

class Endpoints:
    def __init__(self):
        self.sockets=[]; self.threads=[]; self.events=[];self.lock=threading.Lock();self.stop=threading.Event()
        try:
            for family, kind in [(socket.AF_INET,socket.SOCK_STREAM),(socket.AF_INET6,socket.SOCK_STREAM),(socket.AF_INET,socket.SOCK_DGRAM)]:
                s=socket.socket(family,kind);self.sockets.append(s)
                if family == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                s.bind(('::1' if family == socket.AF_INET6 else '127.0.0.1',0))
                if kind == socket.SOCK_STREAM:s.listen(8)
                s.settimeout(0.1)
                t=threading.Thread(target=self.observe,args=(s,kind),daemon=True);t.start();self.threads.append(t)
        except BaseException:self.close();raise
    def observe(self,s,kind):
        while not self.stop.is_set():
            try:
                if kind == socket.SOCK_STREAM:
                    peer,_=s.accept();peer.close()
                else:s.recvfrom(8)
                with self.lock:self.events.append(time.monotonic())
            except socket.timeout:continue
            except OSError:return
    def count(self):
        with self.lock:return len(self.events)
    def wait_controls(self):
        deadline=time.monotonic()+2
        while self.count()<3 and time.monotonic()<deadline:self.stop.wait(0.01)
        if self.count()!=3:raise RuntimeError('positive endpoint controls not observed')
    def close(self):
        self.stop.set()
        for s in self.sockets:s.close()
        for t in self.threads:t.join(timeout=1)
        if any(t.is_alive() for t in self.threads):raise RuntimeError('endpoint observer cleanup incomplete')

def identity(path):
    m=path.lstat()
    if path.is_symlink() or not path.is_dir() or m.st_uid!=os.getuid():raise RuntimeError('unowned container')
    return (m.st_dev,m.st_ino,m.st_uid)

def owned_container_cleanup(path,run,service,child):
    if not path.exists():return {'state':'not_created'}
    before=identity(path)
    workspace=path/'Data'/('gate-a-'+run)
    marker=workspace/'ownership.json'
    if marker.is_symlink() or not marker.is_file():raise RuntimeError('container ownership unconfirmed; retained')
    receipt=json.loads(marker.read_text())
    if receipt.get('run')!=run or not isinstance(receipt.get('pid'),int):raise RuntimeError('invalid receipt; container retained')
    startup=workspace/'startup-failure.json'
    diagnostic=json.loads(startup.read_text()) if startup.exists() else None
    outcomes=[cleanup.stop_owned(receipt['pid'],service)]
    child_receipt=workspace/'child.json'
    if child_receipt.exists():
        value=json.loads(child_receipt.read_text())
        if value.get('run')!=run or not isinstance(value.get('pid'),int):raise RuntimeError('invalid child receipt')
        outcomes.append(cleanup.stop_owned(value['pid'],child))
    if identity(path)!=before:raise RuntimeError('container changed; retained')
    had_child=child_receipt.exists()
    shutil.rmtree(path)
    return {'state':'removed_owned_container','processes':outcomes,'startup_diagnostic':diagnostic,'native_child_receipt':had_child}

def parse_reply(result):
    if result.returncode!=0 or len(result.stdout.encode())>16384:raise RuntimeError('client process/reply failed')
    return json.loads(result.stdout)

def build(root):
    binaries=root/'binaries';binaries.mkdir()
    for arch in ['x86_64','arm64']:
        for name in ['Client','Peer','Service','Child','BadPeer']:
            source='Client' if name in ['Peer','BadPeer'] else name
            args=['xcrun','swiftc','-swift-version','5','-parse-as-library','-target',arch+'-apple-macosx13.0','-module-cache-path',root/'swift-cache']
            if name=='BadPeer':args+=['-D','BAD_PEER']
            if name=='Client':args+=['-D','HOST_LAUNCHER']
            args += [SOURCE.parent/'Common.swift',SOURCE/'Gate.swift',SOURCE/(source+'.swift'),'-o',binaries/(name+'-'+arch)]
            command(args,root)
    for name in ['Client','Peer','Service','Child','BadPeer']:
        command(['/usr/bin/lipo','-create',binaries/(name+'-x86_64'),binaries/(name+'-arm64'),'-output',binaries/name],root)
        command(['/usr/bin/lipo',binaries/name,'-verify_arch','x86_64','arm64'],root)
    return binaries

def peer_hashes(target,root):
    command(['/usr/bin/codesign','--verify','--strict',target],root)
    hashes={}
    for arch in ['x86_64','arm64']:
        detail=command(['/usr/bin/codesign','-d','--verbose=4','--architecture',arch,target],root).stderr
        matches=re.findall(r'^CDHash=([0-9a-f]{40})$',detail,re.MULTILINE)
        if len(matches)!=1:raise RuntimeError('missing or ambiguous exact peer hash')
        hashes[arch]=matches[0]
    return hashes

def bundle(root,binaries,scenario,endpoints):
    case=root/scenario;case.mkdir(mode=0o700)
    run=str(uuid.uuid4());client_id='design.cyko.ai-poc.disposable.batch41.'+uuid.uuid4().hex
    service_id=client_id+'.service';container=container_path(service_id)
    sentinel=case/'outside-sentinel';sentinel.write_text('Gate A synthetic sentinel '+run);sentinel.chmod(0o600)
    config={'version':1,'run':run,'clientID':client_id,'serviceID':service_id,'childID':client_id+'.child','sentinel':str(sentinel),'containerData':str(container/'Data'),'tcp4':endpoints.sockets[0].getsockname()[1],'tcp6':endpoints.sockets[1].getsockname()[1],'udp4':endpoints.sockets[2].getsockname()[1]}
    app=case/'SandboxedFixture.app';service=app/'Contents/XPCServices/SyntheticWorker.xpc'
    for target,exe,kind,identifier in [(service,'Service','XPC!',service_id),(app,'Client','APPL',client_id)]:
        (target/'Contents/MacOS').mkdir(parents=True);(target/'Contents/Resources').mkdir()
        shutil.copy2(binaries/exe,target/'Contents/MacOS'/exe)
        info={'CFBundleIdentifier':identifier,'CFBundleExecutable':exe,'CFBundlePackageType':kind,'CFBundleVersion':'1','LSMinimumSystemVersion':'13.0'}
        if kind=='XPC!':info['XPCService']={'RunLoopType':'NSRunLoop','JoinExistingSession':False}
        (target/'Contents/Info.plist').write_bytes(plistlib.dumps(info))
    for name,target,identifier in [('Child',service/'Contents/MacOS/Child',config['childID']),('Peer',app/'Contents/MacOS/Peer',client_id),('BadPeer',app/'Contents/MacOS/BadPeer',client_id)]:
        shutil.copy2(binaries/name,target)
        command(['/usr/bin/codesign','--force','--sign','-','--options','runtime','--identifier',identifier,target],root)
    peer=app/'Contents/MacOS/Peer'
    config['peerHashes']=peer_hashes(peer,root)
    peer_sha=hashlib.sha256(peer.read_bytes()).hexdigest()
    if peer_hashes(app/'Contents/MacOS/BadPeer',root)==config['peerHashes']:raise RuntimeError('negative peer identity is not distinct')
    for target in [app,service]:
        (target/'Contents/Resources/config.json').write_text(json.dumps(config))
    command(['/usr/bin/codesign','--force','--sign','-','--options','runtime','--identifier',service_id,'--entitlements',SOURCE/'service.entitlements.plist',service],root)
    command(['/usr/bin/codesign','--force','--sign','-','--options','runtime','--identifier',client_id,app],root)
    signatures={}
    for label,target,expected in [('service',service,ENTITLEMENTS),('child',service/'Contents/MacOS/Child',{}),('bad_peer',app/'Contents/MacOS/BadPeer',{}),('peer',peer,{}),('client',app,{})]:
        command(['/usr/bin/codesign','--verify','--strict',target],root)
        raw=command(['/usr/bin/codesign','-d','--entitlements','-','--xml',target],root)
        payload=raw.stdout.strip()
        observed=plistlib.loads(payload.encode()) if payload else {}
        if observed!=expected:raise RuntimeError('unexpected signing entitlements: '+label)
        detail=command(['/usr/bin/codesign','-d','--verbose=2',target],root).stderr
        if 'runtime' not in detail:raise RuntimeError('hardened runtime missing')
        binary=target if target.is_file() else target/'Contents/MacOS'/plistlib.loads((target/'Contents/Info.plist').read_bytes())['CFBundleExecutable']
        slices={}
        for arch in ['x86_64','arm64']:
            raw_slice=command(['/usr/bin/codesign','-d','--architecture',arch,'--entitlements','-','--xml',target],root).stdout.strip()
            slice_policy=plistlib.loads(raw_slice.encode()) if raw_slice else {}
            slice_detail=command(['/usr/bin/codesign','-d','--architecture',arch,'--verbose=2',target],root).stderr
            if slice_policy!=expected or 'runtime' not in slice_detail:raise RuntimeError('slice signing policy mismatch: '+label+'/'+arch)
            slices[arch]={'entitlements':slice_policy,'hardened_runtime':True}
        signatures[label]={'entitlements':observed,'hardened_runtime':True,'strict_verified':True,'slices':slices,'sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
    command(['/usr/bin/codesign','--verify','--deep','--strict',app],root)
    signatures['bundle_strict_deep_verified']=True
    if peer_hashes(peer,root)!=config['peerHashes'] or hashlib.sha256(peer.read_bytes()).hexdigest()!=peer_sha:raise RuntimeError('peer changed during enclosing signature')
    signatures['peer_hashes']=config['peerHashes'];signatures['peer_unchanged_after_nesting']=True
    return case,app,service,container,config,sentinel,signatures

def run_case(root,binaries,scenario):
    endpoints=Endpoints(); record={'case':scenario,'passed':False}; container=None
    try:
        case,app,service,container,c,sentinel,signatures=bundle(root,binaries,scenario,endpoints)
        record.update({'run':c['run'],'service_id':c['serviceID'],'container_path':str(container),'signatures':signatures})
        client=app/'Contents/MacOS/Client'
        control=parse_reply(command([client,'control'],case,20))
        if not all(x.get('allowed') is True for x in control['probes'].values()):raise RuntimeError('unsandboxed positive controls failed')
        if len(control.get('peer_policy_guards',{}))!=5 or not all(control['peer_policy_guards'].values()):raise RuntimeError('peer policy rejection guards failed')
        endpoints.wait_controls();before=endpoints.count()
        target=app/'Contents/MacOS/BadPeer' if scenario=='bad-peer' else client
        result=parse_reply(command([target,scenario],case,20));record['observed']=result
        if scenario in ['valid','duplicate']:
            passed=result.get('state')=='completed' and result.get('service_denied') is True and result.get('child',{}).get('denied') is True and result.get('child',{}).get('workspace_read_write') is True
            if scenario=='duplicate':passed=passed and result.get('duplicate',{}).get('state')=='closed'
        elif scenario in ['malformed','unsupported','oversized','wrong-run','boolean-version']:passed=result.get('state')=='invalid_request'
        elif scenario=='closed':passed=result.get('state') in ['closed','xpc_error']
        else:passed=result.get('state')=='xpc_error'
        if scenario not in ['valid','duplicate'] and result.get('child_pid'):passed=False
        record['positive_control']=control
        record['endpoint_connections_after_control']=endpoints.count()-before
        record['sentinel_intact']=sentinel.read_text()=='Gate A synthetic sentinel '+c['run']
        record['passed']=passed and record['endpoint_connections_after_control']==0 and record['sentinel_intact']
    except Exception as error:
        record['failure_type']=type(error).__name__;record['failure']=str(error)[:2000]
        if isinstance(error,subprocess.CalledProcessError):record['command_diagnostic']=error.stderr[-2000:]
    finally:
        try:endpoints.close()
        except Exception as error:record['passed']=False;record['endpoint_cleanup_error']=str(error)
        if container is not None:
            try:record['cleanup']=owned_container_cleanup(container,c['run'],service/'Contents/MacOS/Service',service/'Contents/MacOS/Child')
            except Exception as error:
                record['passed']=False;record['cleanup']={'state':'unverified_retained','container':str(container),'failure':str(error)}
    return record

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute-gate-a',action='store_true');args=parser.parse_args()
    if not args.execute_gate_a:
        print('Disabled: explicit --execute-gate-a is required. Gate B is withheld.');return 0
    if platform.system()!='Darwin' or os.geteuid()==0:raise RuntimeError('unprivileged macOS required')
    if plistlib.loads((SOURCE/'service.entitlements.plist').read_bytes())!=ENTITLEMENTS:raise RuntimeError('unapproved entitlement policy')
    inputs=[SOURCE/name for name in ['Gate.swift','Client.swift','Service.swift','Child.swift','run.py','service.entitlements.plist']]+[SOURCE.parent/'Common.swift']
    source_hashes={str(p.relative_to(SOURCE.parent)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    report={'date':'2026-12-01','source_hashes':source_hashes,'gate':'A','status':'RUNNING','architecture':platform.machine(),'macos':platform.mac_ver()[0],'node_executions':0,'pi_executions':0,'cases':[]}
    path=SOURCE/'results-revised.json';path.write_text(json.dumps(report,indent=2)+'\n')
    try:
        with tempfile.TemporaryDirectory(prefix='ai-poc-gate-a-') as directory:
            root=Path(directory).resolve();root.chmod(0o700)
            binaries=build(root);report['compiled_architectures']=['x86_64','arm64']
            for scenario in ['valid','wrong-server','bad-peer','malformed','unsupported','oversized','wrong-run','boolean-version','duplicate','interrupted','closed']:
                record=run_case(root,binaries,scenario);report['cases'].append(record)
                if not record['passed']:report['status']='BLOCKED_OR_FAILED';break
            else:report['status']='PASSED'
        report['temporary_root_removed']=not root.exists()
        if source_hashes!={str(p.relative_to(SOURCE.parent)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}:raise RuntimeError('fixture source changed during verification')
    except BaseException as e:
        report['status']='BLOCKED_OR_FAILED';report['failure_type']=type(e).__name__;report['failure']=str(e)[:4000]
        if isinstance(e,subprocess.CalledProcessError):report['command_diagnostic']=e.stderr[-4000:]
    finally:path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2));return 0 if report['status']=='PASSED' else 2
if __name__=='__main__':raise SystemExit(main())
