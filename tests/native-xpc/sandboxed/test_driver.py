"""Guard tests only; no OS service launch, signatures, sockets or existing containers."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('gate_a',Path(__file__).with_name('run.py'))
gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
class GateGuards(unittest.TestCase):
    def test_default_never_builds_launches_or_signs(self):
        with patch('sys.argv',['run.py']),patch.object(gate,'build') as build,patch.object(gate,'command') as command:
            self.assertEqual(gate.main(),0);build.assert_not_called();command.assert_not_called()
    def test_foreign_identifier_rejected_without_home_lookup(self):
        with patch.object(gate.Path,'home') as home:
            for name in ['foreign','../escape','design.cyko.ai-poc.disposable.batch41...service']:
                with self.assertRaises(RuntimeError):gate.container_path(name)
            home.assert_not_called()
    def test_existing_container_is_not_adopted_or_removed(self):
        with tempfile.TemporaryDirectory() as root,patch.object(gate.Path,'home',return_value=Path(root)):
            name='design.cyko.ai-poc.disposable.batch41.fixture.service'
            existing=Path(root)/'Library/Containers'/name;existing.mkdir(parents=True)
            (existing/'sentinel').write_text('unrelated')
            with self.assertRaises(RuntimeError):gate.container_path(name)
            self.assertEqual((existing/'sentinel').read_text(),'unrelated')
    def test_missing_receipt_never_signals_or_deletes(self):
        with tempfile.TemporaryDirectory() as root,patch.object(gate.cleanup,'stop_owned') as stop:
            path=Path(root)/'container';path.mkdir()
            with self.assertRaises(RuntimeError):gate.owned_container_cleanup(path,'run',Path('service'),Path('child'))
            stop.assert_not_called();self.assertTrue(path.exists())
    def test_extra_entitlement_policy_rejected_before_build(self):
        with patch('sys.argv',['run.py','--execute-gate-a']),patch.object(gate.platform,'system',return_value='Darwin'),patch.object(gate.os,'geteuid',return_value=501),patch.object(gate.plistlib,'loads',return_value={'com.apple.security.app-sandbox':True,'com.apple.security.network.client':True}),patch.object(gate,'build') as build,patch.object(gate,'command') as command:
            with self.assertRaises(RuntimeError):gate.main()
            build.assert_not_called();command.assert_not_called()
    def test_foreign_receipt_never_authorises_container_cleanup(self):
        import json
        with tempfile.TemporaryDirectory() as root,patch.object(gate.cleanup,'stop_owned') as stop:
            path=Path(root)/'container';workspace=path/'Data/gate-a-run';workspace.mkdir(parents=True)
            (workspace/'ownership.json').write_text(json.dumps({'run':'foreign','pid':123}))
            with self.assertRaises(RuntimeError):gate.owned_container_cleanup(path,'run',Path('service'),Path('child'))
            stop.assert_not_called();self.assertTrue(path.exists())
    def test_unknown_reply_or_failed_process_is_not_success(self):
        import subprocess
        with self.assertRaises(RuntimeError):gate.parse_reply(subprocess.CompletedProcess([],2,'{}',''))
        with self.assertRaises(RuntimeError):gate.parse_reply(subprocess.CompletedProcess([],0,'x'*16385,''))
    def test_missing_or_ambiguous_os_hash_fails_closed(self):
        import subprocess
        for text in ['', 'CDHash='+'a'*39, 'CDHash='+'a'*40+'\nCDHash='+'b'*40]:
            with patch.object(gate,'command',return_value=subprocess.CompletedProcess([],0,'',text)):
                with self.assertRaises(RuntimeError):gate.peer_hashes(Path('disposable-peer'),Path('/tmp'))
    def test_invalid_signature_never_becomes_peer_authority(self):
        import subprocess
        with patch.object(gate,'command',side_effect=subprocess.CalledProcessError(1,['codesign'])) as command:
            with self.assertRaises(subprocess.CalledProcessError):gate.peer_hashes(Path('disposable-peer'),Path('/tmp'))
            self.assertEqual(command.call_count,1)
    def test_each_architecture_requires_an_exact_hash(self):
        import subprocess
        responses=[subprocess.CompletedProcess([],0,'',''),subprocess.CompletedProcess([],0,'','CDHash='+'a'*40+'\n'),subprocess.CompletedProcess([],0,'','CDHash='+'b'*40+'\n')]
        with patch.object(gate,'command',side_effect=responses):
            self.assertEqual(gate.peer_hashes(Path('disposable-peer'),Path('/tmp')),{'x86_64':'a'*40,'arm64':'b'*40})
if __name__=='__main__':unittest.main()
