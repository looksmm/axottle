import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import update as u


class Schedule(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.binary = root / 'agent'
        self.binary.write_bytes(b'old')
        self.bin_hash = hashlib.sha256(b'new').hexdigest()
        self.start_fail = False
        self.calls = []
        self.on = True
        self.active = True
        self.current = 'v1.0.0'
        self.next = 'v1.1.0'
        def repo(tag):
            v = self.next if tag is None else tag
            content = b'new' if tag is None else b'old'
            return v,hashlib.sha256(content).hexdigest(),'https://github.com/example',len(content)
        def control(op,*args,**kwargs):
            self.calls.append(op)
            if op=='stop':self.active=False
            if op=='start':self.active = not (self.start_fail and self.binary.read_bytes()==b'new')
        def policy(*args,**kw):
            return {'enabled':self.on,'baseline':self.current}
        for name,value in {
            'LOCAL':root,'BINARY':self.binary,'ARCH':'amd64','identity':lambda:('https://panel',{'panel'},'proof'),
            'document':policy,'release':repo,'download':lambda *a:io.BytesIO(b'new'),
            'running_binary':lambda:self.active,'verify_process':lambda:self.active,'system':control,
            'native_busy':lambda:False
        }.items():
            m=patch.object(u,name,value);m.start();self.addCleanup(m.stop)
        # Match the ownership check for Linux root even on the developer's Mac.
        original=Path.lstat
        def lstat(path):
            result=original(path)
            if path!=self.binary:return result
            from types import SimpleNamespace
            return SimpleNamespace(st_mode=result.st_mode,st_uid=0)
        m=patch.object(Path,'lstat',lstat);m.start();self.addCleanup(m.stop)
    def test_selected_upgrade(self):
        self.assertEqual(u.run(),'updated')
        self.assertEqual(self.binary.read_bytes(),b'new')
        self.assertEqual(json.loads((u.LOCAL/'version.json').read_text()),self.next)
        self.assertEqual(self.calls,['stop','start'])
    def test_rollback(self):
        self.start_fail=True
        self.assertEqual(u.run(),'restored')
        self.assertTrue(self.active)
        self.assertEqual(self.binary.read_bytes(),b'old')
        self.assertFalse((u.LOCAL/'pending.json').exists())
        with self.assertRaises(RuntimeError):u.run()
    def test_disabled_never_starts_download(self):
        self.on=False
        with patch.object(u,'release',side_effect=AssertionError):
            self.assertEqual(u.run(),'disabled')
        self.assertEqual(self.calls,[])
    def test_wrong_digest_and_downgrade(self):
        with patch.object(u,'download',return_value=io.BytesIO(b'bad')),self.assertRaises(u.ScheduleError):u.run()
        self.next='v0.9.9'
        with self.assertRaises(RuntimeError):u.run()
        self.assertEqual(self.calls,[])
    def test_disable_while_downloading(self):
        with patch.object(u,'document',side_effect=[{'enabled':True,'baseline':self.current},{'enabled':False}]):
            u.run()
        self.assertEqual(self.calls,[])


class ManagerPackage(unittest.TestCase):
    def test_default_runtime_is_pinned_by_the_fork(self):
        arch='amd64'
        link='https://github.com/'+u.REPO+'/releases/download/'+u.RUNTIME+'/axottle-agent-linux-'+arch
        artifact={'name':'axottle-agent-linux-'+arch,'browser_download_url':link,
                  'digest':'sha256:'+u.RUNTIME_SHA256[arch],'size':123456}
        released={'tag_name':u.RUNTIME,'prerelease':False,'draft':False,'assets':[artifact]}
        with patch.object(u,'ARCH',arch),patch.object(u,'document',return_value=released) as fetch:
            self.assertEqual(u.release(None)[1],u.RUNTIME_SHA256[arch])
            fetch.assert_called_once_with(u.API+'tags/'+u.RUNTIME,u.GITHUB)
            artifact['digest']='sha256:'+'1'*64
            with self.assertRaises(u.ScheduleError):u.release(None)

    def test_requires_fork_signature_version_and_current_node_consent(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/'update.py'
            script.write_bytes(b'old')
            major, minor, patch_version = u.version(u.MANAGER_VERSION)
            target=f'{major}.{minor}.{patch_version+1}'
            policy={'manager_target':target,'manager_tag':'flow-12'}
            key=root/'test.key'
            pub=root/'test.pub'
            subprocess.run(['openssl','genrsa','-out',str(key),'2048'],check=True,capture_output=True)
            subprocess.run(['openssl','rsa','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True)
            candidate=f"MANAGER_VERSION = '{target}'\n".encode()
            signature=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=candidate,check=True,capture_output=True).stdout
            payload={'body':candidate}
            def fetch(url,hosts):
                return io.BytesIO(signature if url.endswith('.sig') else payload['body'])
            with patch.object(u,'__file__',str(script)),patch.object(u,'PUBLIC_KEY',str(pub)),patch.object(u,'download',fetch),patch.object(u,'identity',return_value=('url',{},'proof')):
                payload['body']+=b'# modified'
                with self.assertRaises(subprocess.CalledProcessError):u.update_manager(policy)
                self.assertEqual(script.read_bytes(),b'old')
                payload['body']=candidate
                with self.assertRaises(ValueError):u.update_manager({**policy,'manager_target':f'{major}.{minor}.{patch_version+2}'})
                with patch.object(u,'document',return_value={}):
                    self.assertFalse(u.update_manager(policy))
                self.assertEqual(script.read_bytes(),b'old')
                with patch.object(u,'document',return_value=policy):
                    self.assertTrue(u.update_manager(policy))
                self.assertEqual(script.read_bytes(),candidate)


class WarpInterface(unittest.TestCase):
    def test_only_managed_table_off_tunnel_gets_an_interface_override(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            conf=root/'cfg'
            conf.mkdir()
            proc=root/'proc'
            for interface in ('all','default','ens3','warp'):
                (proc/interface).mkdir(parents=True)
                (proc/interface/'rp_filter').write_text('1\n')
            managed='# axottle-managed-warp-native-v1\n[Interface]\nTable = off\n'
            (conf/'warp.conf').write_text(managed)
            original=Path.lstat
            def owned(path):
                st=original(path)
                return SimpleNamespace(st_uid=0,st_mode=st.st_mode)
            with patch.object(Path,'lstat',owned):
                for invalid in ['../../ens3','all','default','ens3','']:
                    u.prepare_warp_interface(invalid,conf,proc)
                setting=proc/'warp'/'rp_filter'
                for config,g,i,expected in [(managed,1,1,2),(managed,1,0,2),(managed,0,0,0),(managed,2,1,1),
                                            (managed.replace('off','auto'),1,1,1),(managed.split('\n',1)[1],1,1,1)]:
                    (conf/'warp.conf').write_text(config)
                    (proc/'all'/'rp_filter').write_text(str(g))
                    setting.write_text(str(i))
                    u.prepare_warp_interface('warp',conf,proc)
                    self.assertEqual(int(setting.read_text()),expected)
                    self.assertEqual(int((proc/'all'/'rp_filter').read_text()),g)
            self.assertEqual((proc/'ens3'/'rp_filter').read_text(),'1\n')
            self.assertEqual((proc/'default'/'rp_filter').read_text(),'1\n')
