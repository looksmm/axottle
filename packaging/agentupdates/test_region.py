import unittest
from unittest.mock import patch
import region

class Region(unittest.TestCase):
    def test_google_attribution_comes_only_from_footer(self):
        for cls in ('uU7dJb', 'O3yKUb'):
            parser = region.GoogleFooter()
            parser.feed(f'<a>Russia</a><div class="{cls}">Germany</div><div>Russia</div>')
            self.assertEqual('Germany', parser.country)
        parser = region.GoogleFooter()
        parser.feed('<p>Germany</p>')
        self.assertEqual('', parser.country)

    def test_failed_warp_never_uses_direct_results(self):
        with patch.object(region, 'trace', return_value={'warp': 'off'}) as trace, patch.object(region, 'fetch') as fetch:
            row=region.measure('warp')
            self.assertEqual('warp_unconfirmed',row['google_issue'])
            self.assertNotIn('ip',row)
            self.assertEqual([region.INTERFACE, region.proxy(40000)], [c.args[0] for c in trace.call_args_list])
            fetch.assert_not_called()

    def test_google_and_youtube_keep_the_selected_proxy(self):
        def answer(url, route):
            self.assertEqual(region.proxy(1080), route)
            return ('<div class="O3yKUb">Germany</div>' if url==region.GOOGLE else '{"INNERTUBE_CONTEXT_GL":"DE"}', '')
        with patch.object(region, 'trace', return_value={'cloudflare':'PL'}), patch.object(region, 'fetch', side_effect=answer):
            row=region.measure('psiphon')
            self.assertEqual(('PL','Germany','DE'),(row['cloudflare'],row['google'],row['youtube']))

    def test_conflicting_google_labels_and_nested_footer(self):
        for page,expected in [
            ('<div class="O3yKUb"><span>United</span> States<a>More</a></div>', 'United States'),
            ('<div class="uU7dJb"><div class="O3yKUb">Germany</div><a>Privacy</a></div>', 'Germany'),
            ('<div class="O3yKUb">Germany</div><div class="O3yKUb">Russia</div>', ''),
        ]:
            f=region.GoogleFooter();f.feed(page)
            self.assertEqual(f.country,expected)

    def test_http_and_redirect_reasons_keep_the_proxy(self):
        from types import SimpleNamespace
        def curl(body=b'', code='200', target='', exit_code=0):
            return SimpleNamespace(returncode=exit_code,stdout=body+b'\n'+code.encode()+b'\t'+target.encode())
        for response, issue in [(curl(code='429'),'http_429'),(curl(exit_code=28),'timeout'),
                (curl(code='302',target='https://consent.google.com/m'),'consent'),
                (curl(code='302',target='https://www.google.com/sorry/index'),'challenge'),
                (curl(code='301',target='https://other.example/'),'redirect')]:
            with patch.object(region.subprocess,'run',return_value=response) as run:
                self.assertEqual(region.fetch(region.GOOGLE,region.proxy(1080)),('',issue))
                self.assertEqual(run.call_count,1)
        with patch.object(region.subprocess,'run',side_effect=[
                curl(code='302',target='https://www.google.com/home'),curl(b'page')]) as run:
            self.assertEqual(region.fetch(region.GOOGLE,region.proxy(1080)),('page',''))
            for call in run.call_args_list:self.assertIn('socks5h://127.0.0.1:1080',call.args[0])

    def test_unknown_country_not_replaced_with_another_service(self):
        with patch.object(region,'trace',return_value={'cloudflare':'DE','ip':'151.243.14.2'}),patch.object(
                region,'fetch',side_effect=lambda url,route: ('', 'http_429') if url==region.GOOGLE else ('{"INNERTUBE_CONTEXT_GL":"US"}','')):
            row=region.measure('psiphon')
            self.assertEqual((row['cloudflare'],row['youtube'],row['google_issue']),('DE','US','http_429'))
            self.assertNotIn('google',row)
        with patch.object(region,'fetch',return_value=('{"INNERTUBE_CONTEXT_GL":"US","INNERTUBE_CONTEXT_GL":"RU"}','')):
            self.assertEqual(region.page_region(region.YOUTUBE,[]),('','unrecognized'))

class LocalRealityListener(unittest.TestCase):
    def test_only_exact_xray_socket(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        for line, expected in [
            ('LISTEN 0 128 [::1]:2053 [::]:* users:(("rw-core",pid=12,fd=8))', True),
            ('LISTEN 0 128 [::]:2053 [::]:* users:(("rw-core",pid=12,fd=8))', False),
            ('LISTEN 0 128 [::1]:2053 [::]:* users:(("nginx",pid=12,fd=8))', False),
        ]:
            with patch('region.subprocess.run',return_value=SimpleNamespace(stdout=line)):
                self.assertEqual(region.listener_owned('[::1]:2053'),expected)
