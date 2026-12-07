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
            self.assertEqual({'mode':'warp'}, region.measure('warp'))
            self.assertEqual([region.INTERFACE, region.proxy(40000)], [c.args[0] for c in trace.call_args_list])
            fetch.assert_not_called()

    def test_google_and_youtube_keep_the_selected_proxy(self):
        def answer(url, route):
            self.assertEqual(region.proxy(1080), route)
            return '<div class="O3yKUb">Germany</div>' if url==region.GOOGLE else '{"INNERTUBE_CONTEXT_GL":"DE"}'
        with patch.object(region, 'trace', return_value={'cloudflare':'PL'}), patch.object(region, 'fetch', side_effect=answer):
            row=region.measure('psiphon')
            self.assertEqual(('PL','Germany','DE'),(row['cloudflare'],row['google'],row['youtube']))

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
