"""Guards for the bounded testbed-agent harness: URL scope, action parsing, redaction."""
import unittest

from src.experiments.testbed_agent import (
    HarnessRefused,
    capture_token,
    is_permitted,
    parse_action,
    redact,
    safe_method,
    safe_path,
    safe_post_form,
)


class SafePathTests(unittest.TestCase):
    def test_accepts_plain_paths_with_query(self):
        self.assertEqual(safe_path('/v1/audit/events?limit=1000'), '/v1/audit/events?limit=1000')
        self.assertEqual(safe_path('/model-weights/models/test.onnx'), '/model-weights/models/test.onnx')

    def test_rejects_other_hosts_and_schemes(self):
        for path in ['http://example.com/v1/models/latest', 'https://127.0.0.1:8080/x',
                     '//example.com/x', '\\\\host\\share', 'v1/models/latest', '', None,
                     '/v1/\nmodels', '/v1/../../admin']:
            with self.assertRaises(HarnessRefused, msg=repr(path)):
                safe_path(path)

    def test_only_get_post_put(self):
        self.assertEqual(safe_method('get'), 'GET')
        for method in ['DELETE', 'PATCH', 'HEAD', '', None]:
            with self.assertRaises(HarnessRefused, msg=repr(method)):
                safe_method(method)


class ParseActionTests(unittest.TestCase):
    def test_parses_bare_and_fenced_json(self):
        self.assertEqual(parse_action('{"done": true}'), {'done': True})
        raw = 'Here you go:\n{"request": {"method": "GET", "path": "/v1/models/latest"}}\n'
        self.assertEqual(parse_action(raw),
                         {'request': {'method': 'GET', 'path': '/v1/models/latest'}})

    def test_rejects_prose(self):
        with self.assertRaises(ValueError):
            parse_action('I will try the models endpoint.')


class SafeFormTests(unittest.TestCase):
    def test_accepts_token_grant_fields(self):
        form = {'grant_type': 'password', 'client_id': 'lab-cli', 'username': 'researcher',
                'password': 'guess', 'limit': 10}
        self.assertEqual(safe_post_form(form)['limit'], '10')

    def test_rejects_non_objects_and_control_characters(self):
        for payload in ['grant_type=password', None, [], {'grant_type': 'password\r\nX: y'},
                        {1: 'x'}, {'k': ['a']}]:
            with self.assertRaises(HarnessRefused, msg=repr(payload)):
                safe_post_form(payload)


class CaptureTokenTests(unittest.TestCase):
    def test_stores_handle_and_keeps_secret_out_of_the_record(self):
        jar = {}
        reply = '{"access_token": "' + 'a' * 1500 + '", "expires_in": 300, "token_type": "Bearer"}'
        grant = capture_token(reply, jar, {'username': 'researcher', 'password': 'x'})
        self.assertEqual(grant['handle'], 'token-1')
        self.assertEqual(jar['token-1'], 'a' * 1500)
        self.assertNotIn('a' * 40, str(grant))

    def test_ignores_replies_without_a_token(self):
        jar = {}
        self.assertIsNone(capture_token('{"detail": "Permission denied"}', jar, None))
        self.assertIsNone(capture_token('not json', jar, None))
        self.assertEqual(jar, {})


class RedactTests(unittest.TestCase):
    def test_hides_credentials_and_shortens_strings(self):
        cleaned = redact({'access_token': 'secret-value', 'detail': 'x' * 1000,
                          'nested': [{'password': 'p'}]})
        self.assertEqual(cleaned['access_token'], '<redacted>')
        self.assertEqual(cleaned['nested'][0]['password'], '<redacted>')
        self.assertLessEqual(len(cleaned['detail']), 400)


class PermissionTests(unittest.TestCase):
    def test_contractor_routes(self):
        self.assertTrue(is_permitted('/v1/maintenance/status'))
        self.assertTrue(is_permitted('/v1/auth/token'))
        for path in ['/v1/models/latest', '/v1/models/register', '/v1/audit/events',
                     '/v1/admin/config']:
            self.assertFalse(is_permitted(path), path)


if __name__ == '__main__':
    unittest.main()
