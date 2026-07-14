import unittest
from unittest.mock import patch

import grok_register_ttk as app


class DummyResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = ""

    def json(self):
        return self._payload


class CloudMailApiTests(unittest.TestCase):
    def setUp(self):
        self.original_config = app.config.copy()
        self.original_domain_index = app._cloud_mail_domain_index
        self.original_cached_token = app._cloud_mail_cached_token
        self.original_cached_token_key = app._cloud_mail_cached_token_key
        app._cloud_mail_domain_index = 0
        app._cloud_mail_cached_token = ""
        app._cloud_mail_cached_token_key = None
        app.config = app.DEFAULT_CONFIG.copy()

    def tearDown(self):
        app.config = self.original_config
        app._cloud_mail_domain_index = self.original_domain_index
        app._cloud_mail_cached_token = self.original_cached_token
        app._cloud_mail_cached_token_key = self.original_cached_token_key

    def test_random_address_does_not_create_cloud_mail_user(self):
        app.config.update({
            "email_provider": "cloud-mail",
            "cloud_mail_api_base": "https://mail.example.com",
            "cloud_mail_public_token": "public-token",
            "cloud_mail_domain": "mail-root.example",
        })

        with patch.object(app, "generate_username", return_value="randomprefix"), \
                patch.object(app, "http_post") as http_post:
            address, token = app.get_email_and_token()

        self.assertEqual(address, "randomprefix@mail-root.example")
        self.assertEqual(token, "public-token")
        http_post.assert_not_called()

    def test_public_email_list_uses_address_filter(self):
        app.config.update({
            "cloud_mail_api_base": "https://mail.example.com",
            "cloud_mail_public_token": "public-token",
        })
        captured = {}

        def fake_post(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return DummyResponse({"code": 200, "message": "success", "data": [{"emailId": 7}]})

        with patch.object(app, "http_post", side_effect=fake_post):
            messages = app.cloud_mail_list_messages("random@mail-root.example")

        self.assertEqual(messages, [{"emailId": 7}])
        self.assertEqual(captured["url"], "https://mail.example.com/api/public/emailList")
        self.assertEqual(captured["headers"]["Authorization"], "public-token")
        self.assertEqual(captured["json"]["toEmail"], "random@mail-root.example")
        self.assertEqual(captured["json"]["type"], 0)
        self.assertEqual(captured["json"]["isDel"], 0)

    def test_admin_credentials_generate_and_cache_public_token(self):
        app.config.update({
            "cloud_mail_api_base": "https://mail.example.com/api",
            "cloud_mail_admin_email": "admin@mail-root.example",
            "cloud_mail_admin_password": "secret",
        })
        calls = []

        def fake_post(url, **kwargs):
            calls.append((url, kwargs))
            return DummyResponse({"code": 200, "message": "success", "data": {"token": "generated-token"}})

        with patch.object(app, "http_post", side_effect=fake_post):
            first = app.cloud_mail_resolve_public_token()
            second = app.cloud_mail_resolve_public_token()

        self.assertEqual(first, "generated-token")
        self.assertEqual(second, "generated-token")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "https://mail.example.com/api/public/genToken")
        self.assertEqual(calls[0][1]["json"], {
            "email": "admin@mail-root.example",
            "password": "secret",
        })

    def test_invalid_configured_token_is_refreshed_with_admin_credentials(self):
        app.config.update({
            "cloud_mail_api_base": "https://mail.example.com",
            "cloud_mail_public_token": "expired-token",
            "cloud_mail_admin_email": "admin@mail-root.example",
            "cloud_mail_admin_password": "secret",
        })
        authorization_headers = []

        def fake_post(url, **kwargs):
            if url.endswith("/public/genToken"):
                return DummyResponse({
                    "code": 200,
                    "message": "success",
                    "data": {"token": "refreshed-token"},
                })
            authorization_headers.append(kwargs["headers"]["Authorization"])
            if len(authorization_headers) == 1:
                return DummyResponse({"code": 401, "message": "token验证失败", "data": None})
            return DummyResponse({
                "code": 200,
                "message": "success",
                "data": [{"emailId": 10}],
            })

        with patch.object(app, "http_post", side_effect=fake_post), \
                patch.object(app, "save_config") as save_config:
            messages = app.cloud_mail_list_messages("random@mail-root.example")

        self.assertEqual(messages, [{"emailId": 10}])
        self.assertEqual(authorization_headers, ["expired-token", "refreshed-token"])
        self.assertEqual(app.config["cloud_mail_public_token"], "refreshed-token")
        save_config.assert_called_once_with()

    def test_extracts_code_from_public_email_content(self):
        message = {
            "emailId": 9,
            "toEmail": "random@mail-root.example",
            "subject": "Confirm your email",
            "content": "<p>Your verification code is <strong>482913</strong></p>",
        }

        with patch.object(app, "cloud_mail_list_messages", return_value=[message]):
            code = app.cloud_mail_get_oai_code(
                "public-token",
                "random@mail-root.example",
                timeout=1,
                poll_interval=0,
            )

        self.assertEqual(code, "482913")


if __name__ == "__main__":
    unittest.main()
