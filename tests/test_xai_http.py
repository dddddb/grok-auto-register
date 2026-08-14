from __future__ import annotations

import unittest

from protocol_register.xai_http import DEFAULT_SERVER_ACTION_ID, XaiHttpClient


class _Response:
    def __init__(self, text: str = "", status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code
        self.headers: dict[str, str] = {}


class _Session:
    def __init__(self, responses: dict[str, _Response]) -> None:
        self.responses = responses
        self.requested: list[str] = []
        self.posts: list[str] = []

    def get(self, url: str, **_kwargs) -> _Response:
        self.requested.append(url)
        return self.responses[url]

    def cookies_dict(self) -> dict[str, str]:
        return {}

    def post(self, url: str, **_kwargs) -> _Response:
        self.posts.append(url)
        return _Response("Server action not found.", 404)


class ServerActionDiscoveryTests(unittest.TestCase):
    def test_discovers_action_from_chunk_url_with_deployment_query(self) -> None:
        chunk = "https://accounts.x.ai/_next/static/chunks/random.js?dpl=deploy123"
        action_id = "a" * 40
        html = f'<script src="/_next/static/chunks/random.js?dpl=deploy123"></script>'
        js = (
            f'createServerReference("{action_id}",callServer,void 0,'
            'findSourceMapURL,"createUserAndSessionRequest")'
        )
        sess = _Session({chunk: _Response(js)})
        client = XaiHttpClient(sess=sess)

        found = client._refresh_server_action_id(html)

        self.assertTrue(found)
        self.assertEqual(client.server_action_id, action_id)
        self.assertEqual(sess.requested, [chunk])

    def test_accepts_single_quoted_absolute_asset_url(self) -> None:
        chunk = "https://assets.x.ai/_next/static/chunks/signup.js?v=2"
        action_id = "b" * 40
        html = f"<script src='{chunk}'></script>"
        sess = _Session(
            {
                chunk: _Response(
                    f'createServerReference("{action_id}");'
                    'turnstileToken emailValidationCode clearTextPassword'
                )
            }
        )
        client = XaiHttpClient(sess=sess)

        self.assertTrue(client._refresh_server_action_id(html))
        self.assertEqual(client.server_action_id, action_id)

    def test_stops_after_confident_route_chunk_match(self) -> None:
        shared = "https://accounts.x.ai/_next/static/chunks/shared.js?v=1"
        signup = "https://accounts.x.ai/_next/static/chunks/signup.js?v=1"
        action_id = "c" * 40
        html = (
            '<script src="/_next/static/chunks/shared.js?v=1"></script>'
            '<script src="/_next/static/chunks/signup.js?v=1"></script>'
        )
        sess = _Session(
            {
                shared: _Response("createServerReference(\"" + "d" * 40 + "\")"),
                signup: _Response(
                    f'createServerReference("{action_id}");'
                    'createUserAndSessionRequest turnstileToken '
                    'emailValidationCode clearTextPassword'
                ),
            }
        )
        client = XaiHttpClient(sess=sess)

        self.assertTrue(client._refresh_server_action_id(html))
        self.assertEqual(client.server_action_id, action_id)
        self.assertEqual(sess.requested, [signup])

    def test_keeps_existing_id_when_no_chunk_is_discovered(self) -> None:
        sess = _Session({})
        client = XaiHttpClient(sess=sess)

        found = client._refresh_server_action_id("<html></html>")

        self.assertFalse(found)
        self.assertEqual(client.server_action_id, DEFAULT_SERVER_ACTION_ID)
        self.assertEqual(sess.requested, [])

    def test_does_not_retry_a_known_stale_action_when_refresh_finds_nothing(self) -> None:
        signup_url = "https://accounts.x.ai/sign-up?redirect=grok-com"
        sess = _Session({signup_url: _Response("<html></html>")})
        client = XaiHttpClient(sess=sess)

        with self.assertRaisesRegex(
            RuntimeError,
            "刷新注册页后未发现新的 Action ID",
        ):
            client.create_user_via_server_action(
                email="test@example.com",
                code="123456",
                password="Secret123!",
                given_name="Test",
                family_name="User",
                turnstile_token="token",
            )

        self.assertEqual(sess.posts, ["https://accounts.x.ai/sign-up"])


if __name__ == "__main__":
    unittest.main()
