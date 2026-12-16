"""Offline redirect-policy tests. No listeners, DNS or real upstream connections."""
import unittest
from unittest.mock import Mock

import httpx
from bs4 import BeautifulSoup

from backend.proxy_redirects import BlockedRedirect, direct_sign_in_home, local_location
from backend.reverse_proxy import BuiltinReverseProxyManager


TARGET = "https://192.0.2.10:8443"
LOCAL = "http://localhost:8081"


class RedirectPolicyTests(unittest.TestCase):
    def test_external_login_only_returns_the_configured_https_home(self):
        for location in (
            "https://sso.example.test/start?state=SECRET",
            "//idp.example.test/start",
            "https://identity.test/tenant/oauth2/authorize?next=SECRET",
            "https://identity.test/realm/protocol/openid-connect/auth",
            "https://identity.test/SAML2/SSO",
        ):
            with self.subTest(location=location):
                self.assertEqual(direct_sign_in_home(TARGET, location), TARGET + "/#")
        for location in (
            "https://another.test/main?next=/login",
            "https://another.test/not-login",
            "http://sso.example.test/",
            "https://user@sso.example.test/",
            "https://sso.example.test:bad/",
            "/login",
            TARGET + "/sso",
        ):
            with self.subTest(location=location):
                self.assertIsNone(direct_sign_in_home(TARGET, location))
        self.assertIsNone(direct_sign_in_home("http://site.test", "https://sso.example.test/"))

    def test_relative_paths_and_exact_origin(self):
        for value in ("/main", "../next", "?page=2", "#top"):
            self.assertEqual(local_location(value, TARGET, LOCAL), value)
        for prefix in (TARGET, "//192.0.2.10:8443"):
            path = "/main;a=b?x=%2F#tab"
            self.assertEqual(local_location(prefix + path, TARGET, LOCAL), LOCAL + path)
        self.assertEqual(local_location("//SITE.test:443", "https://site.test", LOCAL), LOCAL + "/")
        self.assertEqual(local_location(TARGET + "//x.test/a", TARGET, LOCAL), LOCAL + "//x.test/a")

    def test_ambiguous_locations_are_not_forwarded(self):
        for value in (
            "", "///other.test", r"/\other.test", "/\t/other.test", "https:/no-authority",
            "https://user@192.0.2.10:8443/", "//192.0.2.10:bad/", "//[broken", "data:,hello",
        ):
            with self.subTest(value=value), self.assertRaises(BlockedRedirect):
                local_location(value, TARGET, LOCAL)


class ProxyNavigationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.proxy = BuiltinReverseProxyManager(Mock())
        self.proxy.target_origin = TARGET
        self.proxy.target_host = "192.0.2.10:8443"
        self.calls = []
        self.responses = []

        def upstream(request):
            self.calls.append(str(request.url))
            return self.responses.pop(0)

        self.proxy._client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        app = self.proxy._build_role_app("user", 8081)
        self.browser = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=LOCAL)

    async def asyncTearDown(self):
        await self.browser.aclose()
        await self.proxy.stop()

    async def test_root_main_external_redirect_stops_locally(self):
        for destination in ("//other.test", "https://other.test"):
            with self.subTest(destination=destination):
                self.calls.clear()
                self.responses.extend([
                    httpx.Response(302, headers={"Location": "/main"}),
                    httpx.Response(307, headers={"Location": destination + "/SECRET?key=SECRET#SECRET"}),
                ])
                response = await self.browser.get("/", follow_redirects=True)
                self.assertEqual(self.calls, [TARGET + "/", TARGET + "/main"])
                self.assertEqual(str(response.url), LOCAL + "/main")
                self.assertEqual(response.status_code, 502)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertNotIn("location", response.headers)
                self.assertNotIn("SECRET", response.text)
                self.assertNotIn("SECRET", str(self.proxy.status()))
                self.assertEqual(self.proxy.target_origin, TARGET)
                self.assertEqual(self.proxy.target_host, "192.0.2.10:8443")
                events = self.proxy.status()["recent_redirects"][-2:]
                self.assertEqual([event["status_code"] for event in events], [302, 307])
                self.assertFalse(events[0]["blocked_reason"])
                self.assertTrue(events[1]["blocked_reason"])

    async def test_www_notice_offers_a_direct_homepage_without_following(self):
        for origin, destination, homepage in (
            ("https://example.test", "https://www.example.test/", "https://www.example.test/"),
            ("http://example.test", "http://www.example.test/", "https://www.example.test/"),
            ("https://www.example.test", "//example.test/", "https://example.test/"),
        ):
            with self.subTest(origin=origin):
                self.proxy.target_origin = origin
                self.proxy.target_host = httpx.URL(origin).host
                self.calls.clear()
                self.responses.append(httpx.Response(
                    301, headers={"Location": destination + "SECRET?x=SECRET#SECRET",
                                  "Set-Cookie": "sid=SECRET", "Refresh": "0; url=//other.test"},
                    text="SECRET",
                ))
                response = await self.browser.get(
                    "/", headers={"Sec-Fetch-Dest": "document"}, follow_redirects=True,
                )
                self.assertEqual(self.calls, [origin + "/"])
                self.assertEqual(self.proxy.target_origin, origin)
                self.assertEqual(response.status_code, 300)
                self.assertEqual(response.headers["referrer-policy"], "no-referrer")
                for header in ("location", "refresh", "set-cookie"):
                    self.assertNotIn(header, response.headers)
                self.assertNotIn("SECRET", response.text)
                self.assertNotIn("SECRET", str(self.proxy.status()))
                page = BeautifulSoup(response.text, "html.parser")
                self.assertIsNone(page.find("script"))
                link, = page.find_all("a")
                self.assertEqual(link["href"], homepage)
                self.assertIn("noreferrer", link["rel"])
                self.assertEqual(link["target"], "_blank")

    async def test_document_exits_proxy_before_login_is_recorded(self):
        self.responses.extend([
            httpx.Response(302, headers={"Location": "/main"}),
            httpx.Response(302, headers={
                "Location": "https://sso.example.test/start?state=SECRET#SECRET",
                "Set-Cookie": "example=SECRET",
            }, text="SECRET"),
        ])
        headers = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
        first = await self.browser.get("/", headers=headers)
        self.assertEqual(first.headers["location"], "/main")
        response = await self.browser.get(first.headers["location"], headers=headers)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], TARGET + "/#")
        self.assertEqual(response.headers["referrer-policy"], "no-referrer")
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn("set-cookie", response.headers)
        self.assertFalse(response.content)
        self.assertEqual(self.calls, [TARGET + "/", TARGET + "/main"])
        self.proxy.collector.ingest_events.assert_called_once()
        self.assertEqual(self.proxy.status()["recent_redirects"][-1]["source"], "direct_login")
        self.assertNotIn("SECRET", str(self.proxy.status()))
        self.assertNotIn("sso.example.test", str(self.proxy.status()))

    async def test_no_external_login_navigation_for_forms_frames_or_ambiguous_responses(self):
        location = ("Location", "https://login.example.test/start")
        for method, dest, mode, extra in (
            ("POST", "document", "navigate", []),
            ("GET", "iframe", "navigate", []),
            ("GET", "empty", "cors", []),
            ("GET", "document", "cors", []),
            ("GET", "document", "navigate", [("Location", "/main")]),
            ("GET", "document", "navigate", [("Refresh", "0")]),
        ):
            with self.subTest(method=method, dest=dest, mode=mode, extra=extra):
                self.responses.append(httpx.Response(307, headers=[location, *extra]))
                response = await self.browser.request(method, "/main", headers={
                    "Sec-Fetch-Dest": dest, "Sec-Fetch-Mode": mode,
                })
                self.assertEqual(response.status_code, 502)
                self.assertNotIn("location", response.headers)

    async def test_www_notice_is_limited_to_browser_navigation(self):
        self.proxy.target_origin = "https://example.test"
        self.proxy.target_host = "example.test"
        www = "https://www.example.test/"
        for method, dest, location in (
            ("POST", "document", www),
            ("GET", "empty", www),
            ("GET", "iframe", www),
            ("GET", "document", "https://www.example.test.other.test/"),
            ("GET", "document", "http://www.example.test/"),
            ("GET", "document", "https://www.example.test:8443/"),
            ("GET", "document", "https://user@www.example.test/"),
        ):
            with self.subTest(method=method, dest=dest, location=location):
                self.responses.append(httpx.Response(302, headers={"Location": location}))
                response = await self.browser.request(
                    method, "/main", headers={"Sec-Fetch-Dest": dest, "Accept": "text/html"},
                )
                self.assertEqual(response.status_code, 502)
                self.assertNotIn("location", response.headers)
                self.assertNotIn("<a ", response.text)

    async def test_same_origin_location_preserves_status_and_local_authority(self):
        for status in (301, 302, 303, 307, 308):
            self.responses.append(httpx.Response(status, headers={"Location": "//192.0.2.10:8443/main"}))
            response = await self.browser.get("/", headers={"host": "localhost.other.test:8081"})
            self.assertEqual(response.status_code, status)
            self.assertEqual(response.headers["location"], LOCAL + "/main")

    async def test_different_port_or_protocol_is_not_the_same_origin(self):
        for value in ("//192.0.2.10/main", "http://192.0.2.10:8443/main"):
            self.responses.append(httpx.Response(302, headers={"location": value}))
            self.assertEqual((await self.browser.get("/")).status_code, 502)

    async def test_created_does_not_change_routing(self):
        self.responses.extend([
            httpx.Response(201, headers={"Location": "https://other.test/resource"}),
            httpx.Response(200),
        ])
        self.assertEqual((await self.browser.post("/")).status_code, 201)
        await self.browser.get("/main")
        self.assertEqual(self.calls[-1], TARGET + "/main")
        self.assertFalse(self.proxy.status()["recent_redirects"])

    async def test_external_refresh_is_blocked_even_on_200(self):
        self.responses.extend([
            httpx.Response(200, headers={"refresh": "1; URL='//other.test/SECRET'"}),
            httpx.Response(200, headers={"content-type": "text/html"},
                           text='<meta content="1;url=//other.test/SECRET" HTTP-EQUIV="Refresh">'),
        ])
        for source in ("Refresh", "meta refresh"):
            response = await self.browser.get("/main")
            self.assertEqual(response.status_code, 502)
            self.assertNotIn("refresh", response.headers)
            self.assertNotIn("SECRET", response.text)
            self.assertEqual(self.proxy.status()["recent_redirects"][-1]["source"], source)

    async def test_conflicting_headers_cannot_trigger_navigation(self):
        for code, name, first, second in (
            (302, "Location", "/main", "//other.test/"),
            (200, "Refresh", "1", "1; url=//other.test/"),
        ):
            self.responses.append(httpx.Response(code, headers=[(name, first), (name, second)]))
            response = await self.browser.get("/")
            self.assertEqual(response.status_code, 502)
            self.assertNotIn(name, response.headers)

    async def test_meta_refresh_in_a_comment_is_not_a_redirect(self):
        self.responses.append(httpx.Response(
            200, headers={"Content-Type": "text/html"},
            text='<!-- <meta http-equiv="refresh" content="0; url=//other.test"> -->',
        ))
        response = await self.browser.get("/main", headers={"Sec-Fetch-Dest": "document"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.proxy.status()["recent_redirects"][-1]["source"], "document")

    async def test_refresh_and_document_diagnostics_are_bounded(self):
        self.responses.append(httpx.Response(200, headers={"Refresh": "1; URL=" + TARGET + "/main"}))
        self.assertEqual((await self.browser.get("/")).headers["refresh"], "1; url=" + LOCAL + "/main")
        for _ in range(10):
            self.responses.append(httpx.Response(200, text="ok"))
            await self.browser.get("/main?key=SECRET", headers={"Sec-Fetch-Dest": "document"})
        events = self.proxy.status()["recent_redirects"]
        self.assertEqual(len(events), 8)
        self.assertEqual(events[-1]["source"], "document")
        self.assertNotIn("SECRET", str(events))

    async def test_local_path_cannot_override_upstream(self):
        response = await self.browser.get("/__hyena_ext/https/other.test/main")
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.calls)
