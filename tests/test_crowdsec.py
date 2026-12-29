import asyncio
from dataclasses import replace

import httpx

from oas_waf_control.crowdsec import CrowdSecClient


def configured(settings):
    return replace(settings, crowdsec_lapi_url="http://lapi.example.com:8080", crowdsec_bouncer_key="k-123")


def test_crowdsec_banned_and_cache(settings):
    calls = []

    def handler(request):
        calls.append(request)
        if request.url.params["ip"] == "198.51.100.9":
            return httpx.Response(200, json=[{"type": "ban", "value": "198.51.100.9", "duration": "3h"}])
        return httpx.Response(200, text="null")

    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(handler))

    async def go():
        return [await c.is_banned("198.51.100.9"), await c.is_banned("192.0.2.7"), await c.is_banned("198.51.100.9")]

    assert asyncio.run(go()) == [True, False, True]
    assert len(calls) == 2
    assert calls[0].url.path == "/v1/decisions"
    assert calls[0].headers["x-api-key"] == "k-123"


def test_crowdsec_captcha_is_not_ban(settings):
    c = CrowdSecClient(
        configured(settings), transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[{"type": "captcha"}]))
    )
    assert asyncio.run(c.is_banned("192.0.2.7")) is False


def test_crowdsec_unconfigured_none(settings):
    def handler(request):
        raise AssertionError("must not be called")

    c = CrowdSecClient(settings, transport=httpx.MockTransport(handler))
    assert not c.configured
    assert asyncio.run(c.is_banned("192.0.2.7")) is None


def test_crowdsec_error_none_not_cached(settings):
    answers = [httpx.Response(500), httpx.Response(200, text="null")]
    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(lambda r: answers.pop(0)))

    async def go():
        return [await c.is_banned("192.0.2.7"), await c.is_banned("192.0.2.7")]

    assert asyncio.run(go()) == [None, False]


def test_crowdsec_bad_json_none(settings):
    c = CrowdSecClient(
        configured(settings), transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>"))
    )
    assert asyncio.run(c.is_banned("192.0.2.7")) is None


def test_crowdsec_says_why_it_failed_and_logs_it_once(settings, caplog):
    import logging

    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(lambda r: httpx.Response(403)))

    async def go():
        return [await c.is_banned("192.0.2.7"), await c.is_banned("192.0.2.8")]

    with caplog.at_level(logging.WARNING, logger="oas_waf_control.crowdsec"):
        assert asyncio.run(go()) == [None, None]
    assert "OAS_CONTROL_CROWDSEC_BOUNCER_KEY" in c.last_error and "403" in c.last_error
    assert len([r for r in caplog.records if r.name == "oas_waf_control.crowdsec"]) == 1


def test_crowdsec_error_clears_after_an_answer(settings):
    answers = [httpx.Response(502), httpx.Response(200, text="[]")]
    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(lambda r: answers.pop(0)))
    assert asyncio.run(c.is_banned("192.0.2.7")) is None
    assert c.last_error == "HTTP 502"
    assert asyncio.run(c.is_banned("192.0.2.7")) is False
    assert c.last_error == ""


def test_crowdsec_cache_is_bounded(settings, monkeypatch):
    from oas_waf_control import crowdsec

    monkeypatch.setattr(crowdsec, "CACHE_SIZE", 3)
    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(lambda r: httpx.Response(200, text="[]")))

    async def go():
        for i in range(5):
            await c.is_banned(f"192.0.2.{i}")

    asyncio.run(go())
    assert list(c._cache) == ["192.0.2.2", "192.0.2.3", "192.0.2.4"]


def test_crowdsec_that_does_not_answer_is_left_alone_for_a_while(settings, monkeypatch):
    """A page asks for many addresses: it must not wait for the time limit again and again."""
    from oas_waf_control import crowdsec

    calls, clock = [], [1000.0]
    monkeypatch.setattr(crowdsec.time, "monotonic", lambda: clock[0])

    async def handler(request):
        calls.append(request)
        if clock[0] > 1000:
            return httpx.Response(200, text="[]")
        await asyncio.sleep(0)
        raise httpx.ConnectTimeout("no answer")

    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(handler))

    async def page():
        return await asyncio.gather(*(c.is_banned(f"192.0.2.{i}") for i in range(50)))

    async def go():
        assert await page() == [None] * 50 and len(calls) == crowdsec.PARALLEL
        assert await page() == [None] * 50 and len(calls) == crowdsec.PARALLEL
        assert "ConnectTimeout" in c.last_error
        clock[0] += crowdsec.PAUSE_SECONDS + 1
        assert await page() == [False] * 50 and c.last_error == ""

    asyncio.run(go())
