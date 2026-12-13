import asyncio
from dataclasses import replace

import httpx

from openappsec_ui.crowdsec import CrowdSecClient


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
        return [await c.is_banned("198.51.100.9"), await c.is_banned("192.0.2.7"),
                await c.is_banned("198.51.100.9")]

    assert asyncio.run(go()) == [True, False, True]
    assert len(calls) == 2
    assert calls[0].url.path == "/v1/decisions"
    assert calls[0].headers["x-api-key"] == "k-123"


def test_crowdsec_captcha_is_not_ban(settings):
    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=[{"type": "captcha"}])))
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
    c = CrowdSecClient(configured(settings), transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>")))
    assert asyncio.run(c.is_banned("192.0.2.7")) is None
