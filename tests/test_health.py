def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"
