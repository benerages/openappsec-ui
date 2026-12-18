def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"


def test_healthz_fails_without_a_usable_database(client):
    import os

    path = client.app.state.store._path
    os.rename(path, path + ".moved")  # the volume went away
    r = client.get("/healthz")
    assert r.status_code == 503 and r.text == "database unavailable"
