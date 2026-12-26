import pytest


@pytest.mark.real_redis_client
def test_health_reports_redis_and_bus_mode(client):
    assert client.get("/health").json() == {
        "status": "ok",
        "service": "backend",
        "redis": "down",
        "bus_mode": "memory",
    }
