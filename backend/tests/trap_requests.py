"""One request per trap type, shared by the proxy and live-feed tests."""

TRAP_REQUESTS = {
    "decoy_endpoint": {"method": "GET", "url": "/proxy/api/v1/admin/export-users"},
    "breadcrumb_file": {
        "method": "GET",
        "url": "/proxy/static/%2e%2e/backup/.env.production.bak",
    },
    "api_key": {
        "method": "POST",
        "url": "/proxy/api/payments",
        "headers": {"X-API-Key": "nvp_live_4f9c2b7e8a1d6035c2e9"},
        "json": {"amount": 10},
    },
    "canary_record": {"method": "GET", "url": "/proxy/api/accounts?id=ACC-7F3K-99421-QX"},
}
