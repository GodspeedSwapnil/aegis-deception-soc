from fastapi import FastAPI

# Swagger/ReDoc load assets from a CDN, which breaks the offline rule.
app = FastAPI(title="Mock Fintech Portal", docs_url=None, redoc_url=None)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "target-app"}
