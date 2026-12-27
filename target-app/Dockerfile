# Build context: repo root
FROM python:3.12-slim
WORKDIR /app
COPY shared/schemas/python /shared
COPY target-app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt /shared
COPY target-app/app app
# Created here, not copied: a local database must never enter an image layer.
RUN mkdir -p data
# SQLite also creates journal files, so nobody (65534) must own the folder, not only the database.
RUN chown -R 65534:65534 data
USER nobody
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
