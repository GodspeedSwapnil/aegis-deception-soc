# Build context: repo root
FROM python:3.12-slim
WORKDIR /app
COPY shared/schemas/python /shared
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt /shared
COPY backend/app app
USER nobody
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
