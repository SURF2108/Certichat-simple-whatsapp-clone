FROM node:24-alpine AS frontend-build

WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim

WORKDIR /app

# Install build dependencies for cryptography & argon2
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
COPY --from=frontend-build /app/app/static/dist/ app/static/dist/

# Persistent directories for SQLite database and CA keys
RUN mkdir -p instance ca_private

ENV FLASK_ENV=production
ENV PYTHONUNBUFFERED=1
ENV PORT=5000

EXPOSE 5000

# Run with Gunicorn using threaded workers compatible with simple-websocket
CMD ["sh", "-c", "gunicorn --worker-class gthread -w 1 --threads 100 -b 0.0.0.0:${PORT:-5000} wsgi:app"]
