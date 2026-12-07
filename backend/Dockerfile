FROM python:3.14.7-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libyara-dev && rm -rf /var/lib/apt/lists/*
COPY requirements /build/requirements
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements/runtime-lock-py314.txt
FROM python:3.14.7-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app/backend
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libyara10 && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home shield
COPY --from=build /wheels /wheels
COPY requirements /app/backend/requirements
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements/runtime-lock-py314.txt && rm -rf /wheels
COPY --chown=shield:shield . /app/backend
RUN mkdir -p /app/private_media /app/run && chown -R shield:shield /app/private_media /app/run
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "config.wsgi:application", "--config", "gunicorn.conf.py"]
