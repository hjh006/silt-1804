FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY wheels.lock ./
RUN python -m pip install --only-binary=:all: --no-cache-dir --require-hashes -r wheels.lock && python -m pip check
COPY --chown=10001:10001 shield ./shield
COPY --chown=10001:10001 sdk ./sdk
COPY --chown=10001:10001 docs/openapi.json ./docs/openapi.json
COPY --chown=10001:10001 tests ./tests
COPY --chown=10001:10001 serve.py verify.py migrate.py bootstrap.py ./
USER 10001:10001
RUN python -B -c "import os, asyncpg, valkey, fastapi; from shield.field_aead import field_cipher; field_cipher(os.urandom(32))"
CMD ["python","-B","serve.py","--compose"]
