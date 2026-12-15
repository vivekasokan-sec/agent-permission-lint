FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /src
COPY requirements/dev.lock ./
RUN python -m pip install --require-hashes --no-cache-dir -r requirements/dev.lock
COPY . .
RUN python -m pip install --no-deps --no-build-isolation --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin apl \
    && chown -R apl:apl /src
USER apl
CMD ["sh", "-c", "ruff check . && ruff format --check . && mypy src && pytest"]
