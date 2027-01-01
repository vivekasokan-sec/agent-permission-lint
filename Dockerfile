FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

WORKDIR /src
COPY requirements/dev.lock ./
RUN python -m pip install --require-hashes --no-cache-dir -r requirements/dev.lock
COPY . .
RUN python -m pip install --no-deps --no-build-isolation --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin apl \
    && chown -R apl:apl /src
USER apl
CMD ["sh", "-c", "ruff check . && ruff format --check . && mypy src && pytest"]
