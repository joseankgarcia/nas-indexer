FROM python:3.11-slim-bookworm

# Owner-run builds must record the resolved base image and package inventory.
# poppler-utils provides the maintained native searchable-PDF extractor used by
# the bounded, no-shell converter. No host package installation is required.
RUN apt-get update \
    && apt-get install --no-install-recommends -y poppler-utils \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY nas_indexer/ /app/nas_indexer/

USER 65532:65532
ENTRYPOINT ["python", "-m", "nas_indexer", "--require-non-root"]
CMD ["--source", "/source", "--output", "/vault", "--state", "/state/index.sqlite3"]
