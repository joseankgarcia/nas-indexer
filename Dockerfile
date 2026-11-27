FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY nas_indexer/ /app/nas_indexer/

USER 65532:65532
ENTRYPOINT ["python", "-m", "nas_indexer", "--require-non-root"]
CMD ["--source", "/source", "--output", "/vault", "--state", "/state/index.sqlite3"]
