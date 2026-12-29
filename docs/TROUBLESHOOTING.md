# Troubleshooting

- Module not found: activate `.venv`, then reinstall with `pip install -e '.[dev]'`.
- Port busy: `uvicorn sentinelai.api:app --port 8010`.
- Audit verify false: inspect the configured audit file; do not edit it manually.
- Docker unavailable: start Docker Desktop/Engine and retry `docker compose up --build`.
