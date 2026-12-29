# Local deployment

Requirements: Python 3.11+, Git; Docker optional.

1. Create and activate a virtual environment.
2. `python -m pip install -e '.[dev]'`
3. `pytest -v`
4. `uvicorn sentinelai.api:app --reload`
5. Open `/docs` on localhost:8000.

Docker: `docker compose up --build`. The container runs non-root, drops capabilities and uses a read-only root filesystem; audit data is in a named volume.
