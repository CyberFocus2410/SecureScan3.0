from pathlib import Path
import os
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path.cwd() / "backend"))
with TemporaryDirectory(prefix="securescan-phase015-rq-") as scratch:
    os.environ.update(ENVIRONMENT="test", DATABASE_URL="sqlite:///" + (Path(scratch) / "rq.db").as_posix())
    from redis import Redis
    from rq import Queue, SimpleWorker
    from rq.timeouts import TimerDeathPenalty
    import app.main  # Initialize the test schema.
    from app.core.db import SessionLocal, engine
    from app.models.models import AuditModel, RepositoryModel, RepositoryAccessModel
    from app.workers.audit_worker import execute_import_pipeline

    try:
        with Redis.from_url("redis://127.0.0.1:49886/0") as connection:
            assert connection.ping()
            with SessionLocal() as db:
                repo = RepositoryModel(github_owner="example", github_repo="synthetic", canonical_url="https://github.com/example/synthetic")
                db.add(repo)
                db.flush()
                db.add(RepositoryAccessModel(repository_id=repo.id, session_id="synthetic"))
                audit = AuditModel(repository_id=repo.id, session_id="synthetic", scopes=["SECURITY"])
                db.add(audit)
                db.commit()
                audit_id = audit.id

            queue = Queue("phase-015-fixtures", connection=connection)
            queued = queue.enqueue(execute_import_pipeline, audit_id)
            cancelled = queue.enqueue(execute_import_pipeline, audit_id)
            failed = queue.enqueue("operator.truediv", 1, 0)
            cancelled.cancel()
            with patch("app.workers.audit_worker.clone_shallow_worktree", side_effect=AssertionError("unexpected source import")) as importer:
                class FixtureWorker(SimpleWorker):
                    death_penalty_class = TimerDeathPenalty

                FixtureWorker([queue], connection=connection).work(burst=True, logging_level="CRITICAL")
                importer.assert_not_called()
            assert queued.get_status() == "finished", queued.exc_info
            assert cancelled.get_status() == "canceled"
            assert failed.get_status() == "failed"
            with SessionLocal() as db:
                audit = db.get(AuditModel, audit_id)
                assert audit.status == "FAILED"
                assert [event.state for event in audit.events] == ["UNAVAILABLE"]
            print("Redis/RQ fixture: stale audit rejected before source import; cancelled job stayed cancelled; failure recorded")
    finally:
        engine.dispose()
