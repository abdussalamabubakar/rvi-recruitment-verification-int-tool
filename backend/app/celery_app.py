from celery import Celery
from datetime import datetime, timezone
from .config import CELERY_BROKER_URL, CELERY_RESULT_BACKEND, CELERY_TASK_ALWAYS_EAGER
from kombu.exceptions import OperationalError as BrokerOperationalError
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.exc import OperationalError as DatabaseOperationalError

celery = Celery("recruitment_tool", broker=CELERY_BROKER_URL, backend=CELERY_RESULT_BACKEND)
celery.conf.update(
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_soft_time_limit=45,
    task_time_limit=60,
    worker_prefetch_multiplier=1,
    task_always_eager=CELERY_TASK_ALWAYS_EAGER,
    task_eager_propagates=True,
)


@celery.task(
    bind=True,
    autoretry_for=(ConnectionError, TimeoutError, BrokerOperationalError, RedisConnectionError, DatabaseOperationalError),
    retry_backoff=True,
    retry_jitter=True,
    max_retries=2,
)
def collect_task(self, investigation_id: str):
    from .services import collect_investigation
    try:
        collect_investigation(investigation_id)
    except Exception:
        from .db import SessionLocal
        from .models import CollectionRun, Investigation

        with SessionLocal() as session:
            investigation = session.get(Investigation, investigation_id)
            run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).first()
            if investigation is not None and run is not None:
                investigation.run_status = "failed"
                run.status = "failed"
                run.completed_at = datetime.now(timezone.utc)
                run.source_outcomes = {"local_text_rules": "failed"}
                session.commit()
        raise


@celery.task(
    bind=True,
    autoretry_for=(ConnectionError, TimeoutError, BrokerOperationalError, RedisConnectionError, DatabaseOperationalError),
    retry_backoff=True,
    retry_jitter=True,
    max_retries=2,
    soft_time_limit=180,
    time_limit=210,
)
def verify_task(self, investigation_id: str):
    from .services import run_ai_verification
    try:
        run_ai_verification(investigation_id)
    except Exception:
        from .db import SessionLocal
        from .models import CollectionRun, Investigation

        with SessionLocal() as session:
            investigation = session.get(Investigation, investigation_id)
            run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).first()
            if investigation is not None and run is not None:
                investigation.run_status = "failed"
                run.status = "failed"
                run.completed_at = datetime.now(timezone.utc)
                run.source_outcomes = {"ai_verification": "unexpected task failure"}
                session.commit()
        raise


@celery.task(
    bind=True,
    autoretry_for=(ConnectionError, TimeoutError, BrokerOperationalError, RedisConnectionError, DatabaseOperationalError),
    retry_backoff=True,
    retry_jitter=True,
    max_retries=2,
    soft_time_limit=240,
    time_limit=270,
)
def text_pipeline_task(self, investigation_id: str, message: str):
    from .services import run_text_pipeline
    try:
        run_text_pipeline(investigation_id, message)
    except Exception:
        from .db import SessionLocal
        from .models import CollectionRun, Investigation

        with SessionLocal() as session:
            investigation = session.get(Investigation, investigation_id)
            run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).first()
            if investigation is not None and run is not None and run.status == "running":
                investigation.run_status = "failed"
                run.status = "failed"
                run.completed_at = datetime.now(timezone.utc)
                run.source_outcomes = {"local_text_rules": "failed"}
                session.commit()
        raise


@celery.task(
    bind=True,
    autoretry_for=(ConnectionError, TimeoutError, BrokerOperationalError, RedisConnectionError, DatabaseOperationalError),
    retry_backoff=True,
    retry_jitter=True,
    max_retries=2,
    soft_time_limit=180,
    time_limit=210,
)
def reverdict_task(self, investigation_id: str):
    from .services import run_reverdict
    try:
        run_reverdict(investigation_id)
    except Exception:
        from .db import SessionLocal
        from .models import CollectionRun, Investigation

        with SessionLocal() as session:
            investigation = session.get(Investigation, investigation_id)
            run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).first()
            if investigation is not None and run is not None:
                investigation.run_status = "failed"
                run.status = "failed"
                run.completed_at = datetime.now(timezone.utc)
                run.source_outcomes = {"reverdict": "unexpected task failure"}
                session.commit()
        raise
