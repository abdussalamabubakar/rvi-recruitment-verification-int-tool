from datetime import UTC, datetime, timedelta

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from . import policy
from .ai import provider
from .ai import settings as ai_settings
from .celery_app import collect_task, reverdict_task, text_pipeline_task, verify_task
from .db import get_session
from .models import CollectionRun, Investigation, Screenshot
from .schemas import (
    AISettingsUpdate,
    ClaimCreate,
    ClaimOut,
    InvestigationCreate,
    InvestigationOut,
    UserEvidenceCreate,
    VerificationCreate,
)
from .services import (
    add_user_claim,
    add_user_evidence,
    create_investigation,
    create_verification,
    decode_data_url,
    delete_investigation,
)

app = FastAPI(
    title="RVI — Recruitment Verification & Intelligence",
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(_request, exc: RequestValidationError):
    # Pydantic's default error payload includes the rejected `input` value.
    # Recruitment messages may contain sensitive data, so return diagnostics
    # without echoing any submitted value or parser context.
    detail = [
        {key: error[key] for key in ("type", "loc", "msg") if key in error}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": detail})

RUN_STALE_AFTER = timedelta(minutes=3)
MAX_MANUAL_RETRIES = 2


def mark_stale_run_failed(session: Session, item: Investigation) -> None:
    run = session.query(CollectionRun).filter_by(investigation_id=item.id).first()
    if run is None or run.status != "running" or run.started_at is None:
        return
    started_at = run.started_at
    if started_at.tzinfo is None:
        started_at = started_at.replace(tzinfo=UTC)
    if datetime.now(UTC) - started_at < RUN_STALE_AFTER:
        return
    now = datetime.now(UTC)
    run.status = "failed"
    run.completed_at = now
    run.source_outcomes = {"worker": "no completion recorded before the local task timeout"}
    item.run_status = "failed"
    session.commit()


def serialize(investigation: Investigation):
    # Every hard signal on the case now. A verdict written before one of them
    # was recorded is labelled as no longer standing, never rewritten.
    hard_now = [s.rule_id for s in investigation.signals if s.severity == "hard"]
    return {
        "id": investigation.id,
        "title": investigation.title,
        "created_at": investigation.created_at,
        "run_status": investigation.run_status,
        "assessment_state": investigation.assessment_state,
        "archived": investigation.archived,
        "artifacts": [{
            "id": a.id, "type": a.type, "origin": a.origin,
            "retained": a.retained, "created_at": a.created_at,
        } for a in investigation.artifacts],
        "claims": [{"id": c.id, "artifact_id": c.artifact_id, "text": c.text, "origin": c.origin, "status": c.status} for c in investigation.claims],
        "evidence": [{
            "id": e.id, "artifact_id": e.artifact_id, "kind": e.kind, "result": e.result, "relation": e.relation, "summary": e.summary,
            "source": e.source, "observed_at": e.observed_at, "limitations": e.limitations,
            "claim_ids": e.claim_ids, "metadata": e.metadata_json,
        } for e in investigation.evidence],
        "signals": [{
            "id": s.id, "rule_id": s.rule_id, "rule_version": s.rule_version,
            "category": s.category, "severity": s.severity,
            "explanation": s.explanation, "evidence_ids": s.evidence_ids,
        } for s in investigation.signals],
        "assessments": [{
            "id": a.id, "state": a.state, "explanation": a.explanation,
            "rule_version": a.rule_version, "evidence_ids": a.evidence_ids,
            "signal_ids": a.signal_ids, "generated_at": a.generated_at,
        } for a in sorted(investigation.assessments, key=lambda a: a.generated_at)],
        "runs": [{
            "id": r.id, "status": r.status, "attempt": r.attempt,
            "manual_retry_count": r.manual_retry_count,
            "started_at": r.started_at, "completed_at": r.completed_at,
            "source_outcomes": r.source_outcomes,
        } for r in investigation.runs],
        "screenshots": [{
            "id": s.id, "mime": s.mime, "created_at": s.created_at,
        } for s in investigation.screenshots],
        "ai_verdicts": [{
            "id": v.id, "model": v.model, "verdict": v.verdict, "confidence": v.confidence,
            "summary": v.summary, "reasons": v.reasons, "red_flags": v.red_flags,
            "green_flags": v.green_flags, "extracted": v.extracted, "created_at": v.created_at,
            "source_platform": v.source_platform, "x_source_check_unavailable": v.x_source_check_unavailable,
            "risk_score": v.risk_score, "primary_threat": v.primary_threat,
            "next_steps": v.next_steps, "report": v.report,
            "schema_version": v.schema_version, "prompt_hash": v.prompt_hash,
            "policy_version": v.policy_version, "policy": v.policy,
            "model_verdict": v.model_verdict, "model_risk_score": v.model_risk_score,
            "citations": v.citations, "structured_output": v.structured_output,
            "superseded_by": policy.superseded_by(v.verdict, v.risk_score, hard_now),
        } for v in sorted(investigation.ai_verdicts, key=lambda v: v.created_at)],
        "link_checks": [{
            "id": c.id, "url": c.url, "final_url": c.final_url, "http_status": c.http_status,
            "title": c.title, "redirects": c.redirects, "content_type": c.content_type,
            "error": c.error, "checked_at": c.checked_at,
        } for c in sorted(investigation.link_checks, key=lambda c: c.checked_at)],
    }


@app.get("/api/health")
def health(session: Session = Depends(get_session)):
    try:
        session.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail={"status": "unavailable", "database": "unavailable", "broker": "unknown"}) from None
    try:
        with collect_task.app.connection_for_read() as connection:
            connection.ensure_connection(max_retries=0)
    except Exception:
        raise HTTPException(status_code=503, detail={"status": "unavailable", "database": "ok", "broker": "unavailable"}) from None
    return {"status": "ok", "database": "ok", "broker": "ok"}


@app.get("/api/mode")
def mode():
    return {"deployment": "local"}


# ------------------------------------------------------------ case endpoints

@app.post("/api/investigations", response_model=InvestigationOut, status_code=202)
def create(
    payload: InvestigationCreate,
    request: Request,
    request_key: str | None = Header(default=None, alias="Idempotency-Key"),
    session: Session = Depends(get_session),
):
    if request_key is not None and (not request_key.strip() or len(request_key) > 80):
        raise HTTPException(status_code=422, detail="Idempotency-Key must contain 1 to 80 characters")
    investigation, run_id, created = create_investigation(session, payload.message, payload.title, request_key)
    run = session.get(CollectionRun, run_id) if run_id else None
    should_enqueue = created or (run is not None and run.status == "queued")
    if should_enqueue:
        try:
            text_pipeline_task.delay(investigation.id, payload.message)
        except Exception:
            # On first enqueue, preserve a visible failure. For an idempotent
            # replay, leave an already-queued run untouched: a prior enqueue
            # may have succeeded before the caller lost its connection, and a
            # later replay can safely try again because workers are idempotent.
            if created:
                run = session.get(CollectionRun, run_id)
                run.status = "failed"
                run.completed_at = datetime.now(UTC)
                run.source_outcomes = {"queue": "unavailable"}
                investigation.run_status = "failed"
                session.commit()
    session.expire_all()
    investigation = session.get(Investigation, investigation.id)
    return serialize(investigation)


@app.post("/api/investigations/verify", response_model=InvestigationOut, status_code=202)
def verify(
    payload: VerificationCreate,
    request: Request,
    request_key: str | None = Header(default=None, alias="Idempotency-Key"),
    session: Session = Depends(get_session),
):
    if request_key is not None and (not request_key.strip() or len(request_key) > 80):
        raise HTTPException(status_code=422, detail="Idempotency-Key must contain 1 to 80 characters")
    try:
        image_bytes, mime = decode_data_url(payload.image)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    investigation, run_id, created = create_verification(
        session, image_bytes, mime, payload.text, payload.title, request_key,
    )
    run = session.get(CollectionRun, run_id) if run_id else None
    should_enqueue = created or (run is not None and run.status == "queued")
    if should_enqueue:
        try:
            verify_task.delay(investigation.id)
        except Exception:
            if created:
                run = session.get(CollectionRun, run_id)
                run.status = "failed"
                run.completed_at = datetime.now(UTC)
                run.source_outcomes = {"queue": "unavailable"}
                investigation.run_status = "failed"
                session.commit()
    session.expire_all()
    investigation = session.get(Investigation, investigation.id)
    return serialize(investigation)


@app.get("/api/screenshots/{screenshot_id}/image")
def screenshot_image(screenshot_id: str, session: Session = Depends(get_session)):
    shot = session.get(Screenshot, screenshot_id)
    if shot is None:
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return Response(content=shot.data, media_type=shot.mime, headers={"Cache-Control": "private, max-age=3600"})


@app.get("/api/settings/ai")
def read_ai_settings():
    return ai_settings.public_view()


@app.put("/api/settings/ai")
def write_ai_settings(payload: AISettingsUpdate):
    try:
        saved = ai_settings.save_ai_settings(payload.base_url, payload.api_key, payload.model, payload.xai_api_key)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if not saved["api_key"]:
        raise HTTPException(status_code=422, detail="An API key is required")
    return ai_settings.public_view()


@app.get("/api/settings/ai/models")
def list_ai_models():
    stored = ai_settings.load_ai_settings()
    if stored is None:
        return {"configured": False, "models": [], "default": ""}
    try:
        models = provider.list_models(stored["base_url"], stored["api_key"])
    except Exception:
        return {"configured": True, "models": [], "default": ""}
    return {"configured": True, "models": models, "default": provider.pick_default_model(models, ai_settings.MODEL_PREFERENCES) or stored["model"]}


@app.get("/api/settings/ocr")
def read_ocr_settings():
    from .ocr import ocr_available
    return {"available": ocr_available()}


@app.post("/api/ocr")
def run_ocr(payload: VerificationCreate, session: Session = Depends(get_session)):
    try:
        image_bytes, _mime = decode_data_url(payload.image)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    from .ocr import extract_text
    try:
        text = extract_text(image_bytes)
    except ImportError:
        raise HTTPException(status_code=503, detail="Offline OCR is not installed on this instance") from None
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"OCR failed: {str(exc).strip()[:180]}") from None
    return {"text": text}


@app.get("/api/investigations")
def list_investigations(
    response: Response,
    request: Request,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    archived: bool = Query(default=False),
    session: Session = Depends(get_session),
):
    rows = (
        session.query(Investigation)
        .filter_by(archived=archived)
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .offset(offset)
        .limit(limit + 1)
        .all()
    )
    has_more = len(rows) > limit
    items = rows[:limit]
    response.headers["X-Has-More"] = str(has_more).lower()
    for item in items:
        mark_stale_run_failed(session, item)
    return [serialize(item) for item in items]


@app.get("/api/investigations/{investigation_id}", response_model=InvestigationOut)
def read(investigation_id: str, request: Request, session: Session = Depends(get_session)):
    item = session.get(Investigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    mark_stale_run_failed(session, item)
    return serialize(item)


@app.post("/api/investigations/{investigation_id}/reverdict", response_model=InvestigationOut, status_code=202)
def reverdict(investigation_id: str, session: Session = Depends(get_session)):
    item = session.get(Investigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
    if run is None or run.status != "succeeded":
        raise HTTPException(status_code=409, detail="Finish the current verification before updating its verdict") from None
    try:
        reverdict_task.delay(investigation_id)
    except Exception:
        run.status = "failed"
        run.completed_at = datetime.now(UTC)
        run.source_outcomes = {"reverdict": "queue unavailable"}
        item.run_status = "failed"
        session.commit()
    session.expire_all()
    item = session.get(Investigation, investigation_id)
    return serialize(item)


@app.post("/api/investigations/{investigation_id}/archive", response_model=InvestigationOut)
def set_archive(investigation_id: str, request: Request, archived: bool = Query(default=True), session: Session = Depends(get_session)):
    item = session.get(Investigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    item.archived = archived
    session.commit()
    session.expire_all()
    item = session.get(Investigation, investigation_id)
    return serialize(item)


@app.post("/api/investigations/{investigation_id}/claims", response_model=ClaimOut, status_code=201)
def add_claim(investigation_id: str, payload: ClaimCreate, request: Request, session: Session = Depends(get_session)):
    if session.get(Investigation, investigation_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    claim = add_user_claim(session, investigation_id, payload.text)
    if claim is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"id": claim.id, "artifact_id": claim.artifact_id, "text": claim.text, "origin": claim.origin, "status": claim.status}


@app.post("/api/investigations/{investigation_id}/evidence", status_code=201)
def add_evidence(investigation_id: str, payload: UserEvidenceCreate, request: Request, session: Session = Depends(get_session)):
    if session.get(Investigation, investigation_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    evidence, error = add_user_evidence(session, investigation_id, payload)
    if error == "not_found":
        raise HTTPException(status_code=404, detail="Investigation not found")
    if error == "invalid_claim_reference":
        raise HTTPException(status_code=422, detail="Every linked claim must belong to this investigation")
    return {
        "id": evidence.id, "artifact_id": evidence.artifact_id, "kind": evidence.kind,
        "result": evidence.result, "relation": evidence.relation, "summary": evidence.summary,
        "source": evidence.source, "observed_at": evidence.observed_at,
        "limitations": evidence.limitations, "claim_ids": evidence.claim_ids,
    }


@app.post("/api/investigations/{investigation_id}/retry", response_model=InvestigationOut, status_code=202)
def retry(investigation_id: str, session: Session = Depends(get_session)):
    item = session.get(Investigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    mark_stale_run_failed(session, item)
    run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
    if run is None or run.status != "failed":
        raise HTTPException(status_code=409, detail="Only a failed or timed-out local run can be retried")
    if run.manual_retry_count >= MAX_MANUAL_RETRIES:
        raise HTTPException(status_code=409, detail="This run has reached its limit of two manual retries")
    run.manual_retry_count += 1
    run.status = "queued"
    run.started_at = None
    run.completed_at = None
    item.run_status = "queued"
    task = collect_task
    if "reverdict" in (run.source_outcomes or {}):
        task = reverdict_task
    elif (run.input_features or {}).get("mode") == "ai_verify":
        task = verify_task
    try:
        task.delay(item.id)
    except Exception:
        run.status = "failed"
        run.completed_at = datetime.now(UTC)
        run.source_outcomes = {"queue": "unavailable"}
        item.run_status = "failed"
        session.commit()
    session.commit()
    session.expire_all()
    item = session.get(Investigation, item.id)
    return serialize(item)


@app.delete("/api/investigations/{investigation_id}", status_code=204)
def remove(investigation_id: str, request: Request, session: Session = Depends(get_session)):
    if session.get(Investigation, investigation_id) is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    delete_investigation(session, investigation_id)
    return Response(status_code=204)


@app.get("/api/investigations/{investigation_id}/export")
def export(investigation_id: str, request: Request, session: Session = Depends(get_session)):
    item = session.get(Investigation, investigation_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return JSONResponse(
        content=jsonable_encoder(serialize(item)),
        headers={"Content-Disposition": f'attachment; filename="investigation-{item.id[:8]}.json"'},
    )
