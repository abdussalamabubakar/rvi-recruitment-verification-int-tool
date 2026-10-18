import base64
import binascii
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .ai.settings import ALLOWED_IMAGE_MIMES, MAX_IMAGE_BYTES
from .linkcheck import MAX_LINKS_PER_CASE, check_link
from .models import Artifact, Assessment, AIVerdict, Claim, CollectionRun, Evidence, Investigation, LinkCheck, Signal, Screenshot

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>()\[\]{}\"']+")
MAX_EMAIL_CANDIDATES = 50
MAX_HOST_CANDIDATES = 50
RISK_PATTERNS = [
    ("upfront_payment", re.compile(r"(?i)\b(application|training|equipment|processing|placement) fee\b|\bpay (?:a|the) fee\b")),
    ("money_movement", re.compile(r"(?i)\b(receive|deposit|cash|process|transfer|forward) (?:the )?(?:money|funds|payment|check|cheque)\b")),
    ("crypto_or_task_deposit", re.compile(r"(?i)\b(crypto|cryptocurrency|recharge|top.?up|pay to withdraw|task commission)\b")),
    ("sensitive_data_request", re.compile(r"(?i)\b(one.?time code|verification code|bank account|card number|password|social security number|national id)\b")),
    ("urgency", re.compile(r"(?i)\b(act now|immediately|within \d+ hours|urgent response|limited time)\b")),
]

# X/Twitter source detection (docs/IMPLEMENTATION_GROK_X_ROUTING.md). Claims
# that originate from or reference X are routed to Grok, which can read X
# itself; every other claim stays on the default chain.
X_URL_RE = re.compile(r"(?i)\b(?:x\.com|twitter\.com|t\.co|pic\.twitter\.com|mobile\.twitter\.com|vxtwitter\.com|fixupx\.com)/")
X_KEYWORD_RE = re.compile(r"(?i)\b(?:twitter|tweets?|tweeted|tweeting)\b")
X_UI_MARKERS = ("repost", "retweet", "quote post", "show this thread", "follows you")
HANDLE_RE = re.compile(r"(?<![\w@])@[A-Za-z0-9_]{3,15}\b")


def x_source_signal(text: str, ocr_text: str | None) -> str:
    """Return "x", "other", or "ambiguous" for one claim. Link hosts and
    explicit Twitter/tweet wording are decisive; screenshot OCR needs an
    @handle plus a clear X-UI marker. Two or more handles without a marker
    stay "ambiguous" so a cheap vision sniff can decide."""
    combined = (text or "") + "\n" + (ocr_text or "")
    if X_URL_RE.search(combined) or X_KEYWORD_RE.search(combined):
        return "x"
    if ocr_text:
        handles = HANDLE_RE.findall(ocr_text)
        markers = [m for m in X_UI_MARKERS if m in ocr_text.lower()]
        if markers and handles:
            return "x"
        if len(handles) >= 2:
            return "ambiguous"
    return "other"


def features_for_text(message: str, tolerate_missing_spaces: bool = False) -> dict:
    emails = sorted(set(EMAIL_RE.findall(message)))
    hosts = set()
    for url in URL_RE.findall(message):
        try:
            host = urlsplit(url.rstrip(".,;!?:")).hostname
        except ValueError:
            host = None
        if host:
            hosts.add(host.lower().rstrip("."))
    email_candidates = emails[:MAX_EMAIL_CANDIDATES]
    host_candidates = sorted(hosts)[:MAX_HOST_CANDIDATES]
    risk_codes = [code for code, pattern in RISK_PATTERNS if pattern.search(message)]
    if tolerate_missing_spaces:
        # OCR sometimes returns a long run without spaces, which defeats \b
        # boundaries; retry each unmatched pattern against the de-spaced text.
        squashed = re.sub(r"\s+", "", message)
        for code, pattern in RISK_PATTERNS:
            if code in risk_codes:
                continue
            de_spaced = re.compile(pattern.pattern.replace(" ", "").replace("\\b", ""), re.IGNORECASE)
            if de_spaced.search(squashed):
                risk_codes.append(code)
    return {
        "has_email": bool(EMAIL_RE.search(message)),
        "has_url": bool(URL_RE.search(message)),
        "risk_codes": risk_codes,
        "omitted_candidate_count": {
            "email_addresses": max(0, len(emails) - len(email_candidates)),
            "link_hosts": max(0, len(hosts) - len(host_candidates)),
        },
        "email_candidates": email_candidates,
        "host_candidates": host_candidates,
    }


def apply_text_features(session: Session, investigation: Investigation, artifact: Artifact | None, features: dict) -> None:
    """Persist candidate claims and derived evidence/signals/assessment for one
    text feature set. Shared by the AI verification path and the offline OCR
    path; existing rows are never duplicated on retries."""
    artifact_id = artifact.id if artifact is not None else None
    for email in features.get("email_candidates", []):
        investigation.claims.append(Claim(text=f"Message includes contact address {email}", origin="parsed_candidate", artifact=artifact))
    for host in features.get("host_candidates", []):
        investigation.claims.append(Claim(text=f"Message includes a link to {host}", origin="parsed_candidate", artifact=artifact))
    for code in features.get("risk_codes", []):
        investigation.claims.append(Claim(
            text=f"Message may contain language associated with {code.replace('_', ' ')}",
            origin="parsed_candidate",
            artifact=artifact,
        ))
    session.flush()
    claims = session.query(Claim).filter_by(investigation_id=investigation.id).all()
    email_claim_ids = [c.id for c in claims if c.text.startswith("Message includes contact address ")]
    url_claim_ids = [c.id for c in claims if c.text.startswith("Message includes a link to ")]
    candidate_claim_ids = {
        code: [c.id for c in claims if c.origin == "parsed_candidate" and c.text.endswith(code.replace("_", " "))]
        for code in features.get("risk_codes", [])
    }
    existing = {e.kind for e in session.query(Evidence).filter_by(investigation_id=investigation.id).all()}
    added = []
    if features.get("has_email") and "contact_address_present" not in existing:
        added.append(Evidence(
            investigation_id=investigation.id,
            artifact_id=artifact_id,
            kind="contact_address_present",
            result="context_only",
            source="User-provided pasted text",
            claim_ids=email_claim_ids,
            summary="The message contains an email address. This identifies a claimed contact channel only; it does not authenticate the sender.",
            limitations="Sender identity and mailbox control were not checked.",
        ))
    if features.get("has_url") and "link_present" not in existing:
        added.append(Evidence(
            investigation_id=investigation.id,
            artifact_id=artifact_id,
            kind="link_present",
            result="context_only",
            source="User-provided pasted text",
            claim_ids=url_claim_ids,
            summary="The message contains a web link. The link was not opened or checked.",
            limitations="No destination, redirect, reputation, or ownership check was performed.",
        ))
    omitted = features.get("omitted_candidate_count") or {}
    omitted_emails = int(omitted.get("email_addresses", 0))
    omitted_hosts = int(omitted.get("link_hosts", 0))
    if (omitted_emails or omitted_hosts) and "candidate_extraction_limit" not in existing:
        added.append(Evidence(
            investigation_id=investigation.id,
            artifact_id=artifact_id,
            kind="candidate_extraction_limit",
            result="context_only",
            source="Local entity extraction v1",
            summary=(
                f"Candidate extraction is capped at {MAX_EMAIL_CANDIDATES} unique email addresses and "
                f"{MAX_HOST_CANDIDATES} unique link hosts. This message exceeded the cap; "
                f"{omitted_emails} email address candidate(s) and {omitted_hosts} host candidate(s) were not saved."
            ),
            limitations="Omitted values cannot be recovered from this investigation because the raw message is not retained. Review the original message if more candidate details are needed. This cap is a processing limit, not a risk signal.",
        ))
    for code in features.get("risk_codes", []):
        if code not in existing:
            added.append(Evidence(
                investigation_id=investigation.id,
                artifact_id=artifact_id,
                kind=code,
                result="observation",
                summary=f"A local text rule matched a phrase pattern associated with {code.replace('_', ' ')}.",
                source="Local text rules v1",
                claim_ids=candidate_claim_ids.get(code, []),
                limitations="This is an English-language phrase pattern, not a multilingual check. It is not evaluated for other languages or code-switching. The matched phrase and surrounding context are not retained; quotation, negation, context, or legitimate exceptions can cause errors.",
            ))
    session.add_all(added)
    session.flush()
    evidence_by_kind = {
        evidence.kind: evidence
        for evidence in session.query(Evidence).filter_by(investigation_id=investigation.id).all()
    }
    existing_rule_ids = {
        signal.rule_id
        for signal in session.query(Signal).filter_by(investigation_id=investigation.id).all()
    }
    for code in features.get("risk_codes", []):
        rule_id = f"text_pattern.{code}"
        evidence = evidence_by_kind.get(code)
        if evidence is not None and rule_id not in existing_rule_ids:
            session.add(Signal(
                investigation_id=investigation.id,
                rule_id=rule_id,
                rule_version="1",
                category=code,
                severity="caution",
                explanation=f"A text pattern associated with {code.replace('_', ' ')} was observed. Verify the request independently; this does not establish fraud.",
                evidence_ids=[evidence.id],
            ))
    session.flush()
    investigation_signals = session.query(Signal).filter_by(investigation_id=investigation.id).all()
    signal_count = len(investigation_signals)
    all_evidence_ids = [e.id for e in session.query(Evidence).filter_by(investigation_id=investigation.id).all()]
    investigation.assessment_state = "concerns" if signal_count else "insufficient_evidence"
    session.add(Assessment(
        investigation_id=investigation.id,
        state=investigation.assessment_state,
        explanation=(
            "One or more local text patterns warrant independent review. They are heuristic indicators, not proof of fraud."
            if signal_count else
            "No configured text patterns matched. No employer, recruiter, or external source was independently checked."
        ),
        rule_version="text-rules-v1",
        evidence_ids=all_evidence_ids,
        signal_ids=[signal.id for signal in investigation_signals],
    ))


def create_investigation(session: Session, message: str, title: str, request_key: str | None = None):
    if request_key:
        existing = session.query(Investigation).filter_by(request_key=request_key).first()
        if existing is not None:
            run = existing.runs[0] if existing.runs else None
            return existing, run.id if run else "", False
    investigation = Investigation(title=title, request_key=request_key, run_status="queued", input_kind="text")
    artifact = Artifact(type="pasted_text", origin="user_provided", retained=False)
    investigation.artifacts.append(artifact)
    # Keep a bounded set of extracted entities, never the raw message.
    features = features_for_text(message)
    for email in features["email_candidates"]:
        investigation.claims.append(Claim(text=f"Message includes contact address {email}", origin="parsed_candidate", artifact=artifact))
    for host in features["host_candidates"]:
        investigation.claims.append(Claim(text=f"Message includes a link to {host}", origin="parsed_candidate", artifact=artifact))
    for code in features["risk_codes"]:
        investigation.claims.append(Claim(
            text=f"Message may contain language associated with {code.replace('_', ' ')}",
            origin="parsed_candidate",
            artifact=artifact,
        ))
    run = CollectionRun(status="queued", input_features={k: features[k] for k in ("has_email", "has_url", "risk_codes", "omitted_candidate_count")})
    investigation.runs.append(run)
    session.add(investigation)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        # The unique request-key constraint is the final guard when two
        # identical idempotency keys arrive concurrently. Return the winning
        # record instead of turning a safe duplicate delivery into HTTP 500.
        if request_key is None:
            raise
        existing = session.query(Investigation).filter_by(request_key=request_key).first()
        if existing is None:
            raise
        existing_run = existing.runs[0] if existing.runs else None
        return existing, existing_run.id if existing_run else "", False
    session.refresh(investigation)
    return investigation, run.id, True


def collect_investigation(investigation_id: str, ai_follows: bool = False):
    with session_scope() as session:
        investigation = session.get(Investigation, investigation_id)
        if investigation is None:
            return
        run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
        if run is None or run.status in {"succeeded", "partial", "cancelled", "running"}:
            return
        run.status = "running"
        run.attempt += 1
        run.started_at = datetime.now(timezone.utc)
        run.completed_at = None
        investigation.run_status = "running"
        session.commit()

        features = run.input_features or {}
        artifact = session.query(Artifact).filter_by(investigation_id=investigation_id).first()
        apply_text_features(session, investigation, artifact, features)
        run.source_outcomes = {"local_text_rules": "succeeded"}
        if ai_follows:
            # The AI text stage finishes this run; keep it "running" so the UI
            # keeps polling until the verdict (or the graceful skip) lands.
            session.commit()
            return
        run.status = "succeeded"
        run.completed_at = datetime.now(timezone.utc)
        investigation.run_status = "succeeded"
        session.commit()


def run_text_pipeline(investigation_id: str, message: str):
    """One dispatch for text-only cases: local rules, then the AI forensic
    stage. The raw message lives only in this call — never persisted."""
    collect_investigation(investigation_id, ai_follows=True)
    run_ai_text_verification(investigation_id, message)


def run_ai_text_verification(investigation_id: str, message: str):
    from .ai import provider

    with session_scope() as session:
        investigation = session.get(Investigation, investigation_id)
        if investigation is None:
            return
        run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
        if run is None or run.status != "running":
            return

        def finalize(outcome: str) -> None:
            # Text AI is additive: whatever happens, the rules evidence stands
            # and the run succeeds; failures are recorded, never raised.
            outcomes = dict(run.source_outcomes or {})
            outcomes["ai_text_verification"] = outcome
            run.source_outcomes = outcomes
            run.status = "succeeded"
            run.completed_at = datetime.now(timezone.utc)
            investigation.run_status = "succeeded"
            session.commit()

        if session.query(AIVerdict).filter_by(investigation_id=investigation_id).first() is not None:
            finalize("verdict already present")
            return
        from .ai import settings as ai_settings
        config = ai_settings.load_ai_settings()
        if config is None:
            finalize("skipped - no API key configured; local rules only")
            return
        fallback_model: str | None = None
        from .config import XAI_BASE_URL, XAI_ENABLE_SEARCH, XAI_MODEL
        xai_key = (config.get("xai_api_key") or "").strip()
        try:
            is_x = x_source_signal(message, None) == "x"
            x_unavailable = False
            result = None
            extra_body = None
            if XAI_ENABLE_SEARCH:
                extra_body = {"search_parameters": {"mode": "auto", "sources": [{"type": "x"}, {"type": "web"}], "return_citations": True}}
            if is_x and xai_key:
                try:
                    result = provider.assess_text(message, XAI_BASE_URL, xai_key, XAI_MODEL, prompt_suffix=provider.X_PROMPT_ADDENDUM, extra_body=extra_body)
                except Exception:
                    x_unavailable = True
            elif is_x:
                x_unavailable = True
            if result is None:
                try:
                    result = provider.assess_text(message, config["base_url"], config["api_key"], config["model"])
                except Exception:
                    if fallback_model and fallback_model != config["model"]:
                        result = provider.assess_text(message, config["base_url"], config["api_key"], fallback_model)
                    else:
                        raise
        except Exception as exc:
            finalize(f"failed: {str(exc).strip()[:160] or type(exc).__name__}")
            return
        session.add(AIVerdict(
            investigation_id=investigation_id,
            model=result["model"],
            verdict=result["verdict"],
            confidence=result["confidence"],
            summary=result["summary"],
            reasons=result["reasons"],
            red_flags=result["red_flags"],
            green_flags=result["green_flags"],
            extracted=result["extracted"],
            source_platform="x" if is_x else None,
            x_source_check_unavailable=x_unavailable,
            risk_score=result.get("risk_score"),
            primary_threat=result.get("primary_threat"),
            next_steps=result.get("next_steps"),
            report=result.get("report"),
        ))
        investigation.assessment_state = result["verdict"]
        finalize("succeeded")


def session_scope():
    from .db import SessionLocal
    return SessionLocal()


def decode_data_url(data_url: str) -> tuple[bytes, str]:
    header, _, payload = data_url.partition(",")
    mime = header[5 : header.index(";")]
    if mime not in ALLOWED_IMAGE_MIMES:
        raise ValueError("Unsupported image type")
    try:
        image = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Image payload is not valid base64")
    if not image or len(image) > MAX_IMAGE_BYTES:
        raise ValueError("Image is empty or larger than the 8 MB limit")
    return image, mime


def create_verification(session: Session, image_bytes: bytes, mime: str, text: str, title: str, request_key: str | None = None):
    if request_key:
        existing = session.query(Investigation).filter_by(request_key=request_key).first()
        if existing is not None:
            run = existing.runs[0] if existing.runs else None
            return existing, run.id if run else "", False
    investigation = Investigation(title=title, request_key=request_key, run_status="queued", assessment_state="unclear", input_kind="image")
    artifact = Artifact(type="screenshot", origin="user_provided", retained=True)
    investigation.artifacts.append(artifact)
    investigation.screenshots.append(Screenshot(mime=mime, data=image_bytes))
    if text.strip():
        investigation.claims.append(Claim(text=text.strip()[:2000], origin="user_assertion", status="unresolved", artifact=artifact))
        emails = sorted(set(EMAIL_RE.findall(text)))[:MAX_EMAIL_CANDIDATES]
        hosts = set()
        for url in URL_RE.findall(text):
            try:
                host = urlsplit(url.rstrip(".,;!?:"), ).hostname
            except ValueError:
                host = None
            if host:
                hosts.add(host.lower().rstrip("."))
        for email in emails:
            investigation.claims.append(Claim(text=f"Note includes contact address {email}", origin="parsed_candidate", artifact=artifact))
        for host in sorted(hosts)[:MAX_HOST_CANDIDATES]:
            investigation.claims.append(Claim(text=f"Note includes a link to {host}", origin="parsed_candidate", artifact=artifact))
    run = CollectionRun(status="queued", input_features={"mode": "ai_verify", "mime": mime, "image_bytes": len(image_bytes), "has_text": bool(text.strip())})
    investigation.runs.append(run)
    session.add(investigation)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        if request_key is None:
            raise
        existing = session.query(Investigation).filter_by(request_key=request_key).first()
        if existing is None:
            raise
        existing_run = existing.runs[0] if existing.runs else None
        return existing, existing_run.id if existing_run else "", False
    session.refresh(investigation)
    return investigation, run.id, True


def run_ai_verification(investigation_id: str):
    from .ai import provider
    from .ai import settings as ai_settings

    with session_scope() as session:
        investigation = session.get(Investigation, investigation_id)
        if investigation is None:
            return
        run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
        if run is None or run.status in {"succeeded", "partial", "cancelled", "running"}:
            return
        run.status = "running"
        run.attempt += 1
        run.started_at = datetime.now(timezone.utc)
        run.completed_at = None
        investigation.run_status = "running"
        session.commit()

        def fail(reason: str) -> None:
            run.status = "failed"
            run.completed_at = datetime.now(timezone.utc)
            run.source_outcomes = {"ai_verification": reason}
            investigation.run_status = "failed"
            session.commit()

        screenshot = session.query(Screenshot).filter_by(investigation_id=investigation_id).first()
        if screenshot is None:
            fail("no screenshot attached to this investigation")
            return
        shot_bytes, shot_mime = screenshot.data, screenshot.mime
        config = ai_settings.load_ai_settings()
        if config is None:
            # No AI key: read the screenshot locally and run the deterministic
            # analysis so the case is still useful without any egress.
            try:
                from .ocr import extract_text
                ocr_text = extract_text(shot_bytes)
            except ImportError:
                fail("no API key configured (add one in AI settings); offline OCR is not installed")
                return
            except Exception as exc:
                fail(f"no API key configured, and local OCR failed: {str(exc).strip()[:160] or type(exc).__name__}")
                return
            artifact = session.query(Artifact).filter_by(investigation_id=investigation_id).first()
            ocr_summary = ocr_text.strip()[:1800] if ocr_text.strip() else "(no readable text found in the screenshot)"
            session.add(Evidence(
                investigation_id=investigation_id,
                artifact_id=artifact.id if artifact else None,
                kind="ocr_text_read",
                result="context_only",
                source="Offline OCR (local, no AI provider)",
                summary=ocr_summary,
                limitations="Text was extracted locally from the screenshot and analyzed with English-language pattern rules only. Add an AI key in settings for a full verdict. OCR can misread small or stylized text.",
            ))
            session.flush()
            apply_text_features(session, investigation, artifact, features_for_text(ocr_text, tolerate_missing_spaces=True))
            run.source_outcomes = {"ocr_local": "succeeded - no AI key configured; deterministic analysis only"}
            run.status = "succeeded"
            run.completed_at = datetime.now(timezone.utc)
            investigation.run_status = "succeeded"
            session.commit()
            return
        fallback_model = None
        web_search = False
        max_results = 0
        note = " ".join(claim.text for claim in investigation.claims if claim.origin == "user_assertion")
        # X/Twitter detection: OCR text feeds the screenshot heuristics, the
        # user note feeds link/keyword signals. An ambiguous screenshot gets
        # exactly one cheap sniff call; a failed sniffer means "not X".
        try:
            from .ocr import extract_text
            ocr_text = extract_text(shot_bytes)
        except Exception:
            ocr_text = None
        signal = x_source_signal(note, ocr_text)
        is_x = signal == "x"
        if signal == "ambiguous":
            sniff_target = (config["base_url"], config["api_key"], config["model"])
            if sniff_target is not None:
                is_x = provider.sniff_platform(shot_bytes, shot_mime, *sniff_target) == "x"
        from .config import XAI_BASE_URL, XAI_ENABLE_SEARCH, XAI_MODEL
        xai_key = (config.get("xai_api_key") or "").strip()
        x_unavailable = False
        result = None
        provider_error = ""
        if is_x and xai_key:
            extra_body = None
            if XAI_ENABLE_SEARCH:
                extra_body = {"search_parameters": {"mode": "auto", "sources": [{"type": "x"}, {"type": "web"}], "return_citations": True}}
            try:
                result = provider.run_verification(shot_bytes, shot_mime, note, XAI_BASE_URL, xai_key, XAI_MODEL, prompt_suffix=provider.X_PROMPT_ADDENDUM, extra_body=extra_body)
            except Exception as exc:
                provider_error = str(exc).strip()[:160] or type(exc).__name__
                x_unavailable = True
        elif is_x:
            # X-related claim but no Grok key: the default chain cannot read X,
            # so the verdict must carry the "source check unavailable" note.
            x_unavailable = True
        if result is None:
            try:
                result = provider.run_verification(shot_bytes, shot_mime, note, config["base_url"], config["api_key"], config["model"], web_search=web_search, max_search_results=max_results)
            except Exception as exc:
                provider_error = str(exc).strip()[:160] or type(exc).__name__
                if fallback_model and fallback_model != config["model"]:
                    try:
                        result = provider.run_verification(shot_bytes, shot_mime, note, config["base_url"], config["api_key"], fallback_model, web_search=web_search, max_search_results=max_results)
                    except Exception as exc2:
                        provider_error = str(exc2).strip()[:160] or type(exc2).__name__
        if result is None:
            fail(f"provider call failed: {provider_error}")
            return
        session.add(AIVerdict(
            investigation_id=investigation_id,
            model=result["model"],
            verdict=result["verdict"],
            confidence=result["confidence"],
            summary=result["summary"],
            reasons=result["reasons"],
            red_flags=result["red_flags"],
            green_flags=result["green_flags"],
            extracted=result["extracted"],
            source_platform="x" if is_x else None,
            x_source_check_unavailable=x_unavailable,
            risk_score=result.get("risk_score"),
            primary_threat=result.get("primary_threat"),
            next_steps=result.get("next_steps"),
            report=result.get("report"),
        ))
        investigation.assessment_state = result["verdict"]
        run.source_outcomes = {"ai_verification": "succeeded"}
        run.status = "succeeded"
        run.completed_at = datetime.now(timezone.utc)
        investigation.run_status = "succeeded"
        session.commit()

        # Link checks run after the verdict is stored; each check is isolated so
        # one bad link can never change the run outcome or the verdict. Models
        # sometimes append commentary to extracted links, so normalize to the
        # first token before deduplicating.
        cleaned_links = []
        for raw in result["extracted"].get("links", []) + URL_RE.findall(note):
            link = raw.strip().split()[0].strip('"\'<>()[];,') if raw.strip() else ""
            link = link.rstrip(".")
            if link.startswith("http") and link not in cleaned_links:
                cleaned_links.append(link)
        for url in cleaned_links[:MAX_LINKS_PER_CASE]:
            error = None
            data = {"url": url, "final_url": None, "http_status": None, "title": "", "redirects": 0, "content_type": ""}
            try:
                data = check_link(url)
            except Exception as exc:
                error = (str(exc).strip()[:280] or type(exc).__name__)
            session.add(LinkCheck(
                investigation_id=investigation_id,
                url=data["url"],
                final_url=data["final_url"],
                http_status=data["http_status"],
                title=data["title"],
                redirects=data["redirects"],
                content_type=data["content_type"],
                error=error,
            ))
        session.commit()
        # When at least one link fetch returned a result, give the model a
        # second pass with that evidence. run_reverdict manages its own
        # success/failure state on the run.
        if any(check.error is None for check in session.query(LinkCheck).filter_by(investigation_id=investigation_id)):
            try:
                run_reverdict(investigation_id)
            except Exception:
                pass


def run_reverdict(investigation_id: str):
    from .ai import provider
    from .ai import settings as ai_settings

    with session_scope() as session:
        investigation = session.get(Investigation, investigation_id)
        if investigation is None:
            return
        run = session.query(CollectionRun).filter_by(investigation_id=investigation_id).with_for_update().first()
        if run is None:
            return
        latest = (
            session.query(AIVerdict)
            .filter_by(investigation_id=investigation_id)
            .order_by(AIVerdict.created_at.desc())
            .first()
        )
        checks = session.query(LinkCheck).filter_by(investigation_id=investigation_id).order_by(LinkCheck.checked_at).all()

        def fail(reason: str) -> None:
            run.status = "failed"
            run.completed_at = datetime.now(timezone.utc)
            run.source_outcomes = {"reverdict": reason}
            investigation.run_status = "failed"
            session.commit()

        if latest is None:
            fail("no existing verdict to update")
            return
        if not checks:
            fail("no link results to consider")
            return
        run.status = "running"
        run.attempt += 1
        run.started_at = datetime.now(timezone.utc)
        run.completed_at = None
        investigation.run_status = "running"
        session.commit()
        config = ai_settings.load_ai_settings()
        if config is None:
            fail("no API key configured; add one in the AI settings panel")
            return
        from .config import XAI_BASE_URL, XAI_ENABLE_SEARCH, XAI_MODEL
        xai_key = (config.get("xai_api_key") or "").strip()
        original = {
            "verdict": latest.verdict,
            "confidence": latest.confidence,
            "summary": latest.summary,
            "reasons": latest.reasons,
            "red_flags": latest.red_flags,
            "green_flags": latest.green_flags,
            "extracted": latest.extracted,
        }
        link_results = [
            {"url": c.url, "http_status": c.http_status, "redirects": c.redirects, "title": c.title, "final_url": c.final_url, "error": c.error}
            for c in checks
        ]
        note = " ".join(claim.text for claim in investigation.claims if claim.origin == "user_assertion")
        is_x = latest.source_platform == "x"
        x_unavailable = False
        result = None
        if is_x and xai_key:
            extra_body = None
            if XAI_ENABLE_SEARCH:
                extra_body = {"search_parameters": {"mode": "auto", "sources": [{"type": "x"}, {"type": "web"}], "return_citations": True}}
            try:
                result = provider.run_reverdict(original, link_results, note, XAI_BASE_URL, xai_key, XAI_MODEL, prompt_suffix=provider.X_PROMPT_ADDENDUM, extra_body=extra_body)
            except Exception:
                x_unavailable = True
        elif is_x:
            x_unavailable = True
        if result is None:
            try:
                result = provider.run_reverdict(original, link_results, note, config["base_url"], config["api_key"], config["model"])
            except Exception as exc:
                fail(f"failed: {str(exc).strip()[:180] or type(exc).__name__}")
                return
        session.add(AIVerdict(
            investigation_id=investigation_id,
            model=result["model"],
            verdict=result["verdict"],
            confidence=result["confidence"],
            summary=result["summary"],
            reasons=result["reasons"],
            red_flags=result["red_flags"],
            green_flags=result["green_flags"],
            extracted=result["extracted"],
            source_platform="x" if is_x else None,
            x_source_check_unavailable=x_unavailable,
        ))
        investigation.assessment_state = result["verdict"]
        run.source_outcomes = {"reverdict": "succeeded"}
        run.status = "succeeded"
        run.completed_at = datetime.now(timezone.utc)
        investigation.run_status = "succeeded"
        session.commit()


def get_investigation(session: Session, investigation_id: str):
    return session.get(Investigation, investigation_id)


def add_user_claim(session: Session, investigation_id: str, text: str):
    investigation = session.get(Investigation, investigation_id)
    if investigation is None:
        return None
    claim = Claim(
        investigation_id=investigation_id,
        text=text.strip(),
        origin="user_assertion",
        status="unresolved",
    )
    artifact = Artifact(type="user_claim", origin="user_provided", retained=True)
    artifact.investigation_id = investigation_id
    claim.artifact = artifact
    session.add(claim)
    session.commit()
    session.refresh(claim)
    return claim


def add_user_evidence(session: Session, investigation_id: str, payload):
    investigation = session.get(Investigation, investigation_id)
    if investigation is None:
        return None, "not_found"
    claim_ids = list(dict.fromkeys(payload.claim_ids))
    if claim_ids:
        valid_ids = {
            row[0]
            for row in session.query(Claim.id).filter(
                Claim.investigation_id == investigation_id,
                Claim.id.in_(claim_ids),
            ).all()
        }
        if valid_ids != set(claim_ids):
            return None, "invalid_claim_reference"
    source_label = payload.source_label.strip()
    artifact = Artifact(type="user_note", origin="user_provided", retained=True)
    artifact.investigation_id = investigation_id
    evidence = Evidence(
        investigation_id=investigation_id,
        kind="user_recorded_note",
        result="user_recorded",
        relation=payload.relation,
        summary=payload.summary.strip(),
        source=f"User-recorded: {source_label}",
        limitations="Recorded by the user. This instance did not independently retrieve, authenticate, or corroborate the source.",
        claim_ids=claim_ids,
        metadata_json={"entry_type": "user_note"},
        artifact=artifact,
    )
    session.add(evidence)
    session.commit()
    session.refresh(evidence)
    return evidence, None


def delete_investigation(session: Session, investigation_id: str):
    investigation = session.get(Investigation, investigation_id)
    if investigation is None:
        return False
    session.delete(investigation)
    session.commit()
    return True
