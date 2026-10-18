"""Offline text extraction from screenshots via RapidOCR.

The engine is optional: when the package is missing, callers get a clear
ImportError and the app keeps working without OCR.
"""
import threading

_engine = None
_lock = threading.Lock()


def ocr_available() -> bool:
    try:
        import rapidocr_onnxruntime  # noqa: F401
    except ImportError:
        return False
    return True


def _get_engine():
    global _engine
    with _lock:
        if _engine is None:
            from rapidocr_onnxruntime import RapidOCR
            _engine = RapidOCR()
    return _engine


def extract_text(image_bytes: bytes) -> str:
    import cv2
    import numpy as np

    array = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_COLOR)
    if array is None:
        raise ValueError("image could not be decoded for OCR")
    result, _ = _get_engine()(array)
    if not result:
        return ""
    return "\n".join(str(line[1]).strip() for line in result if len(line) > 1 and str(line[1]).strip())
