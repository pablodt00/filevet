"""Scan uploads with filevet before they're saved (Django).

A single-file Django app. Run it from the repository root:

    pip install django filevet
    python examples/django_upload.py runserver
    curl -F file=@invoice.pdf http://127.0.0.1:8000/documents

Django isn't a filevet dependency. The view has no authentication. No CSRF middleware is
configured here; csrf_exempt keeps curl working if you copy the view into a project that
has it. Add authentication and CSRF protection before using it in a real application.
"""

import secrets
import sys
from pathlib import Path

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.core.files.uploadhandler import FileUploadHandler, StopUpload
from django.core.management import execute_from_command_line
from django.core.wsgi import get_wsgi_application
from django.http import HttpRequest, JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from filevet import Policy, scan

MAX_BYTES = 20 << 20
STORE = Path("uploads")
POLICY = Policy.load("default")


class SizeLimit(FileUploadHandler):
    """Stop reading a request once its files add up to more than MAX_BYTES."""

    received = 0

    def receive_data_chunk(self, raw_data: bytes, start: int) -> bytes:
        self.received += len(raw_data)
        if self.received > MAX_BYTES:
            self.request.upload_too_large = True
            # Django still reads and discards the rest of the body; it just isn't kept.
            raise StopUpload(connection_reset=False)
        return raw_data

    def file_complete(self, file_size: int) -> None:
        return None  # let the next handler build the file object


if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY=secrets.token_urlsafe(50),
        ALLOWED_HOSTS=["127.0.0.1", "localhost"],
        ROOT_URLCONF=__name__,
        # Keep uploads in memory: nothing is written to disk before the scan.
        FILE_UPLOAD_HANDLERS=[
            f"{__name__}.SizeLimit",
            "django.core.files.uploadhandler.MemoryFileUploadHandler",
        ],
        FILE_UPLOAD_MAX_MEMORY_SIZE=MAX_BYTES + (1 << 20),
    )


@csrf_exempt
@require_POST
def upload(request: HttpRequest) -> JsonResponse:
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        return JsonResponse({"detail": "invalid Content-Length"}, status=400)
    # The in-memory handler steps aside for bigger requests, so refuse them up front.
    if length > settings.FILE_UPLOAD_MAX_MEMORY_SIZE:
        return JsonResponse({"detail": "file too large"}, status=413)
    try:
        file = request.FILES.get("file")
    except RequestDataTooBig:
        return JsonResponse({"detail": "request too large"}, status=413)
    if getattr(request, "upload_too_large", False):
        return JsonResponse({"detail": "file too large"}, status=413)
    if file is None:
        return JsonResponse({"detail": "missing 'file' field"}, status=400)

    data = file.read()
    report = scan(data, name=file.name or "", policy=POLICY)
    result = {
        "verdict": report.verdict,
        "rules": sorted({finding.rule_id for finding in report.findings}),
    }
    if report.verdict == "block":
        return JsonResponse(result, status=422)
    STORE.mkdir(exist_ok=True)
    target = STORE / report.artifacts[0].sha256
    target.write_bytes(data)
    return JsonResponse(
        {"id": target.name, **result}, status=202 if report.verdict == "review" else 201
    )


urlpatterns = [path("documents", upload)]
application = get_wsgi_application()

if __name__ == "__main__":
    execute_from_command_line(sys.argv)
