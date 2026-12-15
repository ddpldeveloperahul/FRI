import uuid

from django.utils import timezone
from rest_framework import status
from rest_framework.response import Response


def api_success(data, http_status=status.HTTP_200_OK, request_id=None, extra_meta=None):
    """Standard Section 9.3 response envelope."""
    meta = {
        "request_id": str(request_id or uuid.uuid4()),
        "server_time": timezone.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if extra_meta:
        meta.update(extra_meta)
    return Response({"data": data, "meta": meta}, status=http_status)


def api_error(
    code,
    message,
    http_status=status.HTTP_400_BAD_REQUEST,
    field_errors=None,
    retryable=False,
    correlation_id=None,
    extra=None,
):
    """Standard Section 9.4 error envelope."""
    error_body = {
        "code": code,
        "message": message,
        "field_errors": field_errors or {},
        "retryable": retryable,
        "correlation_id": str(correlation_id or uuid.uuid4()),
    }
    if extra:
        error_body.update(extra)
    return Response({"error": error_body}, status=http_status)
