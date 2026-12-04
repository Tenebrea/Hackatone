from django.db.models import Count
from django.http import HttpResponse, HttpResponseBadRequest
from django.shortcuts import render
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .models import WebRequest

DEFAULT_LIMIT = 5
MAX_LIMIT = 100


def _aware(value):
    if value is None:
        return None
    if timezone.is_naive(value):
        return timezone.make_aware(value, timezone.get_current_timezone())
    return value


def most_requested(request):
    try:
        limit = int(request.GET.get("max", DEFAULT_LIMIT))
    except (TypeError, ValueError):
        return HttpResponseBadRequest("Invalid limit")
    limit = max(1, min(limit, MAX_LIMIT))

    start = _aware(parse_datetime(request.GET.get("date_from", "")))
    end = _aware(parse_datetime(request.GET.get("date_to", "")))
    if request.GET.get("date_from") and start is None:
        return HttpResponseBadRequest("Invalid start")
    if request.GET.get("date_to") and end is None:
        return HttpResponseBadRequest("Invalid end")
    if start and end and start > end:
        return HttpResponseBadRequest("start must be before end")

    qs = WebRequest.objects.all()
    if start:
        qs = qs.filter(date_time__gte=start)
    if end:
        qs = qs.filter(date_time__lte=end)

    rows = (
        qs.values("ip")
        .annotate(request_amount=Count("id"))
        .order_by("-request_amount", "ip")[:limit]
    )
    requests = [
        {"user_ip": row["ip"], "amount": row["request_amount"]}
        for row in rows
    ]
    return render(request, "most-request.html", {"requests": requests})


def get_ip(request):
    ip = request.GET.get("ip")
    if not ip:
        return HttpResponseBadRequest("Missing ip parameter")
    return HttpResponse(ip, content_type="text/plain")
