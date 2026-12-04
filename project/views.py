import ipaddress
import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from django.core.cache import cache
from django.db.models import Count, F, Max, Min, TextField, Value
from django.db.models.functions import Coalesce, Length, NullIf, StrIndex, Substr
from django.http import HttpResponseBadRequest, JsonResponse
from django.shortcuts import render, redirect
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from .attack_detection import ATTACK_CATEGORIES
from .models import WebRequest
from .utils import API_NINJAS_KEY

DEFAULT_LIMIT = 5
MAX_LIMIT = 100

IP_LOOKUP_URL = "https://api.api-ninjas.com/v1/iplookup"
IP_LOOKUP_TTL = 60 * 60 * 24


def _aware(value):
    if value is None:
        return None
    if timezone.is_naive(value):
        return timezone.make_aware(value, timezone.get_current_timezone())
    return value


def _date_range(request):
    """Parse date_from/date_to, defaulting missing bounds to the log range."""
    start = _aware(parse_datetime(request.GET.get("date_from", "")))
    end = _aware(parse_datetime(request.GET.get("date_to", "")))
    if request.GET.get("date_from") and start is None:
        return None, None, "Invalid start"
    if request.GET.get("date_to") and end is None:
        return None, None, "Invalid end"

    if start is None or end is None:
        bounds = WebRequest.objects.aggregate(
            earliest=Min("date_time"),
            latest=Max("date_time"),
        )
        if start is None:
            start = bounds["earliest"]
        if end is None:
            end = bounds["latest"]

    if start and end and start > end:
        return None, None, "start must be before end"

    return start, end, None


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

    if start is None or end is None:
        bounds = WebRequest.objects.aggregate(
            earliest=Min("date_time"),
            latest=Max("date_time"),
        )
        if start is None:
            start = bounds["earliest"]
        if end is None:
            end = bounds["latest"]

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


def get_ip(request, ip=None):
    ip = (ip or request.GET.get("ip", "")).strip()
    if not ip:
        return JsonResponse({"error": "Missing ip parameter"}, status=400)

    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return JsonResponse({"error": "Invalid IP address"}, status=400)

    cache_key = f"ip-lookup:{ip}"
    data = cache.get(cache_key)
    if data is None:
        url = f"{IP_LOOKUP_URL}?{urlencode({'address': ip})}"
        api_request = Request(url, headers={"X-Api-Key": API_NINJAS_KEY})
        try:
            with urlopen(api_request, timeout=10) as response:
                data = json.load(response)
        except HTTPError as exc:
            if exc.code == 429:
                return JsonResponse({"error": "Rate limit exceeded"}, status=429)
            return JsonResponse({"error": "IP lookup failed"}, status=502)
        except (URLError, TimeoutError, ValueError):
            return JsonResponse({"error": "IP lookup unavailable"}, status=502)
        cache.set(cache_key, data, IP_LOOKUP_TTL)

    return JsonResponse(data)


def most_requested_path(request):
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

    if start is None or end is None:
        bounds = WebRequest.objects.aggregate(
            earliest=Min("date_time"),
            latest=Max("date_time"),
        )
        if start is None:
            start = bounds["earliest"]
        if end is None:
            end = bounds["latest"]

    if start and end and start > end:
        return HttpResponseBadRequest("start must be before end")

    full_path = request.GET.get("full_path", "").lower() in {"1", "true", "on", "yes"}

    qs = WebRequest.objects.filter(web_path__isnull=False).exclude(web_path="")
    if start:
        qs = qs.filter(date_time__gte=start)
    if end:
        qs = qs.filter(date_time__lte=end)

    if full_path:
        path_expression = F("web_path")
    else:
        path = F("web_path")
        question = NullIf(StrIndex(path, Value("?")), Value(0))
        no_query = Substr(path, 1, Coalesce(question - 1, Length(path)))
        slash = NullIf(StrIndex(Substr(no_query, 2), Value("/")), Value(0))
        path_expression = Substr(
            no_query,
            1,
            Coalesce(slash, Length(no_query)),
            output_field=TextField(),
        )

    rows = (
        qs.annotate(group_path=path_expression)
        .values("group_path")
        .annotate(request_amount=Count("id"))
        .order_by("-request_amount", "group_path")[:limit]
    )
    requests = [
        {"web_path": row["group_path"], "amount": row["request_amount"]}
        for row in rows
    ]
    return render(
        request,
        "most-request-path.html",
        {"requests": requests, "full_path": full_path},
    )

GRAPH_SESSION_KEY = "graph_params"
GRAPH_DEFAULT_INTERVAL = 3600
GRAPH_TEMPLATE = "graph-screen.html"


def _graph_params(request):
    source = request.POST if request.method == "POST" else request.GET
    raw_datetime = source.get("datetime_from")
    raw_interval = source.get("interval")

    if not raw_datetime or raw_interval is None:
        return None, "Missing datetime_from or interval"

    datetime_from = _aware(parse_datetime(raw_datetime))
    if datetime_from is None:
        return None, "Invalid datetime_from"

    try:
        interval = int(raw_interval)
    except (TypeError, ValueError):
        return None, "Invalid interval"
    if interval <= 0:
        return None, "Interval must be positive"

    return {
        "datetime_from": datetime_from.isoformat(),
        "interval": interval,
    }, None


def graph_request(request):
    params, error = _graph_params(request)
    if error:
        return HttpResponseBadRequest(error)

    request.session[GRAPH_SESSION_KEY] = params
    return redirect("graph_screen")


def graph_screen(request):
    if request.method == "POST" or (
        request.GET.get("datetime_from") and request.GET.get("interval")
    ):
        return graph_request(request)

    params = request.session.get(GRAPH_SESSION_KEY, {})
    datetime_from = params.get("datetime_from")
    interval = params.get("interval")

    if datetime_from is None:
        earliest = WebRequest.objects.aggregate(earliest=Min("date_time"))["earliest"]
        datetime_from = earliest.isoformat() if earliest else None
    if interval is None:
        interval = GRAPH_DEFAULT_INTERVAL

    return render(
        request,
        GRAPH_TEMPLATE,
        {
            "datetime_from": datetime_from,
            "interval": interval,
        },
    )


ATTACKS_TEMPLATE = "attacks.html"


def _wants_json(request):
    fmt = request.GET.get("format", "").lower()
    if fmt == "json":
        return True
    if fmt == "html":
        return False
    accept = request.headers.get("Accept", "")
    if not accept:
        return True
    return "text/html" not in accept and "application/xhtml+xml" not in accept


def attacks(request):
    start, end, error = _date_range(request)
    if error:
        return HttpResponseBadRequest(error)

    qs = WebRequest.objects.filter(attack_category__isnull=False)
    if start:
        qs = qs.filter(date_time__gte=start)
    if end:
        qs = qs.filter(date_time__lte=end)

    counts = {name: 0 for name in ATTACK_CATEGORIES}
    rows = (
        qs.values("attack_category__name")
        .annotate(amount=Count("id"))
        .order_by("attack_category__name")
    )
    for row in rows:
        name = row["attack_category__name"]
        if name in counts:
            counts[name] = row["amount"]

    categories = [
        {"category": name, "amount": counts[name]}
        for name in ATTACK_CATEGORIES
    ]
    total = sum(counts.values())

    if _wants_json(request):
        return JsonResponse(
            {
                "date_from": start.isoformat() if start else None,
                "date_to": end.isoformat() if end else None,
                "total": total,
                "categories": categories,
                "counts": counts,
            }
        )

    max_amount = max(counts.values(), default=0)
    for item in categories:
        item["percent"] = (
            item["amount"] * 100 / max_amount if max_amount else 0
        )
        item["share"] = item["amount"] * 100 / total if total else 0

    return render(
        request,
        ATTACKS_TEMPLATE,
        {
            "categories": categories,
            "total": total,
            "date_from": start,
            "date_to": end,
        },
    )