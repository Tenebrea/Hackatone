<<<<<<< HEAD
from django.shortcuts import render



=======
from django.http import HttpResponse, HttpResponseBadRequest
from django.shortcuts import render


def most_requested(request):
    requests = [
        {"user_ip": "203.0.113.10", "request_datetime": "2026-12-01T09:00:00"},
        {"user_ip": "192.0.2.15", "request_datetime": "2026-12-01T09:15:00"},
        {"user_ip": "198.51.100.7", "request_datetime": "2026-12-01T10:30:00"},
        {"user_ip": "203.0.113.10", "request_datetime": "2026-12-02T11:00:00"},
        {"user_ip": "203.0.113.22", "request_datetime": "2026-12-02T12:45:00"},
        {"user_ip": "192.0.2.8", "request_datetime": "2026-12-03T08:20:00"},
        {"user_ip": "192.0.2.15", "request_datetime": "2026-12-03T14:10:00"},
        {"user_ip": "198.51.100.7", "request_datetime": "2026-12-03T16:05:00"},
        {"user_ip": "198.51.100.99", "request_datetime": "2026-12-04T09:35:00"},
        {"user_ip": "203.0.113.10", "request_datetime": "2026-12-04T10:00:00"},
    ]
    return render(request, "most-request.html", {"requests": requests})


def get_ip(request):
    ip = request.GET.get("ip")
    if not ip:
        return HttpResponseBadRequest("Missing ip parameter")
    return HttpResponse(ip, content_type="text/plain")
>>>>>>> origin/frontend
