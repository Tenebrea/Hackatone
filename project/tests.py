from datetime import datetime

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from .models import WebRequest


class GraphScreenTests(TestCase):
    def test_form_parameters_are_saved_and_rendered(self):
        response = self.client.get(
            reverse("ip_terminal"),
            {
                "datetime_from": "2026-01-02T03:04:05",
                "length": "120",
                "interval_count": "6",
                "speed": "4",
            },
        )

        self.assertRedirects(response, reverse("ip_terminal"))

        response = self.client.get(reverse("ip_terminal"))
        html = response.content.decode()
        self.assertIn('value="2026-01-02T03:04:05"', html)
        self.assertIn('value="120"', html)
        self.assertIn('value="6"', html)
        self.assertIn('<option value="4" selected>x4</option>', html)


class MostRequestedTests(TestCase):
    def setUp(self):
        first = timezone.make_aware(datetime(2026, 1, 1, 10, 0, 0))
        second = timezone.make_aware(datetime(2026, 1, 1, 10, 30, 0))
        last = timezone.make_aware(datetime(2026, 1, 2, 12, 0, 0))
        WebRequest.objects.create(ip="192.0.2.1", date_time=first, http_code=200)
        WebRequest.objects.create(ip="192.0.2.1", date_time=second, http_code=200)
        WebRequest.objects.create(ip="192.0.2.2", date_time=last, http_code=200)

    def test_page_populates_date_inputs_from_database_bounds(self):
        response = self.client.get(reverse("most_requested"))

        self.assertContains(response, 'value="2026-01-01T10:00:00"')
        self.assertContains(response, 'value="2026-01-02T12:00:00"')

    def test_api_returns_json_for_requested_date_range(self):
        response = self.client.get(
            reverse("most_requested_api"),
            {
                "date_from": "2026-01-01T09:00:00",
                "date_to": "2026-01-01T11:00:00",
                "max": 10,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            [{"user_ip": "192.0.2.1", "amount": 2}],
        )


class MostRequestedPathTests(TestCase):
    def test_api_returns_json_with_path_field(self):
        date_time = timezone.make_aware(datetime(2026, 1, 1, 10, 0, 0))
        WebRequest.objects.create(
            ip="192.0.2.3",
            date_time=date_time,
            web_path="/health",
            http_code=200,
        )

        response = self.client.get(
            reverse("most_path_api"),
            {
                "date_from": "2026-01-01T09:00:00",
                "date_to": "2026-01-01T11:00:00",
                "max": 10,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "application/json")
        self.assertEqual(
            response.json(),
            [{"path": "/health", "amount": 1}],
        )
