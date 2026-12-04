import locale
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import django

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "project.settings")
django.setup()

from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from project.attack_detection import ATTACK_CATEGORIES, classify_attack
from project.models import AttackCategory, WebRequest

LINE_RE = re.compile(
    r'^(?P<xff>\S+) (?P<remote>\S+) (?P<ident>\S+) (?P<user>\S+) '
    r'\[(?P<ts>[^\]]+)\] "(?P<request>(?:\\.|[^"\\])*)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)\r?$'
)


def parse_line(line, category_ids):
    m = LINE_RE.match(line)
    if not m:
        return None

    ip = m["xff"] if m["xff"] != "-" else m["remote"]

    request = m["request"]
    method, path, version = "", "", ""
    parts = request.split(" ", 2)
    if len(parts) == 3:
        method, path, version = parts

    status = int(m["status"])
    category_name = classify_attack(method, path, status)

    return WebRequest(
        ip=ip,
        user_name=None if m["user"] == "-" else m["user"],
        date_time=datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z"),
        web_method=method or None,
        web_path=path or None,
        http_version=version or None,
        http_code=status,
        bytes=None if m["bytes"] == "-" else int(m["bytes"]),
        attack_category_id=category_ids.get(category_name),
    )


class Command(BaseCommand):
    help = "Import access.log into WebRequest table and mark suspicious requests"

    def add_arguments(self, parser):
        parser.add_argument("path", type=Path, help="Path to access.log")
        parser.add_argument("--batch-size", type=int, default=10000)
        parser.add_argument("--limit", type=int, default=None)
        parser.add_argument(
            "--clear",
            action="store_true",
            help="Delete existing WebRequest rows before importing",
        )

    def handle(self, *args, **options):
        locale.setlocale(locale.LC_TIME, "C")

        path = options["path"]
        if not path.is_file():
            raise CommandError(f"File not found: {path}")

        if WebRequest.objects.exists() and not options["clear"]:
            raise CommandError(
                "WebRequest table is not empty. Re-run with --clear or delete existing rows first."
            )

        with connection.cursor() as cursor:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=OFF")
            cursor.execute("PRAGMA cache_size=-200000")
            cursor.execute("PRAGMA temp_store=MEMORY")

        if options["clear"]:
            self.stdout.write("Clearing existing WebRequest rows...")
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM project_webrequest")
                cursor.execute(
                    "DELETE FROM sqlite_sequence WHERE name = 'project_webrequest'"
                )

        for name in ATTACK_CATEGORIES:
            AttackCategory.objects.get_or_create(name=name)
        category_ids = dict(AttackCategory.objects.values_list("name", "id"))

        start = time.monotonic()
        batch = []
        imported = 0
        skipped = 0
        categorized = 0
        limit = options["limit"]

        with path.open(encoding="utf-8", errors="replace", newline="") as f:
            for lineno, line in enumerate(f, 1):
                if limit is not None and imported + len(batch) >= limit:
                    break
                try:
                    obj = parse_line(line, category_ids)
                except (ValueError, TypeError):
                    obj = None
                if obj is None:
                    skipped += 1
                    if skipped <= 10:
                        self.stderr.write(f"Malformed line {lineno}: {line[:200]!r}")
                    continue
                if obj.attack_category_id is not None:
                    categorized += 1
                batch.append(obj)
                if len(batch) >= options["batch_size"]:
                    WebRequest.objects.bulk_create(batch, batch_size=options["batch_size"])
                    imported += len(batch)
                    batch = []
                    elapsed = time.monotonic() - start
                    self.stdout.write(
                        f"\rImported {imported:,} rows, categorized {categorized:,}, "
                        f"skipped {skipped:,} ({imported / elapsed:,.0f} rows/s)",
                        ending="",
                    )
                    self.stdout.flush()

        if batch:
            WebRequest.objects.bulk_create(batch, batch_size=options["batch_size"])
            imported += len(batch)

        elapsed = time.monotonic() - start
        self.stdout.write("")
        self.stdout.write(
            self.style.SUCCESS(
                f"Done: imported {imported:,} rows, categorized {categorized:,}, "
                f"skipped {skipped:,} malformed lines in {elapsed:.1f}s"
            )
        )
