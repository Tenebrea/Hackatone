from django.contrib import admin
from .models import AttackCategory, Attack

admin.site.register(AttackCategory, Attack)