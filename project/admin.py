from django.contrib import admin

from .models import Attack, AttackCategory, WebRequest

admin.site.register(AttackCategory)
admin.site.register(Attack)
admin.site.register(WebRequest)