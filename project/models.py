from django.db import models


class AttackCategory(models.Model):
    id = models.BigAutoField(primary_key=True)
    name = models.CharField(max_length=255)

    def __str__(self):
        return self.name


class Attack(models.Model):
    id = models.BigAutoField(primary_key=True)
    category = models.ForeignKey(AttackCategory, on_delete=models.CASCADE)
    ip = models.CharField(max_length=64)
    description = models.TextField()

    def __str__(self):
        return f"{self.ip} - {self.category}"


class WebRequest(models.Model):
    id = models.BigAutoField(primary_key=True)
    user_name = models.CharField(max_length=255, null=True, blank=True)
    ip = models.CharField(max_length=64)
    date_time = models.DateTimeField()
    web_method = models.CharField(max_length=16, null=True, blank=True)
    web_path = models.TextField(null=True, blank=True)
    http_version = models.CharField(max_length=32, null=True, blank=True)
    http_code = models.IntegerField()
    bytes = models.BigIntegerField(null=True, blank=True)
    attack_category = models.ForeignKey(
        AttackCategory,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="requests",
    )

    def __str__(self):
        return f"{self.ip} {self.web_method} {self.web_path} [{self.http_code}]"

