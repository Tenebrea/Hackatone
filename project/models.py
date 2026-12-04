from django.db import models

class WebRequest(models.Model):
    id = models.IntegerField(primary_key=True)
    user_name = models.CharField(null=True)
    ip = models.CharField()
    date_time = models.DateTimeField()
    web_request = models.CharField(null=True)
    http_code = models.IntegerField()
    bytes = models.IntegerField(null=True)
    
class AttackCategory(models.Model):
    id = models.IntegerField(primary_key=True)
    name = models.CharField()
    
class Attack(models.Model):
    id = models.IntegerField(primary_key=True)
    category = models.ForeignKey(AttackCategory, on_delete=models.CASCADE)
    ip = models.CharField()
    description = models.TextField()