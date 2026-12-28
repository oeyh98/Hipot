from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import uuid


class Company(models.Model):
    name = models.CharField(max_length=60)
    label = models.CharField(max_length=1, choices=[("A", "A"), ("B", "B")])


class Membership(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    company = models.ForeignKey(Company, on_delete=models.CASCADE)
    role = models.CharField(max_length=8, choices=[("member", "회원"), ("admin", "관리자")])


class Invitation(models.Model):
    token = models.UUIDField(default=uuid.uuid4, unique=True)
    company = models.ForeignKey(Company, on_delete=models.CASCADE)
    created = models.DateTimeField(default=timezone.now)
    used = models.BooleanField(default=False)


class Quote(models.Model):
    company = models.ForeignKey(Company, on_delete=models.CASCADE)
    title = models.CharField(max_length=80)
    amount = models.PositiveIntegerField()
    number = models.CharField(max_length=16)

    @property
    def price(self):
        return f"{self.amount:,}원"


class Attachment(models.Model):
    quote = models.ForeignKey(Quote, on_delete=models.CASCADE)
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
    name = models.CharField(max_length=90)
    contents = models.BinaryField()
    shared = models.BooleanField(default=False)
