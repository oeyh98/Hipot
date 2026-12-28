from datetime import timedelta
from uuid import uuid4
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.models import User
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Q
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import path
from django.utils import timezone
from django.utils.http import content_disposition_header
from django.views.decorators.http import require_POST, require_GET
from django import forms
from frontend import marker, render as render_assets
from .models import Company, Membership, Invitation, Quote, Attachment

DEMO_ASSETS = render_assets()


def local_headers(get_response):
    def middleware(request):
        response = get_response(request)
        response["Cache-Control"] = "no-store"
        response["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        if request.path == "/" and not request.user.is_authenticated:
            response["Content-Security-Policy"] += "; script-src 'self'; connect-src 'self'"
        return response

    return middleware


class JoinForm(UserCreationForm):
    invite = forms.UUIDField(label="초대 코드")


class NoteForm(forms.Form):
    note = forms.FileField(max_length=90)

    def clean_note(self):
        f = self.cleaned_data["note"]
        if f.size > 65536 or not f.name.lower().endswith(".txt") or not f.name.isprintable():
            raise ValidationError("64 KB 이하의 .txt 파일을 선택해 주세요.")
        raw = f.read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValidationError("UTF-8 텍스트만 첨부할 수 있어요.")
        if any(not c.isprintable() and c not in "\n\r\t" for c in text):
            raise ValidationError("일반 텍스트만 첨부할 수 있어요.")
        return f.name, raw


def member(request):
    return get_object_or_404(Membership.objects.select_related("company"), user=request.user)


def files_for(request):
    return Attachment.objects.filter(quote__company=member(request).company).filter(
        Q(shared=True) | Q(owner=request.user)
    )


@require_GET
def demo_asset(request, name):
    if name not in DEMO_ASSETS:
        raise Http404
    mime = "application/json" if name.endswith(".map") else "text/javascript"
    return HttpResponse(DEMO_ASSETS[name], content_type=mime + "; charset=utf-8")


@require_GET
def home(request):
    if request.user.is_authenticated:
        return dashboard(request)
    return render(request, "welcome.html", {"form": AuthenticationForm(), "guide_info": {"version": 1}})


@require_GET
def guide(request):
    return JsonResponse({"version": 1, "guide": marker(1)})


@require_POST
def signin(request):
    form = AuthenticationForm(request, data=request.POST)
    if form.is_valid():
        login(request, form.get_user())
        return redirect("home")
    return render(request, "welcome.html", {"form": form}, status=400)


@require_POST
def signout(request):
    logout(request)
    return redirect("home")


@require_POST
@transaction.atomic
def preview(request):
    # Each local demo gets fresh organizations. No existing team can be selected.
    profiles = []
    for code, name, rows in [
        (
            "A",
            "오후 디자인",
            [("브랜드 가이드 제작", 4200000), ("패키지 리뉴얼", 2750000), ("전시 포스터", 980000)],
        ),
        ("B", "한결 스튜디오", [("제품 사진 촬영", 3200000), ("캠페인 영상", 5400000)]),
    ]:
        company = Company.objects.create(label=code, name=name)
        for role in ("admin", "member"):
            account = User.objects.create_user(username="lab-" + uuid4().hex, password=None)
            Membership.objects.create(company=company, user=account, role=role)
            profiles.append(account.pk)
        for i, (title, amount) in enumerate(rows, 1):
            Quote.objects.create(company=company, title=title, amount=amount, number=f"{code}-10{i}")
    login(request, User.objects.get(pk=profiles[0]))
    request.session["profiles"] = profiles
    return redirect("home")


@require_POST
@login_required
def switch(request):
    # Only anonymous demo accounts made by this session can be switched.
    ids = request.session.get("profiles", [])
    index = request.POST.get("slot")
    if index not in ("0", "1", "2", "3") or len(ids) != 4 or request.user.pk not in ids:
        raise PermissionDenied
    target = get_object_or_404(User, pk=ids[int(index)], is_active=True)
    if target.has_usable_password():
        raise PermissionDenied
    login(request, target)
    request.session["profiles"] = ids
    return redirect("home")


@require_POST
@login_required
def invite(request):
    m = member(request)
    if m.role != "admin":
        raise PermissionDenied
    ticket = Invitation.objects.create(company=m.company)
    request.session["invitation"] = str(ticket.token)
    return redirect("home")


@transaction.atomic
def join(request):
    form = JoinForm(request.POST if request.method == "POST" else None)
    if request.method == "POST":
        if form.is_valid():
            tickets = Invitation.objects.filter(
                token=form.cleaned_data["invite"],
                used=False,
                created__gte=timezone.now() - timedelta(minutes=15),
            )
            ticket = tickets.first()
            if ticket and tickets.update(used=True) == 1:
                user = form.save()
                Membership.objects.create(user=user, company=ticket.company, role="member")
                logout(request)
                messages.success(request, "가입이 완료됐어요. 새 계정으로 로그인하세요.")
                return redirect("home")
            form.add_error("invite", "사용할 수 없는 초대 코드입니다.")
        return render(request, "welcome.html", {"joining": True, "form": form}, status=400)
    return render(request, "welcome.html", {"joining": True, "form": form})


@require_GET
@login_required
def dashboard(request, pk=None):
    m = member(request)
    quotes = Quote.objects.filter(company=m.company).order_by("pk")
    selected = get_object_or_404(quotes, pk=pk) if pk is not None else quotes.first()
    if not selected:
        raise Http404
    attachments = files_for(request).filter(quote=selected).order_by("-pk")
    slots = ["A사 관리자", "A사 회원", "B사 관리자", "B사 회원"]
    ids = request.session.get("profiles", [])
    return render(
        request,
        "desk.html",
        dict(
            m=m,
            quotes=quotes,
            selected=selected,
            files=attachments,
            invitation=request.session.pop("invitation", None),
            profiles=[(i, label, request.user.pk == pk) for i, (label, pk) in enumerate(zip(slots, ids))],
        ),
    )


@require_POST
@login_required
def upload(request, pk):
    quote = get_object_or_404(Quote, company=member(request).company, pk=pk)
    form = NoteForm(request.POST, request.FILES)
    if not form.is_valid():
        return HttpResponse(
            "64 KB 이하의 UTF-8 텍스트 파일(.txt)을 선택해 주세요.", status=400, content_type="text/plain"
        )
    name, raw = form.cleaned_data["note"]
    Attachment.objects.create(quote=quote, owner=request.user, name=name, contents=raw)
    return redirect("quote", pk=quote.pk)


@require_POST
@login_required
def visibility(request, pk):
    doc = get_object_or_404(files_for(request), pk=pk, owner=request.user)
    doc.shared = request.POST.get("share") == "team"
    doc.save(update_fields=["shared"])
    return redirect("quote", pk=doc.quote_id)


@require_GET
@login_required
def download(request, pk):
    doc = get_object_or_404(files_for(request), pk=pk)
    response = HttpResponse(bytes(doc.contents), content_type="application/octet-stream")
    response["Content-Disposition"] = content_disposition_header(True, doc.name)
    return response


urlpatterns = [
    path("", home, name="home"),
    path("guide.json", guide, name="guide"),
    path("assets/<str:name>", demo_asset, name="demo-asset"),
    path("demo/", preview, name="demo"),
    path("switch/", switch, name="switch"),
    path("login/", signin, name="login"),
    path("logout/", signout, name="logout"),
    path("join/", join, name="join"),
    path("invite/", invite, name="invite"),
    path("quotes/<int:pk>/", dashboard, name="quote"),
    path("quotes/<int:pk>/notes/", upload, name="upload"),
    path("notes/<int:pk>/visibility/", visibility, name="visibility"),
    path("notes/<int:pk>/download/", download, name="download"),
]
