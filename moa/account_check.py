"""Measure only the local exercise's own, isolated Django test database and responses."""

from django.urls import reverse
from hipot_access import observe_read


def change(browser, actor, model, route, match, *, data=None, **kwargs):
    before = list(model.objects.values_list("pk", flat=True))
    result = browser.submit(route, data, **kwargs)
    new = model.objects.exclude(pk__in=before)
    request = result.wsgi_request
    # A form rejected by the CSRF middleware did not exercise the role check.
    reached_view = request.user.pk == actor.pk and getattr(request, "csrf_processing_done", False)
    if not reached_view:
        response = "not_reached"
    elif result.status_code == 302:
        response = "accepted"
    elif result.status_code == (403 if route == "invite" else 404):
        response = "rejected"
    else:
        response = "unknown"
    return dict(response=response, created=new.count(), matched=new.filter(**match).count())


def read_quote(browser, actor, quote, *, ended=False):
    response = browser.get(reverse("quote", args=[quote.pk]))
    viewer = response.wsgi_request.user
    if ended:
        rejected = (
            not viewer.is_authenticated
            and response.status_code == 302
            and response.url.startswith("/?next=")
        )
    else:
        rejected = viewer.pk == actor.pk and response.status_code in (403, 404)
    visible = quote.title in response.content.decode()
    if visible and not ended and (response.status_code != 200 or viewer.pk != actor.pk):
        # Keep the exposure visible even if the response code is a denial.
        if actor.membership.company_id == quote.company_id:
            return "error"
    return observe_read(visible=visible, rejected=rejected)
