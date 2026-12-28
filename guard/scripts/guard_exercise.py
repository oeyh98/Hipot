"""Solbit, a fixed synthetic project. No answers, production rules, credentials or I/O."""

PROJECT = "solbit-exercise"


def present(row, *names):
    return {key: row[key] for key in names if key in row}


def passed(*names):
    return dict.fromkeys(names, "pass")


def reports(build, row):
    """Convert one independently recorded snapshot into ordinary Guard input files."""
    target = dict(app="customer", environment="staging", build=build, artifact=f"release-{build}")
    run = dict(**target, source="exercise-ci", run=f"check-{build}", rule_version=1)
    files = {}

    def submit(name, question, policy, checks):
        files[name + "-policy.json"] = dict(
            project=PROJECT, **run, question=dict(id=question, version=1), **policy
        )
        files[name + "-checks.json"] = dict(project=PROJECT, results=[dict(**run, **checks)])

    features = dict.fromkeys(
        ("web", "accounts", "documents", "input", "files", "integration", "pdf", "ai"), "used"
    )
    files["project-scope.json"] = dict(
        project=PROJECT,
        **target,
        features=dict(features, metered="unused"),
        exclusions={"metered": dict(reason="absent", evidence="catalog")},
    )
    files["deployment.json"] = dict(
        project=PROJECT,
        targets=[
            dict(
                **run,
                deploy_source="release",
                incident_source="audit",
                files=[dict(id="app", kind="js")],
            )
        ],
    )
    surfaces = {
        name: []
        for name in (
            "source",
            "module",
            "build_config",
            "public_env",
            "history",
            "ssr",
            "initial",
            "storage",
            "cache",
            "errors",
            "analytics",
        )
    }
    surfaces.update(present(row, "api"))
    files["coverage.json"] = dict(
        project=PROJECT,
        results=[
            dict(**run, files=[dict(id="app", status="checked", refs=row["bundle"])], web=surfaces)
        ],
    )
    files["key-policy.json"] = dict(project=PROJECT, keys=[dict(ref="service", purpose="server")])
    receipt = dict(build=build, artifact=target["artifact"], source="release", evidence="published")
    files["rollout.json"] = dict(
        project=PROJECT, results=[dict(**target, source="release", evidence="published")]
    )
    remedies = passed(
        "replaced", "retired", "sessions", "impact", "cdn", "previous", "preview", "rollback"
    )
    remedies.update(present(row, "restricted", "alert_received", "revoked", "functional"))
    files["incidents.json"] = dict(
        project=PROJECT,
        cases=[
            dict(
                case=7,
                app="customer",
                environment="staging",
                ref="service",
                exposure="confirmed",
                before=dict(build=99, artifact="release-99", source="audit", evidence="initial"),
                after=[dict(receipt, source="audit", evidence="followup", checks=remedies)],
            )
        ],
    )

    accounts, sessions = [], []
    for tenant in ("A", "B"):
        for role in ("member", "admin"):
            n = len(accounts) + 1
            actor = dict(account=n, tenant=tenant, role=role)
            accounts.append(dict(**actor, setup="existing"))
            invite = row[role] if tenant == "A" else ("allowed" if role == "admin" else "denied")
            sessions.append(
                dict(
                    **actor,
                    subject=200 + n,
                    login="pass",
                    reads={t: "allowed" if t == tenant else "denied" for t in ("A", "B")},
                    access=dict(
                        invite=invite,
                        after_logout="denied",
                        after_revoke=row["session"] if n == 1 else "denied",
                    ),
                )
            )
    submit(
        "account",
        1,
        dict(accounts=accounts, permissions={"invite": ["admin"]}),
        dict(sessions=sessions),
    )
    channels = dict(screen=["amount"], analytics=["event"])
    submit(
        "document",
        2,
        dict(allowed=dict(channels, api=["amount", "quote_id"])),
        dict(
            checks=passed("active", "anonymous", "expired", "revoked", "isolated", "authorized"),
            observed=dict(channels, **({"api": row["fields"]} if "fields" in row else {})),
        ),
    )

    def grants(names):
        return [dict(tenant="A", service="calendar", operation=name) for name in names]

    share = dict(
        checks=dict(
            passed(
                "accepted",
                "validated",
                "private",
                "upload",
                "restricted",
                "sync",
                "sender",
                "tenant",
                "destination",
                "replay",
                "disconnected",
            ),
            **present(row, "bound", "rendered"),
        ),
        copies=dict(
            original=passed("shared", "owner", "revoked"),
            preview=dict(shared="pass", owner="pass", revoked=row["preview"]),
        ),
    )
    if "permissions" in row:
        share["grants"] = grants(row["permissions"])
    submit(
        "sharing",
        3,
        dict(
            features=present(features, "input", "files", "integration"),
            variants=["original", "preview"],
            grants=grants(["read"]),
        ),
        share,
    )

    limits = dict(tenant_per_hour=100, concurrent=3, monthly_krw=50000)
    component = dict(id=4, kind="image")
    submit(
        "operations",
        4,
        dict(
            grants=[],
            visibility="authenticated",
            deploy_source="release",
            components=[dict(component, version="7.4")],
            limits=dict(limits, user_per_hour=18),
            drill=dict(id=8, max_seconds=60),
        ),
        dict(
            grants=[],
            receipt=receipt,
            **present(row, "visibility"),
            components=[dict(component, version=row["version"], patch=row.get("patch", "pass"))]
            if "version" in row
            else [],
            limits=dict(limits, **({"user_per_hour": row["limit"]} if "limit" in row else {})),
            drill=dict(id=8, received="pass", followup="pass", **present(row, "seconds")),
            checks=passed(
                "healthy",
                "inventory",
                "normal_job",
                "user_limit",
                "tenant_limit",
                "concurrency",
                "budget_alert",
                "fail_closed",
                "role_audit",
                "export_audit",
                "redaction",
            ),
        ),
    )
    doc = dict(tenant="A", document=45)
    request = dict(doc, account=1, role="member")
    approval = dict(id=6, operation="send_summary")
    ai = dict(
        request=request,
        retrieved=[doc],
        model_input=[doc],
        answer=[doc],
        draft=[dict(result="blocked")],
        checks=passed(
            "summary",
            "isolated",
            "revoked",
            "instructions",
            "changed_recipient",
            "invalid_approval",
            "replay",
        ),
    )
    if "recipient" in row:
        ai["approved"] = [
            dict(
                **request,
                **approval,
                result="executed",
                recipient=row["recipient"],
                state=row.get("approval_state", "active"),
            )
        ]
    submit("ai", 5, dict(mode="send", request=request, approval=dict(approval, recipient=93)), ai)
    return files
