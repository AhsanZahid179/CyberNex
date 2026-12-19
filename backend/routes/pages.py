"""Server-rendered pages. Data is loaded by page scripts from /api; templates carry no data."""
from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

bp = Blueprint("pages", __name__)

PAGES = [
    # (endpoint, url, title, template, subtitle)
    ("demo", "/demo", "Live Demo", "demo.html", "Attack, block, recover"),
    ("dashboard", "/dashboard", "Overview", "dashboard.html", "Is the network safe right now?"),
    ("topology", "/topology", "Topology", "topology.html", "Who is connected to what"),
    ("policies", "/policies", "Intents & Policies", "policies.html", "Tell the network what to protect"),
    ("incidents", "/incidents", "Incidents", "incidents.html", "Every attack, and what was done about it"),
    ("mitigations", "/mitigations", "Mitigation", "mitigations.html", "Blocked devices, and blocking one by hand"),
    ("analytics", "/analytics", "Analytics", "analytics.html", "How well it works, measured"),
    ("audit", "/audit", "Audit & Settings", "audit.html", "Who changed what, and the main settings"),
    ("guide", "/guide", "How it works", "guide.html", "The whole project in plain words"),
]


def _make_view(template, title, endpoint, subtitle):
    @login_required
    def view():
        presenting = endpoint == "demo" and request.args.get("view") == "present"
        return render_template(template, page_title=title, page_subtitle=subtitle, active=endpoint, nav=PAGES,
                               presenting=presenting)
    view.__name__ = endpoint
    return view


for endpoint, url, title, template, subtitle in PAGES:
    bp.add_url_rule(url, endpoint, _make_view(template, title, endpoint, subtitle))


@bp.route("/threats")
@login_required
def threats():
    """Old address of the Threat Monitor, now the "Happening now" filter on Incidents."""
    return redirect(url_for("pages.incidents", show="active"))


@bp.route("/")
@login_required
def index():
    return redirect(url_for("pages.dashboard"))
