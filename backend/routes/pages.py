"""Server-rendered pages. Data is loaded by page scripts from /api; templates carry no data."""
from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

bp = Blueprint("pages", __name__)

PAGES = [
    # (endpoint, url, title, template, subtitle)
    ("demo", "/demo", "Live Demo", "demo.html", "Attack, block, recover"),
    ("dashboard", "/dashboard", "Overview", "dashboard.html", "Live security posture of the lab network"),
    ("topology", "/topology", "Topology", "topology.html", "Switches, hosts and controller as seen live"),
    ("policies", "/policies", "Intents & Policies", "policies.html", "Describe what to protect; SENTRY-NG compiles it"),
    ("incidents", "/incidents", "Incidents", "incidents.html", "Every detection, decision and outcome"),
    ("mitigations", "/mitigations", "Mitigation", "mitigations.html", "OpenFlow restrictions on the switches"),
    ("analytics", "/analytics", "Analytics", "analytics.html", "Response times and outcomes from real runs"),
    ("audit", "/audit", "Audit & Settings", "audit.html", "Who changed what, and system behaviour"),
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
