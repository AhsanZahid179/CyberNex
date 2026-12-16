"""Server-rendered pages. Data is loaded by page scripts from /api; templates carry no data."""
from flask import Blueprint, redirect, render_template, url_for
from flask_login import login_required

bp = Blueprint("pages", __name__)

PAGES = [
    # (endpoint, url, title, template)
    ("dashboard", "/dashboard", "Overview", "dashboard.html"),
    ("topology", "/topology", "Topology", "topology.html"),
    ("policies", "/policies", "Intents & Policies", "policies.html"),
    ("threats", "/threats", "Threat Monitor", "threats.html"),
    ("incidents", "/incidents", "Incidents", "incidents.html"),
    ("mitigations", "/mitigations", "Mitigation", "mitigations.html"),
    ("analytics", "/analytics", "Analytics", "analytics.html"),
    ("audit", "/audit", "Audit & Settings", "audit.html"),
]


def _make_view(template, title, endpoint):
    @login_required
    def view():
        return render_template(template, page_title=title, active=endpoint, nav=PAGES)
    view.__name__ = endpoint
    return view


for endpoint, url, title, template in PAGES:
    bp.add_url_rule(url, endpoint, _make_view(template, title, endpoint))


@bp.route("/")
@login_required
def index():
    return redirect(url_for("pages.dashboard"))
