"""Server-rendered pages. Data is loaded by page scripts from /api; templates carry no data."""
from flask import Blueprint, redirect, render_template, request, url_for
from flask_login import login_required

bp = Blueprint("pages", __name__)

PAGES = [
    # (endpoint, url, title, template, subtitle)
    ("dashboard", "/dashboard", "Overview", "dashboard.html", "The whole network at a glance"),
    ("demo", "/demo", "Live Demo", "demo.html", "Attack, block, recover"),
    ("policies", "/policies", "Intents & Policies", "policies.html", "Tell the network what to protect"),
    ("incidents", "/incidents", "Incidents", "incidents.html", "Every attack, and what was done about it"),
    ("analytics", "/analytics", "Analytics", "analytics.html", "How well it works, measured"),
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


@bp.route("/")
@login_required
def index():
    return redirect(url_for("pages.demo"))
