"""Generate self-contained HTML reports.

Two modes:
  render_drift_report(results)  — multi-site comparison
  render_doc_report(vip_data)   — single-site VIP documentation
"""

import json
import os
from datetime import datetime

TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "report_template.html")


def render_drift_report(results, output_path=None):
    """Render multi-site drift comparison report."""
    return _render("drift", results, output_path)


def render_doc_report(doc_data, output_path=None):
    """Render single-site VIP documentation report."""
    return _render("doc", doc_data, output_path)


def _render(mode, data, output_path):
    with open(TEMPLATE_PATH) as f:
        template = f.read()

    html = template.replace("__REPORT_MODE__", json.dumps(mode))
    html = html.replace("__REPORT_DATA__", json.dumps(data, indent=None, default=str))
    html = html.replace("__GENERATED__", datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"))

    if output_path:
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w") as f:
            f.write(html)
    return html
