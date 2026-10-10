# modules/reporting.py
"""Helpers for saving scan results to ~/lanwebscanner/scan_reports."""

import os
from datetime import datetime

REPORTS_DIR = os.path.expanduser("~/lanwebscanner/scan_reports")


def reports_dir():
    """Create (if needed) and return the scan reports directory."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    return REPORTS_DIR


def _timestamp():
    return datetime.now().strftime("%Y%m%d-%H%M%S-%f")


def _unique_path(tool_name, base):
    """Return a report path that does not already exist, appending _1, _2, ..."""
    path = os.path.join(REPORTS_DIR, f"{tool_name}_{base}.txt")
    n = 1
    while os.path.exists(path):
        path = os.path.join(REPORTS_DIR, f"{tool_name}_{base}_{n}.txt")
        n += 1
    return path


def save_report(tool_name, lines):
    """
    Save a timestamped text report under the reports directory.

    tool_name: short slug used in the filename (e.g. 'lan_scan')
    lines: iterable of strings (or rows) to write into the report
    Returns the full path to the saved file.
    """
    reports_dir()
    path = _unique_path(tool_name, _timestamp())
    header = [
        f"{tool_name} report",
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "=" * 50,
        "",
    ]
    with open(path, "w", encoding="utf-8") as f:
        for line in header + [str(line) for line in lines]:
            f.write(line + "\n")
    return path