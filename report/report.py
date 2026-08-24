"""Turn findings into a scored report (dict) plus an HTML rendering."""
import html

SEV_WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 0}
SEV_COLOR = {"critical": "#b3123b", "high": "#d1451b", "medium": "#c98a00",
             "low": "#5a6b7a", "info": "#5a6b7a"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def score(findings):
    return min(100, sum(SEV_WEIGHT.get(f.severity, 0) for f in findings))


def verdict(s):
    if s >= 60:
        return "CRITICAL"
    if s >= 30:
        return "AT RISK"
    if s > 0:
        return "MINOR ISSUES"
    return "CLEAN"


def to_dict(target, findings):
    s = score(findings)
    return {
        "target": target,
        "risk_score": s,
        "verdict": verdict(s),
        "counts": {sev: sum(1 for f in findings if f.severity == sev)
                   for sev in SEV_WEIGHT},
        "findings": [{
            "engine": f.engine, "check": f.check, "severity": f.severity,
            "title": f.title, "detail": f.detail, "proof": f.proof,
            "remediation": f.remediation, "cwe": f.cwe, "target": f.target,
        } for f in sorted(findings, key=lambda f: SEV_RANK.get(f.severity, 9))],
    }


def to_html(report: dict) -> str:
    rows = []
    for f in report["findings"]:
        c = SEV_COLOR.get(f["severity"], "#888")
        rows.append(f"""
        <div class="f">
          <div class="h"><span class="s" style="background:{c}">{f['severity'].upper()}</span>
            <b>{html.escape(f['title'])}</b>
            {f'<span class=cwe>{html.escape(f["cwe"])}</span>' if f['cwe'] else ''}</div>
          <div class="d">{html.escape(f['detail'])}</div>
          {f'<div class=p>proof: <code>{html.escape(f["proof"][:160])}</code></div>' if f['proof'] else ''}
          <div class="r">↳ {html.escape(f['remediation'])}</div>
        </div>""")
    v = report["verdict"]
    vcolor = "#b3123b" if v in ("CRITICAL", "AT RISK") else "#2b7a4b"
    return f"""<!doctype html><meta charset=utf-8><title>cryptaudit — {html.escape(report['target'])}</title>
<style>
 body{{font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#1b232b}}
 h1{{margin:.2rem 0}} .sub{{color:#6b7784}}
 .verd{{display:inline-block;color:#fff;background:{vcolor};padding:2px 12px;border-radius:5px;font-weight:700}}
 .s,.cwe{{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600}}
 .cwe{{background:#5a6b7a}}
 .f{{border:1px solid #e3e8ec;border-left:4px solid #ccc;border-radius:6px;padding:.7rem .9rem;margin:.6rem 0}}
 .h{{display:flex;gap:.5rem;align-items:center}} .d{{margin:.3rem 0;color:#41505c}}
 code{{background:#f2f4f6;padding:1px 5px;border-radius:3px;word-break:break-all}}
 .p{{color:#59626b;font-size:13px}} .r{{color:#2b7a4b;font-size:13px;margin-top:.3rem}}
</style>
<h1>cryptaudit report</h1>
<div class="sub">{html.escape(report['target'])}</div>
<p><span class="verd">{v}</span> &nbsp; risk score {report['risk_score']}/100 &nbsp;
   <span class=sub>({report['counts']['critical']} critical · {report['counts']['high']} high · {report['counts']['medium']} medium)</span></p>
{''.join(rows) or '<p>No crypto weaknesses found.</p>'}
"""
