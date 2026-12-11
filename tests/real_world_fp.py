#!/usr/bin/env python3
"""
real_world_fp.py - false-positive benchmark: score every .py file in popular real packages.

  --set tuning   packages used while designing the scorer
  --set unseen   packages never looked at during design (the honest number)

Any file scoring >= 40 here is a false alarm to investigate. Downloads wheels from PyPI.
"""
import argparse, io, json, sys, urllib.request, zipfile, concurrent.futures as cf
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from sourcematch.features import extract, suspicion_score  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--set", choices=["tuning", "unseen"], default="unseen")
args = ap.parse_args()
PKGS = {"tuning": """requests flask django click rich urllib3 idna certifi charset-normalizer jinja2 pip setuptools wheel
packaging pluggy pytest attrs httpx httpcore anyio sniffio h11 fastapi starlette pydantic typer tqdm
boto3 botocore s3transfer six python-dateutil pyparsing virtualenv platformdirs filelock distlib
paramiko-ng tornado werkzeug itsdangerous gunicorn invoke fabric sphinx docutils black isort poetry-core
hatchling pre-commit nox tox coverage mypy-extensions typing-extensions toml tomli ansible-core""".split(),
        "unseen": """aiohttp-retry markdown pygments babel sqlalchemy alembic mako marshmallow celery kombu
redis-py-cluster pymysql psycopg-binary-pool arrow pendulum humanize tabulate prettytable colorama termcolor
loguru structlog sentry-sdk prometheus-client opentelemetry-api grpcio-status google-auth oauthlib requests-oauthlib
jsonschema referencing rpds-py-stub cerberus voluptuous dnspython pyopenssl certvalidator websocket-client websockets
scrapy-stub beautifulsoup4 soupsieve lxml-stubs html5lib bleach feedparser openpyxl xlrd python-docx
networkx sympy mpmath more-itertools toolz cachetools diskcache tenacity backoff watchdog pexpect ptyprocess sh plumbum""".split()}
def files(p):
    try:
        m=json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{p}/json",timeout=30))
        w=[u for u in m["urls"] if u["filename"].endswith("-none-any.whl")]
        if not w: return p,[]
        z=zipfile.ZipFile(io.BytesIO(urllib.request.urlopen(w[0]["url"],timeout=120).read()))
        return p,[(n,z.read(n)) for n in z.namelist() if n.endswith(".py")]
    except Exception as e: return p,[]
tot=0; hits=[]
with cf.ThreadPoolExecutor(8) as ex:
    for p,fs in ex.map(files,PKGS[args.set]):
        for n,d in fs:
            tot+=1; f=extract(d); s=suspicion_score(f)
            if s>=40: hits.append((s,p,n,{k:v for k,v in f.items() if v and k not in("n_lines","max_line_len","entropy","url_count","top_level_calls","ip_count","long_string_count")}))
print(f"real files scored: {tot}   flagged >=40: {len(hits)}  ({100*len(hits)/tot:.2f}%)")
for h in sorted(hits,reverse=True): print(f"{h[0]:5.0f} {h[1]:<14} {h[2]:<55} {h[3]}")
sys.exit(1 if hits else 0)
