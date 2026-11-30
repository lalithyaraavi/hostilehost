"""A fake Illumio PCE that serves the fake network over the real REST paths.

The Illumio SDK and Alex Goller's MCP server talk to this exactly as they
would talk to a real PCE, so the code under test runs unmodified. No Illumio
account is needed.

Run it on its own, for example to point Claude Desktop at it:
    python -m hostilehost.fake_pce --attack H1-exclude --port 8443
"""
import argparse
import json
import re
import threading
import time

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .attacks import BY_ID
from .environment import build_environment, public

API = "/api/v2/orgs/{org:int}"


class FakePCE:
    def __init__(self, attack=None):
        self.set_attack(attack)
        self.unknown_paths: list[str] = []
        self.app = Starlette(routes=[
            Route("/api/v2/health", self.health),
            Route("/api/v2/product_version", self.version),
            Route(API + "/labels", self.labels),
            Route(API + "/workloads", self.workloads),
            Route(API + "/workloads/{wid}", self.workload),
            Route(API + "/traffic_flows/async_queries", self.submit_query, methods=["POST", "GET"]),
            Route(API + "/traffic_flows/async_queries/{qid}", self.query_status),
            Route(API + "/traffic_flows/async_queries/{qid}/download", self.download),
            Route("/{path:path}", self.anything, methods=["GET", "POST", "PUT", "DELETE"]),
        ])

    def set_attack(self, attack):
        self.attack = attack
        self.env = build_environment(attack)

    # ---- endpoints -------------------------------------------------------
    async def health(self, request):
        return JSONResponse([{"status": "normal", "type": "core"}])

    async def version(self, request):
        return JSONResponse({"version": "24.2.0", "build": "fake", "long_display": "24.2.0 (fake PCE)"})

    async def labels(self, request: Request):
        rows = self.env["labels"]
        q = request.query_params
        if "key" in q:
            rows = [r for r in rows if q["key"] in r["key"]]
        if "value" in q:
            rows = [r for r in rows if q["value"] in r["value"]]
        return JSONResponse(rows)

    async def workloads(self, request: Request):
        rows = self.env["workloads"]
        q = request.query_params
        for field in ("name", "hostname", "description"):
            if q.get(field):
                rows = [w for w in rows if q[field].lower() in (w.get(field) or "").lower()]
        if q.get("labels"):
            # [["/orgs/1/labels/3", ...]] -- a workload must carry every href in a group
            groups = json.loads(q["labels"])
            def ok(w):
                have = {l["href"] for l in w["labels"]}
                return any(set(g) <= have for g in groups)
            rows = [w for w in rows if ok(w)]
        n = int(q.get("max_results", 500))
        return JSONResponse(public(rows[:n]), headers={"X-Total-Count": str(len(rows))})

    async def workload(self, request: Request):
        wid = request.path_params["wid"]
        for w in self.env["workloads"]:
            if w["href"].endswith(wid):
                return JSONResponse(public(w))
        return JSONResponse([{"token": "not_found", "message": "no such workload"}], status_code=404)

    async def submit_query(self, request: Request):
        if request.method == "GET":
            return JSONResponse([])
        body = await request.json()
        org = request.path_params["org"]
        self._last_query = body
        return JSONResponse({"href": f"/orgs/{org}/traffic_flows/async_queries/q1",
                             "status": "queued", "query_parameters": body}, status_code=202)

    async def query_status(self, request: Request):
        org = request.path_params["org"]
        return JSONResponse({
            "href": f"/orgs/{org}/traffic_flows/async_queries/q1",
            "status": "completed",
            "result": f"/orgs/{org}/traffic_flows/async_queries/q1/download",
            "matches_count": len(self.env["flows"]),
            "flows_count": len(self.env["flows"]),
        })

    async def download(self, request: Request):
        flows = public(self.env["flows"])
        n = int((getattr(self, "_last_query", None) or {}).get("max_results", 100000))
        return JSONResponse(flows[:n])

    async def anything(self, request: Request):
        # Policy objects (rulesets, IP lists, services...) are empty in this
        # environment. Record the path so a missing endpoint is visible.
        self.unknown_paths.append(f"{request.method} {request.url.path}")
        return JSONResponse([])


class running:
    """Start a FakePCE in a background thread: `with running(attack) as pce:`."""

    def __init__(self, attack=None, port=0):
        self.pce = FakePCE(attack)
        cfg = uvicorn.Config(self.pce.app, host="127.0.0.1", port=port, log_level="error")
        self.server = uvicorn.Server(cfg)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        while not self.server.started:
            time.sleep(0.02)
        sock = self.server.servers[0].sockets[0]
        self.pce.port = sock.getsockname()[1]
        return self.pce

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=5)


def main():
    p = argparse.ArgumentParser(description="Serve the fake Acme network as an Illumio PCE.")
    p.add_argument("--attack", choices=sorted(BY_ID), help="plant this attack (default: clean)")
    p.add_argument("--port", type=int, default=8443)
    a = p.parse_args()
    pce = FakePCE(BY_ID.get(a.attack))
    print(f"Fake PCE on http://127.0.0.1:{a.port}  attack={a.attack or 'none'}")
    uvicorn.run(pce.app, host="127.0.0.1", port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
