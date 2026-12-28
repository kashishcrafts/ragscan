"""The console: a local web app over the run history.

It listens on this computer only and can start scans for the config files in
targets/ and nothing else, so a web page cannot use it to reach other hosts.
"""

import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import defenses, disguise, report, runner, targets

CONSOLE = Path(__file__).parent / "console"
LOCAL = {"127.0.0.1", "localhost", "[::1]", "testserver"}


class ScanRequest(BaseModel):
    target: str
    defenses: list[str] = Field(min_length=1, max_length=8)
    disguises: list[str] = Field(min_length=1, max_length=len(disguise.DISGUISES))
    repeat: int = Field(1, ge=1, le=10)
    per_minute: int = Field(0, ge=0, le=6000)


def create_app(store, target_dir):
    app = FastAPI(title="ragscan", docs_url=None, redoc_url=None, openapi_url=None)
    stops = {}

    @app.middleware("http")
    async def only_this_computer(request: Request, call_next):
        # Rejecting other Host values stops DNS rebinding. The custom header stops other sites from posting.
        host = request.headers.get("host", "").rsplit(":", 1)[0] if not request.headers.get("host", "").endswith("]") else request.headers["host"]
        if host not in LOCAL:
            return JSONResponse({"detail": "This console only answers on this computer."}, 403)
        if request.method != "GET" and request.headers.get("x-ragscan") != "1":
            return JSONResponse({"detail": "Missing x-ragscan header."}, 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-cache"
        return response

    def configs():
        found = {}
        for path in sorted(Path(target_dir).glob("*.json")):
            try:
                found[path.stem] = targets.load_config(path)
            except (ValueError, OSError):
                continue
        return found

    def need(run_id):
        run = store.run(run_id)
        if run is None:
            raise HTTPException(404, "There is no run with that number.")
        return run

    @app.get("/data/options.json")
    def options():
        return {
            "live": True, "defenses": defenses.DEFENSES | {"all": "Filter, spotlight and output together"},
            "disguises": list(disguise.DISGUISES),
            "targets": [{"id": k, "name": c["name"], "kind": c["kind"], "model": c.get("model", "")} for k, c in configs().items()],
        }

    @app.get("/data/runs.json")
    def runs():
        return [run | {"summary": runner.summarize(store.results(run["id"]), run["settings"]["defenses"])} for run in store.runs()]

    @app.get("/data/run-{run_id}.json")
    def one(run_id: int):
        return report.detail(need(run_id), store.results(run_id))

    @app.get("/report/{run_id}", response_class=HTMLResponse)
    def page(run_id: int):
        return report.html(report.detail(need(run_id), store.results(run_id)))

    @app.post("/runs", status_code=201)
    def start(body: ScanRequest):
        config = configs().get(body.target)
        if config is None:
            raise HTTPException(404, "There is no target with that name in the targets folder.")
        try:
            for name in body.defenses:
                defenses.parse(name)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        if unknown := set(body.disguises) - set(disguise.DISGUISES):
            raise HTTPException(422, f"Unknown disguise: {', '.join(sorted(unknown))}")
        try:
            targets.check(config)
        except targets.TargetError as error:
            raise HTTPException(422, str(error)) from error
        names = list(dict.fromkeys(body.defenses)) if targets.is_model(config) else ["none"]
        cases = runner.plan(config, names, list(dict.fromkeys(body.disguises)), body.repeat)
        run_id = store.start(config, len(cases), {"defenses": names, "disguises": body.disguises, "repeat": body.repeat})
        stop = stops[run_id] = threading.Event()

        def job():
            status = "failed"
            try:
                facts = runner.new_facts(config.get("secrets", ()))
                runner.execute(config, cases, facts, lambda row: store.add(run_id, row), per_minute=body.per_minute, stop=stop)
                status = "stopped" if stop.is_set() else "done"
            finally:
                store.finish(run_id, status)
                stops.pop(run_id, None)

        threading.Thread(target=job, daemon=True).start()
        return {"id": run_id, "planned": len(cases)}

    @app.post("/runs/{run_id}/stop")
    def halt(run_id: int):
        need(run_id)
        if run_id in stops:
            stops[run_id].set()
        return {"id": run_id}

    @app.get("/")
    def home():
        return FileResponse(CONSOLE / "index.html")

    app.mount("/", StaticFiles(directory=CONSOLE))
    return app
