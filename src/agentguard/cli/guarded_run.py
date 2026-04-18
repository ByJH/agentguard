import json
import sys

import httpx
import typer

API = "http://localhost:8000"

app = typer.Typer(add_completion=False, help="Policy-checked shell runner for agentguard.")
policy_app = typer.Typer(add_completion=False, help="Policy endpoint helpers.")
app.add_typer(policy_app, name="policy")


def _post(path, payload, timeout):
    return httpx.post(f"{API}{path}", json=payload, timeout=timeout)


@app.command("run", context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(ctx: typer.Context):
    """Policy-check a shell command and run it in the sandbox."""
    cmd = ctx.args
    if not cmd:
        typer.echo("Usage: agentguard-run run <command> [args...]")
        raise typer.Exit(1)
    raise typer.Exit(_guarded_shell(cmd))


@policy_app.command("check", context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def policy_check(ctx: typer.Context):
    """Call /policy/check and print the decision as JSON."""
    cmd = ctx.args
    if not cmd:
        typer.echo("Usage: agentguard-run policy check <command> [args...]")
        raise typer.Exit(1)
    payload = {"tool": "shell", "args": list(cmd), "intent": None, "allow_network": False}
    try:
        r = _post("/policy/check", payload, timeout=5)
    except httpx.RequestError as e:
        typer.echo(f"[ERROR] Cannot reach policy API: {e}")
        raise typer.Exit(1) from e

    if r.status_code == 200:
        typer.echo(json.dumps(r.json()))
        raise typer.Exit(0)
    # deny path lives in HTTPException.detail
    body = r.json()
    detail = body.get("detail", body)
    typer.echo(json.dumps(detail))
    raise typer.Exit(1)


def _guarded_shell(cmd):
    payload = {"tool": "shell", "args": list(cmd), "intent": None, "allow_network": False}
    try:
        r = _post("/policy/check", payload, timeout=5)
        if r.status_code != 200:
            body = r.json()
            detail = body.get("detail", body)
            print(f"[DENIED] {json.dumps(detail)}")
            return 1
        print("[ALLOWED] Policy check passed")

        r = _post("/sandbox/run", payload, timeout=30)
        if r.status_code != 200:
            print(f"[ERROR] Sandbox execution failed: {r.json()}")
            return 1

        result = r.json()
        if result.get("success", False):
            if result.get("stdout"):
                print(f"[OUTPUT] {result['stdout'].strip()}")
            print(f"[SANDBOX] Execution time: {result.get('execution_time_ms', 0):.2f}ms")
            return result.get("exit_code", 0)

        if result.get("stderr"):
            print(f"[ERROR] {result['stderr'].strip()}")
        if result.get("stdout"):
            print(f"[OUTPUT] {result['stdout'].strip()}")
        return result.get("exit_code", 1)
    except httpx.TimeoutException:
        print("[ERROR] Request timeout")
        return 1
    except httpx.RequestError as e:
        print(f"[ERROR] Cannot reach policy API: {e}")
        return 1


_KNOWN = {"run", "policy", "--help", "-h"}


def main():
    # Back-compat: `agentguard-run echo hi` must still work. If the first
    # positional is not a known subcommand, inject `run` so typer dispatches.
    argv = sys.argv[1:]
    if argv and argv[0] not in _KNOWN:
        sys.argv = [sys.argv[0], "run", *argv]
    app()


if __name__ == "__main__":
    main()
