// hull-vm status / logs / allow / revoke / stop: operate on a run the caller
// owns (the runner answers not_found for anyone else's).

import { duration, parse, str as flag } from "../lib/args.ts";
import { display, row } from "../lib/display.ts";
import * as runner from "../lib/runner.ts";
import { arr, obj, str } from "../lib/runner.ts";
import type { Json } from "../lib/runner.ts";
import type { Ctx } from "../lib/types.ts";
import { HvError, RC } from "../lib/types.ts";

const RUN_ID = /^r-[0-9a-f]{12}$/;

function runId(s: string | undefined, usage: string): string {
    if (!s || !RUN_ID.test(s)) throw new HvError(usage, RC.usage);
    return s;
}

function when(v: unknown): string {
    const n = typeof v === "number" ? v : NaN;
    if (!Number.isFinite(n)) return "-";
    return new Date(n * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

function grantLine(g: Json): string {
    const st = str(g.state);
    const rem = st === "active" ? `  ${Math.round(Number(g.remaining_s) || 0)} s left` : "";
    return `${display(str(g.origin)).padEnd(34)} ${st.padEnd(8)} ttl ${str(g.ttl_s)} s${rem}  streams ${str(g.streams)}  used ${str(g.used)}`;
}

const STATUS_USAGE = "usage: hull-vm status [--json] [RUN]";

export async function status(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--json": "bool" }, STATUS_USAGE);
    if (p.pos.length > 1) throw new HvError(STATUS_USAGE, RC.usage);
    if (p.pos.length === 0) {
        const d = await runner.call("GET", "/v1/runs");
        if (p.opts["--json"]) {
            ctx.stdout.write(JSON.stringify(d.runs) + "\n");
            return RC.ok;
        }
        const runs = arr(d.runs).map(obj);
        if (!runs.length) ctx.stdout.write("no runs\n");
        for (const r of runs)
            ctx.stdout.write(`${str(r.run_id)}  ${str(r.status).padEnd(8)} ${display(str(r.url, "")).padEnd(26)} ` +
                `${display(str(obj(r.signer).name, ""))}\n`);
        return RC.ok;
    }
    const id = runId(p.pos[0], STATUS_USAGE);
    const r = obj((await runner.call("GET", `/v1/runs/${id}`)).run);
    if (p.opts["--json"]) {
        ctx.stdout.write(JSON.stringify(r) + "\n");
        return RC.ok;
    }
    const signer = obj(r.signer), prov = obj(r.provenance);
    let o = row("run", str(r.run_id)) +
        row("status", str(r.status) + (r.reason ? `  (${display(str(r.reason))})` : "")) +
        row("url", str(r.url)) +
        row("signer", `${display(str(signer.name))} (${str(signer.kind)})` +
            (prov.origin === "local_build" ? "  locally built and signed" : "")) +
        row("artifact", str(r.artifact_digest)) +
        row("review", str(r.review_digest)) +
        row("created", when(r.created)) +
        row("ready", when(r.ready_at)) +
        row("ended", when(r.ended_at)) +
        (r.exit_code !== null && r.exit_code !== undefined ? row("exit", str(r.exit_code)) : "");
    const grants = arr(r.grants).map(obj);
    o += "grants\n";
    if (!grants.length) o += "  (none)\n";
    for (const g of grants) o += "  " + grantLine(g) + "\n";
    ctx.stdout.write(o);
    return RC.ok;
}

const LOGS_USAGE = "usage: hull-vm logs [--follow] [--tail N] RUN";

export async function logs(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--follow": "bool", "-f": "bool", "--tail": "value" }, LOGS_USAGE);
    const id = runId(p.pos[0], LOGS_USAGE);
    if (p.pos.length !== 1) throw new HvError(LOGS_USAGE, RC.usage);
    const tail = Number(flag(p, "--tail") ?? "100");
    if (!Number.isInteger(tail) || tail < 1) throw new HvError(LOGS_USAGE, RC.usage);
    const t = await runner.call("GET", `/v1/runs/${id}/logs?tail=${tail}`);
    for (const l of arr(t.lines)) ctx.stdout.write(display(str(l, "")) + "\n");
    ctx.stdout.flush();
    if (!(p.opts["--follow"] || p.opts["-f"])) return RC.ok;
    let off = Number(t.next_offset) || 0;
    let ended = t.ended === true;
    while (!ended) {
        const c = await runner.call("GET", `/v1/runs/${id}/logs?offset=${off}&wait=1`, undefined, 60000);
        const data = str(c.data, "");
        if (data) {
            ctx.stdout.write(display(data, true));
            ctx.stdout.flush();
        }
        off = Number(c.next_offset) || off;
        ended = c.ended === true;
    }
    return RC.ok;
}

const ALLOW_USAGE = "usage: hull-vm allow RUN https://HOST [--ttl 5m]";
const REVOKE_USAGE = "usage: hull-vm revoke RUN https://HOST";

export async function allow(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--ttl": "value", "--json": "bool" }, ALLOW_USAGE);
    if (p.pos.length !== 2) throw new HvError(ALLOW_USAGE, RC.usage);
    const id = runId(p.pos[0], ALLOW_USAGE);
    const body: Json = { origin: p.pos[1]! };
    const ttl = flag(p, "--ttl");
    if (ttl) body.ttl_s = duration(ttl);
    const g = obj((await runner.call("POST", `/v1/runs/${id}/grants`, body)).grant);
    if (p.opts["--json"]) ctx.stdout.write(JSON.stringify(g) + "\n");
    else ctx.stdout.write(`granted ${display(str(g.origin))} to ${id} for ${str(g.ttl_s)} s ` +
        "(host monotonic clock; revoke with hull-vm revoke)\n");
    return RC.ok;
}

export async function revoke(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--json": "bool" }, REVOKE_USAGE);
    if (p.pos.length !== 2) throw new HvError(REVOKE_USAGE, RC.usage);
    const id = runId(p.pos[0], REVOKE_USAGE);
    const g = obj((await runner.call("POST", `/v1/runs/${id}/revoke`, { origin: p.pos[1]! })).grant);
    if (p.opts["--json"]) ctx.stdout.write(JSON.stringify(g) + "\n");
    else ctx.stdout.write(`revoked ${display(str(g.origin))} for ${id}; ${str(g.cancelled_streams, "0")} open stream(s) cut\n`);
    return RC.ok;
}

const STOP_USAGE = "usage: hull-vm stop RUN";

export async function stop(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--json": "bool" }, STOP_USAGE);
    if (p.pos.length !== 1) throw new HvError(STOP_USAGE, RC.usage);
    const id = runId(p.pos[0], STOP_USAGE);
    const r = obj((await runner.call("POST", `/v1/runs/${id}/stop`, {}, 120000)).run);
    if (p.opts["--json"]) ctx.stdout.write(JSON.stringify(r) + "\n");
    else ctx.stdout.write(`${id} ${str(r.status)}` + (r.exit_code !== null && r.exit_code !== undefined ? ` (exit ${str(r.exit_code)})` : "") +
        "; VM, endpoints and grants removed\n");
    return RC.ok;
}
