// The runner's local API, over Hull's http+unix:// client.
//
// The runner is reached ONLY through one of the sockets the manifest declares:
// a system runner's (root) at /run/hull-vm/runner.sock (Linux) or
// /private/var/lib/hull-vm/run/runner.sock (macOS: no /run, /var/run is writable
// by group daemon, and the path is canonical because Hull's client, like the
// runner, will not follow a link such as /var), or @state/runner.sock
// (a dev runner started by the developer). The runner learns who we are from
// the kernel (peer credentials), never from anything we send.

import { httpClient } from "hull:http-client";
import type { Env } from "./types.ts";
import { HvError, RC } from "./types.ts";
import * as paths from "./paths.ts";

// Linux first, then macOS.
export const SYSTEM_SOCKETS = ["/run/hull-vm/runner.sock", "/private/var/lib/hull-vm/run/runner.sock"];
const DEV_SOCKET = "@state/runner.sock";

let base = "";
let label = "";
let pending = false;   // a system runner whose socket is not chosen yet

function use(entry: string, l: string): void {
    base = "http+unix://" + encodeURIComponent(entry);
    label = l;
}

export function init(env: Env): void {
    if (env.HULL_VM_RUNNER === "dev") {
        use(DEV_SOCKET, `dev runner (${paths.stateDir() ?? "@state"}/runner.sock)`);
        return;
    }
    use(SYSTEM_SOCKETS[0]!, `runner (${SYSTEM_SOCKETS.join(" or ")})`);
    pending = true;
}

// Choose the system socket with an idempotent request, before the first real
// one: a request that failed in transport is never sent again elsewhere.
async function choose(): Promise<void> {
    pending = false;
    for (const s of SYSTEM_SOCKETS) {
        let r;
        try {
            r = await httpClient.async.request("GET", "http+unix://" + encodeURIComponent(s) + "/v1/health",
                { timeoutMs: 10000 });
        } catch {
            r = undefined;
        }
        if (r) {
            use(s, `runner (${s})`);
            return;
        }
    }
}

export function where(): string { return label; }

export type Json = Record<string, unknown>;

// One request; a runner refusal becomes an HvError carrying the runner's code.
export async function call(method: string, path: string, body?: Json, timeoutMs = 120000): Promise<Json> {
    const opts = body === undefined
        ? { timeoutMs }
        : { timeoutMs, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } };
    if (pending) await choose();
    let r;
    try {
        r = await httpClient.async.request(method, base + path, opts);
    } catch (e) {
        throw unreachable(e);
    }
    // Hull 0.30.3 resolves a transport failure to undefined instead of rejecting.
    if (!r) throw unreachable(null);
    let doc: unknown;
    try {
        doc = JSON.parse(r.body);
    } catch {
        throw new HvError(`the ${label} answered ${r.status} with a body that is not JSON`, RC.failed);
    }
    if (typeof doc !== "object" || doc === null || Array.isArray(doc))
        throw new HvError(`the ${label} answered with an unexpected document`, RC.failed);
    const d = doc as Json;
    if (d.ok !== true) {
        const code = typeof d.code === "number" ? d.code : RC.failed;
        const reason = typeof d.reason === "string" ? d.reason : "failed";
        const detail = typeof d.detail === "string" ? d.detail : "";
        const err = new HvError(`${reason}: ${detail}`, code);
        (err as HvError & { doc?: Json }).doc = d;
        throw err;
    }
    return d;
}

function unreachable(e: unknown): HvError {
    const m = e && typeof (e as { message?: unknown }).message === "string" ? `: ${(e as { message: string }).message}` : "";
    return new HvError(
        `cannot reach the ${label}${m}: is hull-vm-runner running?` +
        (label.startsWith("dev") ? "" : " (or set HULL_VM_RUNNER=dev for a dev runner)"),
        RC.dependency);
}

export function str(v: unknown, def = "-"): string {
    return typeof v === "string" ? v : typeof v === "number" ? String(v) : def;
}

export function obj(v: unknown): Json {
    return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : {};
}

export function arr(v: unknown): unknown[] {
    return Array.isArray(v) ? v : [];
}
