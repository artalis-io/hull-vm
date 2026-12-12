// The runner's local API, over Hull's http+unix:// client.
//
// The runner is reached ONLY through one of the two sockets the manifest
// declares: /run/hull-vm/runner.sock (system runner, root, jailer) or
// @state/runner.sock (a dev runner started by the developer). The runner learns
// who we are from the kernel (SO_PEERCRED), never from anything we send.

import { httpClient } from "hull:http-client";
import type { Env } from "./types.ts";
import { HvError, RC } from "./types.ts";
import * as paths from "./paths.ts";

export const SYSTEM_SOCKET = "/run/hull-vm/runner.sock";
const DEV_SOCKET = "@state/runner.sock";

let base = "";
let label = "";

export function init(env: Env): void {
    const dev = env.HULL_VM_RUNNER === "dev";
    const entry = dev ? DEV_SOCKET : SYSTEM_SOCKET;
    base = "http+unix://" + encodeURIComponent(entry);
    label = dev ? `dev runner (${paths.stateDir() ?? "@state"}/runner.sock)` : `runner (${SYSTEM_SOCKET})`;
}

export function where(): string { return label; }

export type Json = Record<string, unknown>;

// One request; a runner refusal becomes an HvError carrying the runner's code.
export async function call(method: string, path: string, body?: Json, timeoutMs = 120000): Promise<Json> {
    const opts = body === undefined
        ? { timeoutMs }
        : { timeoutMs, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } };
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
