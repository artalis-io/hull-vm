// Paths the CLI needs to spell out.
//
// The state directory rule repeats Hull's (HULL_STATE_DIR, else
// $XDG_STATE_HOME/hull-vm, else ~/.local/state/hull-vm), as hscli and hsctl's
// lib/paths.ts do, so messages can name the real path of "@state/...".
// Adapted from hscli lib/paths.ts (github.com/herdingsparks/hscli @ aed8d16d,
// AGPL-3.0-or-later).
//
// Caller paths are made absolute here from $PWD and passed to the runner, which
// reads them only as the caller (it drops to the caller's uid to copy them).

import type { Env } from "./types.ts";
import { HvError, RC } from "./types.ts";

let dir: string | null = null;

export function init(env: Env): void {
    const abs = (v: string | undefined): v is string => typeof v === "string" && v.startsWith("/");
    const trim = (v: string) => v.replace(/\/+$/, "");
    dir = null;
    if (abs(env.HULL_STATE_DIR)) dir = trim(env.HULL_STATE_DIR);
    else if (abs(env.XDG_STATE_HOME)) dir = `${trim(env.XDG_STATE_HOME)}/hull-vm`;
    else if (abs(env.HOME)) dir = `${trim(env.HOME)}/.local/state/hull-vm`;
}

export function stateDir(): string | null { return dir; }

export function real(rel: string): string {
    if (dir === null) throw new Error("cannot resolve the hull-vm state directory");
    return `${dir}/${rel}`;
}

// An absolute, normalised spelling of a caller path (no symlink resolution:
// the runner refuses links itself).
export function absolute(path: string, env: Env): string {
    if (!path) throw new HvError("empty path", RC.usage);
    let p = path;
    if (!p.startsWith("/")) {
        const cwd = env.PWD;
        if (!cwd || !cwd.startsWith("/"))
            throw new HvError(`cannot resolve relative path '${path}' ($PWD unset): give an absolute path`, RC.usage);
        p = `${cwd}/${p}`;
    }
    const out: string[] = [];
    for (const part of p.split("/")) {
        if (part === "" || part === ".") continue;
        if (part === "..") out.pop();
        else out.push(part);
    }
    return "/" + out.join("/");
}
