// Shared CLI types, and the error a command throws to end with an exit code.

export type Env = Record<string, string>;

export interface Ctx {
    args: string[];
    env: Env;
    stdin: Hull.MainInput;
    stdout: Hull.MainOutput;
    stderr: Hull.MainOutput;
}

export type CommandFn = (ctx: Ctx, args: string[]) => number | Promise<number>;

// Exit codes: the Herding Sparks node-tool table (hsctl tests/fixtures/
// hs_common.py), shared with the runner's error replies (runner errors.py).
export const RC = {
    ok: 0,
    failed: 1,
    usage: 2,
    exists: 3,
    not_found: 4,
    refused: 5,
    dependency: 6,
    timeout: 7,
    busy: 8,
    locked: 9,
    verify: 10,
    priv: 11,
    unhealthy: 12,
    unmanaged: 13,
} as const;

export class HvError extends Error {
    rc: number;
    detail: string[];
    constructor(message: string, rc: number = RC.failed, detail: string[] = []) {
        super(message);
        this.rc = rc;
        this.detail = detail;
    }
}
