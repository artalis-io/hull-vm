// hull-vm - review a Hull app package's signature and permissions, and run the
// approved app in an isolated microVM.
//
// A Hull app itself (TypeScript, app.main). It talks only to the local
// hull-vm-runner over a Unix socket (lib/runner.ts); everything that decides
// trust, policy or isolation happens in the runner, which re-checks it all on
// the staged bytes it boots. What this CLI shows is the review a person
// approves; the approval is bound to the exact digest of that review.
//
// Exit codes follow the Herding Sparks table (lib/types.ts RC).

import { app } from "hull:app";
import { HvError, RC } from "./lib/types.ts";
import type { CommandFn, Ctx } from "./lib/types.ts";
import * as paths from "./lib/paths.ts";
import * as runner from "./lib/runner.ts";
import { display } from "./lib/display.ts";
import { check, run } from "./commands/review.ts";
import { allow, logs, revoke, status, stop } from "./commands/runs.ts";
import { devKey } from "./commands/devkey.ts";

const VERSION = "0.5.0";

app.manifest({
    modules: ["hull/http-client@1", "hull/fs@1", "hull/crypto@1", "hull/encoding@1"],
    env: ["HULL_VM_RUNNER", "PWD", "HULL_STATE_DIR", "XDG_STATE_HOME", "HOME"],
    state: { name: "hull-vm" },
    http: { unixSockets: ["/run/hull-vm/runner.sock", "/private/var/lib/hull-vm/run/runner.sock", "@state/runner.sock"] },
    fs: { read: ["@state/dev.key", "@state/dev.pub"], write: ["@state/dev.key", "@state/dev.pub"] },
});

const COMMANDS: Record<string, { fn: CommandFn; help: string }> = {
    check: { fn: check, help: "verify and review a package (or source tree); launch nothing" },
    run: { fn: run, help: "review, approve and launch a package, or build+sign+launch a source tree" },
    status: { fn: status, help: "list your runs, or show one run and its grants" },
    logs: { fn: logs, help: "show a run's log (--follow to keep reading until it ends)" },
    allow: { fn: allow, help: "grant one run one HTTPS origin for a time (--ttl 5m)" },
    revoke: { fn: revoke, help: "end a grant now; streams opened under it are cut" },
    stop: { fn: stop, help: "stop a run; its VM, endpoints and grants are removed" },
    "dev-key": { fn: devKey, help: "create or show the local developer signing identity" },
};

function usage(): string {
    let s = "usage: hull-vm <command> [args]\n\ncommands:\n";
    for (const [k, v] of Object.entries(COMMANDS)) s += `  ${k.padEnd(9)} ${v.help}\n`;
    s += "\n" +
        "  hull-vm check ./app-package\n" +
        "  hull-vm run ./app-package [--input FILE]\n" +
        "  hull-vm run ./app-source\n" +
        "  hull-vm allow r-xxxxxxxxxxxx https://api.example.com --ttl 5m\n" +
        "\n" +
        "--input FILE stages one host file read-only for the run (input/<name> in the\n" +
        "guest); no other host file is visible. The app can keep any bytes it has read\n" +
        "from it for the rest of the run, and send them wherever a grant lets it.\n" +
        "\n" +
        `runner: ${runner.where()}\n` +
        `state:  ${paths.stateDir() ?? "(unresolved)"}\n`;
    return s;
}

app.main(async (ctx) => {
    const c = ctx as unknown as Ctx;
    paths.init(c.env);
    runner.init(c.env);
    const [cmd, ...rest] = c.args;
    if (cmd === undefined) {
        c.stderr.write(usage());
        return RC.usage;
    }
    if (cmd === "-h" || cmd === "--help" || cmd === "help") {
        c.stdout.write(usage());
        return RC.ok;
    }
    if (cmd === "--version" || cmd === "version") {
        c.stdout.write(`hull-vm ${VERSION}\n`);
        return RC.ok;
    }
    if (!Object.hasOwn(COMMANDS, cmd)) {
        c.stderr.write(`hull-vm: unknown command '${display(cmd)}'\n\n${usage()}`);
        return RC.usage;
    }
    try {
        return await COMMANDS[cmd]!.fn(c, rest);
    } catch (e) {
        if (e instanceof HvError) {
            c.stderr.write(`hull-vm ${cmd}: ${display(e.message, true)}\n`);
            return e.rc;
        }
        throw e;
    }
});
