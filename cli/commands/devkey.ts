// hull-vm dev-key init | show: the local developer identity that signs
// packages built here from source. The key stays in this user's state
// directory (0600); the runner trusts it only once the host trust file lists
// its public key with kind "local-dev".

import { parse } from "../lib/args.ts";
import * as paths from "../lib/paths.ts";
import { createIdentity, publicKey } from "../lib/sign.ts";
import type { Ctx } from "../lib/types.ts";
import { HvError, RC } from "../lib/types.ts";

const USAGE = "usage: hull-vm dev-key init [--force] | hull-vm dev-key show";

function trustSnippet(pk: string): string {
    return `{ "name": "local-dev-${pk.slice(0, 8)}", "public_key": "${pk}", "kind": "local-dev" }`;
}

export async function devKey(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--force": "bool" }, USAGE);
    const sub = p.pos[0];
    if (sub === "init" && p.pos.length === 1) {
        const pk = createIdentity(p.opts["--force"] === true);
        ctx.stdout.write(`${pk}\n`);
        ctx.stderr.write(`hull-vm: wrote ${paths.real("dev.key")} (0600) and dev.pub.\n` +
            "Ask the host administrator to add this signer to the runner's trust file:\n  " +
            trustSnippet(pk) + "\n");
        return RC.ok;
    }
    if (sub === "show" && p.pos.length === 1) {
        const pk = publicKey();
        if (!pk) throw new HvError(`no local developer identity: run hull-vm dev-key init`, RC.not_found);
        ctx.stdout.write(`${pk}\n`);
        ctx.stderr.write("trust file entry:\n  " + trustSnippet(pk) + "\n");
        return RC.ok;
    }
    throw new HvError(USAGE, RC.usage);
}
