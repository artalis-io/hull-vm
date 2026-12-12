// hull-vm check / run: stage, review, approve, build (source), launch.
//
// Exit codes (lib/types.ts RC): 0 ok / launchable; 2 usage; 5 refused (policy,
// approval declined or stale, not launchable); 6 runner unreachable; 10 verify
// (signature missing / untrusted / invalid, artifact changed); 12 the guest
// failed to start; 7 timeout.

import { parse, str as flag } from "../lib/args.ts";
import { display, row } from "../lib/display.ts";
import { absolute } from "../lib/paths.ts";
import { render } from "../lib/review.ts";
import * as runner from "../lib/runner.ts";
import { arr, obj, str } from "../lib/runner.ts";
import type { Json } from "../lib/runner.ts";
import { loadIdentity, resign } from "../lib/sign.ts";
import type { Ctx } from "../lib/types.ts";
import { HvError, RC } from "../lib/types.ts";

const CHECK_USAGE = "usage: hull-vm check [--input FILE] [--source | --package] [--json] PATH";
const RUN_USAGE = "usage: hull-vm run [--input FILE] [--source | --package] [--approve DIGEST] " +
    "[--approve-build DIGEST] [--json] PATH";

async function stage(ctx: Ctx, path: string, input: string | null, as: string): Promise<Json> {
    const body: Json = { path: absolute(path, ctx.env), as };
    if (input) body.input = absolute(input, ctx.env);
    return await runner.call("POST", "/v1/stage", body, 300000);
}

function sigCode(st: Json): number {
    const s = str(obj(st.signature).status);
    return s === "trusted" ? RC.ok : RC.verify;
}

export async function check(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, { "--input": "value", "--json": "bool", "--source": "bool", "--package": "bool" }, CHECK_USAGE);
    if (p.pos.length !== 1) throw new HvError(CHECK_USAGE, RC.usage);
    const as = p.opts["--source"] ? "source" : p.opts["--package"] ? "package" : "auto";
    const st = await stage(ctx, p.pos[0]!, flag(p, "--input"), as);
    if (p.opts["--json"]) ctx.stdout.write(JSON.stringify(st) + "\n");
    else ctx.stdout.write(render(st));
    if (st.kind === "source") return RC.ok;
    const rc = sigCode(st);
    if (rc) return rc;
    return obj(st.review).launchable === true ? RC.ok : RC.refused;
}

function confirm(ctx: Ctx, question: string): boolean {
    ctx.stderr.write(question + " [y/N] ");
    ctx.stderr.flush();
    const line = ctx.stdin.read("l");
    return line !== null && /^\s*(y|yes)\s*$/i.test(line);
}

// Approve a review: an exact digest given on the command line, or a person's yes.
function approve(ctx: Ctx, st: Json, given: string | null, what: string): string {
    const current = str(st.review_digest);
    if (given !== null) {
        if (given !== current)
            throw new HvError(`the review changed since it was approved (approved ${given}, now ${current}); ` +
                "nothing was launched: review it again", RC.refused);
        return current;
    }
    if (!confirm(ctx, `Approve review ${current.slice(0, 19)}… and ${what}?`))
        throw new HvError("not approved; nothing was " + (what.startsWith("build") ? "built" : "launched"), RC.refused);
    return current;
}

async function buildAndSign(ctx: Ctx, st: Json, approveBuild: string | null, json: boolean): Promise<Json> {
    const digest = approve(ctx, st, approveBuild, "build it");
    const id = loadIdentity();   // fail before the build if there is no identity
    ctx.stderr.write("hull-vm: building in a disposable build guest...\n");
    let b: Json;
    try {
        b = await runner.call("POST", "/v1/builds", { stage_id: str(st.stage_id), review_digest: digest }, 600000);
    } catch (e) {
        const doc = (e as { doc?: Json }).doc;
        if (doc && arr(doc.log_tail).length) {
            ctx.stderr.write(`hull-vm run: ${display(str(doc.reason))}: ${display(str(doc.detail))}\n  last build log lines:\n`);
            for (const l of arr(doc.log_tail)) ctx.stderr.write("    " + display(str(l)) + "\n");
            throw new HvError("the build failed", typeof doc.code === "number" ? doc.code : RC.failed);
        }
        throw e;
    }
    const doc = obj(b.unsigned_signature_document);
    const signed = resign(doc, id);
    ctx.stderr.write(`hull-vm: built ${str(b.build_id)}; signed locally with ${id.publicKey.slice(0, 16)}…\n`);
    const pst = await runner.call("POST", `/v1/builds/${str(b.build_id)}/sign`, { package_sig: signed }, 300000);
    if (!json) ctx.stdout.write("\n" + render(pst));
    return pst;
}

export async function run(ctx: Ctx, args: string[]): Promise<number> {
    const p = parse(args, {
        "--input": "value", "--json": "bool", "--approve": "value", "--approve-build": "value",
        "--source": "bool", "--package": "bool",
    }, RUN_USAGE);
    if (p.pos.length !== 1) throw new HvError(RUN_USAGE, RC.usage);
    const json = p.opts["--json"] === true;
    const as = p.opts["--source"] ? "source" : p.opts["--package"] ? "package" : "auto";
    let st = await stage(ctx, p.pos[0]!, flag(p, "--input"), as);
    if (!json) ctx.stdout.write(render(st));
    if (st.kind === "source") {
        // The input's digest is part of the launch review, which for a source
        // tree only exists after the build; keep the two steps explicit.
        if (flag(p, "--input"))
            throw new HvError("--input applies to packages: run the source without it, or build " +
                "and sign it into a package first", RC.usage);
        st = await buildAndSign(ctx, st, flag(p, "--approve-build"), json);
    }
    const rc = sigCode(st);
    if (rc) throw new HvError(`launch refused: the signature is ${str(obj(st.signature).status)} ` +
        `(${str(obj(st.signature).reason)}); approval cannot override this`, rc);
    if (obj(st.review).launchable !== true) {
        const pr = arr(obj(st.review).problems).map(x => str(obj(x).reason)).join(", ");
        throw new HvError(`not launchable: ${pr}`, RC.refused);
    }
    const digest = approve(ctx, st, flag(p, "--approve"), "launch it");
    ctx.stderr.write("hull-vm: launching...\n");
    let r: Json;
    try {
        r = await runner.call("POST", "/v1/runs", { stage_id: str(st.stage_id), review_digest: digest }, 300000);
    } catch (e) {
        const doc = (e as { doc?: Json }).doc;
        if (doc && arr(doc.log_tail).length) {
            ctx.stderr.write(`hull-vm run: ${display(str(doc.reason))}: ${display(str(doc.detail))}\n`);
            if (doc.run_id) ctx.stderr.write(`  run ${display(str(doc.run_id))}; last log lines:\n`);
            for (const l of arr(doc.log_tail)) ctx.stderr.write("    " + display(str(l)) + "\n");
            throw new HvError("the app did not start", typeof doc.code === "number" ? doc.code : RC.unhealthy);
        }
        throw e;
    }
    const run = obj(r.run);
    if (json) {
        ctx.stdout.write(JSON.stringify(run) + "\n");
        return RC.ok;
    }
    const signer = obj(run.signer);
    ctx.stdout.write("\n" + row("run", str(run.run_id)) +
        row("signer", `${display(str(signer.name))} (${str(signer.kind)})`) +
        row("url", str(run.url)) +
        "\nNext: hull-vm logs " + str(run.run_id) + " --follow | hull-vm allow " + str(run.run_id) +
        " https://HOST --ttl 5m | hull-vm stop " + str(run.run_id) + "\n");
    return RC.ok;
}
