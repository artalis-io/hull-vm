// Rendering a stage review for a person: what the package is, who signed it
// and whether this host trusts them, what it asks for, what it would get, and
// the digest an approval binds to. Every string that came from the package or
// the runner goes through display().

import { display, row, short, bytes } from "./display.ts";
import { arr, obj, str } from "./runner.ts";
import type { Json } from "./runner.ts";

const DECISION: Record<string, string> = {
    on_grant: "on grant",
    granted: "granted",
    guest_only: "guest only",
    denied: "denied",
    none_requested: "none",
};

export function render(st: Json): string {
    let o = "";
    const kind = str(st.kind);
    const prov = obj(st.provenance);
    o += row("package", display(str(prov.path, str(st.stage_id))) + `  (${kind})`);
    o += row("digest", str(st.artifact_digest));
    o += row("files", `${str(st.files)} staged` +
        (arr(st.ignored_files).length ? `; ignored (not covered by the signature): ${arr(st.ignored_files).map(x => display(str(x))).join(", ")}` : ""));
    const rv = obj(st.review);
    if (kind === "source") {
        o += row("build", "in a disposable build guest: no network, no grants, no host directory");
        const bp = obj(rv.build_policy);
        o += row("", `${str(bp.vcpus)} vCPU, ${str(bp.mem_mib)} MiB, at most ${str(bp.timeout_s)} s`);
        o += "build permissions\n";
        for (const p of arr(rv.build_permissions)) {
            const q = obj(p);
            o += `  ${str(q.kind).padEnd(14)} ${display(str(q.value)).padEnd(20)} ${(DECISION[str(q.decision)] ?? str(q.decision)).padEnd(10)} ${display(str(q.note))}\n`;
        }
        o += "\nThe build runs Hull's own packaging (hull build) on a copy of the staged source,\n" +
             "signed afterwards on this host with your local developer identity, and then reviewed\n" +
             "again as a package before anything runs.\n";
        o += row("review", str(st.review_digest) + "   (approve the build with --approve-build)");
        return o;
    }
    const sig = obj(st.signature);
    const status = str(sig.status);
    const signer = obj(sig.signer);
    const sline = status === "trusted"
        ? `trusted  ${display(str(signer.name))} (${str(signer.kind)})  key ${short(str(sig.public_key), 16)}`
        : `${status.toUpperCase()}  ${display(str(sig.reason))}` + (sig.public_key ? `  key ${short(str(sig.public_key), 16)}` : "");
    o += row("signature", sline);
    for (const d of arr(sig.detail)) o += row("", display(str(d)));
    if (prov.origin === "local_build") {
        o += row("", "locally built and locally signed on this host");
        o += row("", `(build ${str(prov.build_id)}, source ${short(str(prov.source_artifact), 23)})`);
        o += row("", "The signature authenticates this package and its signer only: it confers no");
        o += row("", "permissions and makes no claim about upstream publisher provenance.");
    }
    if (sig.platform) o += row("platform", str(sig.platform));
    const ef = obj(rv.effective_policy);
    o += row("workload", str(ef.workload));
    o += "permissions requested by the signed manifest\n";
    const perms = arr(rv.permissions);
    if (!perms.length) o += "  (none)\n";
    for (const p of perms) {
        const q = obj(p);
        o += `  ${str(q.kind).padEnd(18)} ${display(str(q.value)).padEnd(22)} ${(DECISION[str(q.decision)] ?? str(q.decision)).padEnd(11)} ${display(str(q.note))}\n`;
    }
    const denied = arr(ef.denied);
    if (denied.length) o += row("denied", denied.map(x => display(str(x))).join(", ") + "  (by local policy)");
    const inp = obj(ef.input);
    if (st.input) {
        const i = obj(st.input);
        o += row("input", `${display(str(i.name))}  ${bytes(Number(i.size) || 0)}  sha256:${short(str(i.sha256), 16)}` +
            (ef.input ? "  read-only at input/" : "  NOT granted"));
        o += row("", "The app can keep any bytes it has read from the input for the rest of the run.");
    }
    void inp;
    const res = obj(ef.resources);
    o += row("vm", `${str(res.vcpus)} vCPU, ${str(res.mem_mib)} MiB, ${str(res.data_mib)} MiB data volume; ` +
        "no network device, no host directory");
    const ttl = obj(ef.grant_ttl);
    o += row("network", `none at launch; HTTPS origins only by \`hull-vm allow\` (default ${str(ttl.default_s)} s, max ${str(ttl.max_s)} s)`);
    o += row("policy", str(rv.policy_digest));
    const problems = arr(rv.problems);
    for (const p of problems) {
        const q = obj(p);
        o += row("PROBLEM", `${display(str(q.reason))}: ${display(str(q.detail))}`);
    }
    o += row("verdict", rv.launchable === true ? "launchable" : "NOT launchable");
    o += row("review", str(st.review_digest) + (rv.launchable === true ? "   (approve with --approve)" : ""));
    return o;
}
