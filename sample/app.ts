// hull-vm-sample - the TypeScript HTTP app Hull-VM is qualified with.
//
// Every route exercises one boundary of the VM:
//   GET /                  who am I, and the routes below
//   GET /input             the user-selected input file (hull-vm run --input FILE),
//                          staged read-only at input/<name>
//   GET /read?name=N       input/<N>; any other host file is simply not there
//   GET /etc-hosts         the GUEST's /etc/hosts (marked "hull-vm guest"), not
//                          the host's: no host directory is shared
//   GET /fetch?url=U       an HTTPS GET through the host broker; works only
//                          while `hull-vm allow <run> <origin>` is in force
//   GET /stream?url=U      the same, streamed: a grant that ends mid-stream
//                          cuts it (the error code says how)
//
// The manifest below is the permission request Hull-VM reviews: the HTTPS
// hosts it may be granted, and read access to input/ (the selected file).

import { app } from "hull:app";
import { httpClient } from "hull:http-client";
import { fs } from "hull:fs";
import { encoding } from "hull:encoding";

app.manifest({
    modules: ["hull/http-server@1", "hull/http-client@1", "hull/fs@1", "hull/encoding@1"],
    hosts: ["example.com", "www.example.org"],
    fs: { read: ["input/", "/etc/hosts"] },
});

function errInfo(e: unknown): { code: string; message: string } {
    const o = e as { code?: unknown; message?: unknown } | null;
    return {
        code: typeof o?.code === "string" ? o.code : "error",
        message: typeof o?.message === "string" ? o.message : String(e),
    };
}

function preview(buf: ArrayBuffer, max: number): string {
    const bytes = encoding.bytes.toU8(buf).subarray(0, max);
    return encoding.utf8.decode(bytes) ?? "(not UTF-8)";
}

app.get("/", (_req, res) => {
    res.json({
        app: "hull-vm-sample",
        routes: ["/input", "/read?name=", "/etc-hosts", "/fetch?url=", "/stream?url="],
    });
});

app.get("/input", (_req, res) => {
    let entries;
    try {
        entries = fs.list("input");
    } catch (e) {
        res.json({ input: null, error: errInfo(e) }, 404);
        return;
    }
    const files = entries.filter((e) => e.type === "file");
    const first = files[0];
    res.json({
        files: files.map((f) => ({ name: f.name, size: f.size })),
        preview: first ? preview(fs.read("input/" + first.name), 2048) : null,
    });
});

app.get("/read", (req, res) => {
    const name = req.query.name ?? "";
    if (!name || name.includes("/")) {
        res.json({ error: "give ?name=<file name in input/>" }, 400);
        return;
    }
    try {
        res.json({ name, preview: preview(fs.read("input/" + name), 2048) });
    } catch (e) {
        res.json({ name, error: errInfo(e) }, 404);
    }
});

app.get("/etc-hosts", (_req, res) => {
    try {
        res.json({ path: "/etc/hosts", content: preview(fs.read("/etc/hosts"), 1024) });
    } catch (e) {
        res.json({ error: errInfo(e) }, 500);
    }
});

app.get("/fetch", async (req, res) => {
    const url = req.query.url ?? "https://example.com/";
    const started = Date.now();
    try {
        const r = await httpClient.async.request("GET", url, { timeoutMs: 15000 });
        // Hull 0.30.3 resolves a transport failure to undefined rather than
        // rejecting (docs/cancellation.md); treat it as the refusal it is.
        if (!r) {
            res.json({ url, ok: false, error: { code: "connection", message: "connection failed" },
                       ms: Date.now() - started }, 502);
            return;
        }
        res.json({ url, ok: true, status: r.status, bytes: r.body.length, ms: Date.now() - started });
    } catch (e) {
        res.json({ url, ok: false, error: errInfo(e), ms: Date.now() - started }, 502);
    }
});

app.get("/stream", async (req, res) => {
    const url = req.query.url ?? "https://example.com/";
    const started = Date.now();
    let bytes = 0;
    let chunks = 0;
    let s;
    try {
        s = await httpClient.async.stream("GET", url, { timeoutMs: 15000, idleTimeoutMs: 60000 });
    } catch (e) {
        res.json({ url, ok: false, phase: "connect", error: errInfo(e), ms: Date.now() - started }, 502);
        return;
    }
    try {
        for (;;) {
            const b = await s.read();
            if (b === null) break;
            bytes += b.byteLength;
            chunks++;
        }
        res.json({ url, ok: true, status: s.status, bytes, chunks, ms: Date.now() - started });
    } catch (e) {
        res.json({ url, ok: false, phase: "body", status: s.status, bytes, chunks,
                   error: errInfo(e), ms: Date.now() - started }, 502);
    } finally {
        s.close();
    }
});
