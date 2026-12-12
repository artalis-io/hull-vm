// The local developer identity, and re-signing a locally built package.
//
// Hull signs a package only inside `hull build --sign` (stdlib/cli/lua/hull/
// build.lua); it has no command that re-signs an existing package.sig
// (docs/design.md §11.1). A source build runs `hull build --sign` with an
// ephemeral key INSIDE the disposable build guest; the runner checks that the
// result describes exactly the staged sources and the built binary; and here,
// in the developer's own process, the two Ed25519 layers Hull writes are signed
// again with the configured identity. The key never leaves this process: it is
// read from @state/dev.key (a `hull keygen` key: 128 hex, seed || public key).
//
//   platform layer  Ed25519 over json.encode(platform.platforms)
//   app layer       Ed25519 over json.encode({binary_hash, build, files,
//                   generated, manifest, modules_resolved, platform,
//                   trampoline_hash}) (stdlib/cli/lua/hull/app_sig.lua)
//
// Before using the key, both of the build's own signatures are verified over
// the bytes this module encodes: that proves the encoder reproduces Hull's
// signed bytes for this document, so the new signatures cover exactly what
// Hull's verifier will rebuild. The runner then runs `hull verify` on the
// result, which has the final word.

import { crypto } from "hull:crypto";
import { encoding } from "hull:encoding";
import { fs } from "hull:fs";
import { luaEncode } from "./luajson.ts";
import { HvError, RC } from "./types.ts";
import * as paths from "./paths.ts";

const KEY = "@state/dev.key";
const PUB = "@state/dev.pub";

type Doc = Record<string, unknown>;

function hexBytes(h: string): Uint8Array {
    const s = encoding.hex.decode(h.trim());
    if (s === null) throw new HvError("bad hex in a key or signature", RC.verify);
    return encoding.bytes.toU8(s);
}

function hex(b: ArrayBuffer): string {
    return encoding.hex.encode(b);
}

export interface Identity {
    publicKey: string;
    secretKey: Uint8Array;
}

function readText(path: string): string | null {
    try {
        return encoding.utf8.decode(fs.read(path));
    } catch {
        return null;
    }
}

export function loadIdentity(): Identity {
    const sk = readText(KEY), pk = readText(PUB);
    if (sk === null || pk === null) {
        throw new HvError(
            `no local developer identity (${paths.real("dev.key")}): run \`hull-vm dev-key init\`, ` +
            "then list its public key in the runner's trust file with kind \"local-dev\"", RC.dependency);
    }
    const secret = hexBytes(sk.match(/^[0-9a-fA-F]+/)?.[0] ?? "");
    const pub = (pk.match(/^[0-9a-fA-F]{64}/)?.[0] ?? "").toLowerCase();
    if (secret.length !== 64 || pub.length !== 64)
        throw new HvError(`${paths.real("dev.key")} is not a hull keygen key pair`, RC.usage);
    if (hex(secret.slice(32).buffer) !== pub)
        throw new HvError(`${paths.real("dev.key")} and dev.pub do not belong together`, RC.verify);
    return { publicKey: pub, secretKey: secret };
}

export function createIdentity(force: boolean): string {
    if (!force && readText(KEY) !== null)
        throw new HvError(`${paths.real("dev.key")} exists: pass --force to replace it`, RC.exists);
    const kp = crypto.ed25519Keypair();
    const pub = hex(kp.publicKey);
    fs.write(KEY, hex(kp.secretKey) + "\n", { mode: "600" });
    fs.write(PUB, pub + "\n", { mode: "644" });
    return pub;
}

export function publicKey(): string | null {
    const pk = readText(PUB);
    return pk ? (pk.match(/^[0-9a-fA-F]{64}/)?.[0] ?? null) : null;
}

export function appPayload(sig: Doc): string {
    return luaEncode({
        binary_hash: sig.binary_hash,
        build: sig.build,
        files: sig.files,
        generated: sig.generated,
        manifest: sig.manifest,
        modules_resolved: sig.modules_resolved,
        platform: sig.platform,
        trampoline_hash: sig.trampoline_hash,
    });
}

function verifyHex(payload: string, sigHex: unknown, pkHex: unknown): boolean {
    if (typeof sigHex !== "string" || typeof pkHex !== "string") return false;
    return crypto.ed25519Verify(payload, hexBytes(sigHex), hexBytes(pkHex));
}

// Re-sign the build's package.sig with `id`. Returns the new package.sig text.
export function resign(doc: Doc, id: Identity): string {
    const platform = doc.platform as Doc | undefined;
    if (typeof doc.binary_hash !== "string")
        throw new HvError("the build's package.sig has no binary_hash", RC.verify);
    // 1. Prove the encoder: the build guest's own signatures must verify.
    if (!verifyHex(appPayload(doc), doc.signature, doc.public_key))
        throw new HvError("cannot reproduce the bytes Hull signed (app layer): refusing to sign", RC.verify);
    let platformPayload: string | null = null;
    if (platform && platform.platforms !== undefined) {
        platformPayload = luaEncode(platform.platforms);
        if (!verifyHex(platformPayload, platform.signature, platform.public_key))
            throw new HvError("cannot reproduce the bytes Hull signed (platform layer): refusing to sign", RC.verify);
    }
    // 2. Sign the platform layer, then the app layer (which covers `platform`).
    const out: Doc = JSON.parse(JSON.stringify(doc)) as Doc;
    if (platformPayload !== null) {
        const p = out.platform as Doc;
        p.public_key = id.publicKey;
        p.signature = hex(crypto.ed25519Sign(platformPayload, id.secretKey));
    }
    out.public_key = id.publicKey;
    out.signature = hex(crypto.ed25519Sign(appPayload(out), id.secretKey));
    // 3. Our own check of what we produced, before the runner's hull verify.
    if (!verifyHex(appPayload(out), out.signature, id.publicKey))
        throw new HvError("the new signature does not verify", RC.verify);
    return JSON.stringify(out, null, 2) + "\n";
}
