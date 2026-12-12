// lib/luajson.ts and lib/sign.ts: the encoder reproduces the bytes Hull signs,
// and a re-signed package.sig verifies under the new key (and only that key).

import { crypto } from "hull:crypto";
import { encoding } from "hull:encoding";
import { luaEncode, compareBytes } from "../lib/luajson.ts";
import { appPayload, resign } from "../lib/sign.ts";
import { PACKAGE_SIG } from "./fixtures/package_sig.ts";

type Doc = Record<string, unknown>;
const hexU8 = (h: string) => encoding.bytes.toU8(encoding.hex.decode(h)!);
const verify = (payload: string, sig: unknown, pk: unknown) =>
    crypto.ed25519Verify(payload, hexU8(sig as string), hexU8(pk as string));

test("lua encoder: sorted keys, empty tables as [], nulls dropped", () => {
    test.eq(luaEncode({ b: 1, a: [1, 2], c: null, d: {} }), '{"a":[1,2],"b":1,"d":[]}');
    test.eq(luaEncode([]), "[]");
    test.eq(luaEncode({}), "[]");
    test.eq(luaEncode({ "B": 1, "a": 2 }), '{"B":1,"a":2}');
});

test("lua encoder: string escapes match json.lua", () => {
    test.eq(luaEncode("a/b"), '"a/b"');
    test.eq(luaEncode('q"\\'), '"q\\"\\\\"');
    test.eq(luaEncode("\n\t\u0001"), '"\\n\\t\\u0001"');
    test.eq(luaEncode("é"), '"é"');
    test.eq(luaEncode(true), "true");
    test.eq(luaEncode(-3), "-3");
});

test("lua encoder: bytewise key order", () => {
    test.ok(compareBytes("Z", "a") < 0);
    test.ok(compareBytes("a", "ab") < 0);
    test.ok(compareBytes("é", "z") > 0);
});

test("encoder reproduces a real Hull package.sig (both layers verify)", () => {
    const doc = JSON.parse(PACKAGE_SIG) as Doc;
    test.ok(verify(appPayload(doc), doc.signature, doc.public_key), "app layer");
    const p = doc.platform as Doc;
    test.ok(verify(luaEncode(p.platforms), p.signature, p.public_key), "platform layer");
});

test("a changed manifest no longer verifies", () => {
    const doc = JSON.parse(PACKAGE_SIG) as Doc;
    (doc.manifest as Doc).hosts = ["attacker.example"];
    test.ok(!verify(appPayload(doc), doc.signature, doc.public_key));
});

test("resign: both layers signed by the new identity", () => {
    const doc = JSON.parse(PACKAGE_SIG) as Doc;
    const kp = crypto.ed25519Keypair();
    const pk = encoding.hex.encode(kp.publicKey);
    const out = JSON.parse(resign(doc, { publicKey: pk, secretKey: new Uint8Array(kp.secretKey) })) as Doc;
    test.eq(out.public_key, pk);
    test.ok(verify(appPayload(out), out.signature, pk), "app layer under the new key");
    const p = out.platform as Doc;
    test.eq(p.public_key, pk);
    test.ok(verify(luaEncode(p.platforms), p.signature, pk), "platform layer under the new key");
    test.ok(!verify(appPayload(out), out.signature, doc.public_key), "not under the old key");
    test.eq(out.binary_hash, doc.binary_hash);
    test.eq(JSON.stringify(out.manifest), JSON.stringify(doc.manifest));
});

test("resign refuses a document whose own signature does not verify", () => {
    const doc = JSON.parse(PACKAGE_SIG) as Doc;
    (doc.manifest as Doc).hosts = ["attacker.example"];
    const kp = crypto.ed25519Keypair();
    test.err(() => resign(doc, { publicKey: encoding.hex.encode(kp.publicKey), secretKey: new Uint8Array(kp.secretKey) }),
        "cannot reproduce");
});
