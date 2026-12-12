// The exact JSON text Hull's Lua tools sign.
//
// `hull build --sign` signs json.encode(...) of hull's vendored rxi/json.lua
// (stdlib/lua/vendor/json.lua, with Hull's patches), and `hull verify`
// rebuilds the same bytes. To re-sign a package on the host we must produce
// byte-identical text. That encoder:
//
//   - objects: keys sorted bytewise, no whitespace;
//   - an EMPTY object or array encodes as [] (a Lua table cannot tell them apart);
//   - null members are dropped (json.decode turns null into nil);
//   - strings escape only control characters, \ and ":  \b \f \n \r \t by name,
//     the rest as \u00XX (lowercase hex); '/' and non-ASCII are left as they are;
//   - integers as %d; other numbers in the shortest round-trip form.
//
// The signer never trusts this blindly: before signing it verifies the build
// guest's own signatures over the text produced here (lib/sign.ts), so a
// mismatch is caught before any key is used, and `hull verify` on the host has
// the final word.

import { HvError } from "./types.ts";

function encodeString(s: string): string {
    let out = '"';
    for (let i = 0; i < s.length; i++) {
        const ch = s[i]!;
        const c = s.charCodeAt(i);
        if (ch === "\\") out += "\\\\";
        else if (ch === '"') out += '\\"';
        else if (c < 0x20) {
            const named: Record<number, string> = { 8: "b", 12: "f", 10: "n", 13: "r", 9: "t" };
            const n = named[c];
            out += n ? "\\" + n : "\\u" + c.toString(16).padStart(4, "0");
        } else out += ch;
    }
    return out + '"';
}

// Bytewise (UTF-8) comparison, which is how Lua's table.sort orders keys in
// the C locale the tool VM runs in.
function utf8Bytes(s: string): number[] {
    const out: number[] = [];
    for (const ch of s) {
        const cp = ch.codePointAt(0)!;
        if (cp < 0x80) out.push(cp);
        else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 63));
        else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
        else out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
    }
    return out;
}

export function compareBytes(a: string, b: string): number {
    const x = utf8Bytes(a), y = utf8Bytes(b);
    for (let i = 0; i < Math.min(x.length, y.length); i++) {
        if (x[i] !== y[i]) return x[i]! - y[i]!;
    }
    return x.length - y.length;
}

export function luaEncode(v: unknown): string {
    if (v === null || v === undefined) return "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") {
        if (!Number.isFinite(v)) throw new HvError("cannot encode a non-finite number");
        return Number.isInteger(v) ? v.toFixed(0) : String(v);
    }
    if (typeof v === "string") return encodeString(v);
    if (Array.isArray(v)) {
        if (v.some(x => x === null || x === undefined))
            throw new HvError("cannot encode an array with null members (Lua sparse array)");
        return "[" + v.map(luaEncode).join(",") + "]";
    }
    if (typeof v === "object") {
        const keys = Object.keys(v as object)
            .filter(k => (v as Record<string, unknown>)[k] !== null && (v as Record<string, unknown>)[k] !== undefined)
            .sort(compareBytes);
        if (keys.length === 0) return "[]";
        return "{" + keys.map(k => encodeString(k) + ":" + luaEncode((v as Record<string, unknown>)[k])).join(",") + "}";
    }
    throw new HvError(`cannot encode a ${typeof v}`);
}
