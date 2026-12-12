// Flag parsing, by hand as hscli and hsctl do: a spec of known flags, every
// other `--x` is a usage error, `--` ends the options.

import { HvError, RC } from "./types.ts";

export type FlagSpec = Record<string, "bool" | "value">;

export interface Parsed {
    pos: string[];
    opts: Record<string, string | boolean>;
}

export function parse(args: string[], spec: FlagSpec, usage: string): Parsed {
    const pos: string[] = [];
    const opts: Record<string, string | boolean> = {};
    let i = 0;
    while (i < args.length) {
        const a = args[i]!;
        if (a === "--") {
            pos.push(...args.slice(i + 1));
            break;
        }
        if (a.startsWith("--")) {
            const eq = a.indexOf("=");
            const name = eq >= 0 ? a.slice(0, eq) : a;
            const kind = spec[name];
            if (!kind) throw new HvError(`unknown option ${name}\n${usage}`, RC.usage);
            if (kind === "bool") {
                if (eq >= 0) throw new HvError(`${name} takes no value\n${usage}`, RC.usage);
                opts[name] = true;
            } else if (eq >= 0) {
                opts[name] = a.slice(eq + 1);
            } else {
                const v = args[i + 1];
                if (v === undefined) throw new HvError(`${name} needs a value\n${usage}`, RC.usage);
                opts[name] = v;
                i++;
            }
        } else {
            pos.push(a);
        }
        i++;
    }
    return { pos, opts };
}

export function str(p: Parsed, name: string): string | null {
    const v = p.opts[name];
    return typeof v === "string" ? v : null;
}

// "5m", "90s", "300", "1h" -> seconds.
export function duration(text: string): number {
    const m = /^(\d+)([smh]?)$/.exec(text.trim());
    if (!m) throw new HvError(`bad duration '${text}': use e.g. 300, 90s, 5m, 1h`, RC.usage);
    const n = Number(m[1]);
    const mult = m[2] === "h" ? 3600 : m[2] === "m" ? 60 : 1;
    const s = n * mult;
    if (!Number.isSafeInteger(s) || s <= 0) throw new HvError(`bad duration '${text}'`, RC.usage);
    return s;
}
