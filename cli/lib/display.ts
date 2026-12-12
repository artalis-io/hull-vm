// Terminal-safe text. Everything that came from a package, a guest or the
// runner is printed through display(): C0/C1 control characters are escaped
// visibly, so a package name or a guest log line cannot drive the terminal.
//
// display() is copied from hscli lib/display.ts (github.com/herdingsparks/hscli
// @ aed8d16d, AGPL-3.0-or-later).

export function display(text: string, multiline = false): string {
    return text.replace(/[\x00-\x1f\x7f-\x9f]/g, c =>
        multiline && (c === "\n" || c === "\t") ? c : "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
}

// A label column, as hscli prints its status ("API          https://...").
export function row(label: string, value: string): string {
    return `${label.padEnd(12)} ${value}\n`;
}

export function short(hex: string | null | undefined, n = 16): string {
    if (!hex) return "-";
    return hex.length > n ? hex.slice(0, n) + "…" : hex;
}

export function bytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}
