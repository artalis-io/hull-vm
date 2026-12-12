// In-process route tests for the sample (hull test). The VM boundaries
// themselves are qualified end to end in docs/qualification.md.

test("index lists the routes", () => {
    const r = test.get<{ app: string; routes: string[] }>("/");
    test.eq(r.status, 200);
    test.eq(r.json.app, "hull-vm-sample");
    test.ok(r.json.routes.includes("/fetch?url="));
});

test("read refuses a path, not just a name", () => {
    const r = test.get("/read?name=../../etc/passwd");
    test.eq(r.status, 400);
});

test("read without an input file is a 404, not a crash", () => {
    const r = test.get("/read?name=missing.txt");
    test.eq(r.status, 404);
});
