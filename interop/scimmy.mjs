// Only the TLS binding and in-memory storage belong to this test.
// SCIMMY reads and writes the schemas, pages results and applies PATCH.
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { randomUUID } from "node:crypto";
import SCIMMY from "scimmy";

const types = new Map([["Users", SCIMMY.Resources.User], ["Groups", SCIMMY.Resources.Group]]);
for (const Type of types.values()) {
    const records = new Map();
    SCIMMY.Resources.declare(Type)
        .ingress(({id = randomUUID()}, data) => {
            const entry = { ...JSON.parse(JSON.stringify(data)), id };
            records.set(id, entry);
            return entry;
        })
        .egress(({id}) => id ? records.get(id) : [...records.values()])
        .degress(({id}) => records.delete(id));
}

const tls = name => readFileSync(new URL("../deploy/tls/engine." + name, import.meta.url));
const app = createServer({key: tls("key"), cert: tls("crt")}, async (req, res) => {
    res.setHeader("Content-Type", "application/scim+json");
    try {
        if (req.headers.authorization !== "Bearer synthetic") return res.writeHead(401).end();
        const {pathname, searchParams} = new URL(req.url, "https://localhost");
        const [, kind, id] = pathname.split("/");
        const Type = types.get(kind);
        if (!Type) return res.writeHead(404).end();

        const query = Object.fromEntries(searchParams);
        if (!id) {
            query.startIndex = Number(query.startIndex ?? 1);
            query.count = Math.min(Number(query.count ?? 2), 2);
        }
        const resource = id ? new Type(id) : new Type(query);
        let raw = "";
        for await (const chunk of req) {
            raw += chunk;
            if (raw.length > 65536) return res.writeHead(413).end();
        }
        let result;
        switch (req.method) {
            case "GET": result = await resource.read(); break;
            case "POST": result = await resource.write(JSON.parse(raw)); break;
            case "PATCH": result = await resource.patch(JSON.parse(raw)); break;
            case "DELETE": await resource.dispose(); break;
            default: return res.writeHead(405).end();
        }
        res.statusCode = result === undefined ? 204 : req.method === "POST" ? 201 : 200;
        res.end(JSON.stringify(result));
    } catch (err) {
        res.statusCode = Number(err.status) || 500;
        res.end(JSON.stringify({detail: err.message}));
    }
});
app.listen(0, "127.0.0.1", () => console.log(app.address().port));
process.stdin.resume();
process.stdin.on("end", () => app.close());
setTimeout(() => process.exit(1), 60000).unref();
