import assert from "node:assert/strict"
import { describe, test } from "node:test"
import { checkProject } from "../src/core/index.ts"
import { checkSecrets } from "../src/core/secrets.ts"
import { fakeJwt, fakeKey, ids } from "./helpers.ts"

const scan = (path: string, content: string) => checkSecrets({ path, content })

describe("Supabase keys", () => {
    test("a service_role JWT in code is high, with the key masked", () => {
        const key = fakeJwt("service_role")
        const f = scan("src/lib/supabase.ts", `import { createClient } from "@supabase/supabase-js"\n\nexport const supabase = createClient(url, "${key}")\n`)
        assert.deepEqual(ids(f), ["supabase-service-role"])
        assert.equal(f[0].severity, "high")
        assert.equal(f[0].line, 3)
        assert.ok(!f[0].evidence?.includes(key), "evidence must not contain the whole key")
    })

    test("the anon JWT is public by design and not reported", () => {
        assert.deepEqual(scan("src/lib/supabase.ts", `createClient(url, "${fakeJwt("anon")}")`), [])
    })

    test("sb_secret_ keys are reported and sb_publishable_ keys are not", () => {
        assert.deepEqual(ids(scan("src/client.ts", `const k = "${fakeKey("sb_secret_")}"`)), ["supabase-secret-key"])
        assert.deepEqual(scan("src/client.ts", `const k = "${fakeKey("sb_publishable_")}"`), [])
    })
})

describe("other keys", () => {
    test("a Stripe secret key is reported; the publishable key is not", () => {
        assert.deepEqual(ids(scan("app/checkout.tsx", `const s = "${fakeKey("sk_" + "live_")}"`)), ["stripe-secret-key"])
        assert.deepEqual(scan("app/checkout.tsx", `const p = "${fakeKey("pk_" + "live_")}"`), [])
    })

    test("kebab-case look-alikes are not OpenAI keys", () => {
        assert.deepEqual(scan("src/styles.ts", `const c = "sk-this_is_a_really_long_css_class_name_for_tests"`), [])
        assert.deepEqual(ids(scan("src/ai.ts", `const k = "${fakeKey("sk-proj-", 48)}"`)), ["openai-key"])
    })

    test("context-only patterns need their context", () => {
        const sid = "SK" + "0123456789abcdef0123456789abcdef"
        assert.deepEqual(scan("src/hash.ts", `const build = "${sid}"`), [])
        assert.deepEqual(ids(scan("src/sms.ts", `import twilio from "twilio"\nconst k = "${sid}"`)), ["twilio-key"])
    })
})

describe(".env files", () => {
    test("a service_role key under a browser prefix is reported", () => {
        const f = scan(".env.local", `VITE_SUPABASE_URL=https://x.supabase.co\nVITE_SUPABASE_SERVICE_ROLE_KEY=${fakeJwt("service_role")}\n`)
        assert.deepEqual(ids(f), ["supabase-service-role"])
        assert.match(f[0].title, /VITE_SUPABASE_SERVICE_ROLE_KEY/)
        assert.equal(f[0].line, 2)
    })

    test("a server-only variable is where the key belongs, so it is not reported", () => {
        assert.deepEqual(scan(".env", `SUPABASE_SERVICE_ROLE_KEY=${fakeJwt("service_role")}\n`), [])
    })

    test(".env.example files are not env files", () => {
        assert.deepEqual(checkProject([{ path: ".env.example", content: `NEXT_PUBLIC_X=${fakeKey("sb_secret_")}` }]), [])
    })
})

describe("ignore comments", () => {
    test("on the same line", () => {
        assert.deepEqual(scan("test/fixtures.ts", `const k = "${fakeJwt("service_role")}" // thunkle-check-ignore supabase-service-role`), [])
    })

    test("on the line before", () => {
        assert.deepEqual(scan("test/fixtures.ts", `// thunkle-check-ignore\nconst k = "${fakeKey("sb_secret_")}"`), [])
    })

    test("for a different rule does not silence it", () => {
        assert.deepEqual(ids(scan("x.ts", `const k = "${fakeKey("sb_secret_")}" // thunkle-check-ignore stripe-secret-key`)), ["supabase-secret-key"])
    })
})

describe("checkProject", () => {
    test("routes SQL to the RLS checks and code to the key checks, high first", () => {
        const f = checkProject([
            { path: "supabase/migrations/1_init.sql", content: `create table a (id int); alter table a enable row level security;\ncreate view v as select 1;` },
            { path: "src/admin.ts", content: `const k = "${fakeJwt("service_role")}"` },
            { path: "package-lock.json", content: `"${fakeKey("sb_secret_")}"` },
            { path: "supabase/tests/rls.test.sql", content: `create table t (id int);` },
        ])
        assert.deepEqual(
            f.map(x => x.ruleId),
            ["supabase-service-role", "view-bypasses-rls"]
        )
    })
})

describe("false positives found on real projects", () => {
    test("code that strips a PEM header is not a private key", () => {
        const code = `const pem = sa.private_key\n  .replace(/-----BEGIN PRIVATE KEY-----/, "")\n  .replace(/-----END PRIVATE KEY-----/, "")`
        assert.deepEqual(scan("supabase/functions/calendar/index.ts", code), [])
    })

    test("a real-looking PEM block is still reported, including JSON-escaped newlines", () => {
        const body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
        assert.deepEqual(ids(scan("key.json", `{"private_key": "-----BEGIN PRIVATE KEY-----\\n${body}\\n"}`)), ["private-key-block"])
        assert.deepEqual(ids(scan("key.ts", `const k = \`-----BEGIN RSA PRIVATE KEY-----\n${body}\``)), ["private-key-block"])
    })

    test("placeholders and all-lowercase fixture values are not keys", () => {
        assert.deepEqual(scan("README.ts", `const k = "sb_secret_your_key_goes_here_please"`), [])
        assert.deepEqual(scan("x.ts", `const k = "sb_secret_localtestingonlyvaluexyz"`), [])
    })
})
