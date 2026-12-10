import assert from "node:assert/strict"
import { describe, test } from "node:test"
import { checkMigrations } from "../src/core/rls.ts"
import { ids, rls } from "./helpers.ts"

describe("tables without RLS", () => {
    test("a public table that never enables RLS is high, at the create statement", () => {
        const f = rls(`\n\ncreate table public.todos (id bigint primary key, user_id uuid);`)
        assert.deepEqual(ids(f), ["rls-not-enabled"])
        assert.equal(f[0].severity, "high")
        assert.equal(f[0].line, 3)
        assert.match(f[0].title, /public\.todos/)
    })

    test("unqualified tables live in public", () => {
        assert.deepEqual(ids(rls(`create table if not exists todos (id int);`)), ["rls-not-enabled"])
    })

    test("enabling RLS in a later migration clears it", () => {
        const f = rls(`create table todos (id int);`, `alter table public.todos enable row level security;`)
        assert.deepEqual(f, [])
    })

    test("quoted identifiers match their unquoted lowercase form", () => {
        const f = rls(`create table "public"."Orders" (id int);`, `alter table public."Orders" enable row level security;`)
        assert.deepEqual(f, [])
        assert.deepEqual(ids(rls(`create table "Orders" (id int);`, `alter table orders enable row level security;`)), ["rls-not-enabled"])
    })

    test("disabling RLS later is reported at the disable statement", () => {
        const f = rls(
            `create table todos (id int);\nalter table todos enable row level security;`,
            `-- quick fix for the demo\n\nalter table todos disable row level security;`
        )
        assert.deepEqual(ids(f), ["rls-disabled"])
        assert.equal(f[0].line, 3)
        assert.match(f[0].file, /_m1\.sql$/)
    })

    test("tables in schemas the API does not expose are skipped", () => {
        assert.deepEqual(rls(`create schema private; create table private.secrets (id int);`), [])
    })

    test("exposedSchemas adds schemas", () => {
        const f = checkMigrations([{ path: "a.sql", content: `create table api.items (id int);` }], {
            exposedSchemas: ["public", "api"],
        })
        assert.deepEqual(ids(f), ["rls-not-enabled"])
    })

    test("dropped tables are forgotten", () => {
        assert.deepEqual(rls(`create table scratch (id int);`, `drop table if exists public.scratch cascade;`), [])
    })

    test("renamed tables keep their RLS state", () => {
        const f = rls(`create table todo (id int); alter table todo enable row level security;`, `alter table todo rename to todos;`)
        assert.deepEqual(f, [])
        assert.deepEqual(ids(rls(`create table todo (id int);`, `alter table todo rename to todos;`)), ["rls-not-enabled"])
    })

    test("temp tables are skipped", () => {
        assert.deepEqual(rls(`create temp table t (id int);`), [])
    })

    test("revoking API access from anon and authenticated clears it", () => {
        assert.deepEqual(rls(`create table audit_log (id int);\nrevoke all on table public.audit_log from anon, authenticated;`), [])
        const onlyAnon = rls(`create table audit_log (id int);\nrevoke all on public.audit_log from anon;`)
        assert.deepEqual(ids(onlyAnon), ["rls-not-enabled"])
        assert.match(onlyAnon[0].detail, /any signed-in user/)
    })

    test("default privilege revokes apply to tables created afterwards", () => {
        const f = rls(
            `alter default privileges in schema public revoke all on tables from anon, authenticated;`,
            `create table internal (id int);`
        )
        assert.deepEqual(f, [])
    })

    test("commented-out statements are ignored", () => {
        assert.deepEqual(rls(`-- create table nope (id int);\n/* create table nope2 (id int); /* nested */ */`), [])
    })

    test("statements inside function bodies are not table definitions", () => {
        const f = rls(
            `create function public.f() returns void language plpgsql set search_path = '' as $fn$ begin create table x (id int); end $fn$;`
        )
        assert.deepEqual(f, [])
    })
})

describe("policies that are always true", () => {
    const base = `create table todos (id int, user_id uuid);\nalter table todos enable row level security;\n`

    test("using (true) for select is medium and says who can read", () => {
        const f = rls(base + `create policy "Anyone can read" on todos for select using ( TRUE );`)
        assert.deepEqual(ids(f), ["rls-policy-always-true"])
        assert.equal(f[0].severity, "medium")
        assert.equal(f[0].line, 3)
        assert.match(f[0].title, /anyone read every row/)
    })

    test("using (true) for update is high", () => {
        const f = rls(base + `create policy upd on todos for update to authenticated using (true) with check (auth.uid() = user_id);`)
        assert.equal(f[0].severity, "high")
        assert.match(f[0].title, /any signed-in user change every row/)
    })

    test("with check (true) on insert is high", () => {
        const f = rls(base + `create policy ins on todos for insert to anon, authenticated with check ((true));`)
        assert.deepEqual(ids(f), ["rls-policy-always-true"])
        assert.equal(f[0].severity, "high")
    })

    test("a policy without FOR applies to all commands and is high", () => {
        assert.equal(rls(base + `create policy everything on todos using (true);`)[0].severity, "high")
    })

    test("policies only for service_role are fine", () => {
        assert.deepEqual(rls(base + `create policy svc on todos for all to service_role using (true);`), [])
    })

    test("real ownership checks are fine, including nested parentheses", () => {
        assert.deepEqual(rls(base + `create policy own on todos for all using ((select auth.uid()) = user_id) with check (((select auth.uid()) = user_id));`), [])
    })

    test("restrictive policies are skipped", () => {
        assert.deepEqual(rls(base + `create policy r on todos as restrictive for select using (true);`), [])
    })

    test("dropping the policy later clears it", () => {
        const f = rls(base + `create policy "open" on todos for all using (true);`, `drop policy if exists "open" on public.todos;`)
        assert.deepEqual(f, [])
    })

    test("an inline ignore comment with a rule id silences just that rule", () => {
        const f = rls(
            base +
                `-- thunkle-check-ignore rls-policy-always-true: countries is a public lookup table\ncreate policy read on todos for select using (true);`
        )
        assert.deepEqual(f, [])
    })

    test("an ignore comment for a different rule does not silence it", () => {
        const f = rls(base + `-- thunkle-check-ignore view-bypasses-rls\ncreate policy read on todos for select using (true);`)
        assert.deepEqual(ids(f), ["rls-policy-always-true"])
    })
})

describe("policies that trust user_metadata", () => {
    test("reading a role from user_metadata is high", () => {
        const f = rls(
            `create table docs (id int); alter table docs enable row level security;\n` +
                `create policy admins on docs for all to authenticated using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');`
        )
        assert.deepEqual(ids(f), ["rls-policy-user-metadata"])
        assert.equal(f[0].severity, "high")
    })

    test("raw_user_meta_data is caught too", () => {
        const f = rls(
            `create table docs (id int); alter table docs enable row level security;\n` +
                `create policy admins on docs for select using (exists (select 1 from auth.users u where u.id = auth.uid() and u.raw_user_meta_data->>'role' = 'admin'));`
        )
        assert.deepEqual(ids(f), ["rls-policy-user-metadata"])
    })

    test("app_metadata is fine", () => {
        const f = rls(
            `create table docs (id int); alter table docs enable row level security;\n` +
                `create policy admins on docs for all to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');`
        )
        assert.deepEqual(f, [])
    })
})

describe("security definer functions", () => {
    test("no search_path is medium, and callable from the API is low", () => {
        const f = rls(`create or replace function public.is_admin() returns boolean language sql security definer as $$ select true $$;`)
        assert.deepEqual(ids(f), ["security-definer-callable", "security-definer-search-path"])
        assert.equal(f.find(x => x.ruleId === "security-definer-search-path")?.severity, "medium")
        assert.equal(f.find(x => x.ruleId === "security-definer-callable")?.severity, "low")
    })

    test("set search_path = '' after the body counts", () => {
        const f = rls(
            `create function public.f() returns int as $$ select 1 $$ language sql security definer set search_path = '';\nrevoke execute on function public.f() from anon, authenticated;`
        )
        assert.deepEqual(f, [])
    })

    test("a later alter function set search_path counts", () => {
        const f = rls(
            `create function private.f(a uuid, b text) returns int language sql security definer as $$ select 1 $$;`,
            `alter function private.f(uuid, text) set search_path = public, pg_temp;`
        )
        assert.deepEqual(f, [])
    })

    test("keywords inside the function body are not read", () => {
        const f = rls(`create function public.g() returns text language sql as $body$ select 'security definer' $body$;`)
        assert.deepEqual(f, [])
        const g = rls(`create function private.g() returns text language sql security definer as $$ select 'set search_path = x' $$;`)
        assert.deepEqual(ids(g), ["security-definer-search-path"])
    })

    test("revoking only anon still leaves signed-in users", () => {
        const f = rls(
            `create function public.f() returns int language sql security definer set search_path = '' as $$ select 1 $$;\nrevoke execute on function public.f from public, anon;`
        )
        assert.deepEqual(ids(f), ["security-definer-callable"])
        assert.match(f[0].title, /any signed-in user can call it/)
    })

    test("functions in private schemas are not callable through the API", () => {
        const f = rls(`create function private.f() returns int language sql security definer set search_path = '' as $$ select 1 $$;`)
        assert.deepEqual(f, [])
    })
})

describe("views", () => {
    const base = `create table todos (id int); alter table todos enable row level security;\n`

    test("a plain view in public bypasses RLS", () => {
        const f = rls(base + `create view public.todo_counts as select count(*) from todos;`)
        assert.deepEqual(ids(f), ["view-bypasses-rls"])
        assert.equal(f[0].severity, "medium")
    })

    test("security_invoker views are fine", () => {
        assert.deepEqual(rls(base + `create view v with (security_invoker = true) as select * from todos;`), [])
        assert.deepEqual(rls(base + `create or replace view v with (security_barrier, security_invoker=on) as select * from todos;`), [])
        assert.deepEqual(rls(base + `create view v as select * from todos;`, `alter view public.v set (security_invoker = true);`), [])
    })

    test("security_invoker = false is still reported", () => {
        assert.deepEqual(ids(rls(base + `create view v with (security_invoker = false) as select 1;`)), ["view-bypasses-rls"])
    })

    test("materialized views are reported unless revoked", () => {
        assert.deepEqual(ids(rls(base + `create materialized view stats as select 1;`)), ["materialized-view-exposed"])
        assert.deepEqual(rls(base + `create materialized view stats as select 1;\nrevoke select on stats from anon, authenticated;`), [])
    })

    test("dropped views are forgotten", () => {
        assert.deepEqual(rls(base + `create view v as select 1;`, `drop view if exists v;`), [])
    })
})

describe("ordering", () => {
    test("migrations are applied by file name, not by the order given", () => {
        const f = checkMigrations([
            { path: "supabase/migrations/20260102000000_enable.sql", content: `alter table todos enable row level security;` },
            { path: "supabase/migrations/20260101000000_create.sql", content: `create table todos (id int);` },
        ])
        assert.deepEqual(f, [])
    })

    test("declarative schema files are read before migrations", () => {
        const f = checkMigrations([
            { path: "supabase/migrations/20260101000000_rls.sql", content: `alter table todos enable row level security;` },
            { path: "supabase/schemas/todos.sql", content: `create table todos (id int);` },
        ])
        assert.deepEqual(f, [])
    })
})

describe("which SQL files are read", () => {
    test("loose scripts and test SQL are skipped when migrations exist", async () => {
        const { checkProject } = await import("../src/core/index.ts")
        const f = checkProject([
            { path: "supabase/migrations/1_init.sql", content: `create table a (id int); alter table a enable row level security;` },
            { path: "scripts/fleet-read.test.sql", content: `create table read_test (id int);` },
            { path: "scripts/one-off.sql", content: `create table scratch (id int);` },
        ])
        assert.deepEqual(f, [])
    })

    test("without migrations, every non-test SQL file is read", async () => {
        const { checkProject } = await import("../src/core/index.ts")
        const f = checkProject([{ path: "db/schema.sql", content: `create table a (id int);` }])
        assert.deepEqual(ids(f), ["rls-not-enabled"])
    })
})

describe("trigger functions", () => {
    test("are not callable through the API but still need a fixed search_path", () => {
        const f = rls(`create function public.on_signup() returns trigger language plpgsql security definer as $$ begin return new; end $$;`)
        assert.deepEqual(ids(f), ["security-definer-search-path"])
    })
})
