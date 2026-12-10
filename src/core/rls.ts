import {
    IDENT,
    QNAME,
    keyOf,
    parenGroup,
    parseNameList,
    parseQName,
    parseRoles,
    splitStatements,
    type QualifiedName,
    type Statement,
} from "./sql.ts"
import { ignoredRules } from "./ignore.ts"
import type { CheckOptions, Finding, Severity, SourceFile } from "./types.ts"

/**
 * Replays SQL migrations in order and reports what the final schema exposes
 * through the Supabase Data API. Static: it sees the migration files, not the
 * live database.
 */

interface Loc {
    file: string
    line: number
    column: number
    ignore: Set<string> | "all"
}

interface TableState {
    q: QualifiedName
    created: Loc
    rls: "off" | "on" | "disabled"
    disabledAt?: Loc
    revoked: Set<string>
}

interface PolicyState {
    table: string
    name: string
    command: string
    roles: string[]
    using: string | null
    check: string | null
    restrictive: boolean
    at: Loc
}

interface FunctionState {
    q: QualifiedName
    /** Trigger functions cannot be called through supabase.rpc(). */
    trigger: boolean
    definer: boolean
    pinnedSearchPath: boolean
    at: Loc
    revoked: Set<string>
}

interface ViewState {
    q: QualifiedName
    materialized: boolean
    invoker: boolean
    at: Loc
    revoked: Set<string>
}

/** Roles that bypass or own everything; a policy only for them exposes nothing. */
const PRIVILEGED_ROLES = new Set(["service_role", "postgres", "supabase_admin"])
/** Roles the Data API runs requests as. */
const API_ROLES = ["anon", "authenticated"]

/** Sort migrations the way the Supabase CLI applies them: by file name. */
export function orderMigrations(files: SourceFile[]): SourceFile[] {
    const base = (p: string) => p.split(/[\\/]/).pop() ?? p
    return [...files].sort((a, b) => {
        const inMigrations = (p: string) => /(^|[\\/])migrations[\\/]/.test(p)
        // Declarative schema files and other SQL first, then migrations in name order.
        if (inMigrations(a.path) !== inMigrations(b.path)) return inMigrations(a.path) ? 1 : -1
        return base(a.path).localeCompare(base(b.path)) || a.path.localeCompare(b.path)
    })
}

export function checkMigrations(files: SourceFile[], options: CheckOptions = {}): Finding[] {
    const exposed = new Set((options.exposedSchemas ?? ["public"]).map(s => s.toLowerCase()))
    const tables = new Map<string, TableState>()
    const policies = new Map<string, PolicyState>()
    const functions = new Map<string, FunctionState>()
    const views = new Map<string, ViewState>()
    const defaultRevoked = { tables: new Map<string, Set<string>>(), functions: new Map<string, Set<string>>() }

    const defaultsFor = (kind: "tables" | "functions", schema: string) =>
        new Set(defaultRevoked[kind].get(schema) ?? [])

    for (const file of orderMigrations(files)) {
        for (const st of splitStatements(file.content)) {
            const at: Loc = { file: file.path, line: st.line, column: st.column, ignore: ignoredRules(st.comments) }
            apply(st, at)
        }
    }

    function apply(st: Statement, at: Loc) {
        const s = st.flat
        let m: RegExpExecArray | null

        // CREATE TABLE
        m = new RegExp(
            String.raw`^create\s+(?:(?:global|local)\s+)?(?:(temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QNAME})`,
            "i"
        ).exec(s)
        if (m) {
            if (/^temp/i.test(m[1] ?? "")) return
            const q = parseQName(m[2])
            if (!tables.has(keyOf(q))) {
                tables.set(keyOf(q), { q, created: at, rls: "off", revoked: defaultsFor("tables", q.schema) })
            }
            return
        }

        // ALTER TABLE
        m = new RegExp(String.raw`^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s+(.*)$`, "i").exec(s)
        if (m) {
            const q = parseQName(m[1])
            const rest = m[2]
            const key = keyOf(q)
            const existing = tables.get(key)
            if (/\benable\s+row\s+level\s+security\b/i.test(rest)) {
                const t = existing ?? { q, created: at, rls: "off" as const, revoked: defaultsFor("tables", q.schema) }
                t.rls = "on"
                t.disabledAt = undefined
                tables.set(key, t)
            }
            if (/\bdisable\s+row\s+level\s+security\b/i.test(rest)) {
                const t = existing ?? { q, created: at, rls: "off" as const, revoked: defaultsFor("tables", q.schema) }
                t.rls = "disabled"
                t.disabledAt = at
                tables.set(key, t)
            }
            const rename = new RegExp(String.raw`^rename\s+to\s+(${IDENT})`, "i").exec(rest)
            if (rename && existing) {
                const nq = { schema: q.schema, name: parseQName(rename[1]).name }
                moveTable(key, nq)
            }
            const setSchema = new RegExp(String.raw`^set\s+schema\s+(${IDENT})`, "i").exec(rest)
            if (setSchema && existing) {
                moveTable(key, { schema: parseQName(setSchema[1]).name, name: q.name })
            }
            return
        }

        // DROP TABLE
        m = /^drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(s)
        if (m) {
            for (const q of parseNameList(m[1])) {
                const key = keyOf(q)
                tables.delete(key)
                for (const [pk, p] of policies) if (p.table === key) policies.delete(pk)
            }
            return
        }

        // CREATE POLICY
        m = new RegExp(String.raw`^create\s+policy\s+(${IDENT})\s+on\s+(${QNAME})(.*)$`, "i").exec(s)
        if (m) {
            const table = keyOf(parseQName(m[2]))
            const name = parseQName(m[1]).name
            const rest = m[3]
            const command = (/\bfor\s+(all|select|insert|update|delete)\b/i.exec(rest)?.[1] ?? "all").toLowerCase()
            const toMatch = /\bto\s+(.+?)(?=\s+using\b|\s+with\s+check\b|$)/i.exec(rest)
            const roles = toMatch ? parseRoles(toMatch[1]) : ["public"]
            const usingIdx = rest.search(/\busing\s*\(/i)
            const checkIdx = rest.search(/\bwith\s+check\s*\(/i)
            policies.set(`${table}::${name}`, {
                table,
                name,
                command,
                roles,
                using: usingIdx === -1 ? null : parenGroup(rest, usingIdx),
                check: checkIdx === -1 ? null : parenGroup(rest, checkIdx),
                restrictive: /\bas\s+restrictive\b/i.test(rest),
                at,
            })
            return
        }

        // DROP POLICY
        m = new RegExp(String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?(${IDENT})\s+on\s+(${QNAME})`, "i").exec(s)
        if (m) {
            policies.delete(`${keyOf(parseQName(m[2]))}::${parseQName(m[1]).name}`)
            return
        }

        // CREATE FUNCTION
        m = new RegExp(String.raw`^create\s+(?:or\s+replace\s+)?function\s+(${QNAME})\s*\(`, "i").exec(s)
        if (m) {
            const q = parseQName(m[1])
            const prev = functions.get(keyOf(q))
            functions.set(keyOf(q), {
                q,
                trigger: /\breturns\s+(event_)?trigger\b/i.test(s),
                definer: /\bsecurity\s+definer\b/i.test(s),
                pinnedSearchPath: /\bset\s+search_path\b/i.test(s),
                at,
                // CREATE OR REPLACE keeps the function's existing grants.
                revoked: prev ? prev.revoked : defaultsFor("functions", q.schema),
            })
            return
        }

        // ALTER FUNCTION
        m = new RegExp(String.raw`^alter\s+function\s+(${QNAME})(.*)$`, "i").exec(s)
        if (m) {
            const fn = functions.get(keyOf(parseQName(m[1])))
            if (!fn) return
            const rest = m[2]
            if (/\bset\s+search_path\b/i.test(rest)) fn.pinnedSearchPath = true
            if (/\breset\s+(search_path|all)\b/i.test(rest)) fn.pinnedSearchPath = false
            if (/\bsecurity\s+invoker\b/i.test(rest)) fn.definer = false
            if (/\bsecurity\s+definer\b/i.test(rest)) fn.definer = true
            return
        }

        // DROP FUNCTION
        m = /^drop\s+function\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(s)
        if (m) {
            for (const q of parseNameList(m[1])) functions.delete(keyOf(q))
            return
        }

        // CREATE VIEW / MATERIALIZED VIEW
        m = new RegExp(
            String.raw`^create\s+(?:or\s+replace\s+)?(?:(temp|temporary)\s+)?(materialized\s+)?(?:recursive\s+)?view\s+(?:if\s+not\s+exists\s+)?(${QNAME})(.*)$`,
            "i"
        ).exec(s)
        if (m) {
            if (m[1]) return
            const q = parseQName(m[3])
            const prev = views.get(keyOf(q))
            views.set(keyOf(q), {
                q,
                materialized: Boolean(m[2]),
                invoker: securityInvoker(m[4]) ?? false,
                at,
                revoked: prev ? prev.revoked : defaultsFor("tables", q.schema),
            })
            return
        }

        // ALTER VIEW ... SET (security_invoker = ...)
        m = new RegExp(String.raw`^alter\s+view\s+(?:if\s+exists\s+)?(${QNAME})\s+(.*)$`, "i").exec(s)
        if (m) {
            const v = views.get(keyOf(parseQName(m[1])))
            const value = securityInvoker(m[2])
            if (v && value !== null) v.invoker = value
            return
        }

        // DROP VIEW
        m = /^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$/i.exec(s)
        if (m) {
            for (const q of parseNameList(m[1])) views.delete(keyOf(q))
            return
        }

        // ALTER DEFAULT PRIVILEGES ... REVOKE/GRANT ... ON TABLES|FUNCTIONS
        m = /^alter\s+default\s+privileges\b(.*?)\b(revoke|grant)\b(.*?)\bon\s+(tables|functions)\s+(?:from|to)\s+(.+)$/i.exec(s)
        if (m) {
            const schema = /\bin\s+schema\s+(\S+)/i.exec(m[1])?.[1]
            const schemas = schema ? [parseQName(schema).name] : [...exposed]
            const kind = m[4].toLowerCase() as "tables" | "functions"
            const coversApi = kind === "functions" ? /\b(all|execute)\b/i.test(m[3]) : /\b(all|select)\b/i.test(m[3])
            if (!coversApi) return
            for (const sc of schemas) {
                const set = defaultRevoked[kind].get(sc) ?? new Set<string>()
                for (const role of parseRoles(m[5])) {
                    if (m[2].toLowerCase() === "revoke") set.add(role)
                    else set.delete(role)
                }
                defaultRevoked[kind].set(sc, set)
            }
            return
        }

        // REVOKE / GRANT
        m = /^(revoke|grant)\s+(.+?)\s+on\s+(.+?)\s+(?:from|to)\s+(.+?)(?:\s+(?:cascade|restrict|with\s+grant\s+option))?$/i.exec(s)
        if (m) {
            const revoke = m[1].toLowerCase() === "revoke"
            const privileges = m[2]
            const target = m[3]
            const roles = parseRoles(m[4])
            const change = (set: Set<string>) => {
                for (const r of roles) {
                    if (revoke) set.add(r)
                    else set.delete(r)
                }
            }
            const allIn = /^all\s+(tables|functions)\s+in\s+schema\s+(.+)$/i.exec(target)
            if (allIn) {
                const schemas = parseNameList(allIn[2]).map(q => q.name)
                if (/^functions$/i.test(allIn[1])) {
                    for (const fn of functions.values()) if (schemas.includes(fn.q.schema)) change(fn.revoked)
                } else if (/\b(all|select)\b/i.test(privileges)) {
                    for (const t of tables.values()) if (schemas.includes(t.q.schema)) change(t.revoked)
                    for (const v of views.values()) if (schemas.includes(v.q.schema)) change(v.revoked)
                }
                return
            }
            const fnTarget = /^function\s+(.+)$/i.exec(target)
            if (fnTarget) {
                for (const q of parseNameList(fnTarget[1])) {
                    const fn = functions.get(keyOf(q))
                    if (fn) change(fn.revoked)
                }
                return
            }
            if (!/\b(all|select)\b/i.test(privileges)) return
            for (const q of parseNameList(target.replace(/^table\s+/i, ""))) {
                const t = tables.get(keyOf(q))
                if (t) change(t.revoked)
                const v = views.get(keyOf(q))
                if (v) change(v.revoked)
            }
        }
    }

    function moveTable(oldKey: string, nq: QualifiedName) {
        const t = tables.get(oldKey)
        if (!t) return
        tables.delete(oldKey)
        t.q = nq
        tables.set(keyOf(nq), t)
        for (const p of policies.values()) if (p.table === oldKey) p.table = keyOf(nq)
    }

    /* Findings ----------------------------------------------------------- */

    const findings: Finding[] = []
    const push = (f: Omit<Finding, "file" | "line" | "column">, at: Loc) => {
        if (at.ignore === "all" || at.ignore.has(f.ruleId)) return
        findings.push({ ...f, file: at.file, line: at.line, column: at.column })
    }
    const apiReach = (revoked: Set<string>) => API_ROLES.filter(r => !revoked.has(r))

    for (const t of tables.values()) {
        if (!exposed.has(t.q.schema) || t.rls === "on") continue
        const reach = apiReach(t.revoked)
        if (reach.length === 0) continue
        const name = display(t.q)
        const who = audience(reach)
        if (t.rls === "disabled" && t.disabledAt) {
            push(
                {
                    ruleId: "rls-disabled",
                    category: "rls",
                    severity: "high",
                    title: `Row Level Security is turned off for ${name}`,
                    detail: `A migration disables Row Level Security on ${name} and nothing turns it back on. Supabase lets ${who} query tables in this schema through the API with the public anon key, so every row can be read and changed.`,
                    fix: `Add a new migration with \`alter table ${name} enable row level security;\` and a policy for each operation the app needs.`,
                },
                t.disabledAt
            )
        } else {
            push(
                {
                    ruleId: "rls-not-enabled",
                    category: "rls",
                    severity: "high",
                    title: `Row Level Security is never enabled for ${name}`,
                    detail: `No migration enables Row Level Security on ${name}. Supabase lets ${who} query tables in this schema through the API with the public anon key, so every row can be read and changed.`,
                    fix: `Add a new migration with \`alter table ${name} enable row level security;\`. With RLS on and no policies, nobody but the service role can reach the table; then add a policy for each operation the app needs.`,
                },
                t.created
            )
        }
    }

    for (const p of policies.values()) {
        const table = tables.get(p.table)
        if (!table || !exposed.has(table.q.schema) || table.rls !== "on") continue
        if (p.restrictive) continue
        const roles = p.roles.filter(r => !PRIVILEGED_ROLES.has(r))
        if (roles.length === 0) continue
        const name = display(table.q)
        const anyone = roles.some(r => r === "public" || r === "anon")
        const who = anyone ? "anyone, signed in or not," : "any signed-in user"
        const expressions = [p.using, p.check].filter((e): e is string => e !== null)

        if (expressions.some(isAlwaysTrue)) {
            const readOnly = p.command === "select"
            const severity: Severity = readOnly ? "medium" : "high"
            const action = {
                select: "read every row",
                insert: "insert any row",
                update: "change every row",
                delete: "delete every row",
                all: "read, insert, change and delete every row",
            }[p.command]
            push(
                {
                    ruleId: "rls-policy-always-true",
                    category: "rls",
                    severity,
                    title: `Policy "${p.name}" lets ${anyone ? "anyone" : "any signed-in user"} ${action} in ${name}`,
                    detail: `The policy's condition is \`true\`, so ${who} can ${action} in ${name}. RLS is on, but this policy switches it off for ${p.command === "all" ? "every operation" : p.command}.${
                        anyone ? "" : " Most Supabase apps let anyone sign up, so in practice that is anyone."
                    }${readOnly ? ` That is only fine if every column in this table is meant to be visible to ${anyone ? "the public" : "every signed-in user"}.` : ""}`,
                    fix: readOnly
                        ? `If the data is private, replace \`true\` with a check that ties each row to the caller, for example \`(select auth.uid()) = user_id\`.`
                        : `Replace \`true\` with a check that ties each row to the caller, for example \`(select auth.uid()) = user_id\`, in both \`using\` and \`with check\`.`,
                },
                p.at
            )
        }

        if (expressions.some(e => /\b(raw_)?user_meta_?data\b/i.test(e))) {
            push(
                {
                    ruleId: "rls-policy-user-metadata",
                    category: "rls",
                    severity: "high",
                    title: `Policy "${p.name}" on ${name} trusts user_metadata`,
                    detail: `Users can edit their own user_metadata from the browser with supabase.auth.updateUser(), so a policy that reads a role or tenant from it lets anyone give themselves that access.`,
                    fix: `Read authorization data from app_metadata, which only your server can set, or from a roles table that users cannot write to.`,
                },
                p.at
            )
        }
    }

    for (const fn of functions.values()) {
        if (!fn.definer) continue
        const name = display(fn.q)
        if (!fn.pinnedSearchPath) {
            push(
                {
                    ruleId: "security-definer-search-path",
                    category: "rls",
                    severity: "medium",
                    title: `Security definer function ${name}() has no fixed search_path`,
                    detail: `${name}() runs with its owner's rights and bypasses RLS. Without a fixed search_path, the tables and functions it names can resolve to objects in another schema on the caller's path.`,
                    fix: `Add \`set search_path = ''\` to the function and schema-qualify every table and function it uses (public.orders, not orders).`,
                },
                fn.at
            )
        }
        if (exposed.has(fn.q.schema) && !fn.trigger) {
            const reach = apiReach(fn.revoked)
            if (reach.length > 0) {
                push(
                    {
                        ruleId: "security-definer-callable",
                        category: "rls",
                        severity: "low",
                        title: `${name}() bypasses RLS and ${audience(reach)} can call it`,
                        detail: `Functions in an exposed schema can be called through supabase.rpc(). Because ${name}() is security definer, RLS does not protect anything it reads or writes, so the function itself must check who is calling and what they may touch.`,
                        fix: `Check the caller inside the function (auth.uid(), their role, the target row's owner). If only your server calls it, move it to a private schema or run \`revoke execute on function ${name} from anon, authenticated;\`.`,
                    },
                    fn.at
                )
            }
        }
    }

    for (const v of views.values()) {
        if (!exposed.has(v.q.schema)) continue
        const reach = apiReach(v.revoked)
        if (reach.length === 0) continue
        const name = display(v.q)
        if (v.materialized) {
            push(
                {
                    ruleId: "materialized-view-exposed",
                    category: "rls",
                    severity: "medium",
                    title: `Materialized view ${name} is readable through the API`,
                    detail: `Materialized views have no Row Level Security. ${capitalise(audience(reach))} can read every row of ${name} through the API.`,
                    fix: `Move it to a private schema, or run \`revoke select on ${name} from anon, authenticated;\` and read it from your server.`,
                },
                v.at
            )
        } else if (!v.invoker) {
            push(
                {
                    ruleId: "view-bypasses-rls",
                    category: "rls",
                    severity: "medium",
                    title: `View ${name} ignores the RLS of the tables it reads`,
                    detail: `A view runs with its owner's rights unless it is created with security_invoker, so ${audience(reach)} can read rows through ${name} that the tables' own policies would hide.`,
                    fix: `Recreate it with \`create view ${name} with (security_invoker = true) as ...\` or run \`alter view ${name} set (security_invoker = true);\` (Postgres 15 and later).`,
                },
                v.at
            )
        }
    }

    return findings
}

function securityInvoker(text: string): boolean | null {
    const m = /\bsecurity_invoker\s*(?:=\s*'?(\w+)'?)?\s*[,)]/i.exec(text)
    if (!m) return null
    if (!m[1]) return true
    return /^(true|on|yes|1)$/i.test(m[1])
}

function isAlwaysTrue(expr: string): boolean {
    let e = expr.replace(/\s+/g, "").toLowerCase()
    while (e.startsWith("(") && e.endsWith(")")) e = e.slice(1, -1)
    return e === "true" || e === "1=1" || e === "'t'::boolean"
}

function audience(roles: string[]): string {
    return roles.includes("anon") ? "anyone" : "any signed-in user"
}

function capitalise(s: string): string {
    return s.charAt(0).toUpperCase() + s.slice(1)
}

function display(q: QualifiedName): string {
    const part = (p: string) => (/^[a-z_][a-z0-9_$]*$/.test(p) ? p : `"${p.replace(/"/g, '""')}"`)
    return `${part(q.schema)}.${part(q.name)}`
}
