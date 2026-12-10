import { checkMigrations } from "../src/core/rls.ts"
import type { Finding } from "../src/core/types.ts"

/**
 * Every credential in these tests is fake and built at runtime, so no
 * key-shaped string sits in the repository. The JWTs decode to a real
 * Supabase payload shape, but the signature is a literal placeholder.
 */
export function fakeJwt(role: string): string {
    const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url")
    return [
        enc({ alg: "HS256", typ: "JWT" }),
        enc({ iss: "supabase", ref: "abcdefghijklmnopqrst", role, iat: 1700000000, exp: 2000000000 }),
        "NOT_A_REAL_SIGNATURE_THIS_IS_A_TEST_FIXTURE",
    ].join(".")
}

/** A fake key with the right shape: prefix plus mixed characters. */
export function fakeKey(prefix: string, length = 32): string {
    const chars = "AbC1dEf2GhI3jKl4MnO5pQr6StU7vWx8"
    let out = prefix
    while (out.length < prefix.length + length) out += chars
    return out.slice(0, prefix.length + length)
}

/** Run the RLS checks over migrations given in apply order. */
export function rls(...migrations: string[]): Finding[] {
    return checkMigrations(
        migrations.map((content, i) => ({
            path: `supabase/migrations/2026010100000${i}_m${i}.sql`,
            content,
        }))
    )
}

export const ids = (findings: Finding[]) => findings.map(f => f.ruleId).sort()
