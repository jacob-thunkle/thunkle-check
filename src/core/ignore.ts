/**
 * `thunkle-check-ignore` in a comment silences findings on that statement or
 * line. Follow it with rule ids to silence only those:
 *
 *   -- thunkle-check-ignore rls-policy-always-true: lookup table, public on purpose
 *   // thunkle-check-ignore supabase-service-role
 */
const MARKER = /thunkle-check-ignore\b([^\n]*)/gi

export function ignoredRules(comments: string): Set<string> | "all" {
    const rules = new Set<string>()
    let found = false
    let m: RegExpExecArray | null
    MARKER.lastIndex = 0
    while ((m = MARKER.exec(comments)) !== null) {
        found = true
        // Rule ids come first; anything after a colon is the reason.
        const ids = (m[1].split(":")[0].match(/[a-z][a-z0-9]*(?:-[a-z0-9]+)+/g) ?? [])
        if (ids.length === 0) return "all"
        ids.forEach(id => rules.add(id))
    }
    return found ? rules : new Set()
}

export function isIgnored(ignore: Set<string> | "all", ruleId: string): boolean {
    return ignore === "all" || ignore.has(ruleId)
}
