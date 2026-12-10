export type Severity = "high" | "medium" | "low"

/** Which family of checks produced a finding. */
export type Category = "rls" | "secret"

export interface Finding {
    /** Stable rule id, also accepted by the ignore comment. */
    ruleId: string
    category: Category
    severity: Severity
    title: string
    /** Plain language: what is wrong and what an attacker could do. */
    detail: string
    /** What to change. */
    fix: string
    /** Path as given to the checker (relative to the project root in the CLI). */
    file: string
    /** 1-based line of the statement or match. */
    line: number
    /** 1-based column. */
    column: number
    /** Short evidence, with secrets masked. */
    evidence?: string
}

export interface SourceFile {
    path: string
    content: string
}

export interface CheckOptions {
    /**
     * Schemas the Supabase Data API exposes. Supabase exposes `public` by
     * default; add any schema you listed under API settings, Exposed schemas.
     */
    exposedSchemas?: string[]
}

export const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 }

export function sortFindings(findings: Finding[]): Finding[] {
    return [...findings].sort(
        (a, b) =>
            SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
            a.file.localeCompare(b.file) ||
            a.line - b.line
    )
}
