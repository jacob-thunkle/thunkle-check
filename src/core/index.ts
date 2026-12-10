import { checkMigrations } from "./rls.ts"
import { checkSecrets, isEnvFile } from "./secrets.ts"
import { sortFindings, type CheckOptions, type Finding, type SourceFile } from "./types.ts"

export { checkMigrations, orderMigrations } from "./rls.ts"
export { checkSecrets, isEnvFile, mask } from "./secrets.ts"
export { splitStatements } from "./sql.ts"
export * from "./types.ts"

/** Folders never worth reading: dependencies, build output, caches. */
export const SKIP_DIRS = new Set([
    "node_modules",
    ".git",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".vercel",
    ".netlify",
    ".turbo",
    ".cache",
    ".expo",
    "dist",
    "build",
    "out",
    "coverage",
    "vendor",
    ".temp",
])

const CODE_EXT = /\.(m?[jt]sx?|cjs|cts|mts|vue|svelte|astro|html?|json|ya?ml|toml|py|rb|go|php|swift|kt|dart)$/i
const LOCKFILE = /(^|[\\/])(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|deno\.lock)$/

export function isSqlFile(path: string): boolean {
    return /\.sql$/i.test(path) && !/(^|[\\/])(tests?|__tests__|fixtures?)[\\/]|\.(test|spec)\.sql$/i.test(path)
}

/** SQL that defines the schema: migrations and declarative schema files. */
export function isSchemaSql(path: string): boolean {
    return isSqlFile(path) && /(^|[\\/])(migrations[\\/]|supabase[\\/]schemas?[\\/]|supabase[\\/]schema\.sql$)/i.test(path)
}

/**
 * Which SQL files to replay. When the project has migrations or schema
 * files, only those: loose scripts in other folders may never have run.
 * Without any, every SQL file is the best guess.
 */
export function selectSqlFiles<T extends { path: string }>(files: T[]): T[] {
    const sql = files.filter(f => isSqlFile(f.path))
    const schema = sql.filter(f => isSchemaSql(f.path))
    return schema.length > 0 ? schema : sql
}

export function isSecretCandidate(path: string): boolean {
    if (LOCKFILE.test(path) || /\.min\.js$/i.test(path)) return false
    return isEnvFile(path) || CODE_EXT.test(path)
}

export function wantsFile(path: string): boolean {
    return isSqlFile(path) || isSecretCandidate(path)
}

/** Run every check over a set of project files. */
export function checkProject(files: SourceFile[], options: CheckOptions = {}): Finding[] {
    const sql = selectSqlFiles(files)
    const code = files.filter(f => isSecretCandidate(f.path))
    return sortFindings([...checkMigrations(sql, options), ...code.flatMap(checkSecrets)])
}
