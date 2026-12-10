import * as vscode from "vscode"
import { checkMigrations } from "../../src/core/rls.ts"
import { checkSecrets } from "../../src/core/secrets.ts"
import { SKIP_DIRS, isSecretCandidate, isSqlFile, selectSqlFiles } from "../../src/core/index.ts"
import type { Finding, Severity } from "../../src/core/types.ts"

/**
 * Supabase RLS and key check. Everything runs inside the editor: no network
 * calls, no telemetry. Migrations are re-read whenever a SQL file changes,
 * and open files are checked for secret keys as you edit them.
 */

const SOURCE = "Thunkle"
const EXCLUDE = `**/{${[...SKIP_DIRS].join(",")}}/**`
const MAX_BYTES = 1_000_000
const MAX_FILES = 5000

let sqlDiagnostics: vscode.DiagnosticCollection
let keyDiagnostics: vscode.DiagnosticCollection

export function activate(context: vscode.ExtensionContext) {
    sqlDiagnostics = vscode.languages.createDiagnosticCollection("thunkle-rls")
    keyDiagnostics = vscode.languages.createDiagnosticCollection("thunkle-keys")
    context.subscriptions.push(sqlDiagnostics, keyDiagnostics)

    const rerunSql = debounce(() => void checkSql(), 400)
    const watcher = vscode.workspace.createFileSystemWatcher("**/*.sql")
    watcher.onDidChange(rerunSql)
    watcher.onDidCreate(rerunSql)
    watcher.onDidDelete(rerunSql)
    context.subscriptions.push(watcher)

    const pending = new Map<string, ReturnType<typeof setTimeout>>()
    const checkSoon = (doc: vscode.TextDocument) => {
        const key = doc.uri.toString()
        clearTimeout(pending.get(key))
        pending.set(key, setTimeout(() => checkKeys(doc), 300))
    }

    context.subscriptions.push(
        vscode.workspace.onDidOpenTextDocument(checkKeys),
        vscode.workspace.onDidChangeTextDocument(e => {
            checkSoon(e.document)
            if (e.document.languageId === "sql" || e.document.fileName.endsWith(".sql")) rerunSql()
        }),
        vscode.workspace.onDidCloseTextDocument(doc => keyDiagnostics.delete(doc.uri)),
        vscode.workspace.onDidChangeConfiguration(e => {
            if (e.affectsConfiguration("thunkleCheck")) {
                void checkSql()
                vscode.workspace.textDocuments.forEach(checkKeys)
            }
        }),
        vscode.commands.registerCommand("thunkleCheck.run", runEverything),
        vscode.languages.registerCodeActionsProvider({ scheme: "file" }, new IgnoreActions(), {
            providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
        })
    )

    void checkSql()
    vscode.workspace.textDocuments.forEach(checkKeys)
}

export function deactivate() {}

function config() {
    const c = vscode.workspace.getConfiguration("thunkleCheck")
    return {
        exposedSchemas: c.get<string[]>("exposedSchemas", ["public"]),
        minimumSeverity: c.get<Severity>("minimumSeverity", "low"),
        checkKeys: c.get<boolean>("checkKeys", true),
    }
}

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1 }

function visible(f: Finding): boolean {
    return RANK[f.severity] >= RANK[config().minimumSeverity]
}

/** Read a file, preferring unsaved editor contents. */
async function readText(uri: vscode.Uri): Promise<string | null> {
    const open = vscode.workspace.textDocuments.find(d => d.uri.toString() === uri.toString())
    if (open) return open.getText()
    try {
        const stat = await vscode.workspace.fs.stat(uri)
        if (stat.size > MAX_BYTES) return null
        return new TextDecoder().decode(await vscode.workspace.fs.readFile(uri))
    } catch {
        return null
    }
}

async function checkSql(): Promise<number> {
    const uris = await vscode.workspace.findFiles("**/*.sql", EXCLUDE, MAX_FILES)
    const byFolder = new Map<string, { path: string; uri: vscode.Uri }[]>()
    for (const uri of uris) {
        const folder = vscode.workspace.getWorkspaceFolder(uri)
        const rel = vscode.workspace.asRelativePath(uri, false)
        if (!isSqlFile(rel)) continue
        const key = folder?.uri.toString() ?? ""
        byFolder.set(key, [...(byFolder.get(key) ?? []), { path: rel, uri }])
    }

    const { exposedSchemas } = config()
    const results = new Map<string, vscode.Diagnostic[]>()
    let count = 0
    for (const entries of byFolder.values()) {
        const chosen = selectSqlFiles(entries)
        const files = []
        for (const e of chosen) {
            const content = await readText(e.uri)
            if (content !== null) files.push({ path: e.path, content })
        }
        const uriFor = new Map(chosen.map(e => [e.path, e.uri]))
        for (const f of checkMigrations(files, { exposedSchemas }).filter(visible)) {
            const uri = uriFor.get(f.file)
            if (!uri) continue
            const list = results.get(uri.toString()) ?? []
            list.push(toDiagnostic(f))
            results.set(uri.toString(), list)
            count++
        }
    }
    sqlDiagnostics.clear()
    for (const [uri, diags] of results) sqlDiagnostics.set(vscode.Uri.parse(uri), diags)
    return count
}

function checkKeys(doc: vscode.TextDocument) {
    if (doc.uri.scheme !== "file" && doc.uri.scheme !== "untitled") return
    const rel = vscode.workspace.asRelativePath(doc.uri, false)
    if (!config().checkKeys || !isSecretCandidate(rel) || doc.getText().length > MAX_BYTES) {
        keyDiagnostics.delete(doc.uri)
        return
    }
    const findings = checkSecrets({ path: rel, content: doc.getText() }).filter(visible)
    keyDiagnostics.set(doc.uri, findings.map(toDiagnostic))
}

async function runEverything() {
    await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Notification, title: "Thunkle: checking RLS and keys" },
        async () => {
            const sqlCount = await checkSql()
            let keyCount = 0
            if (config().checkKeys) {
                const uris = await vscode.workspace.findFiles("**/*", EXCLUDE, MAX_FILES)
                for (const uri of uris) {
                    const rel = vscode.workspace.asRelativePath(uri, false)
                    if (!isSecretCandidate(rel)) continue
                    const content = await readText(uri)
                    if (content === null) continue
                    const findings = checkSecrets({ path: rel, content }).filter(visible)
                    keyDiagnostics.set(uri, findings.map(toDiagnostic))
                    keyCount += findings.length
                }
            }
            const total = sqlCount + keyCount
            const message =
                total === 0
                    ? "Thunkle: no RLS or key findings. These checks read your migrations and code, not your live database."
                    : `Thunkle: ${sqlCount} RLS finding${sqlCount === 1 ? "" : "s"} and ${keyCount} key finding${keyCount === 1 ? "" : "s"}. See the Problems panel.`
            const choice = await vscode.window.showInformationMessage(message, ...(total > 0 ? ["Open Problems"] : []))
            if (choice === "Open Problems") void vscode.commands.executeCommand("workbench.actions.view.problems")
        }
    )
}

const SEVERITY: Record<Severity, vscode.DiagnosticSeverity> = {
    high: vscode.DiagnosticSeverity.Error,
    medium: vscode.DiagnosticSeverity.Warning,
    low: vscode.DiagnosticSeverity.Information,
}

function toDiagnostic(f: Finding): vscode.Diagnostic {
    const line = Math.max(0, f.line - 1)
    const start = Math.max(0, f.column - 1)
    const range = new vscode.Range(line, start, line, Number.MAX_SAFE_INTEGER)
    const d = new vscode.Diagnostic(range, `${f.title}\n${f.detail}\nFix: ${f.fix}`, SEVERITY[f.severity])
    d.source = SOURCE
    d.code = f.ruleId
    return d
}

/** Quick fix: add a `thunkle-check-ignore <rule>` comment above the finding. */
class IgnoreActions implements vscode.CodeActionProvider {
    provideCodeActions(doc: vscode.TextDocument, _range: vscode.Range, ctx: vscode.CodeActionContext) {
        return ctx.diagnostics
            .filter(d => d.source === SOURCE && typeof d.code === "string")
            .map(d => {
                const rule = d.code as string
                const action = new vscode.CodeAction(`Ignore ${rule} here`, vscode.CodeActionKind.QuickFix)
                const line = doc.lineAt(d.range.start.line)
                const indent = line.text.slice(0, line.firstNonWhitespaceCharacterIndex)
                const comment = commentFor(doc, `thunkle-check-ignore ${rule}: reason`)
                action.edit = new vscode.WorkspaceEdit()
                action.edit.insert(doc.uri, line.range.start, `${indent}${comment}\n`)
                action.diagnostics = [d]
                return action
            })
    }
}

function commentFor(doc: vscode.TextDocument, text: string): string {
    const name = doc.fileName.toLowerCase()
    if (doc.languageId === "sql" || name.endsWith(".sql")) return `-- ${text}`
    if (/\.(env.*|ya?ml|toml|py|rb)$/.test(name) || /(^|[\\/])\.env/.test(name)) return `# ${text}`
    if (/\.(html?|vue|svelte|astro)$/.test(name)) return `<!-- ${text} -->`
    return `// ${text}`
}

function debounce(fn: () => void, ms: number) {
    let t: ReturnType<typeof setTimeout> | undefined
    return () => {
        clearTimeout(t)
        t = setTimeout(fn, ms)
    }
}
