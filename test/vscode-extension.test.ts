/**
 * Loads the bundled extension (vscode/dist/extension.js) against a small
 * stand-in for the `vscode` module, then checks that activation publishes
 * the right diagnostics and that the ignore quick fix inserts a comment.
 * Run `npm run build:vscode` first. This is not a full extension-host test.
 */
import assert from "node:assert/strict"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import Module, { createRequire } from "node:module"
import { tmpdir } from "node:os"
import { join, relative, sep } from "node:path"
import { after, before, test } from "node:test"
import { fakeJwt } from "./helpers.ts"

const bundle = join(import.meta.dirname, "../vscode/dist/extension.js")
const root = mkdtempSync(join(tmpdir(), "thunkle-vscode-"))

class Uri {
    fsPath: string
    scheme: string
    constructor(fsPath: string, scheme = "file") {
        this.fsPath = fsPath
        this.scheme = scheme
    }
    static file(p: string) {
        return new Uri(p)
    }
    static parse(s: string) {
        return new Uri(s.replace(/^file:\/\//, ""))
    }
    toString() {
        return "file://" + this.fsPath
    }
}

const diagnostics = new Map<string, Map<string, any[]>>()
const commands = new Map<string, (...a: any[]) => any>()
let codeActionProvider: any
const noop = () => ({ dispose() {} })

const vscodeStub = {
    Uri,
    Range: class {
        start: { line: number; character: number }
        constructor(sl: number, sc: number) {
            this.start = { line: sl, character: sc }
        }
    },
    Diagnostic: class {
        source?: string
        code?: string
        range: any
        message: string
        severity: number
        constructor(range: any, message: string, severity: number) {
            this.range = range
            this.message = message
            this.severity = severity
        }
    },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2, Hint: 3 },
    CodeActionKind: { QuickFix: "quickfix" },
    ProgressLocation: { Notification: 15 },
    CodeAction: class {
        edit: any
        diagnostics: any
        title: string
        kind: string
        constructor(title: string, kind: string) {
            this.title = title
            this.kind = kind
        }
    },
    WorkspaceEdit: class {
        inserts: { uri: any; pos: any; text: string }[] = []
        insert(uri: any, pos: any, text: string) {
            this.inserts.push({ uri, pos, text })
        }
    },
    languages: {
        createDiagnosticCollection(name: string) {
            const store = new Map<string, any[]>()
            diagnostics.set(name, store)
            return {
                set: (uri: Uri, d: any[]) => store.set(uri.fsPath, d),
                delete: (uri: Uri) => store.delete(uri.fsPath),
                clear: () => store.clear(),
                dispose() {},
            }
        },
        registerCodeActionsProvider(_sel: unknown, provider: unknown) {
            codeActionProvider = provider
            return noop()
        },
    },
    workspace: {
        textDocuments: [] as any[],
        createFileSystemWatcher: () => ({ onDidChange: noop, onDidCreate: noop, onDidDelete: noop, dispose() {} }),
        onDidOpenTextDocument: noop,
        onDidChangeTextDocument: noop,
        onDidCloseTextDocument: noop,
        onDidChangeConfiguration: noop,
        getConfiguration: () => ({ get: (_k: string, d: unknown) => d }),
        getWorkspaceFolder: () => ({ uri: Uri.file(root) }),
        asRelativePath: (uri: Uri) => relative(root, uri.fsPath).split(sep).join("/"),
        async findFiles(glob: string) {
            const out: Uri[] = []
            const walk = (d: string) => {
                for (const e of readdirSync(d, { withFileTypes: true })) {
                    const full = join(d, e.name)
                    if (e.isDirectory()) {
                        if (e.name !== "node_modules") walk(full)
                    } else if (glob === "**/*" || full.endsWith(".sql")) out.push(Uri.file(full))
                }
            }
            walk(root)
            return out
        },
        fs: {
            stat: async (uri: Uri) => ({ size: statSync(uri.fsPath).size }),
            readFile: async (uri: Uri) => readFileSync(uri.fsPath),
        },
    },
    commands: {
        registerCommand(id: string, fn: (...a: any[]) => any) {
            commands.set(id, fn)
            return noop()
        },
        executeCommand: async () => {},
    },
    window: {
        withProgress: (_o: unknown, task: () => Promise<unknown>) => task(),
        showInformationMessage: async () => undefined,
    },
}

const settle = () => new Promise(r => setTimeout(r, 50))

before(() => {
    assert.ok(existsSync(bundle), "run `npm run build:vscode` first")
    mkdirSync(join(root, "supabase/migrations"), { recursive: true })
    mkdirSync(join(root, "src"), { recursive: true })
    writeFileSync(
        join(root, "supabase/migrations/20260101000000_init.sql"),
        `create table public.invoices (id bigint);\ncreate table public.notes (id bigint);\nalter table public.notes enable row level security;\ncreate policy "open" on public.notes for delete using (true);\n`
    )
    writeFileSync(join(root, "src/admin.ts"), `export const key = "${fakeJwt("service_role")}"\n`)
    writeFileSync(join(root, "src/client.ts"), `export const key = "${fakeJwt("anon")}"\n`)

    const originalLoad = (Module as any)._load
    ;(Module as any)._load = function (request: string, ...rest: unknown[]) {
        if (request === "vscode") return vscodeStub
        return originalLoad.call(this, request, ...rest)
    }
})

after(() => rmSync(root, { recursive: true, force: true }))

test("activation reports RLS findings on the migration lines", async () => {
    const ext = createRequire(import.meta.url)(bundle)
    ext.activate({ subscriptions: [] })
    await settle()
    const sql = diagnostics.get("thunkle-rls")!.get(join(root, "supabase/migrations/20260101000000_init.sql"))!
    const byCode = Object.fromEntries(sql.map(d => [d.code, d]))
    assert.deepEqual(Object.keys(byCode).sort(), ["rls-not-enabled", "rls-policy-always-true"])
    assert.equal(byCode["rls-not-enabled"].range.start.line, 0)
    assert.equal(byCode["rls-not-enabled"].severity, 0)
    assert.equal(byCode["rls-policy-always-true"].range.start.line, 3)
    assert.equal(byCode["rls-not-enabled"].source, "Thunkle")
})

test("the command checks every file for keys; the anon key stays quiet", async () => {
    await commands.get("thunkleCheck.run")!()
    const keys = diagnostics.get("thunkle-keys")!
    assert.deepEqual(keys.get(join(root, "src/admin.ts"))!.map(d => d.code), ["supabase-service-role"])
    assert.deepEqual(keys.get(join(root, "src/client.ts")), [])
})

test("the quick fix inserts an ignore comment above the line", () => {
    const file = join(root, "supabase/migrations/20260101000000_init.sql")
    const lines = readFileSync(file, "utf8").split("\n")
    const doc = {
        uri: Uri.file(file),
        fileName: file,
        languageId: "sql",
        lineAt: (n: number) => ({ text: lines[n], firstNonWhitespaceCharacterIndex: 0, range: { start: { line: n, character: 0 } } }),
    }
    const diag = diagnostics.get("thunkle-rls")!.get(file)!.find(d => d.code === "rls-policy-always-true")
    const [action] = codeActionProvider.provideCodeActions(doc, diag.range, { diagnostics: [diag] })
    assert.equal(action.title, "Ignore rls-policy-always-true here")
    assert.equal(action.edit.inserts[0].text, "-- thunkle-check-ignore rls-policy-always-true: reason\n")
    assert.equal(action.edit.inserts[0].pos.line, 3)
})
