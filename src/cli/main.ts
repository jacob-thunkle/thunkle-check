#!/usr/bin/env node
import { readFileSync, readdirSync, statSync } from "node:fs"
import { join, relative, resolve, sep } from "node:path"
import {
    SKIP_DIRS,
    checkProject,
    isSqlFile,
    wantsFile,
    type Finding,
    type Severity,
    type SourceFile,
} from "../core/index.ts"

const VERSION = "0.1.0"
const MAX_BYTES = 1_000_000

const HELP = `thunkle-check ${VERSION}

Checks a project for Supabase tables without Row Level Security, policies
that let anyone in, and secret keys written into code. Everything runs on
your machine; nothing is sent anywhere.

Usage
  thunkle-check [path]            check a project (default: current folder)

Options
  --json                          print findings as JSON
  --fail-on <level>               exit 1 on findings at this level or worse:
                                  high (default), medium, low or never
  --schema <name>                 add a schema your Data API exposes
                                  (public is always included); repeatable
  -h, --help                      show this help
  -v, --version                   show the version

Silence a finding with a comment on or above it:
  -- thunkle-check-ignore rls-policy-always-true: public lookup table

These are static checks of your migrations and code. They cannot see
policies made in the Supabase dashboard; run \`supabase db pull\` first so
your migrations match the live database. Made by Jacob Perks, https://thunkle.ai
`

interface Args {
    root: string
    json: boolean
    failOn: Severity | "never"
    schemas: string[]
}

function parseArgs(argv: string[]): Args {
    const args: Args = { root: ".", json: false, failOn: "high", schemas: ["public"] }
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i]
        if (a === "-h" || a === "--help") {
            process.stdout.write(HELP)
            process.exit(0)
        } else if (a === "-v" || a === "--version") {
            process.stdout.write(VERSION + "\n")
            process.exit(0)
        } else if (a === "--json") args.json = true
        else if (a === "--fail-on") {
            const level = argv[++i]
            if (!["high", "medium", "low", "never"].includes(level)) fail(`--fail-on takes high, medium, low or never, not "${level ?? ""}"`)
            args.failOn = level as Args["failOn"]
        } else if (a === "--schema") {
            const s = argv[++i]
            if (!s) fail("--schema needs a schema name")
            args.schemas.push(s.toLowerCase())
        } else if (a.startsWith("-")) fail(`Unknown option ${a}. Run thunkle-check --help.`)
        else args.root = a
    }
    return args
}

function fail(message: string): never {
    process.stderr.write(`thunkle-check: ${message}\n`)
    process.exit(2)
}

function collect(root: string): SourceFile[] {
    const files: SourceFile[] = []
    const walk = (dir: string) => {
        let entries
        try {
            entries = readdirSync(dir, { withFileTypes: true })
        } catch {
            return
        }
        for (const e of entries) {
            const full = join(dir, e.name)
            if (e.isDirectory()) {
                if (!SKIP_DIRS.has(e.name)) walk(full)
            } else if (e.isFile()) {
                const rel = relative(root, full).split(sep).join("/")
                if (!wantsFile(rel)) continue
                try {
                    if (statSync(full).size > MAX_BYTES) continue
                    files.push({ path: rel, content: readFileSync(full, "utf8") })
                } catch {
                    /* unreadable: skip */
                }
            }
        }
    }
    walk(root)
    return files
}

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1 }

function main() {
    const args = parseArgs(process.argv.slice(2))
    const root = resolve(args.root)
    try {
        if (!statSync(root).isDirectory()) fail(`${args.root} is not a folder`)
    } catch {
        fail(`${args.root} does not exist`)
    }

    const files = collect(root)
    const findings = checkProject(files, { exposedSchemas: args.schemas })
    const sqlCount = files.filter(f => isSqlFile(f.path)).length

    if (args.json) {
        process.stdout.write(JSON.stringify({ version: VERSION, filesChecked: files.length, sqlFiles: sqlCount, findings }, null, 2) + "\n")
    } else {
        printReport(findings, files.length, sqlCount)
    }

    const threshold = args.failOn === "never" ? Infinity : RANK[args.failOn]
    // exitCode, not exit(): exit() can cut off output still flowing into a pipe.
    process.exitCode = findings.some(f => RANK[f.severity] >= threshold) ? 1 : 0
}

function printReport(findings: Finding[], fileCount: number, sqlCount: number) {
    const color = process.stdout.isTTY && !process.env.NO_COLOR
    const paint = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s)
    const label: Record<Severity, string> = {
        high: paint("31;1", "HIGH  "),
        medium: paint("33;1", "MEDIUM"),
        low: paint("36", "LOW   "),
    }
    const out: string[] = []
    // Low findings come in batches (one per function), so list them compactly
    // and explain each rule once.
    const lows = findings.filter(f => f.severity === "low")
    for (const f of findings.filter(f => f.severity !== "low")) {
        out.push(`${label[f.severity]} ${paint("1", f.title)}`)
        out.push(`       ${paint("2", `${f.file}:${f.line}:${f.column}  ${f.ruleId}${f.evidence ? `  ${f.evidence}` : ""}`)}`)
        out.push(`       ${f.detail}`)
        out.push(`       Fix: ${f.fix}`)
        out.push("")
    }
    if (lows.length > 0) {
        const explained = new Set<string>()
        for (const f of lows) {
            if (!explained.has(f.ruleId)) {
                explained.add(f.ruleId)
                out.push(`${label.low} ${paint("1", rulesSummary(f))}`)
                out.push(`       ${f.detail}`)
                out.push(`       Fix: ${f.fix}`)
            }
            out.push(`       ${paint("2", `${f.file}:${f.line}`)}  ${f.title}`)
        }
        out.push("")
    }
    const count = (s: Severity) => findings.filter(f => f.severity === s).length
    out.push(
        findings.length === 0
            ? paint("32", `No findings in ${fileCount} file${fileCount === 1 ? "" : "s"} (${sqlCount} SQL).`)
            : `${findings.length} finding${findings.length === 1 ? "" : "s"}: ${count("high")} high, ${count("medium")} medium, ${count("low")} low. Checked ${fileCount} file${fileCount === 1 ? "" : "s"} (${sqlCount} SQL).`
    )
    if (sqlCount === 0) {
        out.push("No SQL migrations found, so the RLS checks had nothing to read. If your schema only lives in the Supabase dashboard, run `supabase db pull` first.")
    }
    process.stdout.write(out.join("\n") + "\n")
}

function rulesSummary(f: Finding): string {
    if (f.ruleId === "security-definer-callable") return "Security definer functions the API can call (check each one checks its caller)"
    return f.ruleId
}

main()
