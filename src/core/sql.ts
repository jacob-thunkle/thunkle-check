/**
 * A small SQL statement splitter. It is not a parser: it only needs to find
 * statement boundaries, blank out comments and function bodies so keywords
 * inside them never match, and keep offsets so findings point at real lines.
 */

export interface Statement {
    /**
     * The statement with comments and dollar-quoted bodies replaced by spaces.
     * Newlines are kept, so offsets and lines still line up with the file.
     */
    text: string
    /** Same text with whitespace collapsed, for matching. */
    flat: string
    /** 1-based line and column of the statement's first token. */
    line: number
    column: number
    /** Text of every comment inside the statement, before it, or trailing it on the same line. */
    comments: string
}

const IDENT_CHAR = /[A-Za-z0-9_$]/

export function lineStarts(source: string): number[] {
    const starts = [0]
    for (let i = 0; i < source.length; i++) if (source[i] === "\n") starts.push(i + 1)
    return starts
}

export function lineColAt(starts: number[], offset: number): { line: number; column: number } {
    let lo = 0
    let hi = starts.length - 1
    while (lo < hi) {
        const mid = (lo + hi + 1) >> 1
        if (starts[mid] <= offset) lo = mid
        else hi = mid - 1
    }
    return { line: lo + 1, column: offset - starts[lo] + 1 }
}

export function splitStatements(sql: string): Statement[] {
    const out: Statement[] = []
    const clean: string[] = new Array(sql.length)
    const starts = lineStarts(sql)
    let stmtStart = 0
    let comments = ""
    let lastEndLine = -1
    let sawTokenSinceEnd = false
    let i = 0

    const blank = (from: number, to: number) => {
        for (let k = from; k < to; k++) clean[k] = sql[k] === "\n" ? "\n" : " "
    }
    const copy = (from: number, to: number) => {
        for (let k = from; k < to; k++) clean[k] = sql[k]
    }
    const addComment = (from: number, text: string) => {
        const { line } = lineColAt(starts, from)
        // A comment trailing the previous statement on its own line belongs to it.
        if (!sawTokenSinceEnd && line === lastEndLine && out.length > 0) {
            out[out.length - 1].comments += "\n" + text
        } else {
            comments += "\n" + text
        }
    }
    const flush = (end: number) => {
        const text = clean.slice(stmtStart, end).join("")
        const firstReal = text.search(/\S/)
        if (firstReal !== -1) {
            const pos = lineColAt(starts, stmtStart + firstReal)
            out.push({
                text,
                flat: text.replace(/\s+/g, " ").trim(),
                line: pos.line,
                column: pos.column,
                comments,
            })
            comments = ""
        }
        lastEndLine = lineColAt(starts, Math.max(end, 0)).line
        sawTokenSinceEnd = false
        stmtStart = end + 1
    }

    while (i < sql.length) {
        const c = sql[i]
        const next = sql[i + 1]

        if (c === "-" && next === "-") {
            let end = sql.indexOf("\n", i)
            if (end === -1) end = sql.length
            addComment(i, sql.slice(i + 2, end))
            blank(i, end)
            i = end
            continue
        }

        if (c === "/" && next === "*") {
            // Postgres block comments nest.
            let depth = 1
            let j = i + 2
            while (j < sql.length && depth > 0) {
                if (sql[j] === "/" && sql[j + 1] === "*") {
                    depth++
                    j += 2
                } else if (sql[j] === "*" && sql[j + 1] === "/") {
                    depth--
                    j += 2
                } else j++
            }
            addComment(i, sql.slice(i + 2, Math.max(i + 2, j - 2)))
            blank(i, j)
            i = j
            continue
        }

        if (c === "'") {
            const prev = sql[i - 1]
            const escapes = (prev === "E" || prev === "e") && !IDENT_CHAR.test(sql[i - 2] ?? "")
            let j = i + 1
            while (j < sql.length) {
                if (escapes && sql[j] === "\\") {
                    j += 2
                    continue
                }
                if (sql[j] === "'") {
                    if (sql[j + 1] === "'") {
                        j += 2
                        continue
                    }
                    break
                }
                j++
            }
            copy(i, Math.min(j + 1, sql.length))
            sawTokenSinceEnd = true
            i = j + 1
            continue
        }

        if (c === '"') {
            let j = i + 1
            while (j < sql.length) {
                if (sql[j] === '"') {
                    if (sql[j + 1] === '"') {
                        j += 2
                        continue
                    }
                    break
                }
                j++
            }
            copy(i, Math.min(j + 1, sql.length))
            sawTokenSinceEnd = true
            i = j + 1
            continue
        }

        if (c === "$" && !IDENT_CHAR.test(sql[i - 1] ?? "")) {
            const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i, i + 64))
            if (tag) {
                const delim = tag[0]
                const bodyStart = i + delim.length
                const close = sql.indexOf(delim, bodyStart)
                const bodyEnd = close === -1 ? sql.length : close
                copy(i, bodyStart)
                blank(bodyStart, bodyEnd)
                if (close !== -1) copy(close, close + delim.length)
                sawTokenSinceEnd = true
                i = close === -1 ? sql.length : close + delim.length
                continue
            }
        }

        if (c === ";") {
            clean[i] = " "
            flush(i)
            i++
            continue
        }

        clean[i] = c
        if (!/\s/.test(c)) sawTokenSinceEnd = true
        i++
    }
    flush(sql.length)
    return out
}

/* Identifiers ------------------------------------------------------------ */

export const IDENT = String.raw`(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)`
export const QNAME = String.raw`${IDENT}(?:\s*\.\s*${IDENT})?`

export interface QualifiedName {
    schema: string
    name: string
}

function unquote(part: string): string {
    const p = part.trim()
    if (p.startsWith('"')) return p.slice(1, -1).replace(/""/g, '"')
    return p.toLowerCase()
}

/** Parse `schema.name`, `"Schema"."Name"` or `name` (which lives in public). */
export function parseQName(raw: string, defaultSchema = "public"): QualifiedName {
    const parts: string[] = []
    let current = ""
    let quoted = false
    for (const ch of raw.trim()) {
        if (ch === '"') quoted = !quoted
        if (ch === "." && !quoted) {
            parts.push(current)
            current = ""
        } else current += ch
    }
    parts.push(current)
    if (parts.length >= 2) return { schema: unquote(parts[0]), name: unquote(parts[1]) }
    return { schema: defaultSchema, name: unquote(parts[0]) }
}

export function keyOf(q: QualifiedName): string {
    return `${q.schema}.${q.name}`
}

/** Every qualified name in a comma-separated list, skipping any `(signature)`. */
export function parseNameList(raw: string): QualifiedName[] {
    const names: QualifiedName[] = []
    const re = new RegExp(String.raw`(${QNAME})\s*(?:\([^)]*\))?\s*(?:,|$)`, "gy")
    const text = raw.trim()
    let m: RegExpExecArray | null
    while ((m = re.exec(text)) !== null) {
        names.push(parseQName(m[1]))
        while (text[re.lastIndex] === " ") re.lastIndex++
        if (re.lastIndex >= text.length) break
    }
    return names
}

export function parseRoles(raw: string): string[] {
    return raw
        .split(",")
        .map(r => r.trim().replace(/^"|"$/g, "").toLowerCase())
        .filter(Boolean)
}

/**
 * Return the text inside the parenthesis group that opens at or after
 * `from`, honouring nesting and quotes. Null if there is no group.
 */
export function parenGroup(text: string, from: number): string | null {
    const open = text.indexOf("(", from)
    if (open === -1) return null
    let depth = 0
    let quote: string | null = null
    for (let i = open; i < text.length; i++) {
        const ch = text[i]
        if (quote) {
            if (ch === quote) quote = null
            continue
        }
        if (ch === "'" || ch === '"') quote = ch
        else if (ch === "(") depth++
        else if (ch === ")") {
            depth--
            if (depth === 0) return text.slice(open + 1, i)
        }
    }
    return null
}
