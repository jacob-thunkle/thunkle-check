import { ignoredRules, isIgnored } from "./ignore.ts"
import { isPublicByDesign, jwtRole } from "./publicKeys.ts"
import { lineColAt, lineStarts } from "./sql.ts"
import type { Finding, SourceFile } from "./types.ts"

/**
 * Secret keys written into code. Patterns ported from the Thunkle Security
 * Scanner for Framer, plus Supabase's newer sb_secret_ keys.
 */

interface SecretPattern {
    id: string
    pattern: RegExp
    name: string
    /** What someone holding the key can do. */
    power: string
    fix: string
    /** Only report where this context appears; the shape alone is too common. */
    requiresContext?: RegExp
    /** Require mixed character classes, to skip kebab-case look-alikes. */
    requiresEntropy?: boolean
}

const PATTERNS: SecretPattern[] = [
    {
        id: "supabase-secret-key",
        pattern: /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
        name: "Supabase secret key",
        requiresEntropy: true,
        power: "It bypasses Row Level Security, so whoever holds it can read, change or delete every row in your database.",
        fix: "Delete this key in the Supabase dashboard under Project Settings, API Keys, and create a new one. Keep secret keys on a server; the browser only ever gets the publishable key.",
    },
    {
        id: "stripe-secret-key",
        pattern: /\b(sk|rk)_(live|test)_[A-Za-z0-9]{20,}/g,
        name: "Stripe secret key",
        power: "It can charge cards, issue refunds and read your customer list.",
        fix: "Roll the key in the Stripe dashboard and treat the old one as compromised. Secret keys belong on a server; the browser uses the publishable key (pk_live_...).",
    },
    {
        id: "aws-access-key",
        pattern: /\bAKIA[0-9A-Z]{16}\b/g,
        name: "AWS access key",
        power: "Paired with its secret, it can act on your AWS account.",
        fix: "Deactivate and delete the key in AWS IAM. Use a role, a signed URL or a small server endpoint instead.",
    },
    {
        id: "openai-key",
        pattern: /\bsk-(proj-)?[A-Za-z0-9_]{32,}\b/g,
        name: "OpenAI API key",
        power: "Anyone who copies it can spend against your OpenAI account.",
        fix: "Revoke the key at platform.openai.com and call OpenAI only from a server you control.",
        requiresEntropy: true,
    },
    {
        id: "anthropic-key",
        pattern: /\bsk-ant-[a-zA-Z0-9-]{95,}/g,
        name: "Anthropic API key",
        power: "Anyone who copies it can spend against your Anthropic account.",
        fix: "Revoke the key in the Anthropic console and call Claude only from a server you control.",
    },
    {
        id: "github-token",
        pattern: /\b(ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}/g,
        name: "GitHub token",
        power: "Depending on its scopes, it can read or write your repositories.",
        fix: "Revoke the token in GitHub Developer settings.",
    },
    {
        id: "slack-token",
        pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
        name: "Slack token",
        power: "It can read or post in your Slack workspace.",
        fix: "Revoke the token in your Slack app settings and make Slack calls from a server.",
    },
    {
        id: "sendgrid-key",
        pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,
        name: "SendGrid API key",
        power: "It can send email as your domain, which puts your sending reputation at risk.",
        fix: "Delete the key in SendGrid and issue a new one. Send email from a server.",
    },
    {
        id: "resend-key",
        pattern: /\bre_[0-9A-Za-z_]{20,}\b/g,
        name: "Resend API key",
        power: "It can send email as your domain, which puts your sending reputation at risk.",
        fix: "Revoke the key in the Resend dashboard and issue a new one. Send email from a server.",
        requiresContext: /resend/i,
    },
    {
        id: "twilio-key",
        pattern: /\bSK[0-9a-fA-F]{32}\b/g,
        name: "Twilio API key",
        power: "With its secret, it can send messages and make calls at your expense.",
        fix: "Revoke the key in the Twilio console and move the integration to a server.",
        requiresContext: /twilio/i,
    },
    {
        id: "replicate-token",
        pattern: /\br8_[a-zA-Z0-9]{40}\b/g,
        name: "Replicate API token",
        power: "It can run models at your expense.",
        fix: "Revoke it in your Replicate account settings and call Replicate from a server.",
    },
    {
        id: "huggingface-token",
        pattern: /\bhf_[a-zA-Z0-9]{34}\b/g,
        name: "Hugging Face token",
        power: "It may give access to your private models and datasets.",
        fix: "Revoke the token in Hugging Face settings.",
    },
    {
        id: "groq-key",
        pattern: /\bgsk_[a-zA-Z0-9]{52}\b/g,
        name: "Groq API key",
        power: "It can run inference at your expense.",
        fix: "Revoke the key in the Groq console and call Groq from a server.",
    },
    {
        id: "private-key-block",
        // Needs key material after the header: code that strips the header
        // from a PEM string (.replace("-----BEGIN PRIVATE KEY-----", "")) is not a key.
        pattern: /-----BEGIN (RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:\\[rn]|\s)*[A-Za-z0-9+/]{40,}/g,
        name: "Private key",
        power: "Whatever this key signs or decrypts can be impersonated or read.",
        fix: "Treat the key as compromised, rotate whatever it protects, and load keys from a secret store instead of a file in the repository.",
    },
]

/** Documentation and fixture values, not live keys. */
const PLACEHOLDER = /(example|placeholder|your_?key|xxxxxx|dummy|fake|redacted|changeme|not_?a_?real)/i

const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g

/** Environment variable prefixes that frameworks bundle into browser code. */
const BROWSER_ENV_PREFIX = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)/

export function isEnvFile(path: string): boolean {
    const base = path.split(/[\\/]/).pop() ?? path
    return /^\.env(\..+)?$/.test(base) && !/\.(example|sample|template)$/i.test(base)
}

function looksHighEntropy(value: string): boolean {
    return [/[A-Z]/, /[a-z]/, /[0-9]/].filter(re => re.test(value)).length >= 2
}

/** Enough to recognise the key, not enough to reuse it. */
export function mask(value: string): string {
    if (value.length <= 12) return value.slice(0, 4) + "…"
    return value.slice(0, 10) + "…" + value.slice(-2)
}

interface RawMatch {
    ruleId: string
    name: string
    power: string
    fix: string
    index: number
    value: string
}

function findSecrets(content: string): RawMatch[] {
    const found: RawMatch[] = []
    for (const p of PATTERNS) {
        if (p.requiresContext && !p.requiresContext.test(content)) continue
        const re = new RegExp(p.pattern.source, p.pattern.flags)
        let m: RegExpExecArray | null
        while ((m = re.exec(content)) !== null) {
            if (isPublicByDesign(m[0]) || PLACEHOLDER.test(m[0])) continue
            if (p.requiresEntropy && !looksHighEntropy(m[0])) continue
            found.push({ ruleId: p.id, name: p.name, power: p.power, fix: p.fix, index: m.index, value: m[0] })
        }
    }
    const re = new RegExp(JWT.source, JWT.flags)
    let m: RegExpExecArray | null
    while ((m = re.exec(content)) !== null) {
        // The anon key has the same shape and is meant for the browser. Only the payload tells them apart.
        if (jwtRole(m[0]) !== "service_role") continue
        found.push({
            ruleId: "supabase-service-role",
            name: "Supabase service_role key",
            power: "It bypasses Row Level Security completely, so whoever holds it can read, change or delete every row in your database.",
            fix: "Rotate the JWT secret or service_role key in the Supabase dashboard (Project Settings, API). The browser only ever gets the anon or publishable key, with RLS policies enforcing access.",
            index: m.index,
            value: m[0],
        })
    }
    return found
}

/**
 * Report secret keys in one file.
 *
 * Source files: any secret key written into code is reported. Even on a
 * server it sits in the repository history, and many AI-built apps ship the
 * same files to the browser.
 *
 * .env files: only keys under a browser-exposed prefix (NEXT_PUBLIC_, VITE_
 * and so on). A server-side SUPABASE_SERVICE_ROLE_KEY in .env is where it
 * belongs, so it is not a finding.
 */
export function checkSecrets(file: SourceFile): Finding[] {
    const { content, path } = file
    const starts = lineStarts(content)
    const lines = content.split("\n")
    const env = isEnvFile(path)
    const findings: Finding[] = []
    const seen = new Set<string>()

    for (const hit of findSecrets(content)) {
        const { line, column } = lineColAt(starts, hit.index)
        const text = lines[line - 1] ?? ""
        let variable: string | null = null
        if (env) {
            variable = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(text)?.[1] ?? null
            if (!variable || !BROWSER_ENV_PREFIX.test(variable)) continue
        }
        const ignore = ignoredRules(text + "\n" + (lines[line - 2] ?? ""))
        if (isIgnored(ignore, hit.ruleId)) continue
        const key = `${hit.ruleId}:${line}:${hit.value}`
        if (seen.has(key)) continue
        seen.add(key)

        findings.push({
            ruleId: hit.ruleId,
            category: "secret",
            severity: "high",
            title: env ? `${hit.name} in browser variable ${variable}` : `${hit.name} in code`,
            detail: env
                ? `${variable} starts with a prefix your framework bundles into the browser, so every visitor can read this key. ${hit.power}`
                : `This key is written into the file, so it is in your repository history and, if the file runs in the browser, readable by every visitor. ${hit.power}`,
            fix: env
                ? `${hit.fix} Rename the variable without the public prefix and read it only in server code.`
                : `${hit.fix} Then read it from a server-side environment variable instead of the file.`,
            file: path,
            line,
            column,
            evidence: mask(hit.value),
        })
    }
    return findings
}
