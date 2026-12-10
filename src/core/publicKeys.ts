/**
 * Keys that look like secrets but are public by design. Ported from the
 * Thunkle Security Scanner for Framer.
 *
 * Every naive scanner flags Firebase browser keys and Supabase anon keys,
 * cries wolf, and gets dismissed along with its real findings. Firebase web
 * API keys identify a project and authorise nothing; Firebase Security Rules
 * do the protecting. Supabase anon and publishable keys are the same, with
 * Row Level Security doing the protecting. The service_role and sb_secret_
 * keys are the dangerous ones, and those are flagged.
 */
export const PUBLIC_BY_DESIGN: { pattern: RegExp; what: string }[] = [
    { pattern: /\bAIzaSy[A-Za-z0-9_-]{33}\b/, what: "Firebase / Google browser API key" },
    { pattern: /\bpk_live_[A-Za-z0-9]{20,}/, what: "Stripe publishable key" },
    { pattern: /\bpk_test_[A-Za-z0-9]{20,}/, what: "Stripe publishable key (test)" },
    { pattern: /\bsb_publishable_[A-Za-z0-9_-]{20,}/, what: "Supabase publishable key" },
    { pattern: /\bG-[A-Z0-9]{8,12}\b/, what: "Google Analytics measurement ID" },
    { pattern: /\bGTM-[A-Z0-9]{6,9}\b/, what: "Google Tag Manager container ID" },
    { pattern: /\bphc_[A-Za-z0-9]{40,}/, what: "PostHog public project key" },
]

export function isPublicByDesign(match: string): boolean {
    return PUBLIC_BY_DESIGN.some(p => p.pattern.test(match))
}

function base64UrlDecode(part: string): string {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/")
    return atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4))
}

/**
 * A Supabase JWT is only a finding when its payload says service_role.
 * Returns the role claim if the string decodes as a JWT with one.
 */
export function jwtRole(token: string): string | null {
    const parts = token.split(".")
    if (parts.length !== 3) return null
    try {
        const payload = JSON.parse(base64UrlDecode(parts[1])) as { role?: unknown }
        return typeof payload.role === "string" ? payload.role : null
    } catch {
        return null
    }
}
