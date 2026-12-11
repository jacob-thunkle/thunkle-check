# Supabase RLS and Key Check

A free checker for the Supabase mistakes I find most often when I audit apps built with Lovable, Bolt, Cursor and similar tools: tables without Row Level Security, policies that let anyone in, and secret keys written into code.

It reads your migration files and your code. It runs entirely on your machine, makes no network calls and collects nothing.

It comes in two forms with the same checks:

- **Editor extension** for VS Code, Cursor and Windsurf. Findings show up as you edit, in the Problems panel.
- **Command line**: `thunkle-check ./your-project`, for a quick look or for CI.

## What it checks

| Severity | Rule | What it means |
|---|---|---|
| High | `rls-not-enabled` | A table in an exposed schema never has Row Level Security turned on. Anyone with your public anon key can read and change every row. |
| High | `rls-disabled` | A later migration turns RLS off and nothing turns it back on. |
| High | `rls-policy-always-true` | A policy for insert, update, delete or all uses `true`, so anyone (or any signed-in user) can change every row. |
| High | `rls-policy-user-metadata` | A policy trusts `user_metadata`, which users can edit themselves with `supabase.auth.updateUser()`. |
| High | `supabase-service-role`, `supabase-secret-key` | A `service_role` JWT or `sb_secret_` key is written into code, or sits in a browser-exposed variable such as `NEXT_PUBLIC_` or `VITE_`. |
| High | `stripe-secret-key`, `openai-key`, `anthropic-key` and others | Other secret keys written into code. |
| Medium | `rls-policy-always-true` | A select policy uses `true`, so every row is readable. Fine for genuinely public data, a leak otherwise. |
| Medium | `security-definer-search-path` | A security definer function has no fixed `search_path`. |
| Medium | `view-bypasses-rls` | A view in an exposed schema is not `security_invoker`, so it reads rows the tables' policies would hide. |
| Medium | `materialized-view-exposed` | A materialized view the API can read. Materialized views have no RLS. |
| Low | `security-definer-callable` | A security definer function the API can call. RLS doesn't protect it, so it has to check its caller itself. |

Keys that are public by design are left alone: the Supabase anon and publishable keys, Stripe publishable keys and Firebase browser keys. A checker that flags those gets ignored, along with its real findings.

## How it reads your project

- It replays `supabase/migrations/*.sql` in file-name order, the way the Supabase CLI applies them, and reports on the final state. A table created in one migration and given RLS in a later one is fine. Declarative schema files in `supabase/schemas/` are read too.
- If the project has no migrations folder, it reads every `.sql` file it finds. Test SQL (`tests/`, `*.test.sql`) is skipped.
- `public` is the only exposed schema by default. If you exposed others under API settings in Supabase, add them with the `thunkleCheck.exposedSchemas` setting or `--schema`.
- `.env` files only count when a secret is under a prefix your framework sends to the browser. A server-side `SUPABASE_SERVICE_ROLE_KEY` in `.env` is where that key belongs.

## What it can't see

These are static checks. They read files, not your live database.

- Policies made in the Supabase dashboard aren't in your migrations. Run `supabase db pull` first so your migrations match what is live.
- It can't tell whether a policy that looks right actually is. `auth.uid() = user_id` on the wrong column, a join that leaks another tenant's rows, or an edge function that skips its own check all pass. Finding those means signing in as two different users and trying to reach each other's data.

A clean result means none of these mistakes is in your files. It doesn't mean the app is secure.

## Silencing a finding

Put a comment on the line, or the line above:

```sql
-- thunkle-check-ignore rls-policy-always-true: countries is a public lookup table
create policy "read countries" on public.countries for select using (true);
```

```ts
// thunkle-check-ignore supabase-service-role
```

With no rule id, the comment silences every rule on that statement or line. In the editor, the light bulb on a finding offers to add the comment for you.

## Command line

Run it without installing anything (needs Node 18 or newer):

```bash
npx thunkle-check ./your-project
```

Or install it with Homebrew:

```bash
brew install jacob-thunkle/tap/thunkle-check
```

Or with Docker, mounting your project at `/src`:

```bash
docker run --rm --network none -v "$PWD":/src ghcr.io/jacob-thunkle/thunkle-check
```

The image runs as a non-root user and needs no network access, for linux/amd64 and linux/arm64.

Usage:

```
thunkle-check [path] [--json] [--fail-on high|medium|low|never] [--schema name]
```

It exits with 1 when there are findings at the `--fail-on` level (high by default), so it can block a merge in CI. `--json` prints the findings for other tools.

On GitHub, the [Supabase RLS and Key Check action](https://github.com/jacob-thunkle/supabase-rls-check-action) runs it for you and puts each finding on the line that caused it:

```yaml
- uses: actions/checkout@v5
- uses: jacob-thunkle/supabase-rls-check-action@v1
```

## Editor settings

| Setting | Default | |
|---|---|---|
| `thunkleCheck.exposedSchemas` | `["public"]` | Schemas your Data API exposes |
| `thunkleCheck.minimumSeverity` | `low` | Hide findings below this level |
| `thunkleCheck.checkKeys` | `true` | Check open files for secret keys |

Run **Thunkle: Check Supabase RLS and keys** from the command palette to check every file in the workspace, not just open ones.

## About

I'm Jacob Perks. I run Thunkle, a one-person practice doing manual security audits and penetration tests of apps built with AI tools. This checker is free and MIT licensed. If you want someone to test the parts no static check can reach, that's what I do: https://thunkle.ai
