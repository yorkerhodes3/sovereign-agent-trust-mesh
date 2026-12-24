---
name: portfolio-record
description: Writes and maintains this project's portfolio.json and .portfolio/ pictures for Yorke E. Rhodes III's portfolio (https://yorkerhodes3.github.io/portfolio/) and checks them with portfolio-kit. Use when a project plan is approved, at each milestone or release, when a demo goes live, when the title, repository, contributors, evidence or pictures change, when asked to make a project "portfolio-ready" or add it to the portfolio, or when a portfolio check fails.
license: Apache-2.0
compatibility: For GitHub Copilot, Claude Code and OpenAI Codex. The check needs Node.js 20 or later and network access to yorkerhodes3.github.io.
metadata:
  kit-version: "0.4.0"
  source: "https://yorkerhodes3.github.io/portfolio/kit/portfolio-record-skill.md"
  portfolio: "https://yorkerhodes3.github.io/portfolio/"
---

# Portfolio record

This project describes itself to the portfolio in `portfolio.json` at the repository root, with three pictures in `.portfolio/`. The portfolio reads the file on its next refresh, and the owner, Yorke E. Rhodes III, approves what is published. Your job: write only what the repository can support, run the check until it passes, and open a pull request. You never publish anything.

## Who decides what

- **This project decides** everything in `portfolio.json` and `.portfolio/`.
- **The portfolio owner decides**, outside this repository: the order of projects (curated placements), featured projects, films, publication and withdrawal, and the vocabulary (tags, kinds, roles, evidence levels, accepted acronyms). To ask for one of these, open an issue or pull request in `yorkerhodes3/portfolio`; do not work around it in the record.
- **Private repositories are not supported.** If this repository is private, stop and ask the owner: private-source projects are curated by hand as case studies.

## When to act

| Moment | What to do |
| --- | --- |
| The owner asks to add the project, or its plan is approved | Run `init`. If it says the project is already in the portfolio, stop: ask the owner for its adoption pull request, which brings the published record, pictures and these skill copies. Otherwise replace every `TODO` using the README, the startup documents (`CONCEPT-IDEA.md`, `SPECIFICATION.md`, `PLAN.md`, `BACKLOG.md`, in any letter case) and any study or report files. `init` starts `evidence.level` at `design`; raise it if the project already works. |
| A milestone ships something demonstrable | Update `contribution.date`, refresh the pictures, raise `evidence.level` only if the evidence now supports it. |
| A demo goes live or moves | Set or fix `links.demo` (only a URL the README gives; the portfolio adds the GitHub Pages URL itself), and add a `narrative.caveat` if a visitor must know something first. |
| The project is renamed or moved | Update `title` (it must still fit one card line) and `repo`, list the old `owner/name` in `aliases`. **Never change `id`.** |
| Contributors change | Update `contribution.credits`. |
| Before a release, or when a portfolio check fails | Run `check`, fix what it reports, then open a pull request. |

## Commands

Download the kit each time rather than committing it (it has no dependencies):

```powershell
Invoke-WebRequest https://yorkerhodes3.github.io/portfolio/kit/v0/portfolio-kit.mjs -OutFile "$env:TEMP\portfolio-kit.mjs"
node "$env:TEMP\portfolio-kit.mjs" check
```

```bash
curl -fsSLo /tmp/portfolio-kit.mjs https://yorkerhodes3.github.io/portfolio/kit/v0/portfolio-kit.mjs
node /tmp/portfolio-kit.mjs check
```

| Command | Does |
| --- | --- |
| `init` | Drafts `portfolio.json` from the repository: id, title, repository, dates, contributors, links. Everything it cannot know is a `TODO` that `check` reports. Never overwrites a record, and refuses for a project the portfolio already shows. |
| `check [--json]` | Validates the record and pictures exactly as the portfolio will. Exit `0` pass (warnings allowed), `1` errors to fix, `2` could not check (never treat as a pass). |
| `skill` | Installs or updates this skill in `.github/skills/`, `.claude/skills/` and `.agents/skills/`. `check` warns when a copy is out of date. |

If the repository has `.github/workflows/portfolio.yml`, the same check runs on every pull request that touches the record, its pictures or the skill, and its result appears on the pull request. Do not edit or disable that workflow to get a pass.

Without the portfolio site, `check` uses a contract downloaded in the last 7 days, otherwise exits `2`; `--contract <url|path>` or `PORTFOLIO_KIT_CONTRACT` points it at another copy. Each error comes with a suggested fix. When the record is valid, the **In the portfolio** section shows the card title's width, the filters, the project's place in the default order and whether a published film is affected.

## Fields

Use the published vocabulary at https://yorkerhodes3.github.io/portfolio/kit/tags.json; the lists below are a convenience and may lag behind it.

| Field | Rule |
| --- | --- |
| `schemaVersion` | `1`. Optionally `"$schema": "https://yorkerhodes3.github.io/portfolio/schema/portfolio.schema.json"`. |
| `id` | Lowercase kebab-case, at most 60 characters, unique in the portfolio. Stable forever, even after a rename. |
| `title` | The product's name as the README presents it, not the repository slug. At most 80 characters **and one card line**: 334 px in the card font (Bebas Neue, uppercase), roughly 26 to 30 characters. Put subtitles, taglines and spelled-out acronyms in the summary. An all-capital word (such as `EII`) must also appear in the summary, unless the owner accepts it (currently AI, OS, GBV, VANGO). |
| `repo`, `aliases` | Canonical `owner/name`; `aliases` only for a former name or location. |
| `summary` | One plain sentence, 20 to 220 characters: what it is and for whom. Define title acronyms here. No hype words: revolutionary, cutting-edge, powerful, seamless. |
| `kind` | One primary kind: `research` (papers, reports, knowledge bases), `decision-model` (simulations, risk or scoring models, decision support), `tool` (libraries, utilities, developer tools), `infrastructure` (platforms, self-hosting, proxies, hardware), `application` (end-user apps and interactive experiences). Choose by what a visitor mainly gets: `tool` if others reuse or embed it, `application` if people use it as it is, `decision-model` only if it models outcomes to inform a decision. |
| `methodTags` | 1 to 4, each supported by the README: `applied-ai`, `agentic-workloads` (agents plan, act, use tools or negotiate), `frontier-models` (explicitly uses or evaluates models such as Claude, GPT or Gemini), `blockchain`, `ethereum` (only if Ethereum, an EVM chain, an ERC or EIP is explicit), `decision-models` (simulation, Monte Carlo, scoring), `edge-hardware` (self-hosting, bare metal, local GPUs, devices), `open-source` (an OSI license or the README says so), `digital-twins` (3D twins, simulated environments), `provenance` (attestation, verifiable credentials, signatures), `data-visualization` (maps, dashboards or graphs are central), `collaboration-tools`. Tag what the project does or uses, not the tools that wrote it (an AI coding assistant does not make it `applied-ai`). One tag is fine; if none fits, use the closest and ask the owner in the pull request. |
| `domainTags` | 1 to 3, with the label visitors see: `commerce` (Commerce & payments), `global-affairs` (Global affairs & diplomacy), `supply-chain-resilience` (Supply chain resilience), `humanitarian-response` (Humanitarian response & evacuation), `human-rights` (Human rights & forced labor), `cultural-heritage` (Cultural heritage), `cybersecurity` (Cybersecurity), `ai-governance` (AI ethics & governance), `education` (Education & research methods), `civic-infrastructure` (Cities & infrastructure), `climate-energy` (Climate & energy), `creative-media` (Creative media & games), `collaboration` (Teams & collaboration). |
| `contribution.date` | The date of the latest commit by a person (not a bot or AI agent) that changes the project itself, in its author's time zone, as `YYYY-MM-DD`. Merges, commits that only change the record, its pictures, the skill or the check workflow, and commits with a `Portfolio-Kit: metadata` trailer do not count. `init` sets it. It sets the project's place in the newest-first order; `check` warns when it is older than that commit. |
| `contribution.role` | Yorke's role: `built` (at least 80% of human commits are his; in his own repositories, AI-agent commits count as his), `co-built`, `advisor-prof` (he has no commits, for example student work he advised), `directed`. Never upgrade it; the portfolio recomputes it from commit history and flags disagreements. |
| `contribution.roleNote` | Optional, at most 200 characters, factual, from evidence. Example: "Fall 2025 cohort project; Yorke advised." AI agents need no note. |
| `contribution.credits` | Everyone except Yorke who made the work: real name when known, `github` login, and `role` (`Student researcher`, `Original author` for an upstream author, otherwise `Contributor`). No bots, tools or AI agents. An `advisor-prof` record needs at least one credit. |
| `narrative.problem` | The problem as it exists, without the solution (30 to 600 characters). |
| `narrative.decision` | One consequential design choice the repository evidences (20 to 400). |
| `narrative.tradeoff` | What that choice costs or rules out (20 to 400). Reason from evidence. |
| `narrative.limitation` | An honest current limit: prototype stage, synthetic or notional data, missing evaluation, scope gaps (20 to 400). |
| `narrative.caveat` | Only if a visitor trying the demo must know something first: synthetic data, not legal advice, AI-generated content (at most 300). |
| `evidence.level` | The highest the evidence supports: `design` (concept, specification, plan), `working-demo` (runnable code or a working site), `evaluated-result` (the README reports an evaluation of the project's claims with outcomes: tests, benchmarks, Monte Carlo results; passing unit tests or CI alone are `working-demo`), `field-use` (documented use with real people or an organization). |
| `evidence.links` | At least the README (`https://github.com/<repo>#readme`) and the latest commit (`https://github.com/<repo>/commit/<full sha>`), each with a `date` (when the linked item last changed, or when a result was produced). Add reports, papers or results in the repository as `https://github.com/<repo>/blob/<branch>/<path>`. |
| `links` | `source` is `https://github.com/<repo>`. `demo` only if the README gives one that is not the GitHub Pages site. Never invent one. |
| `images`, `defaultImageId` | Exactly three pictures, described below; the default is the one printed in the portfolio PDF and shown on cards. |
| `brand`, `icons` | Optional. `brand`: `bg`, `fg` and `accent` colors as `#rrggbb`. `icons`: `favicon` and `shareImage` paths or URLs. |

## Pictures

- **Three distinct views** of the real project: an overview, an action or interaction, and a result or limitation. Look at each picture before choosing it; skip blank, broken, loading or near-duplicate views.
- **Capture the running project** with an available browser tool, for example a 1600×1000 screenshot of the demo. The gallery shows 16:10 whole; cards show the default picture's top at 16:9, so keep its subject clear of the bottom edge. Do not capture third-party content, such as embedded videos, unless its license allows it. Use public sample data only: no sign-ins, personal data, private messages or live writes. Never draw or generate a fake interface. If good views do not exist yet, ask the owner rather than inventing them.
- **Files:** commit them under `.portfolio/` with lowercase names, WebP preferred (PNG and JPEG also work), the long side at most 1,600 px and normally under 250 KB. Paths are case-sensitive and must not go through a symlink. A lowercase `https` URL also works.
- **Motion:** an animated WebP or GIF can be any of the three. Its first frame must be informative, because it is the still used for print and cards.
- **Text:** `id` short and descriptive (`overview`, `map`, `report-cover`). `alt` says what is visible (10 to 300 characters). `caption` says what it shows and why it matters (5 to 300). `credit`, for example "Screenshot of the Example site". Optionally `source`, for example "screenshot of docs/index.html".

## Claims

- Never invent users, metrics, deployments, partners, awards, dates or quotes. Prefer the README's own wording for facts.
- Write in the neutral present tense about the project, not about Yorke.
- Keep each claim within what its evidence shows. A redeemed sample code shows that redemption works, not that a visitor attended. A simulation result is a modeled outcome, not a measured one.
- Credit students as authors and Yorke as advisor where that is what happened.

## Films

When `check` says the project has a published reel and epic, any change to the title, summary, narrative, contribution (including its date), evidence, repository, picture text, picture files or default picture withholds them until the owner re-renders them. Batch such changes, and name them in the pull request description so the owner can plan the re-render.

## Before the pull request

1. `check` exits `0`. Read every warning and fix what you can.
2. Every claim traces to the README, the code, the commit history or the cited files.
3. You looked at all three pictures.
4. The three skill copies are committed, and the project's own pull-request template and contributing rules are followed.
5. The pull request description summarizes what changed, pastes the check's result, notes any film change, and lists questions for the owner.

## Example

```json
{
  "schemaVersion": 1,
  "id": "example-field-notes",
  "title": "Example Field Notes",
  "repo": "yorkerhodes3/example-field-notes",
  "summary": "A small browser tool that records site observations for students learning field methods.",
  "kind": "tool",
  "methodTags": ["applied-ai", "open-source"],
  "domainTags": ["education"],
  "contribution": { "date": "2026-12-20", "role": "built", "credits": [{ "name": "Example Student", "github": "example-student", "role": "Student researcher" }] },
  "narrative": {
    "problem": "Field observations are often kept in scattered notebooks, so a class cannot compare them.",
    "decision": "Store every observation as a dated entry with its location, so entries can be compared on one map.",
    "tradeoff": "A shared structure makes comparison easy but leaves less room for free-form sketches.",
    "limitation": "The data in the screenshots is synthetic; the tool has not been used in a real course."
  },
  "evidence": { "level": "working-demo", "links": [{ "label": "README", "url": "https://github.com/yorkerhodes3/example-field-notes#readme", "date": "2026-12-20" }] },
  "links": { "source": "https://github.com/yorkerhodes3/example-field-notes" },
  "images": [
    { "id": "overview", "src": ".portfolio/overview.webp", "alt": "A map with six dated observation pins beside a list of entries.", "caption": "The overview places every observation on one map.", "credit": "Screenshot of the example tool" },
    { "id": "entry", "src": ".portfolio/entry.webp", "alt": "An entry form with fields for date, location and a short note.", "caption": "Adding an observation records its date and place.", "credit": "Screenshot of the example tool" },
    { "id": "compare", "src": ".portfolio/compare.webp", "alt": "Two observations of the same site shown side by side with their dates.", "caption": "Comparing two visits shows what changed and what was missed.", "credit": "Screenshot of the example tool" }
  ],
  "defaultImageId": "overview"
}
```

Good title and summary: "Evacuation Inform Index" with "The Evacuation Inform Index (EII) scores 104 crises…". Not: "Evacuation Inform Index (EII)" with a summary that never says EII, or "3D Agentic Evacuation Simulation", which is too wide for one card line.
