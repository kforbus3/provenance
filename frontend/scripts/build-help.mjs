// Build the in-app help bundle from the curated docs/ Markdown.
//
// Reads the allow-listed docs, splits each into searchable sections (by heading),
// rewrites inter-doc `./x.md#a` links to in-app `/help/x#a` routes, and emits a
// typed module the frontend imports. Runs automatically before `dev` and `build`
// (see package.json). The generated file is git-ignored — docs/ is the single
// source of truth.

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const docsDir = resolve(here, "../../docs");
const outFile = resolve(here, "../src/help/help-content.ts");

// Curated, user-facing set (excludes developer/DB-internals/emergency runbooks).
const DOCS = [
  { file: "installation.md", title: "Installation", category: "Getting started", order: 1 },
  { file: "user-guide.md", title: "User Guide", category: "Getting started", order: 2 },
  { file: "admin-guide.md", title: "Administration", category: "Administration", order: 3 },
  { file: "operations.md", title: "Operations", category: "Administration", order: 4 },
  { file: "host-enrollment-guide.md", title: "Host Enrollment", category: "Administration", order: 5 },
  { file: "certificate-lifecycle.md", title: "Certificate Lifecycle", category: "Administration", order: 6 },
  { file: "imaging.md", title: "Imaging & A/B Updates", category: "Imaging & updates", order: 6.5 },
  { file: "containers.md", title: "Containers", category: "Imaging & updates", order: 6.6 },
  { file: "access-policies.md", title: "Access Policies (ABAC)", category: "Administration", order: 7 },
  { file: "database-broker.md", title: "Database Access", category: "Brokered access", order: 8 },
  { file: "kubernetes.md", title: "Kubernetes Access", category: "Brokered access", order: 9 },
  { file: "external-secrets.md", title: "External Secrets Manager", category: "Security", order: 9.5 },
  { file: "kms.md", title: "Encryption at Rest (KMS)", category: "Security", order: 10 },
  { file: "detections.md", title: "Detections", category: "Security", order: 10.5 },
  { file: "behavior-analytics.md", title: "Behavior Analytics (UEBA)", category: "Security", order: 11 },
  { file: "federation.md", title: "Multi-Site Federation", category: "Administration", order: 11.5 },
  { file: "api.md", title: "API Reference", category: "Reference", order: 12 },
  { file: "itsm.md", title: "ITSM (ServiceNow / Jira)", category: "Administration", order: 12.5 },
  { file: "automation.md", title: "Automation (SDK & CLI)", category: "Reference", order: 13 },
  { file: "security-guide.md", title: "Security", category: "Reference", order: 14 },
  { file: "deployment.md", title: "Deployment", category: "Reference", order: 15 },
  { file: "internet-exposure.md", title: "Internet Exposure", category: "Reference", order: 16 },
  { file: "high-availability.md", title: "High Availability", category: "Reference", order: 16.5 },
  { file: "CHANGELOG.md", title: "Changelog", category: "Reference", order: 17 },
];

// Must match the frontend heading-id function (src/help/HelpPage renderer) exactly,
// so search/TOC anchors line up with rendered heading ids.
function slugify(s) {
  return s
    .toLowerCase()
    .replace(/`/g, "")
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-");
}

// Rewrite inter-doc links so they navigate within the in-app help.
function rewriteLinks(md, knownSlugs) {
  return md.replace(/\]\(\.\/([a-zA-Z0-9._-]+)\.md(#[^)]+)?\)/g, (m, name, hash) => {
    if (!knownSlugs.has(name)) return m; // link to a doc not in the help set: leave as-is
    return `](/help/${name}${hash || ""})`;
  });
}

function sections(md) {
  const out = [];
  let cur = null;
  for (const line of md.split("\n")) {
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      if (cur) out.push(cur);
      const heading = h[2].replace(/[#*`]/g, "").trim();
      cur = { heading, level: h[1].length, anchor: slugify(heading), text: "" };
    } else if (cur) {
      cur.text += line + " ";
    }
  }
  if (cur) out.push(cur);
  return out.map((s) => ({ ...s, text: s.text.replace(/\s+/g, " ").trim().slice(0, 2000) }));
}

const knownSlugs = new Set(DOCS.map((d) => d.file.replace(/\.md$/, "")));
const docs = DOCS.map((d) => {
  const slug = d.file.replace(/\.md$/, "");
  let md;
  try {
    md = readFileSync(resolve(docsDir, d.file), "utf8");
  } catch {
    console.warn(`build-help: skipping missing ${d.file}`);
    return null;
  }
  md = rewriteLinks(md, knownSlugs);
  return { slug, title: d.title, category: d.category, order: d.order, markdown: md, sections: sections(md) };
}).filter(Boolean);

// Fail the build rather than silently ship an empty help bundle. An empty bundle
// (e.g. docs/ not present in the build context) would white-screen the Help page.
if (docs.length === 0) {
  console.error(`build-help: found no docs under ${docsDir} — refusing to emit an empty help bundle. ` +
    `Ensure docs/ is present in the build context (the frontend image builds from the repo root).`);
  process.exit(1);
}

const banner = "// AUTO-GENERATED by scripts/build-help.mjs — do not edit. Edit docs/ instead.\n";
const types = `export interface HelpSection { heading: string; level: number; anchor: string; text: string; }
export interface HelpDoc { slug: string; title: string; category: string; order: number; markdown: string; sections: HelpSection[]; }
`;
const body = `export const helpDocs: HelpDoc[] = ${JSON.stringify(docs, null, 2)};\n`;

mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, banner + types + "\n" + body);
console.log(`build-help: wrote ${docs.length} docs, ${docs.reduce((n, d) => n + d.sections.length, 0)} sections -> src/help/help-content.ts`);
