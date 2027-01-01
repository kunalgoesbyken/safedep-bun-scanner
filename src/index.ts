import { query, type Verdict } from "./api";
import { isPublicNpm } from "./registry";

const CONCURRENCY = 32;

type Checked = { pkg: Bun.Security.Package; verdict: Verdict };

async function checkAll(packages: Bun.Security.Package[]): Promise<Checked[]> {
  const queue = packages.values();
  const checked: Checked[] = [];
  let answered = false;
  let unreachable: Verdict | undefined;
  const worker = async () => {
    for (const pkg of queue) {
      const verdict = unreachable ?? (await query(pkg));
      checked.push({ pkg, verdict });
      if (verdict.kind !== "failed") answered = true;
      else if (!answered) unreachable = verdict;
    }
  };
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  return checked;
}

function toAdvisory({ pkg, verdict }: Checked, paranoid: boolean): Bun.Security.Advisory[] {
  if (verdict.kind !== "malicious" && verdict.kind !== "suspicious") return [];
  const label = verdict.kind === "malicious" ? "Malware" : "Suspicious, not confirmed";
  return [
    {
      level: verdict.kind === "malicious" || paranoid ? "fatal" : "warn",
      package: pkg.name,
      url: verdict.url,
      description: `${label}: ${pkg.name}@${pkg.version}. ${verdict.summary}`,
    },
  ];
}

function report(checked: Checked[], skipped: number, paranoid: boolean): void {
  const count = (kind: Verdict["kind"]) => checked.filter(({ verdict }) => verdict.kind === kind).length;
  const unknown = count("unknown");
  const failed = count("failed");
  const parts = [`${checked.length - unknown - failed} checked`];
  if (unknown) parts.push(`${unknown} not analysed by SafeDep yet`);
  if (skipped) parts.push(`${skipped} not from the npm registry`);
  if (failed) parts.push(`${failed} could not be checked`);
  console.error(`safedep: ${parts.join(", ")}`);

  const failure = checked.find(({ verdict }) => verdict.kind === "failed");
  if (failure?.verdict.kind !== "failed") return;
  const { pkg, verdict } = failure;
  const message = `SafeDep gave no answer for ${failed} package(s), first ${pkg.name}@${pkg.version}: ${verdict.reason}`;
  if (paranoid) throw new Error(message);
  console.error(`safedep: ${message}. Installing anyway, set SAFEDEP_PARANOID=1 to block.`);
}

export const scanner: Bun.Security.Scanner = {
  version: "1",
  async scan({ packages }) {
    const paranoid = process.env.SAFEDEP_PARANOID === "1";
    const published = packages.filter(isPublicNpm);
    const checked = await checkAll(published);
    const advisories = checked.flatMap((entry) => toAdvisory(entry, paranoid));
    if (advisories.some(({ level }) => level === "fatal")) return advisories;
    report(checked, packages.length - published.length, paranoid);
    return advisories;
  },
};
