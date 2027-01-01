const DEFAULT_API = "https://community-api.safedep.io";
const METHOD = "/safedep.services.malysis.v1.MalwareAnalysisService/QueryPackageAnalysis";
const REPORT_PAGE = "https://app.safedep.io/community/malysis/";
const TIMEOUT_MS = 10_000;
const ATTEMPTS = 3;
const RETRY_BASE_MS = 300;

export type Verdict =
  | { kind: "clean" | "unknown" }
  | { kind: "malicious" | "suspicious"; url: string; summary: string }
  | { kind: "failed"; reason: string };

type Analysis = {
  analysisId: string;
  report: { inference?: { isMalware?: boolean; summary?: string } };
  verificationRecord?: { isMalware?: boolean; reason?: string };
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

const isAnalysis = (body: unknown): body is Analysis =>
  isObject(body) && typeof body.analysisId === "string" && isObject(body.report);

const isTemporary = (status: number) => status === 429 || status >= 500;

export async function query(pkg: Bun.Security.Package): Promise<Verdict> {
  let reason = "";
  for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    if (attempt > 0) await Bun.sleep(RETRY_BASE_MS * 3 ** (attempt - 1) * (0.5 + Math.random()));
    try {
      const response = await post(pkg);
      const body: unknown = await response.json().catch(() => undefined);
      if (response.ok) return toVerdict(body);
      if (isObject(body) && body.code === "not_found") return { kind: "unknown" };
      reason = `HTTP ${response.status}`;
      if (!isTemporary(response.status)) break;
    } catch (error) {
      reason = error instanceof Error ? error.message : String(error);
    }
  }
  return { kind: "failed", reason };
}

function post({ name, version }: Bun.Security.Package): Promise<Response> {
  const packageVersion = { package: { ecosystem: "ECOSYSTEM_NPM", name }, version };
  return fetch((process.env.SAFEDEP_API_URL || DEFAULT_API) + METHOD, {
    method: "POST",
    headers: { "content-type": "application/json", "connect-protocol-version": "1" },
    body: JSON.stringify({ target: { packageVersion } }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
}

function toVerdict(body: unknown): Verdict {
  if (!isAnalysis(body)) return { kind: "failed", reason: "unexpected response" };

  const url = REPORT_PAGE + body.analysisId;
  const { verificationRecord: record, report } = body;
  if (record?.isMalware) {
    return { kind: "malicious", url, summary: record.reason || "Confirmed malware" };
  }
  if (report.inference?.isMalware) {
    return { kind: "suspicious", url, summary: report.inference.summary || "Flagged by automated analysis" };
  }
  return { kind: "clean" };
}
