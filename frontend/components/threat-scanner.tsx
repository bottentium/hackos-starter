"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import type { ScanRecord, ThreatAnalysis } from "@/types/scan";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";

interface ThreatScannerProps {
  initialScans: ScanRecord[];
  userId: string;
}

const SEVERITY_VARIANT: Record<
  string,
  "default" | "secondary" | "destructive" | "outline"
> = {
  LOW: "secondary",
  MEDIUM: "outline",
  HIGH: "default",
  CRITICAL: "destructive",
};

export function ThreatScanner({ initialScans, userId }: ThreatScannerProps) {
  const [targetInput, setTargetInput] = useState("");
  const [scans, setScans] = useState<ScanRecord[]>(initialScans);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const apiUrl = process.env.NEXT_PUBLIC_API_URL;

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const trimmed = targetInput.trim();
    if (!trimmed) {
      setError("Paste a log snippet, payload, URL, or code sample to scan.");
      return;
    }

    if (!apiUrl) {
      setError("NEXT_PUBLIC_API_URL is not configured.");
      return;
    }

    setLoading(true);
    try {
      const supabase = createClient();
      const {
        data: { session },
        error: sessionError,
      } = await supabase.auth.getSession();

      if (sessionError || !session?.access_token) {
        throw new Error("Session expired. Please sign in again.");
      }

      const res = await fetch(`${apiUrl.replace(/\/$/, "")}/api/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify({ target_input: trimmed }),
      });

      if (!res.ok) {
        const detail = await res.text();
        throw new Error(`Analyzer failed (${res.status}): ${detail}`);
      }

      const analysis: ThreatAnalysis = await res.json();

      if (
        typeof analysis.risk_score !== "number" ||
        !Number.isFinite(analysis.risk_score) ||
        !analysis.severity
      ) {
        throw new Error("Analyzer returned a malformed ThreatAnalysis payload.");
      }

      const { data: inserted, error: dbError } = await supabase
        .from("scans")
        .insert({
          user_id: userId,
          target_input: trimmed,
          risk_score: analysis.risk_score,
          severity: analysis.severity,
          findings: analysis.findings ?? [],
          recommended_fix: analysis.recommended_fix ?? "",
        })
        .select()
        .single();

      if (dbError) {
        throw new Error(`Scan succeeded but DB save failed: ${dbError.message}`);
      }

      setScans((prev) => [inserted as ScanRecord, ...prev]);
      setTargetInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unexpected scan error.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Threat Scanner</CardTitle>
          <CardDescription>
            Submit a payload, log entry, header, or snippet for AI-assisted
            triage via FastAPI.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleAnalyze} className="space-y-4">
            <Textarea
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="Paste suspicious input, HTTP logs, SQL query, or script..."
              rows={5}
              disabled={loading}
            />
            {error && (
              <p className="text-sm text-destructive" role="alert">
                {error}
              </p>
            )}
            <Button type="submit" disabled={loading}>
              {loading ? "Analyzing..." : "Run Threat Analysis"}
            </Button>
          </form>
        </CardContent>
      </Card>

      <div className="space-y-4">
        <h2 className="text-lg font-semibold">
          Recent Scans ({scans.length})
        </h2>
        {scans.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No scans yet. Run your first analysis above.
          </p>
        ) : (
          scans.map((scan) => (
            <Card key={scan.id}>
              <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                <CardTitle className="text-base font-medium">
                  Risk Score: {scan.risk_score}/100
                </CardTitle>
                <Badge
                  variant={SEVERITY_VARIANT[scan.severity] ?? "outline"}
                >
                  {scan.severity}
                </Badge>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div>
                  <span className="font-medium">Target:</span>
                  <pre className="mt-1 overflow-x-auto rounded bg-muted p-2 text-xs">
                    {scan.target_input}
                  </pre>
                </div>

                <div>
                  <span className="font-medium">Findings:</span>
                  <ul className="mt-1 list-disc pl-5 space-y-1">
                    {(Array.isArray(scan.findings)
                      ? scan.findings
                      : [String(scan.findings)]
                    ).map((finding, idx) => (
                      <li key={idx}>{finding}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <span className="font-medium">Recommended Fix:</span>
                  <p className="mt-1 text-muted-foreground">
                    {scan.recommended_fix}
                  </p>
                </div>

                <p className="text-xs text-muted-foreground">
                  {new Date(scan.created_at).toLocaleString()}
                </p>
              </CardContent>
            </Card>
          ))
        )}
      </div>
    </div>
  );
}
