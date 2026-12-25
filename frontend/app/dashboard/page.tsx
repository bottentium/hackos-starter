import { Suspense } from "react";
import { redirect } from "next/navigation";
import { connection } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ThreatScanner } from "@/components/threat-scanner";
import type { ScanRecord } from "@/types/scan";

async function DashboardContent() {
  await connection();
  const supabase = await createClient();
  const { data, error } = await supabase.auth.getClaims();

  const userId = data?.claims?.sub;
  if (error || !userId) {
    redirect("/login");
  }

  const { data: scans } = await supabase
    .from("scans")
    .select(
      "id, user_id, target_input, risk_score, severity, findings, recommended_fix, created_at"
    )
    .order("created_at", { ascending: false })
    .limit(20);

  async function signOut() {
    "use server";
    const supabase = await createClient();
    await supabase.auth.signOut();
    redirect("/login");
  }

  return (
    <div className="mx-auto w-full max-w-4xl space-y-6">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <div>
            <CardTitle>HackOS Dashboard</CardTitle>
            <p className="mt-1 text-sm text-muted-foreground">
              Signed in as{" "}
              <span className="font-medium text-foreground">
                {data.claims.email ?? userId}
              </span>
            </p>
          </div>
          <form action={signOut}>
            <Button type="submit" variant="outline">
              Sign Out
            </Button>
          </form>
        </CardHeader>
      </Card>

      <ThreatScanner
        initialScans={(scans as ScanRecord[]) ?? []}
        userId={userId}
      />
    </div>
  );
}

export default function DashboardPage() {
  return (
    <main className="min-h-screen p-6">
      <Suspense
        fallback={
          <p className="text-center text-sm text-muted-foreground">
            Loading dashboard...
          </p>
        }
      >
        <DashboardContent />
      </Suspense>
    </main>
  );
}
