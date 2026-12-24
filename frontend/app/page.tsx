"use client";

import { useEffect, useState } from "react";

export default function Home() {
  const [status, setStatus] = useState("Connecting to backend...");
  const [dbReady, setDbReady] = useState<boolean | null>(null);

  useEffect(() => {
    fetch(`${process.env.NEXT_PUBLIC_API_URL}/`)
      .then((res) => res.json())
      .then((data) => {
        setStatus(data.message || "Connected");
        setDbReady(Boolean(data.supabase_configured));
      })
      .catch(() => setStatus("Failed to reach backend"));
  }, []);

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 bg-black p-8 text-white">
      <h1 className="text-3xl font-bold">HackOS Starter</h1>
      <p className="text-lg text-green-400">Backend: {status}</p>
      <p className="text-sm text-zinc-400">
        Supabase: {dbReady === null ? "Checking..." : dbReady ? "Configured" : "Not configured"}
      </p>
    </main>
  );
}
