"use client";

import { useEffect, useState } from "react";

export default function Home() {
  const [status, setStatus] = useState("Connecting to backend...");
  const [dbReady, setDbReady] = useState<boolean | null>(null);
  const [responseTime, setResponseTime] = useState<number | null>(null);
  const [pinging, setPinging] = useState(false);

  useEffect(() => {
    fetch(`${process.env.NEXT_PUBLIC_API_URL}/`)
      .then((res) => res.json())
      .then((data) => {
        setStatus(data.message || "Connected");
        setDbReady(Boolean(data.supabase_configured));
      })
      .catch(() => setStatus("Failed to reach backend"));
  }, []);

  const handlePing = async () => {
    setPinging(true);
    const start = performance.now();
    try {
      await fetch(`${process.env.NEXT_PUBLIC_API_URL}/health`);
      const end = performance.now();
      setResponseTime(Math.round(end - start));
    } catch (err) {
      console.error(err);
      setResponseTime(null);
    } finally {
      setPinging(false);
    }
  };

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 bg-black p-8 text-white">
      <h1 className="text-3xl font-bold">HackOS Starter</h1>
      <p className="text-lg text-green-400">Backend: {status}</p>
      <p className="text-sm text-zinc-400">
        Supabase: {dbReady === null ? "Checking..." : dbReady ? "Configured" : "Not configured"}
      </p>

      <button
        onClick={handlePing}
        disabled={pinging}
        className="rounded bg-blue-600 px-4 py-2 font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
      >
        {pinging ? "Pinging..." : "Ping Backend"}
      </button>

      {responseTime !== null && (
        <p className="text-sm text-zinc-300">
          Response time: {responseTime} ms
        </p>
      )}
    </main>
  );
}

