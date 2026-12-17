"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { LogOut } from "lucide-react";
import { api } from "@/lib/api";

export function LogoutButton() {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function logout() {
    setPending(true);
    try {
      await api.auth.logout();
    } catch {
      // Even if the API is unreachable, return the user to the login page.
    } finally {
      router.replace("/login");
      router.refresh();
      setPending(false);
    }
  }

  return (
    <button
      onClick={logout}
      disabled={pending}
      className="inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-1.5 text-xs text-slate-300 transition-colors hover:border-rose-400/30 hover:text-rose-200 disabled:opacity-50"
    >
      <LogOut size={13} aria-hidden />
      {pending ? "Signing out…" : "Logout"}
    </button>
  );
}
