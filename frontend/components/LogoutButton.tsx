"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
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
      className="ml-auto text-sm text-gray-400 hover:text-white disabled:opacity-50 transition-colors"
    >
      {pending ? "Signing out…" : "Logout"}
    </button>
  );
}
