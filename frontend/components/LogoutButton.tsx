"use client";

import { useRouter } from "next/navigation";
import { clearToken } from "@/lib/auth";

export function LogoutButton() {
  const router = useRouter();

  function logout() {
    clearToken();
    router.push("/login");
  }

  return (
    <button
      onClick={logout}
      className="ml-auto text-sm text-gray-400 hover:text-white transition-colors"
    >
      Logout
    </button>
  );
}
