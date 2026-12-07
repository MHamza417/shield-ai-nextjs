import type { Metadata } from "next";
import "./globals.css";
export const metadata: Metadata = {
  title: "DPO Shield AI | Security Center",
  description: "Your authorized security workspace",
  robots: { index: false, follow: false },
  icons: { icon: "/shield.svg" },
};
export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
