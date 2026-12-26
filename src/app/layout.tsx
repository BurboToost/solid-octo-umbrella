import Link from "next/link";
import { Geist, Geist_Mono } from "next/font/google";
import { UmbrellaMark } from "@/components/umbrella-mark";
import { rootMetadata } from "./metadata";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata = rootMetadata;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html
      lang="en"
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}
    >
      <body className="flex min-h-full flex-col bg-paper font-sans text-ink">
        <header className="border-b border-line">
          <div className="mx-auto flex w-full max-w-5xl items-center px-5 py-4 sm:px-8">
            <Link
              href="/"
              className="inline-flex items-center gap-2.5 rounded-md text-sm font-semibold tracking-tight text-ink"
            >
              <UmbrellaMark className="h-5 w-5 text-accent" />
              Solid Octo Umbrella
            </Link>
          </div>
        </header>
        {children}
        <footer className="border-t border-line">
          <div className="mx-auto w-full max-w-5xl px-5 py-6 text-sm text-ink-muted sm:px-8">
            Built by{" "}
            <a
              href="https://github.com/BurboToost"
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-ink underline-offset-4 hover:text-accent hover:underline"
            >
              BurboToost
            </a>
          </div>
        </footer>
      </body>
    </html>
  );
}
