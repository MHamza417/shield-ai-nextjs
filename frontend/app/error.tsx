"use client";
export default function ErrorPage({ reset }: { reset: () => void }) {
  return (
    <main className="error-panel">
      <h1>Unable to display this page</h1>
      <p>Your session and stored data have not been changed.</p>
      <button onClick={reset}>Try again</button>
    </main>
  );
}
