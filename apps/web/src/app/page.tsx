import { coreNavigation } from '@/lib/navigation';

export default function HomePage() {
  return (
    <main className="mx-auto max-w-3xl p-8">
      <h1 className="text-3xl font-semibold">Orvo</h1>
      <p className="mt-2 text-neutral-400">
        Homelab management for Proxmox, Docker, Kubernetes and more - one plugin at a time.
      </p>
      <nav className="mt-8 flex gap-4" aria-label="Main">
        {coreNavigation.map((item) => (
          <a key={item.href} href={item.href} className="text-sky-400 hover:underline">
            {item.label}
          </a>
        ))}
      </nav>
    </main>
  );
}
