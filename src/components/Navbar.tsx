import { useState } from 'react';
import { Menu, X } from 'lucide-react';
import { AnimatePresence, motion } from 'motion/react';

export type AppPage = 'landing' | 'scanner' | 'dashboard' | 'cases' | 'awareness';

export const PAGE_PATHS: Record<AppPage, string> = {
  landing: '/',
  scanner: '/scanner',
  dashboard: '/dashboard',
  cases: '/cases',
  awareness: '/awareness',
};

export function pathToPage(pathname: string): AppPage {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/scanner') return 'scanner';
  if (clean === '/dashboard') return 'dashboard';
  if (clean === '/cases' || clean === '/complaints') return 'cases';
  if (clean === '/awareness') return 'awareness';
  return 'landing';
}

interface NavbarProps {
  activePage: AppPage;
  engineMode: 'checking' | 'live_api' | 'local_demo';
  onNavigate: (page: AppPage) => void;
}

const NAV_ITEMS: Array<{ id: AppPage; label: string }> = [
  { id: 'landing', label: 'Home' },
  { id: 'scanner', label: 'Scanner' },
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'cases', label: 'Fund Token' },
  { id: 'awareness', label: 'Awareness' },
];

export function Navbar({ activePage, engineMode, onNavigate }: NavbarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleNav = (page: AppPage) => {
    onNavigate(page);
    setMobileOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <header className="sticky top-0 z-40 border-b border-[#252B35] bg-[#101319]/95 backdrop-blur-sm">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-8 px-6">
        {/* Zone 1: Single clean wordmark */}
        <button
          type="button"
          onClick={() => handleNav('landing')}
          className="font-display text-lg font-bold tracking-tight text-[#E9E4D9] whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#83D6C5] rounded-sm"
        >
          FraudShield
        </button>

        {/* Zone 2: 5 concise single-line navigation links */}
        <nav aria-label="Primary navigation" className="hidden md:flex items-center gap-7">
          {NAV_ITEMS.map((item) => {
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                className={`relative py-2 text-sm font-medium whitespace-nowrap shrink-0 transition-colors duration-150 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#83D6C5] rounded-sm ${
                  isActive ? 'text-[#E9E4D9]' : 'text-[#9299A5] hover:text-[#E9E4D9]'
                }`}
              >
                {item.label}
                {isActive && (
                  <motion.span
                    layoutId="nav-active-underline"
                    transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                    className="absolute inset-x-0 -bottom-[1px] h-[2px] bg-[#FF704D]"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Mode indicator + 1 primary action */}
        <div className="flex items-center gap-4 shrink-0">
          {engineMode === 'local_demo' && (
            <span className="hidden lg:inline font-mono text-[11px] tracking-wide text-[#F5B749] whitespace-nowrap shrink-0">
              MODE: LOCAL ENGINE
            </span>
          )}
          {engineMode === 'live_api' && (
            <span className="hidden lg:inline font-mono text-[11px] tracking-wide text-[#83D6C5] whitespace-nowrap shrink-0">
              MODE: PYTHON ENGINE
            </span>
          )}

          <button
            type="button"
            onClick={() => handleNav('scanner')}
            className="hidden sm:inline-flex items-center justify-center rounded-md bg-[#FF704D] px-4 py-2 text-xs font-semibold tracking-wide text-[#101319] whitespace-nowrap shrink-0 transition-colors duration-150 hover:bg-[#ff8566] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#E9E4D9]"
          >
            Scan a Threat
          </button>

          <button
            type="button"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="inline-flex md:hidden h-10 w-10 items-center justify-center rounded-md border border-[#252B35] text-[#E9E4D9] hover:border-[#9299A5] transition-colors cursor-pointer"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </div>

      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ duration: 0.16 }}
            className="md:hidden border-t border-[#252B35] bg-[#101319] px-6 py-4 space-y-2"
          >
            {NAV_ITEMS.map((item) => {
              const isActive = activePage === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNav(item.id)}
                  className={`flex w-full items-center justify-between rounded-md px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer ${
                    isActive
                      ? 'bg-[#171B22] text-[#E9E4D9] border border-[#252B35]'
                      : 'text-[#9299A5] hover:text-[#E9E4D9]'
                  }`}
                >
                  <span>{item.label}</span>
                  {isActive && <span className="font-mono text-xs text-[#FF704D]">Active</span>}
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => handleNav('scanner')}
              className="mt-2 w-full rounded-md bg-[#FF704D] px-4 py-2.5 text-xs font-semibold text-[#101319] cursor-pointer"
            >
              Scan a Threat
            </button>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
}
